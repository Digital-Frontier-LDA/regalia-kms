package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/config"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// THE OWNER STEP FOR AN AUDIT COLLECTOR THAT IS EMPTY, OR LOST WHAT IT HAD CONFIRMED (regalia-kms-l7kx,
// docs/design/journal-collector-recovery.md; the procedure is deploy/baremetal/AUDIT-COLLECTOR.md, 4.3).
//
// Two offline commands, run with the daemon stopped, as the daemon's own user:
//
//	regalia-kms -config <file> -collector-recovery-request <out>   what the owner is to sign
//	regalia-kms -config <file> -recover-collector <signed>         checks it, records it, sends the missing events
//
// Between them the owner signs, off the nodes: deploy/baremetal/owner.py sign-collector-recovery, whose
// deploy/baremetal/collectorrecovery.py makes the same bytes (tests/vectors/collector-recovery-v1.json holds the two to it).

const (
	collectorRecoverySchema  = "regalia.collector-recovery/v1"
	collectorRecoveryDomain  = "regalia-collector-recovery/v1\x00"
	collectorRecoveryMaxLife = 3600 // seconds from issued_at to expires_at, at most
	collectorRecoverySkew    = 300  // seconds the owner's clock may be ahead of this node's (heartbeat.FUTURE_SKEW)
	collectorRecoveryMaxFile = 32 << 10
	unknownCertificate       = "unknown"
)

// errCollectorRecoveryUnfinished: the authorization is in the journal and the sending stopped. The same command, with
// the same file, goes on from there, unless the collector lost events again.
var errCollectorRecoveryUnfinished = errors.New("the recovery is authorized and recorded, but not finished")

// effectiveUID is os.Geteuid; a variable so a test can be another user.
var effectiveUID = os.Geteuid

// collectorStep is what both commands work with: the daemon kept out, the collector pinned to the certificate it
// presents, and the membership manifest that names the owner's keys.
type collectorStep struct {
	settings      config.Config
	state         *policy.FileState
	sink          *audit.HTTPSink
	collectorCert string
	manifest      map[string]any
}

// openCollectorStep checks everything that can be checked before the two sides are compared. wantCert is the
// collector certificate a signed statement names, or "" to take the one presented now.
func openCollectorStep(ctx context.Context, settings config.Config, wantCert string) (*collectorStep, error) {
	if settings.AuditJournalPath == "" || settings.AuditSinkURL == "" {
		return nil, errors.New("the configuration names no audit journal or no audit collector: there is nothing to recover")
	}
	if settings.PolicyStatePath == "" {
		return nil, errors.New("the configuration names no policy_state_path: that journal's lock is what shows the daemon is stopped")
	}
	if settings.MembershipChainPath == "" || settings.NodeID == "" {
		return nil, errors.New("the configuration names no membership_chain_path or no node_id, so there is no owner key to check a statement against. On a lab host, configure the collector before the first start, or start a new audit journal and keep the old one")
	}
	if err := requireJournalOwner(settings.AuditJournalPath); err != nil {
		return nil, err
	}
	// THE DAEMON MUST BE STOPPED: it holds this lock for as long as it runs. Taken before anything is read, so
	// neither side moves under the comparison.
	state, err := policy.OpenFileState(settings.PolicyStatePath)
	if err != nil {
		return nil, fmt.Errorf("policy state journal (stop the daemon first: it holds the journal's lock): %w", err)
	}
	step := &collectorStep{settings: settings, state: state}
	if err := step.open(ctx, wantCert); err != nil {
		step.close()
		return nil, err
	}
	return step, nil
}

func (step *collectorStep) open(ctx context.Context, wantCert string) error {
	chainOwner, err := lookupAdmissionOwner(step.settings.MembershipChainOwner)
	if err != nil {
		return fmt.Errorf("membership chain: %w", err)
	}
	rootPath := step.settings.MembershipRootKeyPath
	if rootPath == "" {
		rootPath = membership.RootKeyPath
	}
	root, _, err := membership.LoadRoot(os.ReadFile, rootPath)
	if err != nil {
		return fmt.Errorf("membership chain: %w", err)
	}
	if step.manifest, err = admission.ReadVerifiedTip(step.settings.MembershipChainPath, chainOwner, root); err != nil {
		return fmt.Errorf("membership chain: %w", err)
	}
	if err := requireCountingNode(step.manifest, step.settings.NodeID); err != nil {
		return err
	}
	configured, err := auditSinkFor(step.settings)
	if err != nil {
		return err
	}
	sink, ok := configured.(*audit.HTTPSink)
	if !ok {
		return errors.New("the configured audit sink is not a collector over mutual TLS")
	}
	if step.collectorCert, err = sink.CollectorCertificateSHA256(ctx); err != nil {
		return fmt.Errorf("collector certificate: %w: %w", audit.ErrCollectorUnreachable, err)
	}
	if wantCert != "" && wantCert != step.collectorCert {
		return fmt.Errorf("the statement's collector_cert_sha256 is %s, but the collector presents %s", wantCert, step.collectorCert)
	}
	step.sink, err = sink.PinnedTo(step.collectorCert)
	return err
}

func (step *collectorStep) close() { _ = step.state.Close() }

// requireJournalOwner refuses any user but the journal's. The journal's marks are replaced by new files of whoever
// runs this: run as root, they would become files the daemon cannot read.
func requireJournalOwner(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no audit journal at %s: there is nothing to recover", path)
	}
	if err != nil {
		return fmt.Errorf("audit journal: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the audit journal's owner cannot be read")
	}
	if uid := effectiveUID(); uint32(uid) != stat.Uid {
		return fmt.Errorf("run this as the audit journal's own user (uid %d), not as uid %d: the daemon could not read the files another user leaves", stat.Uid, uid)
	}
	return nil
}

// requireCountingNode refuses a node that no longer counts in the membership: its journal is evidence, not a
// stream to continue.
func requireCountingNode(manifest map[string]any, nodeID string) error {
	nodes, err := membership.Validate(manifest)
	if err != nil {
		return fmt.Errorf("membership manifest: %w", err)
	}
	node, has := nodes[nodeID]
	if !has || membership.NotCounting(fmt.Sprint(node["state"])) {
		return fmt.Errorf("%s does not count under membership epoch %v: it recovers nothing", nodeID, manifest["epoch"])
	}
	return nil
}

// standing is the part of the statement that does not depend on how far the two sides reach.
func (step *collectorStep) standing() map[string]any {
	return map[string]any{
		"schema": collectorRecoverySchema, "node_id": step.settings.NodeID, "site": step.settings.Site,
		"collector_origin": strings.TrimSuffix(step.settings.AuditSinkURL, "/"), "collector_cert_sha256": step.collectorCert,
		"client_cert_sha256": step.sink.ClientCertificateSHA256(),
		"manifest_epoch":     step.manifest["epoch"], "manifest_digest": membership.Digest(step.manifest),
	}
}

// statementFor is everything the owner signs but the two times, as this node reads it now.
func (step *collectorStep) statementFor(position audit.CollectorPosition) map[string]any {
	statement := step.standing()
	statement["journal_sequence"] = decimal(position.JournalSequence)
	statement["journal_hash"] = position.JournalHash
	statement["shipped_sequence"] = decimal(position.ShippedSequence)
	statement["collector_sequence"] = decimal(position.CollectorSequence)
	statement["collector_hash"] = position.CollectorHash
	statement["previous_client_cert_sha256"] = unknownCertificate
	if position.PreviousClientCertSHA256 != "" {
		statement["previous_client_cert_sha256"] = position.PreviousClientCertSHA256
	}
	return statement
}

func decimal(value uint64) json.Number { return json.Number(strconv.FormatUint(value, 10)) }

// requestCollectorRecovery writes what the owner is to sign. It sends no event and changes neither side.
func requestCollectorRecovery(ctx context.Context, settings config.Config, outPath string, out io.Writer) error {
	step, err := openCollectorStep(ctx, settings, "")
	if err != nil {
		return err
	}
	defer step.close()
	position, _, err := audit.ReadCollectorPosition(ctx, settings.AuditJournalPath, step.sink, settings.Site)
	if err != nil {
		return err
	}
	if !position.OwnerStepNeeded() {
		return fmt.Errorf("the collector holds %d of %d events and lost none it confirmed: no statement is needed, start the daemon", position.CollectorSequence, position.JournalSequence)
	}
	statement := step.statementFor(position)
	file, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("the request: %w", err)
	}
	_, writeErr := file.Write(append(membership.Canonical(statement), '\n'))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("the request: %w", err)
	}
	fmt.Fprintf(out, "journal ends at event %d; our mark records %d as acknowledged; the collector holds %d\n", position.JournalSequence, position.ShippedSequence, position.CollectorSequence)
	fmt.Fprintf(out, "collector certificate: %s\n", step.collectorCert)
	fmt.Fprintf(out, "client certificate:    %s (the mark was written under: %s)\n", position.ClientCertSHA256, statement["previous_client_cert_sha256"])
	fmt.Fprintf(out, "WRITTEN: %s. Nothing was sent. The owner signs it off the nodes: owner.py sign-collector-recovery\n", outPath)
	return nil
}

// recoverCollector checks the signed statement, records it, and only then sends what the collector lacks.
func recoverCollector(ctx context.Context, settings config.Config, signedPath string, digests audit.RecordDigests, now func() time.Time, out io.Writer) error {
	signed, statement, err := readSignedRecovery(signedPath)
	if err != nil {
		return err
	}
	step, err := openCollectorStep(ctx, settings, fmt.Sprint(statement["collector_cert_sha256"]))
	if err != nil {
		return err
	}
	defer step.close()
	if err := requireSameFields(statement, step.standing()); err != nil {
		return err
	}
	if err := requireOwnerSignature(step.manifest, statement, signed["signature"]); err != nil {
		return err
	}
	position, events, err := audit.ReadCollectorPosition(ctx, settings.AuditJournalPath, step.sink, settings.Site)
	if err != nil {
		return err
	}
	content := membership.Canonical(signed)
	authorization, finished, ok := audit.LastCollectorAuthorization(events)
	if ok && sameDocument(authorization.Detail, content) {
		if err := requireResumable(statement, authorization, position, events); err != nil {
			return err
		}
		if finished && position.CollectorSequence == position.JournalSequence {
			fmt.Fprintf(out, "this statement is already recorded, at event %d, and its recovery is finished: there is nothing left to send\n", authorization.Sequence)
		} else {
			fmt.Fprintf(out, "this statement is already recorded, at event %d: going on from event %d\n", authorization.Sequence, position.CollectorSequence+1)
		}
	} else {
		if !position.OwnerStepNeeded() {
			return fmt.Errorf("the collector holds %d of %d events and lost none it confirmed: no statement is needed, start the daemon", position.CollectorSequence, position.JournalSequence)
		}
		if err := requireSameFields(statement, step.statementFor(position)); err != nil {
			return err
		}
		if err := requireInForce(statement, now()); err != nil {
			return err
		}
		if err := audit.AuthorizeCollectorRecovery(settings.AuditJournalPath, digests, content); err != nil {
			return err
		}
		fmt.Fprintf(out, "recorded the owner's authorization at event %d\n", position.JournalSequence+1)
	}
	if err := audit.FinishCollectorRecovery(ctx, settings.AuditJournalPath, step.sink, settings.Site, digests); err != nil {
		next := "run the same command again with the same file"
		if errors.Is(err, audit.ErrCollectorLostAgain) {
			next = "this file does not finish it"
		}
		return fmt.Errorf("%w: %s: %w", errCollectorRecoveryUnfinished, next, err)
	}
	fmt.Fprintln(out, "the collector holds the whole journal: start the daemon")
	return nil
}

// recoveryStatementFields are the statement's fields, all of them required and no other allowed.
var recoveryStatementFields = []string{
	"schema", "node_id", "site", "journal_sequence", "journal_hash", "shipped_sequence", "collector_sequence", "collector_hash",
	"collector_origin", "collector_cert_sha256", "client_cert_sha256", "previous_client_cert_sha256", "manifest_epoch",
	"manifest_digest", "issued_at", "expires_at",
}

// readSignedRecovery reads {"recovery", "signature"} strictly: duplicate keys, floats, unknown and missing fields are
// refused. The values are judged later, against what this node reads.
func readSignedRecovery(path string) (signed, statement map[string]any, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("the signed statement: %w", err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, collectorRecoveryMaxFile+1))
	if err != nil {
		return nil, nil, fmt.Errorf("the signed statement: %w", err)
	}
	document, err := membership.Load(raw, collectorRecoveryMaxFile)
	if err != nil {
		return nil, nil, fmt.Errorf("the signed statement: %w", err)
	}
	if signed, err = exactObject(document, []string{"recovery", "signature"}, "the signed statement"); err != nil {
		return nil, nil, err
	}
	if statement, err = exactObject(signed["recovery"], recoveryStatementFields, "the statement"); err != nil {
		return nil, nil, err
	}
	return signed, statement, nil
}

func exactObject(value any, fields []string, what string) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a JSON object", what)
	}
	for _, field := range fields {
		if _, has := object[field]; !has {
			return nil, fmt.Errorf("%s has no %s", what, field)
		}
	}
	if len(object) != len(fields) {
		return nil, fmt.Errorf("%s has fields this version does not know", what)
	}
	return object, nil
}

// recoveryMessage is what the owner signs: collectorrecovery.message.
func recoveryMessage(statement map[string]any) []byte {
	return append([]byte(collectorRecoveryDomain), membership.Canonical(statement)...)
}

// requireOwnerSignature: one signature, by one of the manifest's owner_keys. A node's own signature also counts
// under a manifest, so the party is checked and not only the signature.
func requireOwnerSignature(manifest, statement map[string]any, signature any) error {
	parties, err := membership.CountingParties(manifest, recoveryMessage(statement), []any{signature}, "collector recovery statement")
	if err != nil {
		return err
	}
	if len(parties) != 1 || !parties[membership.OwnerParty] {
		return errors.New("the collector recovery statement is not signed by the owner")
	}
	return nil
}

// requireSameFields refuses the first field, in name order, that is not what this node reads now.
func requireSameFields(statement, here map[string]any) error {
	names := make([]string, 0, len(here))
	for name := range here {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !reflect.DeepEqual(statement[name], here[name]) {
			return fmt.Errorf("the statement's %s is %v, but this node reads %v", name, statement[name], here[name])
		}
	}
	return nil
}

// requireInForce holds the statement's hour to this node's clock. It limits writing the authorization, not
// finishing the sending.
func requireInForce(statement map[string]any, now time.Time) error {
	issued, err := statementTime(statement, "issued_at")
	if err != nil {
		return err
	}
	expires, err := statementTime(statement, "expires_at")
	if err != nil {
		return err
	}
	switch life := expires - issued; {
	case life <= 0 || life > collectorRecoveryMaxLife:
		return fmt.Errorf("the statement lives %d s: from 1 to %d is allowed", life, collectorRecoveryMaxLife)
	case issued > now.Unix()+collectorRecoverySkew:
		return fmt.Errorf("the statement is issued in the future (%v)", statement["issued_at"])
	case now.Unix() >= expires:
		return fmt.Errorf("the statement expired at %v: make a new request", statement["expires_at"])
	}
	return nil
}

// statementTime reads YYYY-MM-DDTHH:MM:SSZ and nothing else (time.Parse also takes a fraction of a second).
func statementTime(statement map[string]any, name string) (int64, error) {
	const layout = "2006-01-02T15:04:05Z"
	text, _ := statement[name].(string)
	at, err := time.Parse(layout, text)
	if err != nil || at.Format(layout) != text {
		return 0, fmt.Errorf("the statement's %s must be UTC, YYYY-MM-DDTHH:MM:SSZ", name)
	}
	return at.Unix(), nil
}

// sameDocument compares two JSON documents by their canonical bytes: the journal stores the statement in its own
// escaping.
func sameDocument(recorded json.RawMessage, content []byte) bool {
	document, err := membership.Load(recorded, collectorRecoveryMaxFile)
	return err == nil && string(membership.Canonical(document)) == string(content)
}

// requireResumable holds a recorded recovery to its own record: the statement signed exactly the history before it, and
// the collector stands on our chain (ReadCollectorPosition), no earlier than where the owner was told it stood, or than
// what our mark says it confirmed since (RequireRecoveryFloor). So a finished one is spent as soon as the collector loses an
// event.
func requireResumable(statement map[string]any, authorization audit.Event, position audit.CollectorPosition, events []audit.Event) error {
	if statement["journal_sequence"] != any(decimal(authorization.Sequence-1)) || statement["journal_hash"] != any(authorization.PreviousHash) {
		return errors.New("the recorded statement was not signed over the history before it")
	}
	held, err := strconv.ParseUint(fmt.Sprint(statement["collector_sequence"]), 10, 64)
	if err != nil || held >= authorization.Sequence {
		return errors.New("the statement's collector_sequence is not a position before its own record")
	}
	if held > 0 && statement["collector_hash"] != any(events[held-1].Hash) {
		return errors.New("the statement's collector_hash is not our event's")
	}
	return audit.RequireRecoveryFloor(position, events)
}

// runCollectorRecovery is the two flags: exactly one path is set.
func runCollectorRecovery(settings config.Config, requestPath, signedPath string, out io.Writer) error {
	if err := settings.Validate(); err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	ctx := context.Background()
	if requestPath != "" {
		return requestCollectorRecovery(ctx, settings, requestPath, out)
	}
	if settings.PolicyPath == "" || settings.RegistryPath == "" {
		return errors.New("the configuration names no purpose policy or no custody manifest: a recovery is audited under both")
	}
	digests, _, err := configuredDigests(settings)
	if err != nil {
		return err
	}
	return recoverCollector(ctx, settings, signedPath, audit.RecordDigests{Registry: digests.registry, Policy: digests.policy, RBAC: digests.rbac}, time.Now, out)
}

func collectorRecoveryLabel(err error) string {
	if errors.Is(err, errCollectorRecoveryUnfinished) {
		return "collector recovery NOT FINISHED"
	}
	return "collector recovery REFUSED, nothing was sent"
}
