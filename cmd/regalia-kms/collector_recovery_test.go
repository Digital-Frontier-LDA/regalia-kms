package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// A COLLECTOR BEHIND THE JOURNAL, AND THE OWNER STEP (regalia-kms-l7kx, docs/design/journal-collector-recovery.md).
//
// The daemon's own startup and the two offline commands, over the real sink and this repository's collector. The
// membership chains are the recorded vectors' genesis manifests with test keys, signed by a test root.

type recoverySite struct {
	*startupSite
	root    ed25519.PrivateKey
	owner   ed25519.PrivateKey
	nodeKey *ecdsa.PrivateKey
	// The chain as published, oldest first.
	manifests []map[string]any
}

// newRecoverySite is a host with a collector and a published chain of one manifest: node "a", whose genesis is the
// first case of the named membership vector, with this test's owner and node keys.
func newRecoverySite(t *testing.T, vector string) *recoverySite {
	t.Helper()
	site := &recoverySite{startupSite: newStartupSite(t), root: newOwnerKey(t), owner: newOwnerKey(t)}
	site.configureCollector()
	nodeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	site.nodeKey = nodeKey

	previous := lookupAdmissionOwner
	lookupAdmissionOwner = func(string) (uint32, error) { return uint32(os.Getuid()), nil }
	t.Cleanup(func() { lookupAdmissionOwner = previous })

	site.settings.PolicyStatePath = site.statePath
	site.settings.NodeID = "a"
	site.settings.MembershipChainOwner = "regalia-sync"
	site.settings.MembershipChainPath = filepath.Join(site.dir, "chain.json")
	site.settings.MembershipRootKeyPath = filepath.Join(site.dir, "root-key.json")
	if err := os.WriteFile(site.settings.MembershipRootKeyPath, membership.Canonical(publicHex(site.root)), 0o644); err != nil {
		t.Fatal(err)
	}
	genesis := recordedGenesis(t, vector)
	owners := genesis["owner_keys"].([]any)
	owners[0] = map[string]any{"alg": "ed25519", "key": publicHex(site.owner)}
	genesis["nodes"].([]any)[0].(map[string]any)["signing_key"] = map[string]any{"alg": "ecdsa-p256", "key": pointHex(t, nodeKey)}
	site.publish(t, genesis)
	return site
}

func newOwnerKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private
}

func publicHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func pointHex(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	public, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(public.Bytes())
}

// recordedGenesis is the manifest of a vector's first case. The vectors write a key's field as "public".
func recordedGenesis(t *testing.T, vector string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", vector))
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	first := document.(map[string]any)["cases"].([]any)[0].(map[string]any)
	if first["current"] != nil || first["accepted"] == nil {
		t.Fatalf("%s does not begin with an accepted genesis", vector)
	}
	manifest := first["envelope"].(map[string]any)["manifest"]
	return cloned(t, bytes.ReplaceAll(membership.Canonical(manifest), []byte(`"public":`), []byte(`"key":`)))
}

// cloned reads a document back from its bytes, as a value nothing else holds.
func cloned(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	document, err := membership.Load(raw, membership.MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return document.(map[string]any)
}

// publish appends a root-signed manifest to the chain file.
func (site *recoverySite) publish(t *testing.T, manifest map[string]any) {
	t.Helper()
	site.manifests = append(site.manifests, manifest)
	chain := make([]any, 0, len(site.manifests))
	for _, manifest := range site.manifests {
		message := append([]byte("regalia-membership/v1\x00"), membership.Canonical(manifest)...)
		chain = append(chain, map[string]any{"manifest": manifest, "signature": map[string]any{
			"signer": "root", "key": publicHex(site.root), "sig": hex.EncodeToString(ed25519.Sign(site.root, message)),
		}})
	}
	if _, err := membership.ReadChain(chain, publicHex(site.root)); err != nil {
		t.Fatalf("the fixture's chain is refused, so nothing below would be about the statement: %v", err)
	}
	if err := os.WriteFile(site.settings.MembershipChainPath, membership.Canonical(chain), 0o644); err != nil {
		t.Fatal(err)
	}
}

// next is the manifest after the published one, for the caller to change before it publishes it.
func (site *recoverySite) next(t *testing.T) map[string]any {
	t.Helper()
	current := site.manifests[len(site.manifests)-1]
	manifest := cloned(t, membership.Canonical(current))
	manifest["epoch"] = json.Number(fmt.Sprint(len(site.manifests) + 1))
	manifest["prev_digest"] = membership.Digest(current)
	return manifest
}

// run is one life of the daemon: it starts, records count events the collector acknowledges, and stops.
func (site *recoverySite) run(t *testing.T, count int) {
	t.Helper()
	recorder := site.mustStart(t)
	for number := 1; number <= count; number++ {
		if err := recordAuthorized(t, recorder, number); err != nil {
			t.Fatal(err)
		}
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
}

// local appends events with no collector in reach, as an outage does.
func (site *recoverySite) local(t *testing.T, count int) {
	t.Helper()
	recorder, err := audit.Open(site.settings.AuditJournalPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	for number := 1; number <= count; number++ {
		if err := recordAuthorized(t, recorder, 1000+number); !errors.Is(err, audit.ErrSinkUnavailable) {
			t.Fatalf("Record with no collector = %v, want audit.ErrSinkUnavailable", err)
		}
	}
}

// restoreCollector puts a collector that holds only these events behind the same address.
func (site *recoverySite) restoreCollector(t *testing.T, held []audit.Event) {
	t.Helper()
	site.openCollector(t)
	sink, err := auditSinkFor(site.settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range held {
		if err := sink.Send(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}
}

func (site *recoverySite) alarms(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(site.collectorDir, "alarms.jsonl"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(raw)
}

// standing is everything a refusal must leave as it was: the journal, its marks, and the collector's copy.
func (site *recoverySite) standing(t *testing.T) string {
	t.Helper()
	all := string(site.copyHeld(t))
	for _, suffix := range []string{"", ".high-water", ".shipped"} {
		raw, err := os.ReadFile(site.settings.AuditJournalPath + suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		all += "|" + suffix + "|" + string(raw)
	}
	return all
}

func (site *recoverySite) refused(t *testing.T, want string, act func() error) {
	t.Helper()
	before := site.standing(t)
	err := act()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want a refusal that says %q", err, want)
	}
	if site.standing(t) != before {
		t.Fatalf("the refusal (%v) changed the journal, a mark or the collector's copy", err)
	}
}

func (site *recoverySite) startRefused(t *testing.T, want string) {
	t.Helper()
	site.refused(t, want, func() error { _, err := site.start(t); return err })
}

func (site *recoverySite) request(t *testing.T) error {
	t.Helper()
	return requestCollectorRecovery(t.Context(), site.settings, filepath.Join(t.TempDir(), "request.json"), io.Discard)
}

// statement asks the node what is to be signed and dates it as the owner's tool does.
func (site *recoverySite) statement(t *testing.T) map[string]any {
	t.Helper()
	path := filepath.Join(t.TempDir(), "request.json")
	before := site.standing(t)
	if err := requestCollectorRecovery(t.Context(), site.settings, path, io.Discard); err != nil {
		t.Fatalf("the request was refused: %v", err)
	}
	if site.standing(t) != before {
		t.Fatal("asking what to sign changed the journal, a mark or the collector's copy")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return dated(cloned(t, raw), time.Now(), time.Hour)
}

func dated(statement map[string]any, issued time.Time, life time.Duration) map[string]any {
	const layout = "2006-01-02T15:04:05Z"
	statement["issued_at"] = issued.UTC().Format(layout)
	statement["expires_at"] = issued.Add(life).UTC().Format(layout)
	return statement
}

// statementBytes is what the owner's card signs, written out here so that a change of the command's domain or form
// fails these tests.
func statementBytes(statement map[string]any) []byte {
	return append([]byte("regalia-collector-recovery/v1\x00"), membership.Canonical(statement)...)
}

func signedBy(key ed25519.PrivateKey, statement map[string]any) map[string]any {
	return map[string]any{"recovery": statement, "signature": map[string]any{
		"party": "owner", "key": publicHex(key), "sig": hex.EncodeToString(ed25519.Sign(key, statementBytes(statement))),
	}}
}

// signedByP256 is a P-256 signature as the membership takes it: r || s, with the low s.
func signedByP256(t *testing.T, party string, key *ecdsa.PrivateKey, statement map[string]any) map[string]any {
	t.Helper()
	digest := sha256.Sum256(statementBytes(statement))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	order := elliptic.P256().Params().N
	if s.Cmp(new(big.Int).Rsh(order, 1)) > 0 {
		s = new(big.Int).Sub(order, s)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return map[string]any{"recovery": statement, "signature": map[string]any{
		"party": party, "key": pointHex(t, key), "sig": hex.EncodeToString(signature),
	}}
}

func (site *recoverySite) recoverAt(t *testing.T, signed map[string]any, now time.Time) error {
	t.Helper()
	return site.recoverSaying(t, signed, now, io.Discard)
}

// recoverSaying is recoverAt with what the command prints.
func (site *recoverySite) recoverSaying(t *testing.T, signed map[string]any, now time.Time, out io.Writer) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "signed.json")
	if err := os.WriteFile(path, membership.Canonical(signed), 0o644); err != nil {
		t.Fatal(err)
	}
	return recoverCollector(t.Context(), site.settings, path, startupDigests, func() time.Time { return now }, out)
}

func (site *recoverySite) recover(t *testing.T, signed map[string]any) error {
	t.Helper()
	return site.recoverAt(t, signed, time.Now())
}

func (site *recoverySite) recoveryRefused(t *testing.T, want string, signed map[string]any) {
	t.Helper()
	site.refused(t, want, func() error { return site.recover(t, signed) })
}

// recovered holds the state after the owner step: the history untouched with exactly two records after it, the
// collector's copy the journal byte for byte, the owner's signature in that copy, the mark at the end, and a daemon
// that starts and adds nothing.
func (site *recoverySite) recovered(t *testing.T, history []audit.Event, signed map[string]any) {
	t.Helper()
	events := site.events(t)
	if len(events) != len(history)+2 {
		t.Fatalf("the journal holds %d events after the recovery, want the %d before it and two records", len(events), len(history))
	}
	for i, event := range history {
		if events[i].Hash != event.Hash {
			t.Fatalf("event %d changed in the recovery", i+1)
		}
	}
	authorized, ended := events[len(events)-2], events[len(events)-1]
	if authorized.Operation != "collector-recovery-authorized" || ended.Operation != "collector-recovered" {
		t.Fatalf("the two records are %q and %q", authorized.Operation, ended.Operation)
	}
	journal, err := os.ReadFile(site.settings.AuditJournalPath)
	if err != nil {
		t.Fatal(err)
	}
	copied := site.copyHeld(t)
	if !bytes.Equal(copied, journal) {
		t.Fatal("the collector's copy is not the journal")
	}
	var held audit.Event
	if err := json.Unmarshal(bytes.Split(copied, []byte("\n"))[len(events)-2], &held); err != nil {
		t.Fatal(err)
	}
	if recorded := cloned(t, held.Detail); !bytes.Equal(membership.Canonical(recorded), membership.Canonical(signed)) {
		t.Fatalf("the collector's copy of the authorization carries %s, not what the owner signed", held.Detail)
	}
	if mark := site.mark(t); mark.Sequence != uint64(len(events)) || mark.ClientCertSHA256 == "" {
		t.Fatalf("the .shipped mark is %+v, want event %d and the client certificate", mark, len(events))
	}
	recorder := site.mustStart(t)
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if again := site.events(t); len(again) != len(events) {
		t.Fatalf("the start after the recovery added %d events", len(again)-len(events))
	}
}

type shippedMark struct {
	Sequence         uint64 `json:"sequence"`
	Hash             string `json:"hash"`
	ClientCertSHA256 string `json:"client_cert_sha256"`
}

func (site *recoverySite) mark(t *testing.T) shippedMark {
	t.Helper()
	raw, err := os.ReadFile(site.settings.AuditJournalPath + ".shipped")
	if err != nil {
		t.Fatal(err)
	}
	var mark shippedMark
	if err := json.Unmarshal(raw, &mark); err != nil {
		t.Fatal(err)
	}
	return mark
}

// backup copies the journal and its marks; what it returns puts them back.
func (site *recoverySite) backup(t *testing.T) func() {
	t.Helper()
	copies := map[string][]byte{}
	for _, suffix := range []string{"", ".high-water", ".shipped"} {
		raw, err := os.ReadFile(site.settings.AuditJournalPath + suffix)
		if err != nil {
			t.Fatal(err)
		}
		copies[suffix] = raw
	}
	return func() {
		t.Helper()
		for suffix, raw := range copies {
			if err := os.WriteFile(site.settings.AuditJournalPath+suffix, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// renewCertificate gives the daemon a new client certificate, with no hand-over, and returns its fingerprint.
func (site *recoverySite) renewCertificate(t *testing.T) string {
	t.Helper()
	renewed := site.ca.issue(t, "sitea-daemon", "spiffe://regalia/node/sitea", false)
	site.settings.TLSCertificatePath, site.settings.TLSPrivateKeyPath = writePair(t, site.dir, "daemon-renewed", renewed)
	sum := sha256.Sum256(renewed.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// eventIn is the event a request brings; the collector can still read it afterwards.
func eventIn(request *http.Request) (audit.Event, error) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return audit.Event{}, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	var event audit.Event
	err = json.Unmarshal(body, &event)
	return event, err
}

// takeThrough lets the collector take the events up to this sequence and drops every connection that brings a later one.
// It goes by the event and not by a count of requests: a request that a daemon had under way when it stopped can arrive
// after the next daemon started, and under a count it would use up what the next one may send.
func (site *recoverySite) takeThrough(last uint64) {
	var gate interceptor = func(_ http.ResponseWriter, request *http.Request) bool {
		if request.URL.Path != "/v1/events" {
			return false
		}
		if event, err := eventIn(request); err != nil || event.Sequence > last {
			panic(http.ErrAbortHandler)
		}
		return false
	}
	site.intercept.Store(&gate)
}

func (site *recoverySite) takeAll() { site.intercept.Store(nil) }

// blockHighWater makes every write of the audit journal's .high-water mark fail, and nothing else, until unblockHighWater.
func (site *recoverySite) blockHighWater() error {
	return os.Mkdir(site.settings.AuditJournalPath+".high-water.tmp", 0o700)
}

func (site *recoverySite) unblockHighWater(t *testing.T) {
	t.Helper()
	if err := os.Remove(site.settings.AuditJournalPath + ".high-water.tmp"); err != nil {
		t.Fatal(err)
	}
}

// highWater is the event the audit journal's .high-water mark names.
func (site *recoverySite) highWater(t *testing.T) uint64 {
	t.Helper()
	raw, err := os.ReadFile(site.settings.AuditJournalPath + ".high-water")
	if err != nil {
		t.Fatal(err)
	}
	var mark struct {
		Sequence uint64 `json:"sequence"`
	}
	if err := json.Unmarshal(raw, &mark); err != nil {
		t.Fatal(err)
	}
	return mark.Sequence
}

// A COLLECTOR THAT ENDS BEFORE OUR MARK lost events it had confirmed, wherever it ends: refused with an alarm at the
// collector, and accepted with the owner's statement.
func TestACollectorThatLostConfirmedEventsNeedsTheOwner(t *testing.T) {
	for _, held := range []int{1, 3, 5} {
		t.Run(fmt.Sprintf("it holds %d of 6", held), func(t *testing.T) {
			site := newRecoverySite(t, "membership-v5.json")
			site.run(t, 6)
			history := site.events(t)
			site.restoreCollector(t, history[:held])
			if alarms := site.alarms(t); alarms != "" {
				t.Fatalf("alarms before the start: %s", alarms)
			}
			site.startRefused(t, "a mark ahead of the collector")
			if alarms := site.alarms(t); !strings.Contains(alarms, "reported by the client: this host's mark records event 6 as acknowledged") {
				t.Fatalf("the refusal raised no alarm at the collector: %q", alarms)
			}
			signed := signedBy(site.owner, site.statement(t))
			if err := site.recover(t, signed); err != nil {
				t.Fatalf("the owner's statement was refused: %v", err)
			}
			site.recovered(t, history, signed)
		})
	}
}

// THE HOST AND THE COLLECTOR ROLLED BACK, TO DIFFERENT POINTS. The host's journal and marks are an honest copy from
// event 4, so nothing on the host shows it; the collector's memory from event 2 does.
func TestAHostAndACollectorRolledBackToDifferentPointsAreRefused(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.run(t, 4)
	rollBack := site.backup(t)
	site.run(t, 3)
	rollBack()
	site.restoreCollector(t, site.events(t)[:2])
	site.startRefused(t, "a mark ahead of the collector")
}

// AN EMPTY COLLECTOR, for each of the two ordinary histories that lead there and for one that lost everything.
func TestAnEmptyCollectorNeedsTheOwner(t *testing.T) {
	for name, history := range map[string]func(*testing.T, *recoverySite){
		"configured after the daemon ran without one": func(t *testing.T, site *recoverySite) { site.local(t, 3) },
		"an outage before the first acknowledgement": func(t *testing.T, site *recoverySite) {
			recorder := site.mustStart(t)
			site.down.Store(true)
			if err := recordAuthorized(t, recorder, 1); !errors.Is(err, audit.ErrSinkUnavailable) {
				t.Fatalf("Record = %v, want audit.ErrSinkUnavailable", err)
			}
			if err := recorder.Close(); err != nil {
				t.Fatal(err)
			}
			site.down.Store(false)
		},
		"it lost everything": func(t *testing.T, site *recoverySite) {
			site.run(t, 3)
			site.restoreCollector(t, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			site := newRecoverySite(t, "membership-v5.json")
			history(t, site)
			before := site.events(t)
			site.startRefused(t, "collector holds nothing for this stream")
			signed := signedBy(site.owner, site.statement(t))
			if err := site.recover(t, signed); err != nil {
				t.Fatalf("the owner's statement was refused: %v", err)
			}
			site.recovered(t, before, signed)
			// The same file again: everything is recorded and held, so it changes nothing.
			standing := site.standing(t)
			var said bytes.Buffer
			if err := site.recoverSaying(t, signed, time.Now(), &said); err != nil {
				t.Fatalf("the finished recovery, run again: %v", err)
			}
			if !strings.Contains(said.String(), "there is nothing left to send") || strings.Contains(said.String(), "going on from event") {
				t.Fatalf("the finished recovery, run again, says %q", said.String())
			}
			if site.standing(t) != standing {
				t.Fatal("the finished recovery, run again, changed something")
			}
			// Once the journal has moved on, the file is good for nothing.
			site.run(t, 1)
			site.recoveryRefused(t, "no statement is needed", signed)
		})
	}
}

// NO STATEMENT WHERE NONE IS NEEDED: a collector that lost nothing is the daemon's own case.
func TestNoStatementIsMadeForACollectorThatLostNothing(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.run(t, 2)
	site.refused(t, "no statement is needed", func() error { return site.request(t) })
	site.local(t, 2)
	site.refused(t, "no statement is needed", func() error { return site.request(t) })
}

// EVERY SIGNED FIELD BINDS. Each row changes one field and signs again with the owner's own key, so only that
// field's check can refuse it.
func TestEachFieldOfTheStatementMustBeWhatTheNodeReads(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.run(t, 4)
	site.restoreCollector(t, site.events(t)[:2])
	good := site.statement(t)
	other := strings.Repeat("ab", 32)
	for field, value := range map[string]any{
		"schema": "regalia.collector-recovery/v2", "node_id": "b", "site": "siteb",
		"journal_sequence": json.Number("5"), "journal_hash": "sha256:" + other, "shipped_sequence": json.Number("3"),
		"collector_sequence": json.Number("1"), "collector_hash": "sha256:" + other,
		"collector_origin": "https://collector.example", "collector_cert_sha256": other, "client_cert_sha256": other,
		"previous_client_cert_sha256": "unknown", "manifest_epoch": json.Number("2"), "manifest_digest": other,
		"issued_at": "yesterday", "expires_at": "2026-12-24T10:00:00.5Z",
	} {
		t.Run(field, func(t *testing.T) {
			changed := cloned(t, membership.Canonical(good))
			if changed[field] == nil || changed[field] == value {
				t.Fatalf("the request's %s is %v: this row changes nothing", field, changed[field])
			}
			changed[field] = value
			site.recoveryRefused(t, "statement's "+field, signedBy(site.owner, changed))
		})
	}
	t.Run("a field too many", func(t *testing.T) {
		changed := cloned(t, membership.Canonical(good))
		changed["note"] = "x"
		site.recoveryRefused(t, "fields this version does not know", signedBy(site.owner, changed))
	})
	t.Run("a field too few", func(t *testing.T) {
		changed := cloned(t, membership.Canonical(good))
		delete(changed, "collector_hash")
		site.recoveryRefused(t, "has no collector_hash", signedBy(site.owner, changed))
	})
	// The control: the same statement, unchanged, is accepted.
	if err := site.recover(t, signedBy(site.owner, good)); err != nil {
		t.Fatalf("the unchanged statement was refused, so the rows above prove nothing: %v", err)
	}
}

// A STATEMENT IS FOR ONE POSITION OF THE COLLECTOR: signed for an empty one it does not open one that holds events, nor
// the reverse.
func TestAStatementForOneCollectorPositionIsRefusedAtAnother(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.run(t, 5)
	history := site.events(t)
	site.restoreCollector(t, nil)
	forEmpty := signedBy(site.owner, site.statement(t))
	site.restoreCollector(t, history[:2])
	forTwo := signedBy(site.owner, site.statement(t))
	site.recoveryRefused(t, "statement's collector_", forEmpty)
	site.restoreCollector(t, nil)
	site.recoveryRefused(t, "statement's collector_", forTwo)
}

// ONLY THE OWNER'S KEYS OF THE LAST MANIFEST COUNT.
func TestTheStatementIsSignedByAnOwnerKeyOfTheLastManifest(t *testing.T) {
	t.Run("a node's key", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, 2)
		site.recoveryRefused(t, "is not signed by the owner", signedByP256(t, "a", site.nodeKey, site.statement(t)))
	})
	t.Run("a stranger's key", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, 2)
		site.recoveryRefused(t, "owner_keys", signedBy(newOwnerKey(t), site.statement(t)))
	})
	t.Run("a signature over another statement", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, 2)
		statement := site.statement(t)
		signed := signedBy(site.owner, statement)
		signed["recovery"] = dated(cloned(t, membership.Canonical(statement)), time.Now().Add(time.Second), time.Hour)
		site.recoveryRefused(t, "does not verify", signed)
	})
	t.Run("a former owner key, and its successor", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, 2)
		former, successor := site.owner, newOwnerKey(t)
		rotated := site.next(t)
		rotated["owner_keys"].([]any)[0] = map[string]any{"alg": "ed25519", "key": publicHex(successor)}
		rotated["card_record"].(map[string]any)["sequence"] = json.Number("2")
		site.publish(t, rotated)
		site.recoveryRefused(t, "owner_keys", signedBy(former, site.statement(t)))
		if err := site.recover(t, signedBy(successor, site.statement(t))); err != nil {
			t.Fatalf("the successor's statement was refused: %v", err)
		}
	})
	t.Run("a statement made under an older manifest", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, 2)
		signed := signedBy(site.owner, site.statement(t))
		site.publish(t, site.next(t))
		site.recoveryRefused(t, "statement's manifest_", signed)
	})
	t.Run("a P-256 owner key", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, 2)
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rotated := site.next(t)
		rotated["owner_keys"].([]any)[0] = map[string]any{"alg": "ecdsa-p256", "key": pointHex(t, key)}
		rotated["card_record"].(map[string]any)["sequence"] = json.Number("2")
		site.publish(t, rotated)
		history := site.events(t)
		signed := signedByP256(t, "owner", key, site.statement(t))
		if err := site.recover(t, signed); err != nil {
			t.Fatalf("a P-256 owner key's statement was refused: %v", err)
		}
		site.recovered(t, history, signed)
	})
}

// A NODE THAT NO LONGER COUNTS recovers nothing, whatever the owner signed before.
func TestANodeThatDoesNotCountRecoversNothing(t *testing.T) {
	site := newRecoverySite(t, "membership-v4.json")
	site.settings.NodeID = "b"
	site.local(t, 2)
	signed := signedBy(site.owner, site.statement(t))
	quarantined := site.next(t)
	for _, node := range quarantined["nodes"].([]any)[1:] {
		node.(map[string]any)["state"] = "QUARANTINED"
	}
	site.publish(t, quarantined)
	site.recoveryRefused(t, "b does not count", signed)
	site.refused(t, "b does not count", func() error { return site.request(t) })
}

// THE HOUR, by the node's clock.
func TestTheStatementsHour(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.local(t, 2)
	now := time.Now().Truncate(time.Second)
	for name, row := range map[string]struct {
		issued time.Time
		life   time.Duration
		want   string
	}{
		"expired":                     {now.Add(-time.Hour), time.Hour, "expired at"},
		"issued too far ahead":        {now.Add(301 * time.Second), time.Minute, "issued in the future"},
		"more than an hour":           {now, time.Hour + time.Second, "the statement lives 3601 s"},
		"expires when it is issued":   {now, 0, "the statement lives 0 s"},
		"expires before it is issued": {now, -time.Second, "the statement lives -1 s"},
	} {
		t.Run(name, func(t *testing.T) {
			signed := signedBy(site.owner, dated(site.statement(t), row.issued, row.life))
			site.refused(t, row.want, func() error { return site.recoverAt(t, signed, now) })
		})
	}
	// The two edges that hold: the owner's clock 300 s ahead, and a full hour with one second left of it.
	for _, issued := range []time.Time{now.Add(300 * time.Second), now.Add(time.Second - time.Hour)} {
		edge := newRecoverySite(t, "membership-v5.json")
		edge.local(t, 1)
		if err := edge.recoverAt(t, signedBy(edge.owner, dated(edge.statement(t), issued, time.Hour)), now); err != nil {
			t.Errorf("issued at %s, read at %s: %v", issued, now, err)
		}
	}
}

// WHAT THE COMMANDS NEED BEFORE THEY COMPARE ANYTHING.
func TestTheRecoveryCommandsRefuseWithoutTheirConditions(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.local(t, 2)
	signed := signedBy(site.owner, site.statement(t))
	both := func(t *testing.T, want string) {
		t.Helper()
		site.refused(t, want, func() error { return site.request(t) })
		site.recoveryRefused(t, want, signed)
	}
	settings := site.settings
	restored := func(t *testing.T) { t.Cleanup(func() { site.settings = settings }) }
	t.Run("the daemon is running", func(t *testing.T) {
		state, err := policy.OpenFileState(site.statePath)
		if err != nil {
			t.Fatal(err)
		}
		defer state.Close()
		both(t, "stop the daemon first")
	})
	t.Run("another user", func(t *testing.T) {
		previous := effectiveUID
		effectiveUID = func() int { return os.Getuid() + 1 }
		defer func() { effectiveUID = previous }()
		both(t, "run this as the audit journal's own user")
	})
	t.Run("no policy journal", func(t *testing.T) {
		restored(t)
		site.settings.PolicyStatePath = ""
		both(t, "policy_state_path")
	})
	t.Run("a lab host with no membership chain", func(t *testing.T) {
		restored(t)
		site.settings.MembershipChainPath = ""
		both(t, "configure the collector before the first start")
	})
	t.Run("a chain that does not verify from the pinned root", func(t *testing.T) {
		restored(t)
		site.settings.MembershipRootKeyPath = filepath.Join(site.dir, "another-root.json")
		if err := os.WriteFile(site.settings.MembershipRootKeyPath, membership.Canonical(publicHex(newOwnerKey(t))), 0o644); err != nil {
			t.Fatal(err)
		}
		both(t, "membership chain:")
	})
	t.Run("a collector that does not answer", func(t *testing.T) {
		site.down.Store(true)
		defer site.down.Store(false)
		both(t, "audit collector unreachable")
	})
	t.Run("a journal that does not verify", func(t *testing.T) {
		honest, err := os.ReadFile(site.settings.AuditJournalPath)
		if err != nil {
			t.Fatal(err)
		}
		defer os.WriteFile(site.settings.AuditJournalPath, honest, 0o600)
		if err := os.WriteFile(site.settings.AuditJournalPath, append(append([]byte(nil), honest...), "{}\n"...), 0o600); err != nil {
			t.Fatal(err)
		}
		both(t, "local journal")
	})
	t.Run("a mark that cannot be read", func(t *testing.T) {
		mark := site.settings.AuditJournalPath + ".shipped"
		if err := os.WriteFile(mark, []byte(`{"sequence":`), 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(mark)
		both(t, "malformed")
	})
	t.Run("a request file that is already there", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "request.json")
		if err := os.WriteFile(path, []byte("kept"), 0o644); err != nil {
			t.Fatal(err)
		}
		site.refused(t, "exists", func() error {
			return requestCollectorRecovery(t.Context(), site.settings, path, io.Discard)
		})
	})
	if err := site.recover(t, signed); err != nil {
		t.Fatalf("with every condition met the statement was refused, so the rows above prove nothing: %v", err)
	}
}

// AN INTERRUPTED RECOVERY goes on with the same file, wherever it stopped and although its hour has passed. Until then
// the daemon stays out, even where one event sent would look like ordinary lag.
func TestAnInterruptedRecoveryGoesOnFromWhereItStopped(t *testing.T) {
	const history = 4
	for _, taken := range []int{0, 1, 3, history, history + 1} {
		t.Run(fmt.Sprintf("the collector took %d events", taken), func(t *testing.T) {
			site := newRecoverySite(t, "membership-v5.json")
			site.local(t, history)
			before := site.events(t)
			signed := signedBy(site.owner, site.statement(t))
			site.takeThrough(uint64(taken))
			if err := site.recover(t, signed); !errors.Is(err, errCollectorRecoveryUnfinished) {
				t.Fatalf("an interrupted recovery = %v, want errCollectorRecoveryUnfinished", err)
			}
			if taken <= history {
				site.startRefused(t, "was authorized at event 5 and is not finished")
			}
			site.takeAll()
			if err := site.recoverAt(t, signed, time.Now().Add(48*time.Hour)); err != nil {
				t.Fatalf("the same file did not finish the recovery: %v", err)
			}
			site.recovered(t, before, signed)
		})
	}
	t.Run("the collector took everything and stopped answering before it was confirmed", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, history)
		before := site.events(t)
		signed := signedBy(site.owner, site.statement(t))
		var taken atomic.Bool
		var gate interceptor = func(_ http.ResponseWriter, request *http.Request) bool {
			switch request.URL.Path {
			case "/v1/events":
				if event, err := eventIn(request); err == nil && event.Sequence == history+1 {
					taken.Store(true)
				}
			case "/v1/stream-position":
				if taken.Load() {
					panic(http.ErrAbortHandler)
				}
			}
			return false
		}
		site.intercept.Store(&gate)
		if err := site.recover(t, signed); !errors.Is(err, errCollectorRecoveryUnfinished) {
			t.Fatalf("got %v, want an unfinished recovery", err)
		}
		site.takeAll()
		if held, events := bytes.Count(site.copyHeld(t), []byte("\n")), site.events(t); held != history+1 || len(events) != history+1 {
			t.Fatalf("the collector holds %d of %d events, want the authorization on both sides and nothing after it", held, len(events))
		}
		site.startRefused(t, "was authorized at event 5 and is not finished")
		if err := site.recoverAt(t, signed, time.Now().Add(48*time.Hour)); err != nil {
			t.Fatalf("the same file did not finish the recovery: %v", err)
		}
		site.recovered(t, before, signed)
	})
	t.Run("expired before it was recorded", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, history)
		signed := signedBy(site.owner, site.statement(t))
		site.refused(t, "expired at", func() error { return site.recoverAt(t, signed, time.Now().Add(2*time.Hour)) })
	})
	t.Run("another statement does not go on with it", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, history)
		statement := site.statement(t)
		site.takeThrough(1)
		if err := site.recover(t, signedBy(site.owner, statement)); !errors.Is(err, errCollectorRecoveryUnfinished) {
			t.Fatal(err)
		}
		site.takeAll()
		later := dated(cloned(t, membership.Canonical(statement)), time.Now().Add(time.Second), time.Hour)
		site.recoveryRefused(t, "statement's collector_", signedBy(site.owner, later))
		// A new request is the way on when the file is lost: the authorization stays, and a second one follows it.
		if err := site.recover(t, signedBy(site.owner, site.statement(t))); err != nil {
			t.Fatalf("a new statement for an unfinished recovery was refused: %v", err)
		}
		if events := site.events(t); len(events) != history+3 {
			t.Fatalf("the journal holds %d events, want %d and three records", len(events), history)
		}
	})
	t.Run("the collector lost the authorization after it confirmed it", func(t *testing.T) {
		site := newRecoverySite(t, "membership-v5.json")
		site.local(t, history)
		signed := signedBy(site.owner, site.statement(t))
		site.takeThrough(history + 1)
		if err := site.recover(t, signed); !errors.Is(err, errCollectorRecoveryUnfinished) {
			t.Fatal(err)
		}
		site.takeAll()
		site.restoreCollector(t, nil)
		site.recoveryRefused(t, "it lost events again", signed)
	})
}

// A RECORD WHOSE .high-water MARK FAILED IS IN THE JOURNAL ALL THE SAME. Once the cause is gone, the same file finishes the
// recovery and the daemon starts: the mark is one event behind, and it must not stay behind what the collector confirmed,
// because nothing opens a journal whose .shipped mark is ahead of its .high-water mark.
func TestARecoveryFinishesAfterTheAuthorizationsHighWaterMarkFailed(t *testing.T) {
	const history = 3
	site := newRecoverySite(t, "membership-v5.json")
	site.local(t, history)
	before := site.events(t)
	signed := signedBy(site.owner, site.statement(t))
	if err := site.blockHighWater(); err != nil {
		t.Fatal(err)
	}
	err := site.recover(t, signed)
	if err == nil || errors.Is(err, errCollectorRecoveryUnfinished) || !strings.Contains(err.Error(), ".high-water.tmp") {
		t.Fatalf("got %v, want the failed write of the .high-water mark, before anything was sent", err)
	}
	events, marked := site.events(t), site.highWater(t)
	if len(events) != history+1 || events[history].Operation != "collector-recovery-authorized" || marked != history || len(site.copyHeld(t)) != 0 {
		t.Fatalf("the journal holds %d events and its mark names %d, want the authorization at %d, the mark one behind and nothing sent", len(events), marked, history+1)
	}
	site.unblockHighWater(t)
	site.startRefused(t, "was authorized at event 4 and is not finished")
	if err := site.recoverAt(t, signed, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatalf("the same file did not finish the recovery: %v", err)
	}
	site.recovered(t, before, signed)
}

// stopAtTheClosingMark runs the owner step on a journal of history events, up to a failed write of the .high-water mark for
// collector-recovered. The mark's writes still fail when it returns.
func (site *recoverySite) stopAtTheClosingMark(t *testing.T, history int) (before []audit.Event, signed map[string]any) {
	t.Helper()
	site.local(t, history)
	before = site.events(t)
	signed = signedBy(site.owner, site.statement(t))
	// The collector gets the authorization after its own mark was written and before collector-recovered is.
	authorization := uint64(history) + 1
	var blocked atomic.Bool
	var gate interceptor = func(_ http.ResponseWriter, request *http.Request) bool {
		if request.URL.Path != "/v1/events" {
			return false
		}
		if event, err := eventIn(request); err == nil && event.Sequence == authorization && blocked.CompareAndSwap(false, true) {
			if err := site.blockHighWater(); err != nil {
				t.Error(err)
			}
		}
		return false
	}
	site.intercept.Store(&gate)
	err := site.recover(t, signed)
	site.takeAll()
	if !errors.Is(err, errCollectorRecoveryUnfinished) || !strings.Contains(err.Error(), ".high-water.tmp") {
		t.Fatalf("got %v, want an unfinished recovery that names the failed write of the .high-water mark", err)
	}
	events, marked, shipped := site.events(t), site.highWater(t), site.mark(t).Sequence
	if len(events) != history+2 || events[history+1].Operation != "collector-recovered" || marked != authorization || shipped != authorization {
		t.Fatalf("the journal holds %d events, .high-water names %d and .shipped %d, want collector-recovered at %d and both marks one behind", len(events), marked, shipped, history+2)
	}
	return before, signed
}

func TestARecoveryFinishesAfterItsClosingHighWaterMarkFailed(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	before, signed := site.stopAtTheClosingMark(t, 3)
	site.unblockHighWater(t)
	if err := site.recoverAt(t, signed, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatalf("the same file did not finish the recovery: %v", err)
	}
	site.recovered(t, before, signed)
}

// THE DAEMON'S START SENDS THE CLOSING RECORD TOO, and it holds to the same order. It is refused while the mark cannot be
// written. Once it can be, the daemon starts, sends the rest, and starts again.
func TestTheDaemonStartsAgainAfterTheClosingHighWaterMarkFailed(t *testing.T) {
	const history = 3
	site := newRecoverySite(t, "membership-v5.json")
	site.stopAtTheClosingMark(t, history)
	if _, err := site.start(t); err == nil || !strings.Contains(err.Error(), ".high-water.tmp") {
		t.Fatalf("a start that cannot write the .high-water mark = %v, want that failure", err)
	}
	site.unblockHighWater(t)
	recorder := site.mustStart(t)
	waitUntilShipped(t, recorder, history+3)
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if err := site.mustStart(t).Close(); err != nil {
		t.Fatal(err)
	}
	if events := site.events(t); len(events) != history+3 || events[history+2].Operation != "collector-behind" {
		t.Fatalf("the journal holds %d events, want the recovery's two records and one collector-behind after the %d", len(events), history)
	}
}

// A FINISHED STATEMENT IS SPENT. What the collector loses after the recovery is another loss, also when it is only the
// recovery's own last record: the old file does not lift it, within its hour or after it, and a new statement does.
func TestAFinishedStatementDoesNotLiftALaterLoss(t *testing.T) {
	const history = 3
	for _, held := range []int{1, history, history + 1} {
		t.Run(fmt.Sprintf("the collector holds %d of %d", held, history+2), func(t *testing.T) {
			site := newRecoverySite(t, "membership-v5.json")
			site.local(t, history)
			signed := signedBy(site.owner, site.statement(t))
			if err := site.recover(t, signed); err != nil {
				t.Fatal(err)
			}
			finished := site.events(t)
			site.restoreCollector(t, finished[:held])
			site.startRefused(t, "a mark ahead of the collector")
			for _, now := range []time.Time{time.Now(), time.Now().Add(48 * time.Hour)} {
				site.refused(t, "it lost events again", func() error { return site.recoverAt(t, signed, now) })
			}
			again := signedBy(site.owner, site.statement(t))
			if err := site.recover(t, again); err != nil {
				t.Fatalf("a new statement for the later loss was refused: %v", err)
			}
			site.recovered(t, finished, again)
		})
	}
}

// A COLLECTOR THAT LOSES EVENTS DURING THE RECOVERY, after it confirmed the authorization, is not filled again under the same
// statement: neither by the command that is running nor by the next one.
func TestACollectorThatLosesEventsDuringTheRecoveryIsNotFilledAgain(t *testing.T) {
	const history = 4
	for _, held := range []int{0, history} {
		t.Run(fmt.Sprintf("down to %d", held), func(t *testing.T) {
			site := newRecoverySite(t, "membership-v5.json")
			site.local(t, history)
			signed := signedBy(site.owner, site.statement(t))
			honest, honestDir := site.collector.Load(), site.collectorDir
			site.restoreCollector(t, site.events(t)[:held])
			lost, lostDir := site.collector.Load(), site.collectorDir
			site.collector.Store(honest)
			site.collectorDir = honestDir

			// Once the collector holds the authorization, the command asks for its position to confirm that, and again
			// before it sends the closing record. The loss falls between the two.
			var authorized atomic.Bool
			var asked atomic.Int64
			var gate interceptor = func(_ http.ResponseWriter, request *http.Request) bool {
				switch request.URL.Path {
				case "/v1/events":
					if event, err := eventIn(request); err == nil && event.Sequence == history+1 {
						authorized.Store(true)
					}
				case "/v1/stream-position":
					if authorized.Load() && asked.Add(1) == 2 {
						site.collector.Store(lost)
					}
				}
				return false
			}
			site.intercept.Store(&gate)
			err := site.recover(t, signed)
			site.takeAll()
			site.collectorDir = lostDir
			if !errors.Is(err, errCollectorRecoveryUnfinished) || !strings.Contains(err.Error(), "it lost events again") {
				t.Fatalf("got %v, want an unfinished recovery that says the collector lost events again", err)
			}
			if now := bytes.Count(site.copyHeld(t), []byte("\n")); now != held {
				t.Fatalf("the collector that lost its events holds %d, want the %d it was left with", now, held)
			}
			site.recoveryRefused(t, "it lost events again", signed)
			before := site.events(t)
			again := signedBy(site.owner, site.statement(t))
			if err := site.recover(t, again); err != nil {
				t.Fatalf("a new statement for the later loss was refused: %v", err)
			}
			site.recovered(t, before, again)
		})
	}
}

// A COLLECTOR THAT LOSES EVENTS WHILE THE RECOVERY IS UNFINISHED, after it confirmed the authorization: the daemon's start no
// longer names the same file, which would be refused, but a new request, and it tells the collector's operator.
func TestALossDuringAnUnfinishedRecoveryNeedsANewRequest(t *testing.T) {
	const history = 4
	for _, held := range []int{0, history} {
		t.Run(fmt.Sprintf("down to %d", held), func(t *testing.T) {
			site := newRecoverySite(t, "membership-v5.json")
			site.local(t, history)
			signed := signedBy(site.owner, site.statement(t))
			// A journal that others may read is not appended to: collector-recovered is not written.
			var gate interceptor = func(_ http.ResponseWriter, request *http.Request) bool {
				if request.URL.Path != "/v1/events" {
					return false
				}
				if event, err := eventIn(request); err == nil && event.Sequence == history+1 {
					if err := os.Chmod(site.settings.AuditJournalPath, 0o644); err != nil {
						t.Error(err)
					}
				}
				return false
			}
			site.intercept.Store(&gate)
			err := site.recover(t, signed)
			site.takeAll()
			if !errors.Is(err, errCollectorRecoveryUnfinished) {
				t.Fatalf("got %v, want an unfinished recovery", err)
			}
			if err := os.Chmod(site.settings.AuditJournalPath, 0o600); err != nil {
				t.Fatal(err)
			}
			before := site.events(t)
			if mark := site.mark(t); len(before) != history+1 || mark.Sequence != history+1 {
				t.Fatalf("the journal holds %d events and the .shipped mark is at %d, want the authorization at %d and confirmed", len(before), mark.Sequence, history+1)
			}
			site.startRefused(t, "again with the same signed file")
			if alarms := site.alarms(t); alarms != "" {
				t.Fatalf("alarms for a collector that lost nothing: %s", alarms)
			}

			site.restoreCollector(t, before[:held])
			site.startRefused(t, "the same signed file no longer finishes it")
			if alarms := site.alarms(t); !strings.Contains(alarms, "this host's mark records event 5 as acknowledged") {
				t.Fatalf("the refusal raised no alarm at the collector: %q", alarms)
			}
			site.recoveryRefused(t, "it lost events again", signed)
			again := signedBy(site.owner, site.statement(t))
			if err := site.recover(t, again); err != nil {
				t.Fatalf("a new statement for the later loss was refused: %v", err)
			}
			site.recovered(t, before, again)
		})
	}
}

// ANOTHER OFFLINE COMMAND DOES NOT LIFT AN UNFINISHED RECOVERY. The Cosmos sequence recovery also runs with the daemon
// stopped and adds its own record, refused or not, so the journal no longer ends with the authorization. The daemon stays
// out all the same, and the same file still finishes the recovery.
func TestACosmosRecoveryDoesNotLiftAnUnfinishedCollectorRecovery(t *testing.T) {
	const history = 4
	site := newRecoverySite(t, "membership-v5.json")
	site.local(t, history)
	signed := signedBy(site.owner, site.statement(t))
	site.takeThrough(2)
	if err := site.recover(t, signed); !errors.Is(err, errCollectorRecoveryUnfinished) {
		t.Fatalf("got %v, want an unfinished recovery", err)
	}
	site.takeAll()

	drill := newSequenceDrill(t)
	drill.statePath, drill.auditPath, drill.now = site.statePath, site.settings.AuditJournalPath, time.Now()
	cosmosRecovery := func(sequence int) {
		t.Helper()
		_, err := drill.recover(sequenceRecoveryInput{
			ObjectID: "wallet", ChainID: drill.tx.ChainID, AccountNumber: drill.tx.AccountNumber,
			ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
			Operator: "drill-operator", FailedRequestID: drill.requestID(),
		})
		if !errors.Is(err, policy.ErrSequenceRecovery) {
			t.Fatalf("the Cosmos recovery with nothing to recover = %v, want policy.ErrSequenceRecovery", err)
		}
		if events := site.events(t); len(events) != sequence || events[sequence-1].Operation != sequenceRecoveryOperation {
			t.Fatalf("the journal holds %d events, want the Cosmos recovery's record at %d", len(events), sequence)
		}
	}
	cosmosRecovery(history + 2)
	before := site.events(t)
	site.startRefused(t, "was authorized at event 5 and is not finished")

	if err := site.recoverAt(t, signed, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatalf("the same file did not finish the recovery: %v", err)
	}
	events := site.events(t)
	if len(events) != history+3 || events[history+1].Hash != before[history+1].Hash || events[history+2].Operation != "collector-recovered" {
		t.Fatalf("the journal holds %d events, want the %d before and collector-recovered", len(events), len(before))
	}
	var ended struct {
		AuthorizationSequence uint64 `json:"authorization_sequence"`
	}
	if err := json.Unmarshal(events[history+2].Detail, &ended); err != nil || ended.AuthorizationSequence != history+1 {
		t.Fatalf("collector-recovered closes event %d (%v), want the authorization at %d", ended.AuthorizationSequence, err, history+1)
	}
	if mark := site.mark(t); mark.Sequence != history+3 {
		t.Fatalf("the .shipped mark is at %d, want %d", mark.Sequence, history+3)
	}

	// Finished: the next Cosmos record is ordinary lag, and the file is good for nothing.
	cosmosRecovery(history + 4)
	site.recoveryRefused(t, "no statement is needed", signed)
	waitUntilShipped(t, site.mustStart(t), history+5)
	journal, err := os.ReadFile(site.settings.AuditJournalPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(site.copyHeld(t), journal) {
		t.Fatal("the collector's copy is not the journal")
	}
}

// THE COLLECTOR'S CERTIFICATE IS PINNED for the whole step: another one in the middle of the sending gets nothing more, and
// the same file does not go on with it.
func TestAnotherCollectorCertificateDuringTheSendingGetsNothingMore(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.local(t, 5)
	before := site.events(t)
	signed := signedBy(site.owner, site.statement(t))
	honest, another := site.presents.Load(), site.ca.issue(t, "collector", "", true)
	var taken atomic.Int64
	var swap interceptor = func(writer http.ResponseWriter, request *http.Request) bool {
		if request.URL.Path == "/v1/events" && taken.Add(1) == 2 {
			site.presents.Store(&another)
			writer.Header().Set("Connection", "close") // the next event needs a new connection
		}
		return false
	}
	site.intercept.Store(&swap)
	if err := site.recover(t, signed); !errors.Is(err, errCollectorRecoveryUnfinished) {
		t.Fatalf("got %v, want an unfinished recovery", err)
	}
	if held := bytes.Count(site.copyHeld(t), []byte("\n")); held != 2 {
		t.Fatalf("the collector holds %d events, want the 2 sent before its certificate changed", held)
	}
	site.takeAll()
	site.recoveryRefused(t, "statement's collector_cert_sha256", signed)
	site.presents.Store(honest)
	if err := site.recover(t, signed); err != nil {
		t.Fatalf("with the signed certificate back, the recovery did not finish: %v", err)
	}
	site.recovered(t, before, signed)
}

// OUR OWN CERTIFICATE CHANGED WITHOUT A HAND-OVER: the collector shows an empty stream although it has everything. No start
// and no statement, which would split the stream for good; after the hand-over the daemon starts, and the mark names
// the new certificate.
func TestAChangedClientCertificateNeedsTheHandOverNotTheOwner(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.run(t, 3)
	old := site.mark(t).ClientCertSHA256
	if old == "" {
		t.Fatal("the .shipped mark names no client certificate")
	}
	// Signed while the old certificate was in use, for a collector that had lost everything.
	collector, collectorDir := site.collector.Load(), site.collectorDir
	site.restoreCollector(t, nil)
	signed := signedBy(site.owner, site.statement(t))
	site.collector.Store(collector)
	site.collectorDir = collectorDir

	fingerprint := site.renewCertificate(t)
	site.startRefused(t, "the client certificate changed")
	if alarms := site.alarms(t); !strings.Contains(alarms, "the certificate changed without a hand-over") {
		t.Fatalf("the refusal raised no alarm at the collector: %q", alarms)
	}
	site.refused(t, "the client certificate changed", func() error { return site.request(t) })
	site.recoveryRefused(t, "statement's client_cert_sha256", signed)

	if err := collector.RecordOperatorHandover(old, fingerprint, "renewed", false); err != nil {
		t.Fatalf("the refusals above left the new certificate a stream of its own: %v", err)
	}
	recorder := site.mustStart(t)
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if mark := site.mark(t); mark.ClientCertSHA256 != fingerprint || mark.Sequence != 3 {
		t.Fatalf("after the hand-over the mark is %+v, want event 3 under %s", mark, fingerprint)
	}
}

// A CHANGED CERTIFICATE DOES NOT HIDE A ROLLED-BACK HOST: the old certificate's stream is longer than the journal. Before the
// hand-over the certificate is named, after it the missing history, and neither is a case for the owner's statement.
func TestAChangedClientCertificateDoesNotHideARolledBackHost(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.run(t, 3)
	rollBack, old := site.backup(t), site.mark(t).ClientCertSHA256
	site.run(t, 2)
	rollBack()
	fingerprint := site.renewCertificate(t)
	site.startRefused(t, "the client certificate changed")
	site.refused(t, "the client certificate changed", func() error { return site.request(t) })
	if err := site.collector.Load().RecordOperatorHandover(old, fingerprint, "renewed", false); err != nil {
		t.Fatal(err)
	}
	site.startRefused(t, "less history than it already shipped")
	site.refused(t, "less history than it already shipped", func() error { return site.request(t) })
}

// ONE RECORD PER LAG. A restart loop against a collector that takes one event each time adds one record in all, also
// where the event the last daemon was sending when it stopped arrives only after that, so that the collector is one event
// further than our mark.
func TestARestartLoopRecordsTheLagOnce(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	site.run(t, 2)
	site.local(t, 12)
	sink, err := auditSinkFor(site.settings)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 10; attempt++ {
		next := uint64(2 + attempt)
		site.takeThrough(next)
		if attempt%2 == 0 {
			if err := sink.Send(t.Context(), site.events(t)[next-1]); err != nil {
				t.Fatalf("event %d, late from the last daemon: %v", next, err)
			}
		}
		recorder := site.mustStart(t)
		waitUntilShipped(t, recorder, next)
		if err := recorder.Close(); err != nil {
			t.Fatal(err)
		}
	}
	site.takeAll()
	waitUntilShipped(t, site.mustStart(t), 15)
	events, behind := site.events(t), 0
	for _, event := range events {
		if event.Operation == "collector-behind" {
			behind++
		}
	}
	if len(events) != 15 || behind != 1 {
		t.Fatalf("%d events with %d collector-behind records, want the 14 and one", len(events), behind)
	}
}

// THE POLICY JOURNAL IS STILL HELD TO WHAT THE COLLECTOR ACKNOWLEDGED: rolled back, it refuses the start before the lag
// is recorded, and it refuses it after an owner's recovery too.
func TestARolledBackPolicyJournalIsRefusedWithAndWithoutARecovery(t *testing.T) {
	site := newRecoverySite(t, "membership-v5.json")
	recorder := site.mustStart(t)
	if err := recorder.Record(t.Context(), audit.Draft{
		Timestamp: time.Now().UTC(), RequestID: "11111111-1111-4111-8111-000000000001", Principal: "spiffe://regalia/workload/release",
		Decision: "allow", ObjectID: "wallet", Purpose: "cosmos-transaction", Operation: "sign", Outcome: "authorized",
		RegistryDigest: "sha256:aa", PolicyDigest: "sha256:bb", RBACDigest: "sha256:cc",
		PolicySequence: 7, PolicyHash: "sha256:" + strings.Repeat("7", 64),
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	site.local(t, 1)
	const refusal = "policy state against the audit collector"
	site.startRefused(t, refusal) // the collector is behind here, and nothing is recorded about it
	site.restoreCollector(t, nil)
	if err := site.recover(t, signedBy(site.owner, site.statement(t))); err != nil {
		t.Fatal(err)
	}
	site.startRefused(t, refusal)
}

// THE FLAGS.
func TestTheCollectorRecoveryFlagsNeedAConfigurationAndComeOneAtATime(t *testing.T) {
	for name, row := range map[string]struct {
		args []string
		want string
	}{
		"a request without a configuration":  {[]string{"-collector-recovery-request", "out.json"}, "require -config"},
		"a recovery without a configuration": {[]string{"-recover-collector", "signed.json"}, "require -config"},
		"both at once":                       {[]string{"-collector-recovery-request", "out.json", "-recover-collector", "signed.json"}, "one at a time"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := driveRun(t, row.args...); err == nil || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("run(%v) = %v, want %q", row.args, err, row.want)
			}
		})
	}
}

// THE OWNER'S TOOL AND THIS COMMAND SIGN AND CHECK THE SAME BYTES: tests/vectors/collector-recovery-v1.json is what
// deploy/baremetal/collectorrecovery.py makes.
func TestTheStatementBytesAreTheOwnersTools(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "collector-recovery-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, membership.MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	cases := document.(map[string]any)["cases"].([]any)
	if len(cases) < 3 {
		t.Fatalf("the vector holds %d cases", len(cases))
	}
	for _, value := range cases {
		row := value.(map[string]any)
		statement, err := exactObject(row["statement"], recoveryStatementFields, "the statement")
		if err != nil {
			t.Fatalf("%v: %v", row["name"], err)
		}
		if got := hex.EncodeToString(recoveryMessage(statement)); got != row["message"] {
			t.Errorf("%v: the signed bytes are\n%s, not\n%v", row["name"], got, row["message"])
		}
	}
}
