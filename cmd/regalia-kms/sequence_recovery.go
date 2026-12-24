package main

// -recover-cosmos-sequence: THE OPERATOR OP FOR A CONSUMED-BUT-UNCOMPLETED COSMOS SEQUENCE
// (regalia-kms-47g). The procedure an operator follows is in COSMOS-SUPPORT.md ("Procedure: Cosmos
// sequence recovery"); the rules the journal applies are in internal/policy/sequence_recovery.go.
//
// It runs with the daemon STOPPED: it opens the policy state journal for writing, and the journal's
// exclusive lock refuses it while the daemon holds the journal. That lock is the guarantee that the
// recovery is not racing a reservation.
//
// CHECKED, THEN AUDITED BEFORE AND AFTER. Every rule is checked first, read-only under the policy
// journal's lock, so a refused recovery writes one denial and nothing else: no audit record says
// "allow" for a recovery that was refused. A recovery that passes is recorded in the audit journal
// as an intent before the policy journal is touched, and its outcome after, carrying the policy
// journal's new head. A crash between the two leaves an intent with no outcome, which the policy
// journal itself answers: the recovery event is there or it is not. The records are written to the
// local audit journal (no sink: the daemon is stopped), and the daemon ships them to the collector
// at its next start, as it does any backlog.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/auth"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/config"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
)

// sequenceRecoveryOperation is the audit operation every record of a recovery carries.
const sequenceRecoveryOperation = "cosmos-sequence-recovery"

// auditFieldLimit is the longest field the audit journal records (internal/audit validateDraft).
// TestARecoveryWhoseOutcomeWouldOverflowTheAuditIsRefusedFirst records an outcome of exactly this
// length through the real recorder, so the two cannot drift apart unnoticed.
const auditFieldLimit = 512

// widestRecoveryOutcome is the length of the longest outcome a recovery with this detail can
// record: the INDETERMINATE record, which carries expected_before at its widest (20 digits) with
// the detail. Every other record fits: the intent record is 4 characters shorter, the success
// record 13, an orphan record does not carry the detail and is at most 436 characters
// (liveSignatureLine), and a refusal records its rule, the three acknowledgement flags and lengths
// only, the raw values being replaced by their lengths, so it does not grow with the detail
// (widestRefusedOutcome bounds it, and it fits the audit journal on its own). So a recovery that
// passes this bound is never refused by the audit journal for length after its event is durable.
func widestRecoveryOutcome(detail string) int {
	return len(fmt.Sprintf("sequence-recovery-indeterminate expected_before=%d %s", ^uint64(0), detail))
}

// refusedOutcomeFormat is a refused recovery's denial: the rule it broke, the numbers (decimal, so
// always recordable) and the LENGTHS of the typed strings, never the strings themselves.
const refusedOutcomeFormat = "sequence-recovery-refused rule=%s account_number=%d observed_next_sequence=%d observed_height=%d acknowledged_orphaned_signatures=%t acknowledged_below_first_reservation=%t acknowledged_orphaned_slots_executed=%t chain_id_length=%d source_length=%d failed_request_id_length=%d policy_id_length=%d"

// widestRefusalRule is the longest rule name a denial can carry (31 characters): the one that
// refuses a second below-first-reservation re-anchor. The next longest is
// "forward-over-orphaned-slots" (27).
const widestRefusalRule = "orphaned-slots-already-recorded"

// widestRefusedOutcome is the length of the longest denial a recovery can produce: the longest rule
// name, the widest numbers, the widest flags (false, one character wider than true) and the widest
// lengths: 396 characters. The denial replaces the detail with lengths,
// so it does not grow with the detail -- but it is not covered by widestRecoveryOutcome either,
// and it must fit the audit journal on its own: a denial that did not fit would leave the refusal
// unaudited.
func widestRefusedOutcome() int {
	return len(fmt.Sprintf(refusedOutcomeFormat, widestRefusalRule, ^uint64(0), ^uint64(0), ^uint64(0), false, false, false, 9999, 9999, 9999, 9999))
}

// recoveryDetail is what every record of a recovery says about it: the observation, the failed
// request and the policy it was checked under. Every recovery that uses
// -acknowledge-below-first-reservation or -acknowledge-orphaned-slots-executed carries its new
// sequence (observed_next_sequence) and its old one (expected_before, on the intent, the
// indeterminate and the outcome records) here, so the flag's use is audited with the re-anchor it changed.
func recoveryDetail(input sequenceRecoveryInput, policyID string) string {
	return fmt.Sprintf("chain_id=%s account_number=%d observed_next_sequence=%d observed_height=%d source=%s failed_request_id=%s policy_id=%s acknowledged_orphaned_signatures=%t acknowledged_below_first_reservation=%t acknowledged_orphaned_slots_executed=%t",
		input.ChainID, input.AccountNumber, input.ObservedNext, input.ObservedHeight, input.Source, input.FailedRequestID, policyID, input.AcknowledgeOrphans, input.AcknowledgeBelowFirstReservation, input.AcknowledgeOrphanedSlotsExecuted)
}

// errRecoveryAppliedUnaudited is a recovery whose event is durable and in force in the policy
// journal, but whose outcome record could not be written to the audit journal. It is neither a
// refusal nor indeterminate, and run() labels it as what it is (recoveryLabel).
var errRecoveryAppliedUnaudited = errors.New("sequence recovery APPLIED but its outcome is not audited: the recovery event is durable and in force")

// recoveryLabel is the line run() prints before a failed recovery's error: an applied recovery is
// never reported as refused, and neither is one whose event may be durable.
func recoveryLabel(err error) string {
	switch {
	case errors.Is(err, errRecoveryAppliedUnaudited):
		return "sequence recovery APPLIED_UNAUDITED (in force; run -verify-policy-state, then check the audit journal, before anything else)"
	case errors.Is(err, policy.ErrRecoveryIndeterminate):
		return "sequence recovery INDETERMINATE (run -verify-policy-state before anything else)"
	default:
		return "sequence recovery REFUSED"
	}
}

// recoveryAudit is the audit journal as the op uses it; openRecoveryAudit opens it. A test replaces
// openRecoveryAudit to fail one record (TestARecoveryAppliedButNotAuditedIsReportedAppliedNotRefused).
type recoveryAudit interface {
	Record(ctx context.Context, draft audit.Draft, requireRemote bool) error
	Close() error
}

var openRecoveryAudit = func(path string) (recoveryAudit, error) {
	recorder, err := audit.Open(path, nil)
	if err != nil {
		return nil, err
	}
	return recorder, nil
}

// liveSignatureLine is a live signature as the AUDIT JOURNAL records it. NO CLIENT-CHOSEN STRING
// REACHES AN AUDIT FIELD RAW (the #804 CodeRabbit review, C1): the nonce is the client's, and the
// signing API accepts nonces the audit journal refuses (any letter case of AGE-SECRET-KEY), so it is
// recorded as nonce_hex, which is lossless and only [0-9a-f]. Recording it raw would make every
// recovery over such a signature impossible for good: the nonce is in the hash-chained journal and
// cannot change. Widest: 25 + 9+20 + 11+256 + 16+64 + 15+20 = 436 characters with the prefix.
func liveSignatureLine(orphan policy.OrphanedReservation) string {
	payload := orphan.PayloadSHA256
	if payload == "" {
		payload = "unrecorded"
	}
	return fmt.Sprintf("sequence=%d nonce_hex=%s payload_sha256=%s journal_event=%d", orphan.Sequence, hex.EncodeToString([]byte(orphan.Nonce)), payload, orphan.JournalSequence)
}

// printLiveSignature lists a live signature to the operator, with its nonce as the client sent it,
// so the operator can match it with the caller. Standard output is not audited.
func printLiveSignature(out io.Writer, orphan policy.OrphanedReservation) {
	payload := orphan.PayloadSHA256
	if payload == "" {
		payload = "unrecorded"
	}
	fmt.Fprintf(out, "live signature: sequence=%d nonce=%s payload_sha256=%s journal_event=%d (still valid on chain: resubmit its intent only at sequence %d, or assume it may execute)\n",
		orphan.Sequence, orphan.Nonce, payload, orphan.JournalSequence, orphan.Sequence)
}

// sequenceRecoveryInput is what the operator types. Every field is required and none has a default:
// each is a fact about the incident or the observation, and a default would be a guess.
type sequenceRecoveryInput struct {
	ObjectID        string
	ChainID         string
	AccountNumber   uint64
	ObservedNext    uint64
	ObservedHeight  uint64
	Source          string
	Operator        string
	FailedRequestID string
	// AcknowledgeOrphans is -acknowledge-orphaned-signatures: required when the journal authorized
	// signatures above the observed sequence (they stay live; see COSMOS-SUPPORT.md).
	AcknowledgeOrphans bool
	// AcknowledgeBelowFirstReservation is -acknowledge-below-first-reservation: required when and
	// only when the observed sequence is below the first this journal ever reserved for the
	// account, which is the case of an account whose first request carried a sequence above the
	// chain's. Give it only for that case: a stale or mistyped observation lands below the floor
	// too, and the acknowledgement does not make it right. It re-anchors the account to the
	// observation (a backward move, and the slots it signed above the observation become orphaned
	// slots that are refused by name for ever, so it never signs a sequence twice) and still
	// requires the orphan acknowledgement, because every signature above the observation stays live.
	AcknowledgeBelowFirstReservation bool
	// AcknowledgeOrphanedSlotsExecuted is -acknowledge-orphaned-slots-executed: required when the
	// chain reports a sequence ahead of the journal's and every sequence it skips is one this
	// journal signed before a below-first-reservation re-anchor, so those slots were spent on
	// chain. It moves the account forward across the orphaned slots and across nothing else.
	AcknowledgeOrphanedSlotsExecuted bool
}

// sequenceRecoveryFlags are the raw flag values. The numbers are taken as strings so that an absent
// flag is distinguishable from 0, which is a real account number and a real sequence.
type sequenceRecoveryFlags struct {
	objectID, chainID, accountNumber, observedNext, observedHeight, source, operator, failedRequestID string
	acknowledgeOrphans, acknowledgeBelowFirstReservation, acknowledgeOrphanedSlotsExecuted            bool
}

func parseSequenceRecoveryFlags(raw sequenceRecoveryFlags) (sequenceRecoveryInput, error) {
	var missing []string
	for _, field := range []struct{ name, value string }{
		{"-chain-id", raw.chainID}, {"-account-number", raw.accountNumber}, {"-observed-next-sequence", raw.observedNext},
		{"-observed-height", raw.observedHeight}, {"-observation-source", raw.source}, {"-operator", raw.operator},
		{"-failed-request-id", raw.failedRequestID},
	} {
		if field.value == "" {
			missing = append(missing, field.name)
		}
	}
	if len(missing) > 0 {
		return sequenceRecoveryInput{}, fmt.Errorf("-recover-cosmos-sequence requires %s", strings.Join(missing, ", "))
	}
	input := sequenceRecoveryInput{ObjectID: raw.objectID, ChainID: raw.chainID, Source: raw.source, Operator: raw.operator,
		FailedRequestID: raw.failedRequestID, AcknowledgeOrphans: raw.acknowledgeOrphans,
		AcknowledgeBelowFirstReservation: raw.acknowledgeBelowFirstReservation,
		AcknowledgeOrphanedSlotsExecuted: raw.acknowledgeOrphanedSlotsExecuted}
	for _, number := range []struct {
		name  string
		value string
		into  *uint64
	}{
		{"-account-number", raw.accountNumber, &input.AccountNumber},
		{"-observed-next-sequence", raw.observedNext, &input.ObservedNext},
		{"-observed-height", raw.observedHeight, &input.ObservedHeight},
	} {
		parsed, err := strconv.ParseUint(number.value, 10, 64)
		if err != nil {
			return sequenceRecoveryInput{}, fmt.Errorf("%s %q is not a decimal number", number.name, number.value)
		}
		*number.into = parsed
	}
	return input, nil
}

// recoveryDigests are the digests every audit record carries: the custody manifest, the purpose
// policy and the RBAC policy the recovery was checked under.
type recoveryDigests struct {
	registry, policy, rbac string
}

// runSequenceRecovery loads what the recovery is checked against from the daemon's own
// configuration and runs it.
func runSequenceRecovery(settings config.Config, input sequenceRecoveryInput, out io.Writer) error {
	if err := settings.Validate(); err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if settings.PolicyPath == "" || settings.PolicyStatePath == "" {
		return errors.New("the configuration names no purpose policy or no policy state journal, so it reserves no Cosmos sequence to recover")
	}
	if settings.RegistryPath == "" || settings.AuditJournalPath == "" {
		return errors.New("the configuration names no custody manifest or no audit journal: a recovery is audited under both")
	}
	digests, policies, err := configuredDigests(settings)
	if err != nil {
		return err
	}
	engine, err := policy.New(policies, discardingState{}, time.Now)
	if err != nil {
		return fmt.Errorf("purpose policy: %w", err)
	}
	return recoverCosmosSequence(settings.PolicyStatePath, settings.AuditJournalPath, engine, digests, input, time.Now, out)
}

// configuredDigests loads the documents an offline command's audit records name, from the daemon's own
// configuration, with the purpose policies it read.
func configuredDigests(settings config.Config) (recoveryDigests, []policy.Policy, error) {
	keyRegistry, err := registry.LoadFile(settings.RegistryPath, settings.Site, nil)
	if err != nil {
		return recoveryDigests{}, nil, fmt.Errorf("custody manifest: %w", err)
	}
	policies, policyDigest, err := policy.LoadFile(settings.PolicyPath)
	if err != nil {
		return recoveryDigests{}, nil, fmt.Errorf("purpose policy: %w", err)
	}
	rbacDigest := "unconfigured"
	if settings.RBACPolicyPath != "" {
		rbacPolicy, err := auth.LoadPolicyFile(settings.RBACPolicyPath)
		if err != nil {
			return recoveryDigests{}, nil, fmt.Errorf("RBAC policy: %w", err)
		}
		rbacDigest = rbacPolicy.Digest()
	}
	return recoveryDigests{registry: keyRegistry.Digest(), policy: policyDigest, rbac: rbacDigest}, policies, nil
}

// recoverCosmosSequence is the recovery itself: checked against the policy, audited, applied.
func recoverCosmosSequence(statePath, auditPath string, engine *policy.Engine, digests recoveryDigests,
	input sequenceRecoveryInput, now func() time.Time, out io.Writer) error {
	// THE OPERATOR'S NAME IS EVERY RECORD'S PRINCIPAL, so a name the audit journal would refuse is
	// refused here, before any journal is opened, instead of at the first record.
	if err := audit.SafeField("operator:" + input.Operator); err != nil {
		return fmt.Errorf("%w: the operator's name would be refused by the audit journal (no control character, no key-material marker such as PRIVATE KEY or AGE-SECRET-KEY in any case, at most 503 characters): nothing was opened or written",
			policy.ErrSequenceRecovery)
	}
	policyID, governed := engine.CosmosAccountPolicy(input.ObjectID, input.ChainID, input.AccountNumber)
	if !governed {
		return fmt.Errorf("no Cosmos sign policy for object %q lists chain %q account %d: check the object, chain ID and account number against the policy",
			input.ObjectID, input.ChainID, input.AccountNumber)
	}
	// The policy journal FIRST: its lock is what refuses a recovery while the daemon runs, and
	// nothing is written to the audit journal before that is known.
	state, err := policy.OpenFileState(statePath)
	if err != nil {
		return fmt.Errorf("policy state journal (stop the daemon first: it holds the journal's lock): %w", err)
	}
	defer state.Close()
	recorder, err := openRecoveryAudit(auditPath)
	if err != nil {
		return fmt.Errorf("audit journal: %w", err)
	}
	defer recorder.Close()

	recoveryID, err := newRecoveryID()
	if err != nil {
		return err
	}
	// THE ORPHANS, listed to the operator whatever the outcome (a refusal for want of an
	// acknowledgement is answered by reading them): every signature this journal authorized at or
	// above the observed sequence stays valid on chain after the recovery.
	orphans, err := state.OrphanedReservations(input.ChainID, input.AccountNumber, input.ObservedNext)
	if err != nil {
		return err
	}
	at := now().UTC().Truncate(time.Second)
	recovery := policy.SequenceRecovery{
		ChainID: input.ChainID, AccountNumber: input.AccountNumber, ObservedNextSequence: input.ObservedNext,
		ObservedHeight: input.ObservedHeight, Source: input.Source, Operator: input.Operator,
		FailedRequestID: input.FailedRequestID, RecordedAt: at.Format("2006-01-02T15:04:05Z"),
		AcknowledgedOrphanedSignatures:    input.AcknowledgeOrphans,
		AcknowledgedBelowFirstReservation: input.AcknowledgeBelowFirstReservation,
		AcknowledgedOrphanedSlotsExecuted: input.AcknowledgeOrphanedSlotsExecuted,
	}
	detail := recoveryDetail(input, policyID)
	record := func(decision, outcome string) error {
		draft := audit.Draft{
			Timestamp: at, RequestID: recoveryID, Principal: "operator:" + input.Operator, Decision: decision,
			ObjectID: input.ObjectID, Operation: sequenceRecoveryOperation, Outcome: outcome,
			RegistryDigest: digests.registry, PolicyDigest: digests.policy, RBACDigest: digests.rbac,
		}
		if sequence, hash := state.Head(); sequence > 0 {
			draft.PolicySequence, draft.PolicyHash = sequence, hash
		}
		return recorder.Record(context.Background(), draft, false)
	}
	// THE RECORDS FIT THE AUDIT JOURNAL, or nothing is attempted (the #804 review, N2). Checked before
	// the first record: otherwise a long policy id (or chain id, source or request id, not yet
	// validated here) would leave the success record refused by the audit journal AFTER the recovery
	// event is durable. The refusal's own record carries lengths, not the detail that did not fit.
	if widest := widestRecoveryOutcome(detail); widest > auditFieldLimit {
		refusal := fmt.Errorf("%w: the recovery's audit outcome would be up to %d characters, over the audit journal's %d (the policy id is %d): nothing was changed",
			policy.ErrSequenceRecovery, widest, auditFieldLimit, len(policyID))
		if err := record("deny", fmt.Sprintf("sequence-recovery-refused audit-outcome-over-limit length=%d limit=%d policy_id_length=%d account_number=%d",
			widest, auditFieldLimit, len(policyID), input.AccountNumber)); err != nil {
			return fmt.Errorf("%w (and its refusal could not be audited: %v)", refusal, err)
		}
		return refusal
	}
	// EVERY RULE, BEFORE THE FIRST RECORD (the #804 review, N1). The check is read-only and runs under
	// the lock this process holds, so a refused recovery is audited as one denial, never as an
	// allowed intent followed by a denial. RecoverSequence checks again before it writes.
	//
	// THE DENIAL CARRIES THE RULE AND LENGTHS, NOT THE REFUSED VALUES (the #804 CodeRabbit sweep): a
	// source, request id or chain id refused for its shape is exactly what the audit journal may
	// refuse too, and the refusal would then go unaudited.
	checked, err := state.CheckSequenceRecovery(context.Background(), recovery)
	if err != nil {
		for _, orphan := range orphans {
			printLiveSignature(out, orphan)
		}
		if auditErr := record("deny", refusedRecord(err, input, policyID)); auditErr != nil {
			return fmt.Errorf("%w (and its refusal could not be audited: %v)", err, auditErr)
		}
		return err
	}
	// THE INTENT RECORD NAMES THE SEQUENCE THE RECOVERY REPLACES (the #804 review, #2). It is
	// written before the policy journal is touched, so the old sequence belongs here as well as in
	// the outcome: a crash between the two records leaves the audit trail saying what the recovery
	// observed and what it moved.
	if err := record("allow", fmt.Sprintf("sequence-recovery-requested expected_before=%d %s", checked.ExpectedBefore, detail)); err != nil {
		return fmt.Errorf("audit the recovery before applying it (nothing was changed): %w", err)
	}
	for _, orphan := range orphans {
		if err := record("allow", "sequence-recovery-orphan "+liveSignatureLine(orphan)); err != nil {
			return fmt.Errorf("audit the orphaned signatures before applying the recovery (nothing was changed): %w", err)
		}
		printLiveSignature(out, orphan)
	}
	recorded, recoverErr := state.RecoverSequence(context.Background(), recovery)
	switch {
	case recoverErr == nil:
	case errors.Is(recoverErr, policy.ErrRecoveryIndeterminate):
		// NOT a refusal: the event may be durable and in force at the next open. The record names
		// the sequence the recovery replaced, because it is the last record before the outcome is
		// known (the #804 review, #2).
		fmt.Fprintln(out, "sequence recovery INDETERMINATE: the recovery event may be durable and in force; run -verify-policy-state on the policy state journal before anything else")
		if err := record("allow", fmt.Sprintf("sequence-recovery-indeterminate expected_before=%d %s", checked.ExpectedBefore, detail)); err != nil {
			return fmt.Errorf("%w (and the indeterminate outcome could not be audited: %v)", recoverErr, err)
		}
		return recoverErr
	default:
		// Not reached when the check above passed (same rules, same lock); kept so a refusal here is
		// still audited as a denial.
		if err := record("deny", refusedRecord(recoverErr, input, policyID)); err != nil {
			return fmt.Errorf("%w (and its refusal could not be audited: %v)", recoverErr, err)
		}
		return recoverErr
	}
	if err := record("allow", fmt.Sprintf("sequence-recovered expected_before=%d %s", recorded.ExpectedBefore, detail)); err != nil {
		// APPLIED, NOT REFUSED (the #804 CodeRabbit review, C2): the event is durable and in force.
		head := mustHead(state)
		fmt.Fprintf(out, "sequence recovery APPLIED_UNAUDITED: the recovery event is durable and in force (policy state journal head %d), but its outcome record could not be written to the audit journal. Run -verify-policy-state, then check the audit journal, before starting the daemon\n", head)
		return fmt.Errorf("%w (policy state journal head %d; the intent record and the journal event remain): %w",
			errRecoveryAppliedUnaudited, head, err)
	}
	headSequence, headHash := state.Head()
	fmt.Fprintf(out, "sequence recovered: chain %s account %d now expects sequence %d (the journal expected %d)\n",
		input.ChainID, input.AccountNumber, input.ObservedNext, recorded.ExpectedBefore)
	fmt.Fprintf(out, "policy state journal head %d %s; audit request id %s\n", headSequence, headHash, recoveryID)
	fmt.Fprintln(out, "start the daemon: it ships these audit records to the collector. Every live signature listed above stays valid on chain: never re-request its intent at a different sequence")
	return nil
}

// refusedRecord is a refused recovery's denial: the rule it broke, the numbers (decimal, so always
// recordable) and the LENGTHS of the typed strings, never the strings themselves.
func refusedRecord(err error, input sequenceRecoveryInput, policyID string) string {
	rule := policy.RecoveryRefusalRule(err)
	if rule == "" {
		rule = "unclassified"
	}
	return fmt.Sprintf(refusedOutcomeFormat, rule, input.AccountNumber, input.ObservedNext, input.ObservedHeight,
		input.AcknowledgeOrphans, input.AcknowledgeBelowFirstReservation, input.AcknowledgeOrphanedSlotsExecuted,
		len(input.ChainID), len(input.Source), len(input.FailedRequestID), len(policyID))
}

func mustHead(state *policy.FileState) uint64 {
	sequence, _ := state.Head()
	return sequence
}

// newRecoveryID is a random version-4 UUID: the request id every audit record of this recovery
// carries, in the shape the audit journal requires.
func newRecoveryID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("recovery id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
