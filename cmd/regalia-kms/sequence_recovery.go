package main

// -recover-cosmos-sequence: THE OPERATOR OP FOR A CONSUMED-BUT-UNCOMPLETED COSMOS SEQUENCE
// (regalia-kms-47g). The procedure an operator follows is in COSMOS-SUPPORT.md ("Procedure: Cosmos
// sequence recovery"); the rules the journal applies are in internal/policy/sequence_recovery.go.
//
// It runs with the daemon STOPPED: it opens the policy state journal for writing, and the journal's
// exclusive lock refuses it while the daemon holds the journal. That lock is the guarantee that the
// recovery is not racing a reservation.
//
// AUDITED BEFORE AND AFTER. The intent is recorded in the audit journal before the policy journal is
// touched, and the outcome after, carrying the policy journal's new head. A crash between the two
// leaves an intent with no outcome, which the policy journal itself answers: the recovery event is
// there or it is not. The records are written to the local audit journal (no sink: the daemon is
// stopped), and the daemon ships them to the collector at its next start, as it does any backlog.

import (
	"context"
	"crypto/rand"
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
}

// sequenceRecoveryFlags are the raw flag values. The numbers are taken as strings so that an absent
// flag is distinguishable from 0, which is a real account number and a real sequence.
type sequenceRecoveryFlags struct {
	objectID, chainID, accountNumber, observedNext, observedHeight, source, operator, failedRequestID string
	acknowledgeOrphans                                                                                bool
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
		FailedRequestID: raw.failedRequestID, AcknowledgeOrphans: raw.acknowledgeOrphans}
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
	keyRegistry, err := registry.LoadFile(settings.RegistryPath, settings.Site, nil)
	if err != nil {
		return fmt.Errorf("custody manifest: %w", err)
	}
	policies, policyDigest, err := policy.LoadFile(settings.PolicyPath)
	if err != nil {
		return fmt.Errorf("purpose policy: %w", err)
	}
	engine, err := policy.New(policies, discardingState{}, time.Now)
	if err != nil {
		return fmt.Errorf("purpose policy: %w", err)
	}
	rbacDigest := "unconfigured"
	if settings.RBACPolicyPath != "" {
		rbacPolicy, err := auth.LoadPolicyFile(settings.RBACPolicyPath)
		if err != nil {
			return fmt.Errorf("RBAC policy: %w", err)
		}
		rbacDigest = rbacPolicy.Digest()
	}
	return recoverCosmosSequence(settings.PolicyStatePath, settings.AuditJournalPath, engine,
		recoveryDigests{registry: keyRegistry.Digest(), policy: policyDigest, rbac: rbacDigest}, input, time.Now, out)
}

// recoverCosmosSequence is the recovery itself: checked against the policy, audited, applied.
func recoverCosmosSequence(statePath, auditPath string, engine *policy.Engine, digests recoveryDigests,
	input sequenceRecoveryInput, now func() time.Time, out io.Writer) error {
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
	recorder, err := audit.Open(auditPath, nil)
	if err != nil {
		return fmt.Errorf("audit journal: %w", err)
	}
	defer recorder.Close()

	recoveryID, err := newRecoveryID()
	if err != nil {
		return err
	}
	// THE ORPHANS, listed before anything is decided and whatever the outcome: every signature this
	// journal authorized at or above the observed sequence stays valid on chain after the recovery.
	orphans, err := state.OrphanedReservations(input.ChainID, input.AccountNumber, input.ObservedNext)
	if err != nil {
		return err
	}
	at := now().UTC().Truncate(time.Second)
	recovery := policy.SequenceRecovery{
		ChainID: input.ChainID, AccountNumber: input.AccountNumber, ObservedNextSequence: input.ObservedNext,
		ObservedHeight: input.ObservedHeight, Source: input.Source, Operator: input.Operator,
		FailedRequestID: input.FailedRequestID, RecordedAt: at.Format("2006-01-02T15:04:05Z"),
		AcknowledgedOrphanedSignatures: input.AcknowledgeOrphans,
	}
	detail := fmt.Sprintf("chain_id=%s account_number=%d observed_next_sequence=%d observed_height=%d source=%s failed_request_id=%s policy_id=%s acknowledged_orphaned_signatures=%t",
		input.ChainID, input.AccountNumber, input.ObservedNext, input.ObservedHeight, input.Source, input.FailedRequestID, policyID, input.AcknowledgeOrphans)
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
	if err := record("allow", "sequence-recovery-requested "+detail); err != nil {
		return fmt.Errorf("audit the recovery before applying it (nothing was changed): %w", err)
	}
	for _, orphan := range orphans {
		payload := orphan.PayloadSHA256
		if payload == "" {
			payload = "unrecorded"
		}
		line := fmt.Sprintf("sequence=%d nonce=%s payload_sha256=%s journal_event=%d", orphan.Sequence, orphan.Nonce, payload, orphan.JournalSequence)
		if err := record("allow", "sequence-recovery-orphan "+line); err != nil {
			return fmt.Errorf("audit the orphaned signatures before applying the recovery (nothing was changed): %w", err)
		}
		fmt.Fprintf(out, "live signature: %s (still valid on chain: resubmit its intent only at sequence %d, or assume it may execute)\n", line, orphan.Sequence)
	}
	recorded, recoverErr := state.RecoverSequence(context.Background(), recovery)
	switch {
	case recoverErr == nil:
	case errors.Is(recoverErr, policy.ErrRecoveryIndeterminate):
		// NOT a refusal: the event may be durable and in force at the next open.
		fmt.Fprintln(out, "sequence recovery INDETERMINATE: the recovery event may be durable and in force; run -verify-policy-state on the policy state journal before anything else")
		if err := record("allow", "sequence-recovery-indeterminate "+detail); err != nil {
			return fmt.Errorf("%w (and the indeterminate outcome could not be audited: %v)", recoverErr, err)
		}
		return recoverErr
	default:
		if err := record("deny", "sequence-recovery-refused "+detail); err != nil {
			return fmt.Errorf("%w (and its refusal could not be audited: %v)", recoverErr, err)
		}
		return recoverErr
	}
	if err := record("allow", fmt.Sprintf("sequence-recovered expected_before=%d %s", recorded.ExpectedBefore, detail)); err != nil {
		return fmt.Errorf("the recovery IS applied (policy state journal head %d) but its outcome could not be audited; the intent record and the journal event remain: %w",
			mustHead(state), err)
	}
	headSequence, headHash := state.Head()
	fmt.Fprintf(out, "sequence recovered: chain %s account %d now expects sequence %d (the journal expected %d)\n",
		input.ChainID, input.AccountNumber, input.ObservedNext, recorded.ExpectedBefore)
	fmt.Fprintf(out, "policy state journal head %d %s; audit request id %s\n", headSequence, headHash, recoveryID)
	fmt.Fprintln(out, "start the daemon: it ships these audit records to the collector. Every live signature listed above stays valid on chain: never re-request its intent at a different sequence")
	return nil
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
