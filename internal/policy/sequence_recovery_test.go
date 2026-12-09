package policy

// THE NAMED RECOVERY FOR A CONSUMED-BUT-UNCOMPLETED COSMOS SEQUENCE (regalia-kms-47g).
//
// A reservation spends its account sequence before the token is used, so a signature that never
// lands on chain (CheckTx refused it, the broadcast was lost, the token result was indeterminate)
// leaves the journal one or more sequences AHEAD of the chain. The journal refuses the sequence the
// chain still expects as a repeat, and accepts the next one, which the chain refuses: the account is
// wedged. RecoverSequence is the one supported way out. These tests pin its rules:
//
//   - it moves the next expected sequence BACK to what a trusted chain observation reports, and never
//     forward, never below the first sequence this journal reserved for the account, and never to the
//     value the journal already expects;
//   - only an account query is a chain observation: a broadcast or CheckTx answer is refused;
//   - each recovery of an account needs a newer observation than the last one, and the observed
//     sequence may not go backwards between them;
//   - it frees no nonce and no quota;
//   - it is a hash-chained journal event, replayed and re-checked at every open and verification.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const recoveryChain = "akashnet-2"

func recoveryKey(account uint64) string {
	return fmt.Sprintf("%s\x00%d", recoveryChain, account)
}

// recoveryReservation is a Cosmos reservation for one account sequence, the shape Evaluate builds.
func recoveryReservation(nonce string, account, sequence uint64) Reservation {
	value := sequence
	return Reservation{
		PolicyID: "wallet", ObjectID: "wallet", Principal: "spiffe://regalia/workload/test",
		Nonce: nonce, UTCDate: "2026-12-06",
		Amounts: map[string]uint64{"uakt": 10}, DailyCaps: map[string]uint64{"uakt": 1_000_000},
		Sequence: &value, SequenceKey: recoveryKey(account),
	}
}

// trustedObservation is a recovery as the operator states it: an account query at a height.
func trustedObservation(account, next, height uint64) SequenceRecovery {
	return SequenceRecovery{
		ChainID: recoveryChain, AccountNumber: account, ObservedNextSequence: next, ObservedHeight: height,
		Source: SequenceObservationAccountQuery, Operator: "oncall-operator",
		FailedRequestID: "0f1e2d3c-4b5a-4968-8776-655443322110", RecordedAt: "2026-12-06T20:00:00Z",
	}
}

// acknowledged is an observation whose operator acknowledged orphaned signatures above it.
func acknowledged(recovery SequenceRecovery) SequenceRecovery {
	recovery.AcknowledgedOrphanedSignatures = true
	return recovery
}

// belowFloorAcknowledged is an observation whose operator acknowledged a below-first-reservation
// re-anchor (regalia-kms-n4xu): the trusted chain observation reports a sequence below the first
// the journal ever reserved, and the account should re-anchor to it.
func belowFloorAcknowledged(recovery SequenceRecovery) SequenceRecovery {
	recovery.AcknowledgedBelowFirstReservation = true
	return recovery
}

// orphanedSlotsAcknowledged is an observation whose operator acknowledged that the slots a
// below-first-reservation re-anchor orphaned have been executed on chain (regalia-kms-n4xu): the
// account may move forward across them, and across nothing else.
func orphanedSlotsAcknowledged(recovery SequenceRecovery) SequenceRecovery {
	recovery.AcknowledgedOrphanedSlotsExecuted = true
	return recovery
}

// belowFloorAccount opens a journal whose account 42 reserved 100 and 101, neither of which
// landed, and re-anchors the account to the chain's 95 with the audited acknowledgement: the
// journal expects 95 and holds the orphaned slots 100 and 101. It returns the recovery as it was
// recorded.
func belowFloorAccount(t *testing.T) (*FileState, string, SequenceRecovery) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	ctx := context.Background()
	for _, sequence := range []uint64{100, 101} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_belowfloor_%04d", sequence), 42, sequence)); err != nil {
			t.Fatalf("reserving the first request's sequence %d: %v", sequence, err)
		}
	}
	recorded, err := state.RecoverSequence(ctx, belowFloorAcknowledged(acknowledged(trustedObservation(42, 95, 1000))))
	if err != nil {
		t.Fatalf("the acknowledged below-floor recovery was refused: %v", err)
	}
	return state, path, recorded
}

// wedgedState opens a journal whose account 42 reserved 7 and 8, neither of which landed: the
// journal expects 9 and the chain still expects 7.
func wedgedState(t *testing.T) (*FileState, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	for _, reservation := range []Reservation{
		recoveryReservation("nonce_recovery_0007", 42, 7),
		recoveryReservation("nonce_recovery_0008", 42, 8),
	} {
		if err := state.Reserve(context.Background(), reservation); err != nil {
			t.Fatalf("reserving sequence %d: %v", *reservation.Sequence, err)
		}
	}
	return state, path
}

func TestARecoveryReanchorsTheNextSequenceToTheChainsObservation(t *testing.T) {
	state, _ := wedgedState(t)
	ctx := context.Background()
	// The wedge, as COSMOS-SUPPORT.md describes it: the chain's sequence is refused as a repeat.
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_0007_retry", 42, 7)); !errors.Is(err, ErrSequence) {
		t.Fatalf("before recovery the sequence the chain expects was not refused as a repeat: %v", err)
	}
	recorded, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 7, 1000)))
	if err != nil {
		t.Fatalf("a recovery from a trusted observation of a wedged account was refused: %v", err)
	}
	if recorded.ExpectedBefore != 9 {
		t.Fatalf("the recovery recorded expected_before=%d, want the 9 the journal expected", recorded.ExpectedBefore)
	}
	for _, refused := range []uint64{6, 8, 9} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_refused_%d", refused), 42, refused)); !errors.Is(err, ErrSequence) {
			t.Fatalf("after recovery to 7, sequence %d was not refused: %v", refused, err)
		}
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_0007_again", 42, 7)); err != nil {
		t.Fatalf("after recovery the chain's sequence 7 did not sign: %v", err)
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_0008_again", 42, 8)); err != nil {
		t.Fatalf("after recovery the next sequence 8 did not follow 7: %v", err)
	}
}

func TestARecoveryToSequenceZeroAcceptsOnlyZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// A new account's first transaction, refused at CheckTx: the chain still expects 0.
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_first_0", 42, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 0, 10)); err != nil {
		t.Fatalf("recovering a first transaction back to sequence 0 was refused: %v", err)
	}
	for _, refused := range []uint64{1, 5} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_zero_refused_%d", refused), 42, refused)); !errors.Is(err, ErrSequence) {
			t.Fatalf("after recovery to 0, sequence %d was accepted: a recovery to zero must not leave the account with no expected sequence (%v)", refused, err)
		}
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_zero_again", 42, 0)); err != nil {
		t.Fatalf("after recovery to 0, sequence 0 did not sign: %v", err)
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_zero_then_1", 42, 1)); err != nil {
		t.Fatalf("sequence 1 did not follow 0: %v", err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	// The same holds after a restart: the anchor at zero is replayed, not held only in memory.
	path2 := filepath.Join(t.TempDir(), "policy-state.jsonl")
	again, err := OpenFileState(path2)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Reserve(ctx, recoveryReservation("nonce_recovery_first_0", 42, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := again.RecoverSequence(ctx, trustedObservation(42, 0, 10)); err != nil {
		t.Fatal(err)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFileState(path2)
	if err != nil {
		t.Fatalf("a journal holding a recovery to zero did not reopen: %v", err)
	}
	defer reopened.Close()
	if err := reopened.Reserve(ctx, recoveryReservation("nonce_recovery_zero_after_restart", 42, 3)); !errors.Is(err, ErrSequence) {
		t.Fatalf("after a restart the zero anchor was lost and sequence 3 was accepted: %v", err)
	}
	if err := reopened.Reserve(ctx, recoveryReservation("nonce_recovery_zero_after_restart_0", 42, 0)); err != nil {
		t.Fatalf("after a restart sequence 0 did not sign: %v", err)
	}
}

func TestARecoverySurvivesReopenAndVerification(t *testing.T) {
	state, path := wedgedState(t)
	ctx := context.Background()
	if _, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 7, 1000))); err != nil {
		t.Fatal(err)
	}
	headSequence, headHash := state.Head()
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	summary, err := VerifyState(path)
	if err != nil {
		t.Fatalf("a journal holding a recovery did not verify: %v", err)
	}
	if summary.Reservations != 2 || summary.SequenceRecoveries != 1 || summary.HeadSequence != 3 || summary.HeadSequence != headSequence || summary.HeadHash != headHash {
		t.Fatalf("verification summary %+v, want 2 reservations, 1 sequence recovery, head 3 (%s)", summary, headHash)
	}
	reopened, err := OpenFileState(path)
	if err != nil {
		t.Fatalf("a journal holding a recovery did not reopen: %v", err)
	}
	defer reopened.Close()
	if err := reopened.Reserve(ctx, recoveryReservation("nonce_recovery_after_reopen_9", 42, 9)); !errors.Is(err, ErrSequence) {
		t.Fatalf("after a reopen the recovery was lost: the pre-recovery sequence 9 was accepted (%v)", err)
	}
	if err := reopened.Reserve(ctx, recoveryReservation("nonce_recovery_after_reopen_7", 42, 7)); err != nil {
		t.Fatalf("after a reopen the recovered sequence 7 did not sign: %v", err)
	}
}

func TestARecoveryIsRefusedWhenThereIsNothingToRecover(t *testing.T) {
	state, _ := wedgedState(t)
	ctx := context.Background()
	if _, err := state.RecoverSequence(ctx, trustedObservation(43, 0, 1000)); !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "nothing to recover") {
		t.Fatalf("a recovery for an account the journal never reserved was not refused as nothing to recover: %v", err)
	}
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 9, 1000)); !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "not wedged") {
		t.Fatalf("a recovery to the sequence the journal already expects was not refused: %v", err)
	}
}

func TestARecoveryNeverMovesTheSequenceForward(t *testing.T) {
	state, _ := wedgedState(t)
	// The journal expects 9. 10 is the boundary: one past the expectation is already forward.
	for _, observed := range []uint64{10, 12} {
		_, err := state.RecoverSequence(context.Background(), trustedObservation(42, observed, 1000))
		if !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "ahead") {
			t.Fatalf("a recovery to %d, ahead of the expected 9, was not refused as the chain being ahead: %v", observed, err)
		}
	}
	if err := state.Reserve(context.Background(), recoveryReservation("nonce_recovery_forward_9", 42, 9)); err != nil {
		t.Fatalf("a refused recovery changed the expected sequence: %v", err)
	}
}

// CHECKING A RECOVERY WRITES NOTHING (the #804 review, N1). The op checks before its first audit
// record, so the check must refuse exactly what RecoverSequence refuses, report the ExpectedBefore
// it would record, and leave the journal byte for byte as it was.
func TestCheckingARecoveryAppliesEveryRuleAndWritesNothing(t *testing.T) {
	state, path := wedgedState(t)
	ctx := context.Background()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	headBefore, hashBefore := state.Head()
	for name, refused := range map[string]struct {
		recovery SequenceRecovery
		reason   string
	}{
		"forward":            {trustedObservation(42, 10, 1000), "ahead"},
		"equal":              {trustedObservation(42, 9, 1000), "not wedged"},
		"below the floor":    {trustedObservation(42, 3, 1000), "first sequence"},
		"untrusted source":   {func() SequenceRecovery { r := trustedObservation(42, 7, 1000); r.Source = "checktx"; return r }(), "not a chain observation"},
		"unacknowledged":     {trustedObservation(42, 7, 1000), "orphaned signatures"},
		"nothing to recover": {trustedObservation(43, 0, 1000), "nothing to recover"},
	} {
		if _, err := state.CheckSequenceRecovery(ctx, refused.recovery); !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), refused.reason) {
			t.Errorf("%s: the check did not refuse with %q: %v", name, refused.reason, err)
		}
	}
	checked, err := state.CheckSequenceRecovery(ctx, acknowledged(trustedObservation(42, 7, 1000)))
	if err != nil {
		t.Fatalf("the check refused a recovery RecoverSequence accepts: %v", err)
	}
	if checked.ExpectedBefore != 9 {
		t.Fatalf("the check reported expected_before=%d, want 9", checked.ExpectedBefore)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if headAfter, hashAfter := state.Head(); string(after) != string(before) || headAfter != headBefore || hashAfter != hashBefore {
		t.Fatal("checking a recovery changed the policy journal")
	}
	// The check applied nothing: the journal still expects 9, and the recovery itself still runs.
	recorded, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 7, 1000)))
	if err != nil || recorded.ExpectedBefore != 9 {
		t.Fatalf("after a check, the recovery recorded %+v, %v; want expected_before=9", recorded, err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := state.CheckSequenceRecovery(ctx, acknowledged(trustedObservation(42, 7, 2000))); err == nil {
		t.Fatal("a closed policy state checked a recovery")
	}
}

// C3 OF THE #804 CODERABBIT REVIEW: THE RULES COMPARE WITH THE JOURNAL, NOT THE CHAIN. This pins a
// limitation, not a fix. The journal expects 9; the chain is at 7. A mistyped observation of 8
// passes every rule (8 is below 9, not below the floor of 7, and nothing was signed above 8, so it
// needs no acknowledgement). The correct observation of 7, later and at a greater height, is then
// refused for good: a later recovery may not report a lower sequence. The account stays wedged until
// a path to correct a mistaken recovery exists (regalia-kms-ajh6); when it lands, this test changes.
func TestAMistakenRecoveryBlocksTheCorrectOneUntilACorrectionPathExists(t *testing.T) {
	state, _ := wedgedState(t)
	ctx := context.Background()
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 8, 1000)); err != nil {
		t.Fatalf("the mistyped observation of 8 was refused (the limitation this test pins no longer holds): %v", err)
	}
	_, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 7, 1001)))
	if !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "never decreases") || RecoveryRefusalRule(err) != "decreasing-sequence" {
		t.Fatalf("the correct observation of 7 after a mistaken 8 was not refused by the never-decreases rule: %v", err)
	}
	if !strings.Contains(err.Error(), "regalia-kms-ajh6") {
		t.Fatalf("the refusal does not point at the missing correction path: %v", err)
	}
}

// EVERY REFUSAL NAMES ITS RULE, so the op's denial record can carry the rule instead of the refused
// values (the #804 CodeRabbit sweep): a value refused for its shape may be one the audit journal
// would refuse too.
func TestEveryRecoveryRefusalNamesItsRule(t *testing.T) {
	state, _ := wedgedState(t)
	ctx := context.Background()
	mutated := func(mutate func(*SequenceRecovery)) SequenceRecovery {
		recovery := acknowledged(trustedObservation(42, 7, 1000))
		mutate(&recovery)
		return recovery
	}
	for rule, recovery := range map[string]SequenceRecovery{
		"chain-id":                mutated(func(r *SequenceRecovery) { r.ChainID = "akash net" }),
		"source":                  mutated(func(r *SequenceRecovery) { r.Source = "x-" + strings.ToLower("AGE-SECRET"+"-KEY") + "-y" }),
		"observed-height":         mutated(func(r *SequenceRecovery) { r.ObservedHeight = 0 }),
		"observed-sequence":       mutated(func(r *SequenceRecovery) { r.ObservedNextSequence = ^uint64(0) }),
		"operator":                mutated(func(r *SequenceRecovery) { r.Operator = "on\ncall" }),
		"failed-request-id":       mutated(func(r *SequenceRecovery) { r.FailedRequestID = "yesterday" }),
		"recorded-at":             mutated(func(r *SequenceRecovery) { r.RecordedAt = "today" }),
		"nothing-to-recover":      mutated(func(r *SequenceRecovery) { r.AccountNumber = 43 }),
		"not-wedged":              mutated(func(r *SequenceRecovery) { r.ObservedNextSequence = 9 }),
		"forward":                 mutated(func(r *SequenceRecovery) { r.ObservedNextSequence = 10 }),
		"below-first-reservation": mutated(func(r *SequenceRecovery) { r.ObservedNextSequence = 3 }),
		"unacknowledged-orphans":  mutated(func(r *SequenceRecovery) { r.AcknowledgedOrphanedSignatures = false }),
	} {
		_, err := state.CheckSequenceRecovery(ctx, recovery)
		if !errors.Is(err, ErrSequenceRecovery) || RecoveryRefusalRule(err) != rule {
			t.Errorf("%s: refused as rule %q: %v", rule, RecoveryRefusalRule(err), err)
		}
	}
	if rule := RecoveryRefusalRule(errors.New("policy state unavailable")); rule != "" {
		t.Fatalf("an error that is not a refusal named rule %q", rule)
	}
}

func TestARecoveryBelowTheFirstReservedSequenceIsRefused(t *testing.T) {
	state, _ := wedgedState(t)
	_, err := state.RecoverSequence(context.Background(), trustedObservation(42, 3, 1000))
	if !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "first sequence") {
		t.Fatalf("a recovery below the first sequence this journal reserved (7) was not refused: %v", err)
	}
}

// THE BELOW-FIRST-RESERVATION PATH (regalia-kms-n4xu). No step anchors an account's first sequence
// to the chain: Evaluate takes the first request's sequence as it is. A first request that carried
// a sequence above the chain's, refused at CheckTx, wedges the account with no operator path:
// every recovery is refused, because none may go below the first sequence this journal reserved.
// The explicit, audited -acknowledge-below-first-reservation acknowledgement is the one way out:
// it re-anchors the account to a trusted observation below the floor, and it applies ONLY there --
// never forward, never to the value the journal already expects, and never past the stale-height
// or never-decreases rules. The signatures above the observation stay live and still need their own
// orphan acknowledgement. Without it the recovery is refused with the existing error; with it, it
// is accepted, the observed sequence signs next, and no sequence signs twice.
func TestAnAcknowledgedRecoveryBelowTheFirstReservedSequenceReanchorsTheAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	ctx := context.Background()
	// A FRESH ACCOUNT whose first request carried 100, then 101: the chain never used either (both
	// refused at CheckTx), so the journal expects 102 and holds 100, 101 live above the chain's 95.
	for _, sequence := range []uint64{100, 101} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_below_%04d", sequence), 42, sequence)); err != nil {
			t.Fatalf("reserving the first request's sequence %d: %v", sequence, err)
		}
	}
	// WITHOUT THE ACKNOWLEDGEMENT: refused with the existing below-first-reservation error, and the
	// journal is untouched.
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 95, 1000)); !errors.Is(err, ErrSequenceRecovery) ||
		!strings.Contains(err.Error(), "below the first sequence") {
		t.Fatalf("a below-floor recovery without the acknowledgement was not refused with the existing error: %v", err)
	}
	// THE ACKNOWLEDGEMENT RE-ANCHORS. The below-floor acknowledgement, and the orphaned-signature
	// acknowledgement too, since 100 and 101 are both above 95 and stay live on chain.
	recorded, err := state.RecoverSequence(ctx, belowFloorAcknowledged(acknowledged(trustedObservation(42, 95, 1000))))
	if err != nil {
		t.Fatalf("the acknowledged below-floor recovery was refused: %v", err)
	}
	if recorded.ExpectedBefore != 102 || !recorded.AcknowledgedBelowFirstReservation {
		t.Fatalf("the recovery recorded %+v, want expected_before=102 and the below-floor acknowledgement", recorded)
	}
	// 95 SIGNS NEXT: the account is re-anchored to the observation.
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_below_0095", 42, 95)); err != nil {
		t.Fatalf("after the below-floor recovery the observed sequence 95 did not sign: %v", err)
	}
	// NO DOUBLE SIGN: a second request for 100 or 101 is refused by the ORPHANED-SLOT rule. The
	// re-anchor orphaned those slots: their signatures stay live on chain, and the journal will
	// never sign them again.
	for _, sequence := range []uint64{100, 101} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_below_%04db", sequence), 42, sequence)); !errors.Is(err, ErrOrphanedSlot) {
			t.Fatalf("after the below-floor recovery, sequence %d signed again: a sequence signed twice (%v)", sequence, err)
		}
	}
}

// THE ORPHANED SLOTS (regalia-kms-n4xu). A below-first-reservation re-anchor orphans every slot the
// journal signed above the observation: those signatures stay valid on chain, and none of them may
// ever be signed again. The range is the account's first through its highest reserved sequence,
// and it is recorded in the hash-chained recovery event, so a reopen cannot lose it.
//
// THE ACCOUNT IS WEDGED AT THE ORPHANED SLOTS, BY DESIGN. The journal signs 95 to 99 and then
// cannot sign 100 or 101: they are the slots the re-anchor orphaned. The operator's path is a
// recovery with an observation ABOVE the orphaned range, once the orphaned transactions have
// landed on chain, and it moves the account across the orphaned slots and across nothing else.
func TestTheOrphanedSlotsOfABelowFirstReservationReanchorAreNeverSignedAgain(t *testing.T) {
	state, _, recorded := belowFloorAccount(t)
	ctx := context.Background()
	// THE RE-ANCHOR RECORDS THE ORPHANED SLOTS: the account's first through its highest reserved
	// sequence, 100 to 101.
	if recorded.OrphanedSlots == nil || recorded.OrphanedSlots.First != 100 || recorded.OrphanedSlots.Last != 101 {
		t.Fatalf("the recovery recorded %+v, want the orphaned slots 100 to 101", recorded)
	}
	// THE ACCOUNT SIGNS UP TO THE ORPHANED SLOTS: 95 to 99 are not the slots the re-anchor
	// orphaned, so they sign.
	for sequence := uint64(95); sequence <= 99; sequence++ {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_upto_%04d", sequence), 42, sequence)); err != nil {
			t.Fatalf("after the below-floor recovery sequence %d did not sign: %v", sequence, err)
		}
	}
	// THE ORPHANED SLOTS ARE NEVER SIGNED AGAIN. The account is wedged at 100, by design.
	for _, sequence := range []uint64{100, 101} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_orphaned_again_%04d", sequence), 42, sequence)); !errors.Is(err, ErrOrphanedSlot) {
			t.Fatalf("after the below-floor recovery sequence %d was signed again: a sequence signed twice (%v)", sequence, err)
		}
	}
	// THE OPERATOR'S PATH: the orphaned transactions landed, the chain is at 102, and the account
	// moves forward across the orphaned slots. Without the acknowledgement it does not move.
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 102, 2000)); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "forward-over-orphaned-slots" {
		t.Fatalf("a forward move across the orphaned slots without the acknowledgement was not refused: %v", err)
	}
	if _, err := state.RecoverSequence(ctx, orphanedSlotsAcknowledged(trustedObservation(42, 102, 2000))); err != nil {
		t.Fatalf("the acknowledged forward move across the orphaned slots was refused: %v", err)
	}
	// 102 SIGNS NEXT: a slot this journal never signed.
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_after_orphaned_0102", 42, 102)); err != nil {
		t.Fatalf("after the forward move across the orphaned slots sequence 102 did not sign: %v", err)
	}
	// AND THE ORPHANED SLOTS ARE STILL NEVER SIGNED AGAIN.
	for _, sequence := range []uint64{100, 101} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_orphaned_still_%04d", sequence), 42, sequence)); !errors.Is(err, ErrOrphanedSlot) {
			t.Fatalf("after the forward move sequence %d was signed again: a sequence signed twice (%v)", sequence, err)
		}
	}
}

// THE ORPHANED SLOTS SURVIVE A REOPEN (regalia-kms-n4xu). They are in the hash-chained recovery
// event, so they are replayed at every open and at every verification: a crash cannot lose them,
// and a journal that carries them verifies.
func TestTheOrphanedSlotsSurviveAReopenAndVerification(t *testing.T) {
	state, path, _ := belowFloorAccount(t)
	ctx := context.Background()
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	summary, err := VerifyState(path)
	if err != nil {
		t.Fatalf("a journal holding a below-floor recovery did not verify: %v", err)
	}
	if summary.SequenceRecoveries != 1 {
		t.Fatalf("the journal holds %d recoveries, want 1", summary.SequenceRecoveries)
	}
	reopened, err := OpenFileState(path)
	if err != nil {
		t.Fatalf("a journal holding a below-floor recovery did not reopen: %v", err)
	}
	defer reopened.Close()
	// THE ORPHANED SLOTS ARE STILL REFUSED AFTER THE REOPEN.
	for _, sequence := range []uint64{100, 101} {
		if err := reopened.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_reopen_%04d", sequence), 42, sequence)); !errors.Is(err, ErrOrphanedSlot) {
			t.Fatalf("after the reopen sequence %d was signed again: the orphaned slots were lost (%v)", sequence, err)
		}
	}
}

// A FORWARD MOVE CROSSES THE ORPHANED SLOTS AND NOTHING ELSE (regalia-kms-n4xu). The chain is
// ahead of the journal because the orphaned transactions landed; a chain that is ahead by more (a
// slot this journal never reserved was spent) is an incident, and a chain that is ahead by less
// (the account would sign an orphaned slot again) is refused too.
func TestAForwardMoveCrossesOnlyTheOrphanedSlots(t *testing.T) {
	state, _, _ := belowFloorAccount(t)
	ctx := context.Background()
	// THE ACCOUNT CATCHES UP TO THE ORPHANED SLOTS, and is wedged there.
	for sequence := uint64(95); sequence <= 99; sequence++ {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_forward_%04d", sequence), 42, sequence)); err != nil {
			t.Fatalf("after the below-floor recovery sequence %d did not sign: %v", sequence, err)
		}
	}
	// 103 SKIPS A SLOT THIS JOURNAL NEVER SIGNED: an incident to escalate, not a recovery.
	if _, err := state.RecoverSequence(ctx, orphanedSlotsAcknowledged(trustedObservation(42, 103, 2000))); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "forward" {
		t.Fatalf("a forward move past an unsigned slot was not refused as an incident: %v", err)
	}
	// 101 LANDS ON AN ORPHANED SLOT: the account would sign it again. It waits for the slot to land
	// (TestAForwardMoveInsideTheOrphanedSlotsWaitsForTheRest).
	if _, err := state.RecoverSequence(ctx, orphanedSlotsAcknowledged(trustedObservation(42, 101, 2000))); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "orphaned-slots-pending" {
		t.Fatalf("a forward move onto an orphaned slot was not refused: %v", err)
	}
	// 100 IS THE SLOT THE ACCOUNT IS WEDGED AT: the journal already expects it.
	if _, err := state.RecoverSequence(ctx, orphanedSlotsAcknowledged(trustedObservation(42, 100, 2000))); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "not-wedged" {
		t.Fatalf("a recovery to the sequence the journal expects was not refused: %v", err)
	}
}

// A FORWARD MOVE WAITS FOR EVERY ORPHANED SLOT TO LAND (regalia-kms-n4xu). The orphaned slots are
// 100 and 101, only 100 has landed, and the chain reports 101: the slot 101 is still to execute, so
// the account may not move yet. It is refused by its own rule, which names the slot still to land
// and the move that waits for it, and not as an incident: every slot the chain spent is one this
// journal signed. Once 101 lands, the move to 102 goes through.
func TestAForwardMoveInsideTheOrphanedSlotsWaitsForTheRest(t *testing.T) {
	state, _, _ := belowFloorAccount(t) // re-anchored to 95; the orphaned slots 100 to 101
	ctx := context.Background()
	for sequence := uint64(95); sequence <= 99; sequence++ {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_partial_%04d", sequence), 42, sequence)); err != nil {
			t.Fatalf("after the below-floor recovery sequence %d did not sign: %v", sequence, err)
		}
	}
	// 100 LANDED, 101 DID NOT: the chain reports 101.
	_, err := state.RecoverSequence(ctx, orphanedSlotsAcknowledged(trustedObservation(42, 101, 2000)))
	if !errors.Is(err, ErrSequenceRecovery) || RecoveryRefusalRule(err) != "orphaned-slots-pending" {
		t.Fatalf("a forward move inside the orphaned slots was not refused as waiting for them: rule %q: %v", RecoveryRefusalRule(err), err)
	}
	if !strings.Contains(err.Error(), "101 to 101") || !strings.Contains(err.Error(), "102") {
		t.Errorf("the refusal does not name the orphaned slot still to land (101) and the move that waits for it (102): %v", err)
	}
	if strings.Contains(err.Error(), "signed somewhere else") {
		t.Errorf("the refusal calls slots this journal signed an incident: %v", err)
	}
	// THE REST LANDED: the chain reports 102, and the account moves across the orphaned slots.
	if _, err := state.RecoverSequence(ctx, orphanedSlotsAcknowledged(trustedObservation(42, 102, 2001))); err != nil {
		t.Fatalf("once every orphaned slot landed, the forward move across them was refused: %v", err)
	}
}

// A FORWARD MOVE STARTS ONLY FROM THE FIRST ORPHANED SLOT (regalia-kms-n4xu). Reserve refuses
// every orphaned slot, so a journal holding the range is wedged at its first slot, never inside it:
// a journal that expects a slot past the first one did not get there by signing, and a forward move
// from there is refused.
func TestAForwardMoveStartsOnlyFromTheFirstOrphanedSlot(t *testing.T) {
	key := cosmosSequenceKey("regalia-test-1", 42)
	state := &FileState{orphanedSlots: map[string]OrphanedSlotRange{key: {First: 100, Last: 102}}}
	if !state.forwardOverOrphanedSlotsOnly(key, 100, 103) {
		t.Fatal("a forward move from the first orphaned slot over the whole range was refused")
	}
	for _, expected := range []uint64{99, 101, 102, 103} {
		if state.forwardOverOrphanedSlotsOnly(key, expected, 103) {
			t.Errorf("a forward move from %d, not the first orphaned slot (100), was allowed", expected)
		}
	}
}

// THE BELOW-FIRST-RESERVATION ACKNOWLEDGEMENT WAIVES NO OTHER RULE (regalia-kms-n4xu). It is the
// operator's statement that a trusted observation is below the floor, and it says nothing else: the
// forward, not-wedged, stale-height, decreasing-sequence and nothing-to-recover rules still refuse
// a recovery that carries it.
func TestTheBelowFirstReservationAcknowledgementWaivesNoOtherRule(t *testing.T) {
	state, _ := wedgedState(t) // 7 and 8 reserved; the journal expects 9 and the chain is at 7
	ctx := context.Background()
	// THE ACKNOWLEDGEMENT MAKES NEITHER A FORWARD MOVE NOR A RECOVERY TO THE EXPECTED SEQUENCE NOR
	// A RECOVERY FOR AN ACCOUNT THE JOURNAL NEVER RESERVED FOR LEGAL.
	for name, refused := range map[string]SequenceRecovery{
		"forward":            belowFloorAcknowledged(acknowledged(trustedObservation(42, 12, 1000))),
		"not-wedged":         belowFloorAcknowledged(acknowledged(trustedObservation(42, 9, 1000))),
		"nothing-to-recover": belowFloorAcknowledged(acknowledged(trustedObservation(43, 0, 1000))),
	} {
		if _, err := state.CheckSequenceRecovery(ctx, refused); !errors.Is(err, ErrSequenceRecovery) ||
			RecoveryRefusalRule(err) != name {
			t.Errorf("%s: the acknowledged recovery was not refused as %s: %v", name, name, err)
		}
	}
	// A RECOVERY FIRST, so that the account has a last recovery to be stale against.
	if _, err := state.RecoverSequence(ctx, belowFloorAcknowledged(acknowledged(trustedObservation(42, 3, 1000)))); err != nil {
		t.Fatalf("the acknowledged below-floor recovery was refused: %v", err)
	}
	// THE ACCOUNT SIGNS ON, so that a recovery can be stale, or decreasing, without another rule
	// refusing it first.
	for _, sequence := range []uint64{3, 4} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_waiver_%d", sequence), 42, sequence)); err != nil {
			t.Fatalf("after the below-floor recovery sequence %d did not sign: %v", sequence, err)
		}
	}
	// A STALE HEIGHT: the account's last recovery used height 1000.
	if _, err := state.CheckSequenceRecovery(ctx, belowFloorAcknowledged(acknowledged(trustedObservation(42, 3, 1000)))); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "stale-height" {
		t.Errorf("a stale height was not refused: %v", err)
	}
	// A DECREASING SEQUENCE, ON AN ACCOUNT THAT HOLDS NO ORPHANED RANGE. The account above was
	// re-anchored, so it holds one, and a decreasing observation there is a second re-anchor --
	// which the one-orphaned-range rule refuses first, by name. This account's last recovery was
	// not a re-anchor, so the never-decreases rule is the one that refuses it.
	for _, reservation := range []Reservation{
		recoveryReservation("nonce_recovery_waiver_43_0007", 43, 7),
		recoveryReservation("nonce_recovery_waiver_43_0008", 43, 8),
	} {
		if err := state.Reserve(ctx, reservation); err != nil {
			t.Fatalf("reserving sequence %d: %v", *reservation.Sequence, err)
		}
	}
	if _, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(43, 7, 1000))); err != nil {
		t.Fatalf("the account's recovery was refused: %v", err)
	}
	if _, err := state.CheckSequenceRecovery(ctx, belowFloorAcknowledged(acknowledged(trustedObservation(43, 6, 2000)))); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "decreasing-sequence" {
		t.Errorf("a decreasing sequence was not refused: %v", err)
	}
}

// A RE-ANCHOR TO ZERO BELOW A POSITIVE FLOOR (regalia-kms-n4xu). Zero is a real sequence, not an
// absent one: the account is anchored at zero, so zero is the only sequence that may sign next, and
// the slots the re-anchor orphaned are still refused by name.
func TestABelowFirstReservationRecoveryToZeroAnchorsTheAccountAtZero(t *testing.T) {
	state, _ := wedgedState(t) // 7 and 8 reserved
	ctx := context.Background()
	// WITHOUT THE ACKNOWLEDGEMENT: refused as any below-floor recovery is.
	if _, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 0, 1000))); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "below-first-reservation" {
		t.Fatalf("a recovery to zero below the floor was not refused: %v", err)
	}
	recorded, err := state.RecoverSequence(ctx, belowFloorAcknowledged(acknowledged(trustedObservation(42, 0, 1000))))
	if err != nil {
		t.Fatalf("the acknowledged recovery to zero was refused: %v", err)
	}
	if recorded.ObservedNextSequence != 0 || recorded.ExpectedBefore != 9 {
		t.Fatalf("the recovery recorded %+v, want the observation 0 and expected_before=9", recorded)
	}
	// THE ORPHANED SLOTS ARE STILL THE ACCOUNT'S FIRST THROUGH ITS HIGHEST RESERVED SEQUENCE.
	if recorded.OrphanedSlots == nil || recorded.OrphanedSlots.First != 7 || recorded.OrphanedSlots.Last != 8 {
		t.Fatalf("the recovery recorded %+v, want the orphaned slots 7 to 8", recorded)
	}
	// BEFORE ZERO SIGNS: THE ACCOUNT IS ANCHORED AT ZERO, so one is refused, and the slots the
	// re-anchor orphaned are refused by name.
	for _, refused := range []struct {
		sequence uint64
		err      error
	}{
		{1, ErrSequence},     // the account is anchored at zero
		{7, ErrOrphanedSlot}, // the slots the re-anchor orphaned
		{8, ErrOrphanedSlot},
	} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_zero_below_floor_before_%04d", refused.sequence), 42, refused.sequence)); !errors.Is(err, refused.err) {
			t.Errorf("before zero signed, sequence %d was accepted: %v", refused.sequence, err)
		}
	}
	// ZERO AND ONLY ZERO SIGNS: the account is anchored at zero.
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_zero_below_floor_0000", 42, 0)); err != nil {
		t.Fatalf("after the recovery to zero, sequence 0 did not sign: %v", err)
	}
	// ZERO IS SPENT: THE ACCOUNT SIGNS ON FROM ONE. The anchor is a floor, not a wall.
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_zero_below_floor_0001", 42, 1)); err != nil {
		t.Fatalf("after zero signed, sequence 1 did not sign: %v", err)
	}
	// THE ORPHANED SLOTS STAY REFUSED: THE ACCOUNT SIGNS AROUND THEM, NEVER ON THEM.
	for _, refused := range []struct {
		sequence uint64
		err      error
	}{
		{7, ErrOrphanedSlot}, // the slots the re-anchor orphaned
		{8, ErrOrphanedSlot},
	} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_zero_below_floor_after_%04d", refused.sequence), 42, refused.sequence)); !errors.Is(err, refused.err) {
			t.Errorf("after zero signed, sequence %d was accepted: %v", refused.sequence, err)
		}
	}
}

// ONE ORPHANED RANGE PER ACCOUNT (regalia-kms-n4xu). A below-first-reservation re-anchor records
// the slots it orphaned, and a second one would overwrite that range: the slots the first
// re-anchor orphaned would be signed again. So the second is refused, by name, and the range the
// account holds stands until a correction path can carry more than one (regalia-kms-ajh6).
func TestASecondBelowFirstReservationReanchorIsRefused(t *testing.T) {
	state, _, _ := belowFloorAccount(t) // re-anchored to 95; the orphaned slots 100 to 101
	ctx := context.Background()
	// A SECOND RE-ANCHOR BELOW THE FLOOR: refused, by name, whatever else it looks like.
	if _, err := state.RecoverSequence(ctx, belowFloorAcknowledged(acknowledged(trustedObservation(42, 96, 2000)))); !errors.Is(err, ErrSequenceRecovery) ||
		RecoveryRefusalRule(err) != "orphaned-slots-already-recorded" {
		t.Fatalf("a second below-first-reservation re-anchor was not refused: %v", err)
	}
	// THE ACCOUNT'S RANGE STANDS: the refused re-anchor changed nothing, and the slots the first
	// re-anchor orphaned are still refused by name.
	for _, sequence := range []uint64{100, 101} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_second_reanchor_%04d", sequence), 42, sequence)); !errors.Is(err, ErrOrphanedSlot) {
			t.Fatalf("after the refused second re-anchor, the orphaned slot %d was signable again: %v", sequence, err)
		}
	}
}

// A BELOW-FIRST-RESERVATION RECOVERY IS RE-CHECKED AT EVERY OPEN AND EVERY VERIFICATION
// (regalia-kms-n4xu). The journal holds a hash-chained event, and a well-formed one that was
// re-hashed can still break a rule: a recovery below the floor without the acknowledgement opens
// nowhere and verifies as nothing.
func TestABelowFirstReservationRecoveryIsRecheckedAtOpenAndVerification(t *testing.T) {
	forged := trustedObservation(42, 5, 1000)
	forged.ExpectedBefore = 9
	forged.AcknowledgedOrphanedSignatures = true
	path := writeRecoveryJournal(t, []stateEvent{
		{Reservation: recoveryReservation("nonce_recovery_replay_0007", 42, 7)},
		{Reservation: recoveryReservation("nonce_recovery_replay_0008", 42, 8)},
		{Recovery: &forged},
	})
	if _, err := VerifyState(path); err == nil {
		t.Fatal("a journal carrying a below-floor recovery without the acknowledgement verified clean")
	}
	if state, err := OpenFileState(path); err == nil {
		state.Close()
		t.Fatal("a journal carrying a below-floor recovery without the acknowledgement opened for writing")
	}
	// THE HONEST JOURNAL OPENS, AND THE ORPHANED SLOTS ARE IN FORCE.
	honest := belowFloorAcknowledged(acknowledged(trustedObservation(42, 5, 1000)))
	honest.ExpectedBefore = 9
	honest.OrphanedSlots = &OrphanedSlotRange{First: 7, Last: 8}
	good := writeRecoveryJournal(t, []stateEvent{
		{Reservation: recoveryReservation("nonce_recovery_replay_0007", 42, 7)},
		{Reservation: recoveryReservation("nonce_recovery_replay_0008", 42, 8)},
		{Recovery: &honest},
	})
	state, err := OpenFileState(good)
	if err != nil {
		t.Fatalf("an honest below-floor recovery did not open: %v", err)
	}
	defer state.Close()
	for _, sequence := range []uint64{7, 8} {
		if err := state.Reserve(context.Background(), recoveryReservation(fmt.Sprintf("nonce_recovery_replay_again_%d", sequence), 42, sequence)); !errors.Is(err, ErrOrphanedSlot) {
			t.Fatalf("after the reopen the orphaned slot %d was signable again: %v", sequence, err)
		}
	}
}

func TestARecoveryRefusesAnUntrustedObservationSource(t *testing.T) {
	state, _ := wedgedState(t)
	for _, source := range []string{"", "broadcast-result", "checktx", "CheckTx", "Account-Query", "account-query "} {
		observation := trustedObservation(42, 7, 1000)
		observation.Source = source
		_, err := state.RecoverSequence(context.Background(), observation)
		if !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "not a chain observation") {
			t.Fatalf("source %q was not refused as an untrusted observation: %v", source, err)
		}
	}
	if err := state.Reserve(context.Background(), recoveryReservation("nonce_recovery_untrusted_9", 42, 9)); err != nil {
		t.Fatalf("a refused recovery changed the expected sequence: %v", err)
	}
}

func TestARecoveryRefusesIncompleteStatements(t *testing.T) {
	state, _ := wedgedState(t)
	for name, mutate := range map[string]func(*SequenceRecovery){
		"no chain id":           func(r *SequenceRecovery) { r.ChainID = "" },
		"chain id with NUL":     func(r *SequenceRecovery) { r.ChainID = "akash\x00net" },
		"height zero":           func(r *SequenceRecovery) { r.ObservedHeight = 0 },
		"no operator":           func(r *SequenceRecovery) { r.Operator = "" },
		"operator with newline": func(r *SequenceRecovery) { r.Operator = "on\ncall" },
		"failed request not id": func(r *SequenceRecovery) { r.FailedRequestID = "yesterday" },
		"no recorded time":      func(r *SequenceRecovery) { r.RecordedAt = "" },
		"recorded time not UTC": func(r *SequenceRecovery) { r.RecordedAt = "2026-12-06T20:00:00+01:00" },
		"observed max sequence": func(r *SequenceRecovery) { r.ObservedNextSequence = ^uint64(0) },
	} {
		observation := trustedObservation(42, 7, 1000)
		mutate(&observation)
		if _, err := state.RecoverSequence(context.Background(), observation); !errors.Is(err, ErrSequenceRecovery) {
			t.Errorf("%s: the recovery was not refused: %v", name, err)
		}
	}
}

func TestARecoveryRefusesAStaleObservation(t *testing.T) {
	state, _ := wedgedState(t)
	ctx := context.Background()
	// 7 landed after all, 8 did not: the chain expects 8, the journal 9.
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 8, 1000)); err != nil {
		t.Fatal(err)
	}
	// Signs 8 and 9 again; neither lands. The journal expects 10, the chain 9 (8 landed this time).
	for _, sequence := range []uint64{8, 9} {
		if err := state.Reserve(ctx, recoveryReservation(fmt.Sprintf("nonce_recovery_second_%d", sequence), 42, sequence)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 9, 1000)); !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "not newer") {
		t.Fatalf("a second recovery reusing the first one's height was not refused: %v", err)
	}
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 9, 900)); !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "not newer") {
		t.Fatalf("an older observation than the last recovery's was not refused: %v", err)
	}
	// A newer observation cannot report a LOWER sequence than an older one did: an account's
	// sequence never decreases on chain, so this observation is of another chain or is wrong.
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 7, 2000)); !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "never decreases") {
		t.Fatalf("a newer observation reporting a lower sequence than the last recovery's was not refused: %v", err)
	}
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 9, 2000)); err != nil {
		t.Fatalf("a second recovery from a newer observation was refused: %v", err)
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_second_9b", 42, 9)); err != nil {
		t.Fatalf("after the second recovery sequence 9 did not sign: %v", err)
	}
}

func TestARecoveryFreesNoNonceAndNoQuota(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	ctx := context.Background()
	spend := recoveryReservation("nonce_recovery_quota_7", 42, 7)
	spend.Amounts = map[string]uint64{"uakt": 600}
	spend.DailyCaps = map[string]uint64{"uakt": 1000}
	if err := state.Reserve(ctx, spend); err != nil {
		t.Fatal(err)
	}
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 7, 1000)); err != nil {
		t.Fatal(err)
	}
	// The failed request's nonce stays spent: the same signed request cannot be replayed.
	replay := spend
	if err := state.Reserve(ctx, replay); !errors.Is(err, ErrReplay) {
		t.Fatalf("after recovery the failed request's nonce was spendable again: %v", err)
	}
	// Its quota stays spent: 600 + 600 is over the 1000 cap even though the first never landed.
	again := recoveryReservation("nonce_recovery_quota_7b", 42, 7)
	again.Amounts = map[string]uint64{"uakt": 600}
	again.DailyCaps = map[string]uint64{"uakt": 1000}
	if err := state.Reserve(ctx, again); !errors.Is(err, ErrLimit) {
		t.Fatalf("after recovery the failed request's quota was restored: %v", err)
	}
}

func TestARecoveryLeavesOtherAccountsAlone(t *testing.T) {
	state, _ := wedgedState(t)
	ctx := context.Background()
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_other_20", 77, 20)); err != nil {
		t.Fatal(err)
	}
	if _, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 7, 1000))); err != nil {
		t.Fatal(err)
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_other_20b", 77, 20)); !errors.Is(err, ErrSequence) {
		t.Fatalf("recovering account 42 changed account 77: %v", err)
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_other_21", 77, 21)); err != nil {
		t.Fatalf("account 77 lost its sequence: %v", err)
	}
}

func TestARecoveryOnAClosedStateIsRefused(t *testing.T) {
	state, _ := wedgedState(t)
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := state.RecoverSequence(context.Background(), trustedObservation(42, 7, 1000)); err == nil {
		t.Fatal("a closed policy state accepted a recovery")
	}
}

// writeRecoveryJournal writes events as a writer would, hashes and high-water mark included, so a
// test can present a journal whose only defect is the one it names.
func writeRecoveryJournal(t *testing.T, events []stateEvent) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	previous := stateGenesisHash
	var lines []byte
	for index := range events {
		events[index].Sequence = uint64(index + 1)
		events[index].PreviousHash = previous
		events[index].Hash = ""
		events[index].Hash = stateEventHash(events[index])
		previous = events[index].Hash
		encoded, err := json.Marshal(events[index])
		if err != nil {
			t.Fatal(err)
		}
		lines = append(append(lines, encoded...), '\n')
	}
	if err := os.WriteFile(path, lines, 0o600); err != nil {
		t.Fatal(err)
	}
	last := events[len(events)-1]
	if err := writeHighWater(path, highWaterMark{Sequence: last.Sequence, Hash: last.Hash}); err != nil {
		t.Fatal(err)
	}
	return path
}

// A FORGED RECOVERY IS RE-CHECKED AT OPEN. The hash chain and the high-water mark prove nobody
// edited the journal after the fact; they say nothing about an event that was well-formed and
// re-hashed. The recovery rules are therefore applied again at replay, so a journal carrying a
// forward recovery (one that would skip sequences) opens nowhere and verifies as nothing.
func TestAForgedForwardRecoveryIsRefusedAtOpenAndVerification(t *testing.T) {
	forward := trustedObservation(42, 12, 1000)
	forward.ExpectedBefore = 9
	path := writeRecoveryJournal(t, []stateEvent{
		{Reservation: recoveryReservation("nonce_recovery_0007", 42, 7)},
		{Reservation: recoveryReservation("nonce_recovery_0008", 42, 8)},
		{Recovery: &forward},
	})
	if _, err := VerifyState(path); err == nil {
		t.Fatal("a journal carrying a forward recovery verified clean")
	}
	if state, err := OpenFileState(path); err == nil {
		state.Close()
		t.Fatal("a journal carrying a forward recovery opened for writing")
	}
	// The same journal with an honest recovery opens: the refusal above is the rule, not the shape.
	honest := acknowledged(trustedObservation(42, 7, 1000))
	honest.ExpectedBefore = 9
	good := writeRecoveryJournal(t, []stateEvent{
		{Reservation: recoveryReservation("nonce_recovery_0007", 42, 7)},
		{Reservation: recoveryReservation("nonce_recovery_0008", 42, 8)},
		{Recovery: &honest},
	})
	state, err := OpenFileState(good)
	if err != nil {
		t.Fatalf("an honest written recovery did not open: %v", err)
	}
	state.Close()
}

func TestARecoveryWhoseRecordedExpectationDisagreesWithReplayIsRefused(t *testing.T) {
	lying := trustedObservation(42, 7, 1000)
	lying.ExpectedBefore = 8 // the journal expected 9 at that point
	path := writeRecoveryJournal(t, []stateEvent{
		{Reservation: recoveryReservation("nonce_recovery_0007", 42, 7)},
		{Reservation: recoveryReservation("nonce_recovery_0008", 42, 8)},
		{Recovery: &lying},
	})
	if _, err := VerifyState(path); err == nil {
		t.Fatal("a recovery recorded against a sequence the journal did not expect verified clean")
	}
}

func TestAnEventCarryingBothAReservationAndARecoveryIsRefused(t *testing.T) {
	both := trustedObservation(42, 7, 1000)
	both.ExpectedBefore = 9
	path := writeRecoveryJournal(t, []stateEvent{
		{Reservation: recoveryReservation("nonce_recovery_0007", 42, 7)},
		{Reservation: recoveryReservation("nonce_recovery_0008", 42, 8)},
		{Reservation: recoveryReservation("nonce_recovery_0009", 42, 9), Recovery: &both},
	})
	if _, err := readState(path); err == nil || !strings.Contains(err.Error(), "sequence recovery is invalid") {
		t.Fatalf("an event that is both a reservation and a recovery was read: %v", err)
	}
}

// RESERVATION EVENTS HASH AS THEY ALWAYS DID. The hash covers the marshalled event, so adding the
// recovery field could have changed every existing event's bytes and refused every journal written
// before it (the RBACDigest lesson). This marshals a reservation event through the pre-recovery
// shape and the current one and requires the same bytes.
func TestAReservationEventHashesAsItDidBeforeRecoveriesExisted(t *testing.T) {
	type legacyStateEvent struct {
		Sequence     uint64      `json:"sequence"`
		Reservation  Reservation `json:"reservation"`
		PreviousHash string      `json:"previous_hash"`
		Hash         string      `json:"hash"`
	}
	reservation := recoveryReservation("nonce_recovery_legacy", 42, 7)
	reservation.ExpiresAt = time.Date(2026, 12, 6, 20, 0, 30, 0, time.UTC)
	legacy, err := json.Marshal(legacyStateEvent{Sequence: 1, Reservation: reservation, PreviousHash: stateGenesisHash})
	if err != nil {
		t.Fatal(err)
	}
	current, err := json.Marshal(stateEvent{Sequence: 1, Reservation: reservation, PreviousHash: stateGenesisHash})
	if err != nil {
		t.Fatal(err)
	}
	if string(legacy) != string(current) {
		t.Fatalf("a reservation event no longer marshals as before:\n legacy %s\ncurrent %s", legacy, current)
	}
}

func TestCosmosAccountPolicyNamesOnlyAListedChainAndAccount(t *testing.T) {
	engine, err := New([]Policy{{
		ID: "wallet-policy", ObjectID: "wallet", Purpose: "cosmos-transaction", Environment: "staging",
		Operation: "sign", Algorithm: "secp256k1", ContentTypes: []string{CosmosSignDocContentType},
		MaxPayloadBytes: 10000, MaxFuture: time.Minute, Cosmos: &CosmosPolicy{
			ChainIDs: []string{recoveryChain}, AccountNumbers: []uint64{42},
			MessageTypes: []string{"/cosmos.bank.v1beta1.MsgSend"}, Sources: []string{"source"},
			Destinations: []string{"destination"}, MaxGasLimit: 300000,
			MaxFee: map[string]uint64{"uakt": 10000}, MaxPerTransaction: map[string]uint64{"uakt": 1000000},
			MaxPerDay: map[string]uint64{"uakt": 5000000},
		},
	}}, &memoryRecoveryState{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := engine.CosmosAccountPolicy("wallet", recoveryChain, 42); !ok || id != "wallet-policy" {
		t.Fatalf("the listed chain and account were not found: %q %v", id, ok)
	}
	for name, probe := range map[string]func() (string, bool){
		"another object":  func() (string, bool) { return engine.CosmosAccountPolicy("other", recoveryChain, 42) },
		"another chain":   func() (string, bool) { return engine.CosmosAccountPolicy("wallet", "cosmoshub-4", 42) },
		"another account": func() (string, bool) { return engine.CosmosAccountPolicy("wallet", recoveryChain, 43) },
	} {
		if id, ok := probe(); ok {
			t.Errorf("%s was accepted as governed by %q", name, id)
		}
	}
	var none *Engine
	if _, ok := none.CosmosAccountPolicy("wallet", recoveryChain, 42); ok {
		t.Error("a nil engine named a policy")
	}
}

type memoryRecoveryState struct{}

func (memoryRecoveryState) Reserve(context.Context, Reservation) error { return nil }

// S1: A RECOVERY OVER ORPHANED SIGNATURES. The journal reserved 7 and 8 and the chain expects 7. The
// signature for 8 stays valid on chain and becomes executable once 7 is filled, so its intent
// re-requested at 7 would execute twice. The recovery is refused unless acknowledged, the orphans
// are listed, and the acknowledgement is recorded and replayed.
func TestARecoveryOverOrphanedSignaturesIsRefusedUnlessAcknowledged(t *testing.T) {
	state, path := wedgedState(t)
	ctx := context.Background()
	_, err := state.RecoverSequence(ctx, trustedObservation(42, 7, 1000))
	if !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "orphaned signatures") || !strings.Contains(err.Error(), "8 to 8") {
		t.Fatalf("a recovery leaving the signature for 8 live was not refused as orphaning it: %v", err)
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_orphan_9", 42, 9)); err != nil {
		t.Fatalf("a refused recovery changed the expected sequence: %v", err)
	}
	// The journal now expects 10 and holds 7, 8, 9 live above the chain's 7.
	orphans, err := state.OrphanedReservations(recoveryChain, 42, 7)
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, orphan := range orphans {
		listed = append(listed, fmt.Sprintf("%d:%s", orphan.Sequence, orphan.Nonce))
	}
	if strings.Join(listed, ",") != "7:nonce_recovery_0007,8:nonce_recovery_0008,9:nonce_recovery_orphan_9" {
		t.Fatalf("orphans listed %v, want every reservation at or above 7", listed)
	}
	recorded, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 7, 1000)))
	if err != nil || !recorded.AcknowledgedOrphanedSignatures {
		t.Fatalf("an acknowledged recovery was refused or lost its acknowledgement: %+v %v", recorded, err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyState(path); err != nil {
		t.Fatalf("a journal holding an acknowledged recovery did not verify: %v", err)
	}
}

// The orphans of an EARLIER recovery are still live after a later one: every reservation at or
// above the observed sequence is listed, not only those since the last recovery.
func TestOrphansFromBeforeAnEarlierRecoveryAreStillListed(t *testing.T) {
	state, _ := wedgedState(t) // 7, 8; chain at 7
	ctx := context.Background()
	if _, err := state.RecoverSequence(ctx, acknowledged(trustedObservation(42, 7, 1000))); err != nil {
		t.Fatal(err)
	}
	if err := state.Reserve(ctx, recoveryReservation("nonce_recovery_later_7", 42, 7)); err != nil {
		t.Fatal(err)
	}
	// The chain still expects 7; the journal 8. The old 8 is still live although 8 is next here.
	if _, err := state.RecoverSequence(ctx, trustedObservation(42, 7, 2000)); !errors.Is(err, ErrSequenceRecovery) || !strings.Contains(err.Error(), "orphaned signatures") {
		t.Fatalf("a recovery leaving the pre-recovery signature for 8 live was not refused: %v", err)
	}
	orphans, err := state.OrphanedReservations(recoveryChain, 42, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(orphans) != 3 {
		t.Fatalf("listed %d orphans, want the old 7, the old 8 and the later 7: %+v", len(orphans), orphans)
	}
}

// S2: A FAULT AFTER THE APPEND IS NEVER A REFUSAL. The high-water mark cannot be written (a
// directory at its temporary path, the fault the ledger uses), after the event is durable. The
// error is ErrRecoveryIndeterminate, not ErrSequenceRecovery, and the recovery is in force at the
// next open.
func TestAFaultAfterTheAppendIsIndeterminateAndTheRecoveryIsInForce(t *testing.T) {
	state, path := wedgedState(t)
	blocker := path + highWaterSuffix + ".tmp"
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := state.RecoverSequence(context.Background(), acknowledged(trustedObservation(42, 7, 1000)))
	if !errors.Is(err, ErrRecoveryIndeterminate) || errors.Is(err, ErrSequenceRecovery) {
		t.Fatalf("a high-water fault after the append was not reported as indeterminate: %v", err)
	}
	if state.Ready(context.Background()) {
		t.Fatal("the state stayed ready after a write fault: it must latch failed")
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFileState(path)
	if err != nil {
		t.Fatalf("a journal one event ahead of its mark did not reopen: %v", err)
	}
	defer reopened.Close()
	if err := reopened.Reserve(context.Background(), recoveryReservation("nonce_recovery_in_force_7", 42, 7)); err != nil {
		t.Fatalf("the recovery reported as indeterminate is not in force after the reopen: %v", err)
	}
}
