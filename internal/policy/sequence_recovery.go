package policy

// THE NAMED RECOVERY FOR A CONSUMED-BUT-UNCOMPLETED COSMOS SEQUENCE (regalia-kms-47g).
//
// A reservation spends its account sequence before the token is touched, and that is the design:
// a retry can never reuse a sequence by accident. Its cost is the case where the signature never
// lands on chain -- CheckTx refused it, the broadcast was lost, the token's result was indeterminate.
// The journal is then AHEAD of the chain: it refuses the sequence the chain still expects as a
// repeat, and accepts the next one, which the chain refuses. The account is wedged.
//
// A SequenceRecovery moves the account's next expected sequence BACK to what a trusted chain
// observation reports. It is a journal event like a reservation: hash-chained, covered by the
// high-water mark, written with the daemon stopped (the journal's exclusive lock), and replayed --
// with every rule below applied again -- at each open and each verification.
//
// THE OBSERVATION IS NOT AUTHENTICATED. The operator types it: nothing checks a node signature, a
// light-client proof or the height. What bounds it is the rules below, and they compare it with the
// JOURNAL, never with the chain: a wrong value that passes them can only move the sequence BACK
// from what the journal expects, to no lower than the account's first reserved sequence (unless the
// operator acknowledges a below-first-reservation re-anchor, regalia-kms-n4xu) and the last
// recovery's observation. It is not thereby close to the chain's true value (see the end of this
// comment).
//
// REPLAY AND DOUBLE EXECUTION, ARGUED PER INTENT, NOT PER SLOT. The chain executes at most one
// transaction per account sequence, so no SLOT runs twice. That is not enough: an INTENT (a transfer
// the caller asked for) can run twice if it is signed at two sequences. Every signature this journal
// issued for a sequence at or above the observed one is still valid on chain, and anyone holding a
// copy can land it; a broadcast has already put copies out of the KMS's reach. The one at the
// observed sequence competes with the next KMS signature for the same slot, and exactly one of them
// executes. The ones ABOVE it (orphaned signatures) could not execute while that slot was unfilled,
// and they all become executable once it is. So:
//
//   - a transaction signed for an orphaned slot stays live. Never re-request its intent at a
//     different sequence: resubmit it at its original sequence, or assume it may execute;
//   - a recovery over orphaned signatures is refused unless the operator acknowledges them
//     (AcknowledgedOrphanedSignatures), and OrphanedReservations lists every live signature
//     (sequence, nonce, payload digest) so the operator knows which intents are still in flight;
//   - the recovery frees no nonce and no quota: the same signed request cannot be replayed, and every
//     transaction that can execute was authorized and charged by this journal.
//
// WHAT A RECOVERY MAY NOT DO, and why each rule exists:
//
//   - move the sequence FORWARD (observed > expected): this KMS never reserved the sequences between,
//     so a chain that is ahead means the key signed somewhere else, or the observation is wrong. That
//     is an incident to escalate, not a wedge to clear, and skipping would leave a gap unsignable.
//     The ONE exception is a move across the ORPHANED SLOTS (below), which the chain consumed when
//     the orphaned transactions landed, and which this journal will never sign again;
//   - land on the value the journal already expects: nothing is wedged;
//   - go below the first sequence this journal ever reserved for the account, UNLESS the operator
//     gives the explicit AcknowledgedBelowFirstReservation (regalia-kms-n4xu). NOTHING ANCHORS THAT
//     FIRST SEQUENCE TO THE CHAIN: Evaluate takes the first request's sequence as it is, and no
//     commissioning step observes the chain. Below the floor the journal holds no reservation that
//     explains the observation: it is of another chain, from a stale node, mistyped -- or the
//     account's first request carried a sequence above the chain's, which wedges the account. The
//     acknowledgement is the audited path for that last case: it re-anchors the account to the
//     observation (a backward move, so it never signs a sequence twice: the slots it signed above
//     the observation become ORPHANED SLOTS and are refused by name for ever), and it still requires
//     the orphan acknowledgement, because every signature above the observation stays live on chain.
//     It does NOT correct a mistaken EARLIER recovery: the never-decreases rule below that recovery
//     still applies;
//   - reuse or go back on an earlier recovery's observation: a later recovery needs a greater height,
//     and may not report a lower sequence than the earlier observation did;
//   - come from anything but an account query: a broadcast or CheckTx answer is produced by whoever
//     answered the broadcast, and the "expected sequence" in its error text is not a chain observation;
//   - leave signatures orphaned above the observed sequence unless the operator acknowledges them.
//
// THE ORPHANED SLOTS OF A BELOW-FIRST-RESERVATION RE-ANCHOR (regalia-kms-n4xu). A re-anchor below
// the floor leaves behind every sequence the journal had signed above the observation: their
// signatures stay valid on chain, and they are now SPENT. The journal records that range -- the
// account's first through its highest reserved sequence -- in the recovery event, hash-chained and
// replayed at every open and every verification, and Reserve refuses those slots BY NAME for ever.
// So the account is WEDGED at them, by design: it signs up to them and then stops, because signing
// them again would sign a slot twice. The operator's way past is a recovery with an observation
// ABOVE the orphaned range, once the orphaned transactions have landed on chain: that move skips
// only slots the journal signed and orphaned, it needs the explicit
// AcknowledgedOrphanedSlotsExecuted, and it may skip nothing else. A chain that is ahead by MORE is
// an incident (a slot this journal never signed was spent), and a chain that is ahead by LESS would
// land on an orphaned slot, which the journal refuses to sign again.
//
// ONE RANGE PER ACCOUNT, ENFORCED. The journal holds one orphaned range per account, and a second
// below-first-reservation re-anchor is REFUSED, by name (orphaned-slots-already-recorded): it
// would overwrite the first range, and the slots that range holds would be signed again. The
// correction path (regalia-kms-ajh6) is what carries more than one range.
//
// WHAT THE RULES DO NOT CATCH. They bound the observation by the journal, not by the chain. A wrong
// observation anywhere from the first reserved sequence up to just below the journal's expectation
// passes, whether it is below or ABOVE the chain's true value:
//
//   - too low: the next signature carries a sequence the chain already used, and the chain refuses
//     it. Another wedge, plus orphans, which the operator is shown and must acknowledge;
//   - too high, for example a mistyped 8 when the journal expects 9 and the chain 7: it passes (and
//     needs no acknowledgement when nothing was signed above 8), the chain then refuses the 8, and
//     the CORRECT observation of 7 is refused for good by the rule that a later recovery may not
//     report a lower sequence than an earlier one. The account stays wedged -- closed: its
//     signatures no longer land -- until a path to correct a mistaken recovery exists
//     (regalia-kms-ajh6). TestAMistakenRecoveryBlocksTheCorrectOneUntilACorrectionPathExists pins it.
//
// A recovery is only as right as the observation typed into it: read the account query twice.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"time"
	"unicode"
)

// SequenceObservationAccountQuery is the one accepted observation source: the account's sequence
// read by querying the chain's auth module for the account at a stated height, from a node the
// operator trusts. Anything a broadcast answered is not an observation (see the package comment).
const SequenceObservationAccountQuery = "account-query"

// ErrSequenceRecovery is a refused recovery; the wrapped text names the rule. A refusal changes
// nothing.
var ErrSequenceRecovery = errors.New("Cosmos sequence recovery refused")

// ErrRecoveryIndeterminate is a write fault AFTER the recovery passed every rule and its append
// began: the event may be durable, and if it is, it is in force at the next open. It is never a
// refusal. The operator runs -verify-policy-state before anything else.
var ErrRecoveryIndeterminate = errors.New("Cosmos sequence recovery outcome indeterminate: the recovery event may be durable and in force")

// recoveryRequestIDPattern is the daemon's request id shape (the audit journal's), so the failed
// request a recovery names can be found in the audit trail.
var recoveryRequestIDPattern = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

const recoveryTimeLayout = "2006-01-02T15:04:05Z"

// SequenceRecovery is the operator's statement of one recovery, as the journal records it.
type SequenceRecovery struct {
	ChainID       string `json:"chain_id"`
	AccountNumber uint64 `json:"account_number"`
	// ObservedNextSequence is the account's sequence on chain: the one its next transaction must carry.
	ObservedNextSequence uint64 `json:"observed_next_sequence"`
	// ObservedHeight is the block height the account was queried at.
	ObservedHeight uint64 `json:"observed_height"`
	Source         string `json:"source"`
	// Operator names the person who ran the recovery; FailedRequestID the request whose signature did
	// not land, so the recovery can be read next to that request's audit records.
	Operator        string `json:"operator"`
	FailedRequestID string `json:"failed_request_id"`
	RecordedAt      string `json:"recorded_at"`
	// ExpectedBefore is the sequence the journal expected before the recovery. RecoverSequence fills
	// it in, and replay requires it to match, so the record says what it replaced.
	ExpectedBefore uint64 `json:"expected_before"`
	// AcknowledgedOrphanedSignatures is the operator's statement that signatures were issued for
	// sequences above the observed one, that they stay live, and that their intents will not be
	// re-requested at another sequence. Required when any exist (see the package comment).
	AcknowledgedOrphanedSignatures bool `json:"acknowledged_orphaned_signatures,omitempty"`
	// AcknowledgedBelowFirstReservation is the operator's statement that a trusted chain observation
	// reports the account's next sequence below the first sequence this journal ever reserved for it,
	// and that the account should re-anchor to that observation. It is required when and only when
	// the observation is below the floor (checkSequenceRecovery). It never waives the forward,
	// stale-height, decreasing-sequence or orphan rules, and it never moves the sequence forward.
	// The case it exists for is an account whose FIRST REQUEST carried a sequence above the chain's.
	// A stale or mistyped observation lands below the floor too, and this acknowledgement does not
	// make it right. (regalia-kms-n4xu)
	AcknowledgedBelowFirstReservation bool `json:"acknowledged_below_first_reservation,omitempty"`
	// AcknowledgedOrphanedSlotsExecuted is the operator's statement that the slots a
	// below-first-reservation re-anchor orphaned have been executed on chain, so the account may
	// move forward across them. It is required for that move and for nothing else: every slot the
	// move skips must be one this journal signed before the re-anchor, or the move is refused as
	// an incident. (regalia-kms-n4xu)
	AcknowledgedOrphanedSlotsExecuted bool `json:"acknowledged_orphaned_slots_executed,omitempty"`
	// OrphanedSlots is the range of sequences a below-first-reservation re-anchor orphaned: every
	// sequence in [First, Last] was signed before the re-anchor, stays valid on chain, and must
	// never be signed again. Only a below-first-reservation re-anchor carries it, and the journal
	// re-derives it from the account's reserved sequences at every open and verification.
	OrphanedSlots *OrphanedSlotRange `json:"orphaned_slots,omitempty"`
}

// OrphanedSlotRange is the range of account sequences a below-first-reservation re-anchor
// orphaned: every sequence in [First, Last] was signed before the re-anchor, it stays valid on
// chain, and it must never be signed again (regalia-kms-n4xu).
type OrphanedSlotRange struct {
	First uint64 `json:"first"`
	Last  uint64 `json:"last"`
}

// OrphanedReservation is a signature this journal authorized for a sequence the chain has not used:
// it stays valid on chain after a recovery.
type OrphanedReservation struct {
	JournalSequence uint64
	Sequence        uint64
	Nonce           string
	PayloadSHA256   string
}

// recoveryMark is the last recovery of one account: its observation, which a later one must follow.
type recoveryMark struct {
	height uint64
	next   uint64
}

// recoveryRefusal is a refused recovery and the rule it broke.
type recoveryRefusal struct {
	rule string
	err  error
}

func (refusal *recoveryRefusal) Error() string { return refusal.err.Error() }
func (refusal *recoveryRefusal) Unwrap() error { return refusal.err }

func refuseRecovery(rule, format string, args ...any) error {
	return &recoveryRefusal{rule: rule, err: fmt.Errorf("%w: %s", ErrSequenceRecovery, fmt.Sprintf(format, args...))}
}

// RecoveryRefusalRule names the rule a refused recovery broke, or "" when err is not a refusal. The
// op's denial record carries the rule, never the refused values themselves: a value refused for
// its shape (a source, a request id, a chain id) is exactly what the audit journal may refuse too.
func RecoveryRefusalRule(err error) string {
	var refusal *recoveryRefusal
	if errors.As(err, &refusal) {
		return refusal.rule
	}
	return ""
}

// validateSequenceRecovery checks the statement on its own, before any state is consulted.
func validateSequenceRecovery(recovery SequenceRecovery) error {
	if recovery.ChainID == "" || len(recovery.ChainID) > 128 {
		return refuseRecovery("chain-id", "a chain ID of 1 to 128 characters is required")
	}
	for _, character := range recovery.ChainID {
		if character <= 0x20 || character >= 0x7f {
			return refuseRecovery("chain-id", "the chain ID must be printable ASCII without spaces")
		}
	}
	if recovery.Source != SequenceObservationAccountQuery {
		return refuseRecovery("source", "source %q is not a chain observation: only %q is, an account query at a stated height from a node the operator trusts. A broadcast or CheckTx answer, including the expected sequence in its error text, is never one",
			recovery.Source, SequenceObservationAccountQuery)
	}
	if recovery.ObservedHeight == 0 {
		return refuseRecovery("observed-height", "the observation's block height is required")
	}
	if recovery.ObservedNextSequence == ^uint64(0) {
		return refuseRecovery("observed-sequence", "the observed sequence is out of range")
	}
	if recovery.Operator == "" || len(recovery.Operator) > 128 {
		return refuseRecovery("operator", "the operator's name, of 1 to 128 characters, is required")
	}
	for _, character := range recovery.Operator {
		if unicode.IsControl(character) {
			return refuseRecovery("operator", "the operator's name may not contain control characters")
		}
	}
	if !recoveryRequestIDPattern.MatchString(recovery.FailedRequestID) {
		return refuseRecovery("failed-request-id", "the failed request's id (the request id its audit records carry) is required")
	}
	recorded, err := time.Parse(recoveryTimeLayout, recovery.RecordedAt)
	if err != nil || recorded.Format(recoveryTimeLayout) != recovery.RecordedAt {
		return refuseRecovery("recorded-at", "the recorded time must be UTC, as %s", recoveryTimeLayout)
	}
	return nil
}

// cosmosSequenceKey is the key Evaluate reserves an account's sequence under.
func cosmosSequenceKey(chainID string, accountNumber uint64) string {
	return chainID + "\x00" + strconv.FormatUint(accountNumber, 10)
}

// expectedNext is the sequence the next reservation for key must carry, and whether the journal
// holds one at all.
func (state *FileState) expectedNext(key string) (uint64, bool) {
	if previous, used := state.sequences[key]; used {
		return previous + 1, true
	}
	if _, anchored := state.zeroAnchored[key]; anchored {
		return 0, true
	}
	return 0, false
}

// forwardOverOrphanedSlotsOnly reports whether a forward move skips nothing but the slots this
// journal signed and orphaned: the journal is wedged at the first of them (Reserve refuses every
// orphaned slot, so it never expects one past the first), every sequence up to the
// last of them is orphaned, and the move lands on the one after them, so the next signature carries
// a sequence this journal never signed. A move that lands on an orphaned slot would sign it again,
// and a move that lands further ahead skips a slot this journal never signed.
func (state *FileState) forwardOverOrphanedSlotsOnly(key string, expected, observed uint64) bool {
	orphan, ok := state.orphanedSlots[key]
	if !ok {
		return false
	}
	if expected != orphan.First {
		return false
	}
	// The ceiling is below the maximum sequence a reservation may carry, so this cannot overflow.
	return observed == orphan.Last+1
}

// orphanedSlotsText names a recorded orphaned range for a refusal message.
func orphanedSlotsText(orphan *OrphanedSlotRange) string {
	if orphan == nil {
		return "none"
	}
	return fmt.Sprintf("%d to %d", orphan.First, orphan.Last)
}

// checkSequenceRecovery applies every rule to a complete recovery against the state it would
// change. It is the same function at write and at replay, so a journal cannot hold a recovery that
// would have been refused when it was written.
func (state *FileState) checkSequenceRecovery(recovery SequenceRecovery) error {
	if err := validateSequenceRecovery(recovery); err != nil {
		return err
	}
	key := cosmosSequenceKey(recovery.ChainID, recovery.AccountNumber)
	expected, known := state.expectedNext(key)
	if !known {
		return refuseRecovery("nothing-to-recover", "the journal has reserved no sequence for chain %q account %d, so there is nothing to recover: the first request's sequence is taken as it is",
			recovery.ChainID, recovery.AccountNumber)
	}
	if recovery.ExpectedBefore != expected {
		return refuseRecovery("expected-before", "the recovery was recorded against expected sequence %d, but the journal expects %d", recovery.ExpectedBefore, expected)
	}
	observed := recovery.ObservedNextSequence
	if observed == expected {
		return refuseRecovery("not-wedged", "the journal already expects sequence %d, which is what the chain reports: the account is not wedged here", expected)
	}
	floor, hasFloor := state.sequenceFloors[key]
	// ONE ORPHANED RANGE PER ACCOUNT (regalia-kms-n4xu). A below-first-reservation re-anchor
	// records the slots it orphaned, and a second one would overwrite that range: the slots the
	// first re-anchor orphaned would be signed again. So the second is refused, by name, and it is
	// refused before the forward and the never-decreases rules below, because a second re-anchor
	// may look like either of them and the operator is told the one that is true of it. The
	// correction path (regalia-kms-ajh6) is what carries more than one range.
	if hasFloor && observed < floor {
		if orphaned, recorded := state.orphanedSlots[key]; recorded {
			return refuseRecovery("orphaned-slots-already-recorded", "the account already holds the orphaned slots %d to %d, recorded by an earlier below-first-reservation re-anchor: a second re-anchor would overwrite that range, and the slots it orphaned would be signed again. The journal holds one orphaned range per account, and a second one needs a path this op does not have (regalia-kms-ajh6)",
				orphaned.First, orphaned.Last)
		}
	}
	if observed > expected {
		// A FORWARD MOVE ACROSS THE ORPHANED SLOTS (regalia-kms-n4xu). The chain is ahead of the
		// journal because the orphaned transactions landed: the slots this journal signed before the
		// below-first-reservation re-anchor are spent, and the account may move past them. Nothing
		// else may move forward. A gap that includes a slot this journal never signed is an incident
		// (the key signed somewhere else), and a landing slot that is itself orphaned would sign it
		// again.
		//
		// A MOVE THAT STOPS INSIDE THE ORPHANED SLOTS is refused by its own rule: the chain spent
		// only slots this journal signed, so it is no incident, but the orphaned slots from the
		// observed one to the last are still to land, and the account waits for them (observed >
		// expected == orphan.First, so the observation is past the first orphaned slot).
		if orphan, recorded := state.orphanedSlots[key]; recorded && expected == orphan.First && observed <= orphan.Last {
			return refuseRecovery("orphaned-slots-pending", "the chain reports next sequence %d, inside the orphaned slots %d to %d: the orphaned slots %d to %d have not landed yet. The account moves forward to %d only once they execute: wait for them, then recover with an observation of %d and -acknowledge-orphaned-slots-executed",
				observed, orphan.First, orphan.Last, observed, orphan.Last, orphan.Last+1, orphan.Last+1)
		}
		if !state.forwardOverOrphanedSlotsOnly(key, expected, observed) {
			return refuseRecovery("forward", "the chain reports next sequence %d, ahead of the %d this journal expects, and it does not skip only the slots a below-first-reservation re-anchor orphaned: a slot this journal never reserved was spent (the key signed somewhere else) or the observation is wrong. This is an incident to escalate, not a recovery",
				observed, expected)
		}
		if !recovery.AcknowledgedOrphanedSlotsExecuted {
			return refuseRecovery("forward-over-orphaned-slots", "the chain reports next sequence %d, ahead of the %d this journal expects, and every sequence it skips (%d to %d) is one this journal signed before the below-first-reservation re-anchor, so those slots were spent on chain. The explicit -acknowledge-orphaned-slots-executed acknowledgement moves the account forward across them",
				observed, expected, expected, observed-1)
		}
	}
	// THE ONLY RULE THE BELOW-FIRST-RESERVATION ACKNOWLEDGEMENT WAIVES (regalia-kms-n4xu). Nothing
	// anchors an account's first sequence to the chain: Evaluate takes the first request's sequence
	// as it is, so a too-high first request can wedge the account with every recovery refused. The
	// acknowledgement lets a trusted observation re-anchor the account below the floor. It applies
	// ONLY below the floor: observed < floor < expected (the one-range rule above keeps that true
	// for a second re-anchor), so it is necessarily a BACKWARD move and can never go forward or
	// land on the expected value (those are the rules above, checked and not waived). It does not
	// waive the stale-height or never-decreases rules (below), so it cannot be used to correct an
	// earlier recovery's mistaken observation. The signatures above the observation stay live, so
	// the orphan rule still applies and still needs its own acknowledgement. A below-floor move
	// never makes a sequence sign twice: the slots it signed above the observation are recorded as
	// ORPHANED SLOTS and refused by name for ever (see OrphanedSlots), so the journal cannot reach
	// them again.
	if hasFloor && observed < floor {
		if !recovery.AcknowledgedBelowFirstReservation {
			return refuseRecovery("below-first-reservation", "the chain reports next sequence %d, below the first sequence this journal reserved for the account (%d): the observation is of another chain, from a stale node or mistyped, or the account's first request carried a sequence above the chain's. The explicit -acknowledge-below-first-reservation acknowledgement re-anchors the account to that trusted observation (regalia-kms-n4xu)",
				observed, floor)
		}
		// THE ORPHANED SLOTS THE RE-ANCHOR RECORDS. The range is the account's first through its
		// highest reserved sequence, and it is re-derived here from the journal's own account of
		// those reservations, so a recovery that records another range is refused at every open.
		if recovery.OrphanedSlots == nil || recovery.OrphanedSlots.First != floor || recovery.OrphanedSlots.Last != state.sequenceCeilings[key] {
			return refuseRecovery("orphaned-slots", "the recovery re-anchors the account below the first sequence this journal reserved for it (%d), so it orphans the slots %d to %d, but it records %s",
				floor, floor, state.sequenceCeilings[key], orphanedSlotsText(recovery.OrphanedSlots))
		}
	} else if recovery.OrphanedSlots != nil {
		return refuseRecovery("orphaned-slots", "the recovery records the orphaned slots %s, but it is not a below-first-reservation re-anchor: only that re-anchor orphans slots",
			orphanedSlotsText(recovery.OrphanedSlots))
	}
	if last, ok := state.recoveries[key]; ok {
		if recovery.ObservedHeight <= last.height {
			return refuseRecovery("stale-height", "the observation at height %d is not newer than the one the last recovery of this account used (height %d)", recovery.ObservedHeight, last.height)
		}
		if observed < last.next {
			return refuseRecovery("decreasing-sequence", "the chain reports next sequence %d at height %d, below the %d it reported at height %d; an account's sequence never decreases. If the earlier recovery's observation was mistaken, correcting it needs a path this op does not have (regalia-kms-ajh6)",
				observed, recovery.ObservedHeight, last.next, last.height)
		}
	}
	// Every sequence ever reserved at or above the observed one is unused on chain, so the highest
	// reserved sequence says whether a signature is orphaned above the observed slot.
	if ceiling := state.sequenceCeilings[key]; ceiling > observed && !recovery.AcknowledgedOrphanedSignatures {
		return refuseRecovery("unacknowledged-orphans", "orphaned signatures: this journal authorized signatures for sequences %d to %d, above the observed %d. They stay valid on chain and become executable once %d is filled, so re-requesting any of their intents at another sequence can execute it twice. Review the listed orphans, then acknowledge them (-acknowledge-orphaned-signatures)",
			observed+1, ceiling, observed, observed)
	}
	return nil
}

// applySequenceRecovery moves the account's expected sequence to the observation. A recovery to
// zero cannot be stored as "previous sequence" (there is none), so the account is anchored at zero
// instead of being forgotten -- forgetting it would accept ANY sequence as a first one.
func (state *FileState) applySequenceRecovery(recovery SequenceRecovery) {
	key := cosmosSequenceKey(recovery.ChainID, recovery.AccountNumber)
	if recovery.ObservedNextSequence == 0 {
		delete(state.sequences, key)
		if state.zeroAnchored == nil {
			state.zeroAnchored = make(map[string]struct{})
		}
		state.zeroAnchored[key] = struct{}{}
	} else {
		state.sequences[key] = recovery.ObservedNextSequence - 1
	}
	if state.recoveries == nil {
		state.recoveries = make(map[string]recoveryMark)
	}
	state.recoveries[key] = recoveryMark{height: recovery.ObservedHeight, next: recovery.ObservedNextSequence}
	// THE ORPHANED SLOTS ARE IN FORCE FROM HERE ON (regalia-kms-n4xu). They are the slots the
	// re-anchor signed above the observation: they stay valid on chain, and the journal will never
	// sign them again.
	if recovery.OrphanedSlots != nil {
		if state.orphanedSlots == nil {
			state.orphanedSlots = make(map[string]OrphanedSlotRange)
		}
		// ONE RANGE PER ACCOUNT, NEVER OVERWRITTEN (regalia-kms-n4xu). checkSequenceRecovery refuses
		// a second below-first-reservation re-anchor, and this guard holds the line even if that
		// rule is ever weakened: the range the account holds is the range it keeps.
		if _, recorded := state.orphanedSlots[key]; !recorded {
			state.orphanedSlots[key] = *recovery.OrphanedSlots
		}
	}
	state.sequenceRecoveries++
}

// noteSequenceBounds records the lowest and highest sequence ever reserved for an account.
func (state *FileState) noteSequenceBounds(key string, sequence uint64) {
	if state.sequenceFloors == nil {
		state.sequenceFloors = make(map[string]uint64)
	}
	if state.sequenceCeilings == nil {
		state.sequenceCeilings = make(map[string]uint64)
	}
	if floor, ok := state.sequenceFloors[key]; !ok || sequence < floor {
		state.sequenceFloors[key] = sequence
	}
	if ceiling, ok := state.sequenceCeilings[key]; !ok || sequence > ceiling {
		state.sequenceCeilings[key] = sequence
	}
}

// OrphanedReservations lists every reservation this journal holds for the account at or above the
// observed sequence: each is a signature the chain has not used and that stays valid on chain after
// a recovery to that sequence. It reads the journal as written, and runs under the state's lock.
func (state *FileState) OrphanedReservations(chainID string, accountNumber, observed uint64) ([]OrphanedReservation, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.file == nil {
		return nil, errors.New("policy state unavailable")
	}
	events, err := readState(state.path)
	if err != nil {
		return nil, fmt.Errorf("policy state journal: %w", err)
	}
	key := cosmosSequenceKey(chainID, accountNumber)
	var orphans []OrphanedReservation
	for _, event := range events {
		reservation := event.Reservation
		if event.Recovery != nil || reservation.Sequence == nil || reservation.SequenceKey != key || *reservation.Sequence < observed {
			continue
		}
		orphans = append(orphans, OrphanedReservation{JournalSequence: event.Sequence, Sequence: *reservation.Sequence,
			Nonce: reservation.Nonce, PayloadSHA256: reservation.PayloadSHA256})
	}
	return orphans, nil
}

// requireAnchoredSequence is the one rule a recovery to zero adds to Reserve: an account anchored at
// zero with no reservation since accepts only zero.
func (state *FileState) requireAnchoredSequence(key string, sequence uint64) error {
	if _, used := state.sequences[key]; used {
		return nil
	}
	if _, anchored := state.zeroAnchored[key]; anchored && sequence != 0 {
		return ErrSequence
	}
	return nil
}

// replayRecovery applies a recorded recovery during open or verification, checking it again.
func (state *FileState) replayRecovery(event stateEvent) error {
	if err := state.checkSequenceRecovery(*event.Recovery); err != nil {
		return err
	}
	state.applySequenceRecovery(*event.Recovery)
	state.sequence, state.lastHash = event.Sequence, event.Hash
	return nil
}

// validRecoveryEvent is readState's shape check for a recovery event: it carries a recovery and
// nothing of a reservation, and the recovery stands on its own.
func validRecoveryEvent(event stateEvent) bool {
	return event.Recovery != nil && reflect.ValueOf(event.Reservation).IsZero() && validateSequenceRecovery(*event.Recovery) == nil
}

// prepareRecovery fills in ExpectedBefore and applies every rule, writing nothing. The caller holds
// state.mu.
func (state *FileState) prepareRecovery(ctx context.Context, recovery SequenceRecovery) (SequenceRecovery, error) {
	if err := ctx.Err(); err != nil {
		return SequenceRecovery{}, err
	}
	if state.closed || state.failed || state.file == nil {
		return SequenceRecovery{}, errors.New("policy state unavailable")
	}
	if err := validateSequenceRecovery(recovery); err != nil {
		return SequenceRecovery{}, err
	}
	expected, known := state.expectedNext(cosmosSequenceKey(recovery.ChainID, recovery.AccountNumber))
	if !known {
		return SequenceRecovery{}, refuseRecovery("nothing-to-recover", "the journal has reserved no sequence for chain %q account %d, so there is nothing to recover: the first request's sequence is taken as it is",
			recovery.ChainID, recovery.AccountNumber)
	}
	recovery.ExpectedBefore = expected
	// THE ORPHANED SLOTS OF A BELOW-FIRST-RESERVATION RE-ANCHOR (regalia-kms-n4xu). Every sequence
	// this journal reserved above the observation stays valid on chain, and none of them may ever be
	// signed again. The range is the account's first through its highest reserved sequence, which
	// is what the journal holds; the rule that honours it is in checkSequenceRecovery, and the
	// range is recorded in the hash-chained event, so a reopen cannot lose it.
	key := cosmosSequenceKey(recovery.ChainID, recovery.AccountNumber)
	if floor, ok := state.sequenceFloors[key]; ok && recovery.ObservedNextSequence < floor {
		recovery.OrphanedSlots = &OrphanedSlotRange{First: floor, Last: state.sequenceCeilings[key]}
	}
	if err := state.checkSequenceRecovery(recovery); err != nil {
		return SequenceRecovery{}, err
	}
	return recovery, nil
}

// CheckSequenceRecovery applies every rule RecoverSequence applies, against the journal as it
// stands, and writes nothing. It returns the recovery as RecoverSequence would record it. The op
// runs it before its first audit record, so a refused recovery is audited as one denial and never
// as an allowed intent; RecoverSequence checks again under the same lock before it writes.
func (state *FileState) CheckSequenceRecovery(ctx context.Context, recovery SequenceRecovery) (SequenceRecovery, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.prepareRecovery(ctx, recovery)
}

// RecoverSequence records a recovery and applies it. The caller states the observation; the
// journal fills in ExpectedBefore. It returns the recovery as recorded. Run it with the daemon
// stopped: the journal's lock is what makes it the only writer (COSMOS-SUPPORT.md, the
// Cosmos sequence recovery procedure).
func (state *FileState) RecoverSequence(ctx context.Context, recovery SequenceRecovery) (SequenceRecovery, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	recovery, err := state.prepareRecovery(ctx, recovery)
	if err != nil {
		return SequenceRecovery{}, err
	}
	event := stateEvent{Sequence: state.sequence + 1, Recovery: &recovery, PreviousHash: state.lastHash}
	event.Hash = stateEventHash(event)
	encoded, err := json.Marshal(event)
	if err != nil {
		return SequenceRecovery{}, errors.New("encode policy state")
	}
	// The same durability order as Reserve: append, fsync, apply, then the high-water mark, and a
	// write fault latches the state failed rather than leaving memory and disk to disagree.
	//
	// FROM HERE ON A FAULT IS NEVER A REFUSAL. A failed or partial write, an fsync error after a full
	// write, or a high-water mark that cannot be recorded after a durable append can each leave the
	// event on disk, where the next open replays it and it is in force. Each is
	// ErrRecoveryIndeterminate, so nobody reports "refused, nothing changed" for a recovery in force.
	if _, err := state.file.Write(append(encoded, '\n')); err != nil {
		state.failed = true
		return SequenceRecovery{}, fmt.Errorf("%w: append policy state: %w", ErrRecoveryIndeterminate, err)
	}
	if err := state.file.Sync(); err != nil {
		state.failed = true
		return SequenceRecovery{}, fmt.Errorf("%w: sync policy state: %w", ErrRecoveryIndeterminate, err)
	}
	state.applySequenceRecovery(recovery)
	state.sequence, state.lastHash = event.Sequence, event.Hash
	if err := writeHighWater(state.path, highWaterMark{Sequence: event.Sequence, Hash: event.Hash}); err != nil {
		state.failed = true
		return SequenceRecovery{}, fmt.Errorf("%w: the recovery event is durable (journal head %d) but the high-water mark was not recorded: %w", ErrRecoveryIndeterminate, event.Sequence, err)
	}
	return recovery, nil
}

// CosmosAccountPolicy reports the id of the sign policy for objectID when it is a Cosmos policy
// listing chainID and accountNumber: a recovery is refused for an account no policy governs, which
// is what a mistyped chain or account number looks like.
func (engine *Engine) CosmosAccountPolicy(objectID, chainID string, accountNumber uint64) (string, bool) {
	if engine == nil {
		return "", false
	}
	compiled, exists := engine.policies[policyKey(objectID, "sign")]
	if !exists || !compiled.cosmos {
		return "", false
	}
	if _, listed := compiled.chains[chainID]; !listed {
		return "", false
	}
	if _, listed := compiled.accounts[accountNumber]; !listed {
		return "", false
	}
	return compiled.policy.ID, true
}
