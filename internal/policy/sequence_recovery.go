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
// WHY THIS OPENS NO DOUBLE-SPEND. The chain executes at most one transaction per account sequence.
// A recovery never makes a NEW sequence signable; it makes the next KMS signature compete for a
// sequence the chain has not yet used, and a signature issued for that sequence before the recovery
// competes for the same slot. Whichever lands first executes; the other is refused by the chain.
// Every transaction that can execute was authorized and charged by this journal, and the recovery
// frees no nonce and no quota, so nothing is authorized twice.
//
// WHAT A RECOVERY MAY NOT DO, and why each rule exists:
//
//   - move the sequence FORWARD (observed > expected): this KMS never reserved the sequences between,
//     so a chain that is ahead means the key signed somewhere else, or the observation is wrong. That
//     is an incident to escalate, not a wedge to clear, and skipping would leave a gap unsignable;
//   - land on the value the journal already expects: nothing is wedged;
//   - go below the first sequence this journal ever reserved for the account: commissioning observed
//     the chain at or above it, and an account's sequence never decreases, so a lower observation is
//     of another chain, a stale node or a typo;
//   - reuse or go back on an earlier recovery's observation: a later recovery needs a greater height,
//     and may not report a lower sequence than the earlier observation did;
//   - come from anything but an account query: a broadcast or CheckTx answer is produced by whoever
//     answered the broadcast, and the "expected sequence" in its error text is not a chain observation.
//
// A bad observation that passes all of these can only be LOWER than the truth (forward is refused),
// and a signature for a sequence the chain already used is refused by the chain: the worst it costs
// is another wedge, cleared by another recovery from a better observation.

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

// ErrSequenceRecovery is a refused recovery; the wrapped text names the rule.
var ErrSequenceRecovery = errors.New("Cosmos sequence recovery refused")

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
}

// recoveryMark is the last recovery of one account: its observation, which a later one must follow.
type recoveryMark struct {
	height uint64
	next   uint64
}

func refuseRecovery(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrSequenceRecovery, fmt.Sprintf(format, args...))
}

// validateSequenceRecovery checks the statement on its own, before any state is consulted.
func validateSequenceRecovery(recovery SequenceRecovery) error {
	if recovery.ChainID == "" || len(recovery.ChainID) > 128 {
		return refuseRecovery("a chain ID of 1 to 128 characters is required")
	}
	for _, character := range recovery.ChainID {
		if character <= 0x20 || character >= 0x7f {
			return refuseRecovery("the chain ID must be printable ASCII without spaces")
		}
	}
	if recovery.Source != SequenceObservationAccountQuery {
		return refuseRecovery("source %q is not a chain observation: only %q is, an account query at a stated height from a node the operator trusts. A broadcast or CheckTx answer, including the expected sequence in its error text, is never one",
			recovery.Source, SequenceObservationAccountQuery)
	}
	if recovery.ObservedHeight == 0 {
		return refuseRecovery("the observation's block height is required")
	}
	if recovery.ObservedNextSequence == ^uint64(0) {
		return refuseRecovery("the observed sequence is out of range")
	}
	if recovery.Operator == "" || len(recovery.Operator) > 128 {
		return refuseRecovery("the operator's name, of 1 to 128 characters, is required")
	}
	for _, character := range recovery.Operator {
		if unicode.IsControl(character) {
			return refuseRecovery("the operator's name may not contain control characters")
		}
	}
	if !recoveryRequestIDPattern.MatchString(recovery.FailedRequestID) {
		return refuseRecovery("the failed request's id (the request id its audit records carry) is required")
	}
	recorded, err := time.Parse(recoveryTimeLayout, recovery.RecordedAt)
	if err != nil || recorded.Format(recoveryTimeLayout) != recovery.RecordedAt {
		return refuseRecovery("the recorded time must be UTC, as %s", recoveryTimeLayout)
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
		return refuseRecovery("the journal has reserved no sequence for chain %q account %d, so there is nothing to recover: the first request's sequence is taken as it is",
			recovery.ChainID, recovery.AccountNumber)
	}
	if recovery.ExpectedBefore != expected {
		return refuseRecovery("the recovery was recorded against expected sequence %d, but the journal expects %d", recovery.ExpectedBefore, expected)
	}
	observed := recovery.ObservedNextSequence
	if observed == expected {
		return refuseRecovery("the journal already expects sequence %d, which is what the chain reports: the account is not wedged here", expected)
	}
	if observed > expected {
		return refuseRecovery("the chain reports next sequence %d, ahead of the %d this journal expects: sequences were spent that this KMS never reserved (the key signed somewhere else) or the observation is wrong. This is an incident to escalate, not a recovery",
			observed, expected)
	}
	if floor, ok := state.sequenceFloors[key]; ok && observed < floor {
		return refuseRecovery("the chain reports next sequence %d, below the first sequence this journal reserved for the account (%d); an account's sequence never decreases, so the observation is of another chain, a stale node, or mistyped",
			observed, floor)
	}
	if last, ok := state.recoveries[key]; ok {
		if recovery.ObservedHeight <= last.height {
			return refuseRecovery("the observation at height %d is not newer than the one the last recovery of this account used (height %d)", recovery.ObservedHeight, last.height)
		}
		if observed < last.next {
			return refuseRecovery("the chain reports next sequence %d at height %d, below the %d it reported at height %d; an account's sequence never decreases",
				observed, recovery.ObservedHeight, last.next, last.height)
		}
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
	state.sequenceRecoveries++
}

// noteSequenceFloor records the lowest sequence ever reserved for an account.
func (state *FileState) noteSequenceFloor(key string, sequence uint64) {
	if state.sequenceFloors == nil {
		state.sequenceFloors = make(map[string]uint64)
	}
	if floor, ok := state.sequenceFloors[key]; !ok || sequence < floor {
		state.sequenceFloors[key] = sequence
	}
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

// RecoverSequence records a recovery and applies it. The caller states the observation; the
// journal fills in ExpectedBefore. It returns the recovery as recorded. Run it with the daemon
// stopped: the journal's lock is what makes it the only writer (COSMOS-SUPPORT.md, the
// Cosmos sequence recovery procedure).
func (state *FileState) RecoverSequence(ctx context.Context, recovery SequenceRecovery) (SequenceRecovery, error) {
	if err := ctx.Err(); err != nil {
		return SequenceRecovery{}, err
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.failed || state.file == nil {
		return SequenceRecovery{}, errors.New("policy state unavailable")
	}
	if err := validateSequenceRecovery(recovery); err != nil {
		return SequenceRecovery{}, err
	}
	expected, known := state.expectedNext(cosmosSequenceKey(recovery.ChainID, recovery.AccountNumber))
	if !known {
		return SequenceRecovery{}, refuseRecovery("the journal has reserved no sequence for chain %q account %d, so there is nothing to recover: the first request's sequence is taken as it is",
			recovery.ChainID, recovery.AccountNumber)
	}
	recovery.ExpectedBefore = expected
	if err := state.checkSequenceRecovery(recovery); err != nil {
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
	if _, err := state.file.Write(append(encoded, '\n')); err != nil {
		state.failed = true
		return SequenceRecovery{}, fmt.Errorf("append policy state: %w", err)
	}
	if err := state.file.Sync(); err != nil {
		state.failed = true
		return SequenceRecovery{}, fmt.Errorf("sync policy state: %w", err)
	}
	state.applySequenceRecovery(recovery)
	state.sequence, state.lastHash = event.Sequence, event.Hash
	if err := writeHighWater(state.path, highWaterMark{Sequence: event.Sequence, Hash: event.Hash}); err != nil {
		state.failed = true
		return SequenceRecovery{}, fmt.Errorf("record policy state high-water mark: %w", err)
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
