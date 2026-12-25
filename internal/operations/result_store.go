package operations

import (
	"context"
	"errors"
	"fmt"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// ResultStore persists the verified, non-secret result of an operation beside
// the policy journal the reservation was committed to. policy.FileState is the
// implementation the daemon wires: the entry stands on the journal's disk, under
// the journal's lock, so a reservation and the result it produced are on one
// disk, and a lost disk loses them together (the single-node limit, not a new
// one). The write is a required durability step: when it fails, the operation
// is refused with the result zeroed, and no entry and no "success" stand for
// it (the design's P16).
type ResultStore interface {
	StoreResult(context.Context, policy.ResultStoreEntry) error
}

// persistVerifiedResult is the store's write as one swappable function: a test
// replaces it with a failing write, restored with t.Cleanup, to prove that a
// failed write after verification refuses the operation. Production always
// runs the direct call.
var persistVerifiedResult = func(ctx context.Context, store ResultStore, entry policy.ResultStoreEntry) error {
	return store.StoreResult(ctx, entry)
}

// errResultStoreWriteFailed is the identity of the write's refusal: the verified
// result could not be persisted — the write failed, or a committed void stands
// for the reservation and the conditional commit refuses the write. The callback
// returns it wrapped around the store's error, and the refusal in Execute reads
// it through errors.Is — the trail records its own bounded outcome,
// "store-write-failed", and the caller sees a retryable 503, the way the other
// post-verification refusals do.
var errResultStoreWriteFailed = errors.New("the verified result could not be persisted")

// storeVerifiedResult persists the verified, non-secret result beside the
// policy journal, keyed by the reservation the policy committed. It runs
// inside the runner's callback, at the moment the output is verified: the
// seal's result when it is sealed, a chain's result when its signature
// verifies, every other result when it is in hand. The write lands before the
// runner's check that the operation has finished, before the "success" record
// and before the response is written: a refusal at any of those points finds
// the entry already durable, and that is what makes the recovery of a refused
// answer possible. The entry records the two epoch facts in force at the
// commit — the reservation's fencing epoch, and the state epoch the serving
// lease names, read live at the write — beside the reservation's match key and
// its expiry, and with it the created marker, which outlives the entry's
// collection.
//
// WHAT IT NEVER PERSISTS. The operations whose result is the secret
// (release-secret, unwrap, key-agreement) write no entry and no marker on any
// path: the store refuses them by name inside itself, and this skips them so a
// refusal inside the store cannot read as a failed write. An empty result
// writes no entry and no marker either, exactly as the empty-output refusal
// leaves no deliverable result. A coordinator that was never given a store
// writes no entry: in the daemon the store and the journal open together, so a
// journal without a store is a configuration that cannot serve.
//
// THE ZEROINGS, BOTH OF THEM IN THE CALLBACK. The executor's timeout does not
// end the operation's goroutine: a run that timed out for the caller can still
// finish, and where it wins first the refusal in Execute ran its zeroing while
// this buffer did not yet exist. So a refused write — a failed one, or the
// conditional commit's for a voided reservation — zeroes the buffer it came
// from here, where it is in hand. And the secret-bearing operations, which
// attempt no commit, zero a late output of theirs here, always: the run's
// context has ended, so nothing will hand this buffer back, and nothing else
// will zero it — it is the callback's, in the goroutine that owns it.
func (coordinator *Coordinator) storeVerifiedResult(ctx context.Context, request api.Request, policyRequest policy.Request, decision policy.Decision, contentType string, output []byte, outputType string) error {
	if !policy.StorableResultOperation(request.Operation) {
		if len(output) != 0 && ctx.Err() != nil {
			zero(output)
		}
		return nil
	}
	if len(output) == 0 || outputType == "" || coordinator.resultStore == nil {
		return nil
	}
	reservation := decision.Reservation
	entry := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID:          request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce:             request.Context.Nonce, PayloadSHA256: policyRequest.PayloadSHA256,
			Sequence:          reservation.Sequence,
			Purpose:           request.Context.Purpose, Environment: request.Context.Environment,
			ContentType:       contentType,
			SealNonce:         request.SealNonce, SealCiphertext: request.SealCiphertext,
			ExpiresAt:         request.Context.ExpiresAt,
		},
		FencingEpoch:      reservation.Epoch,
		Result:            output, ResultContentType: outputType,
	}
	// A wrap's result is wrapped under the request's envelope AAD: it opens only
	// under it, so the key binds it and a retry with a changed AAD can never
	// match. Every other operation's result stands without one.
	if request.Operation == "wrap" {
		entry.EnvelopeAAD = request.EnvelopeAAD
	}
	if coordinator.stateEpochSource != nil {
		entry.StateEpoch = coordinator.stateEpochSource(ctx)
	}
	if err := persistVerifiedResult(ctx, coordinator.resultStore, entry); err != nil {
		zero(output)
		return fmt.Errorf("%w: %v", errResultStoreWriteFailed, err)
	}
	return nil
}
