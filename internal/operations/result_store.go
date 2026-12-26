package operations

import (
	"context"
	"errors"
	"fmt"
	"sync"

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

// verifiedResultHandoff is the one transfer of the operation's output buffer
// from the runner's callback to Execute. The callback owns the buffer from the
// token to its own last act: every path of the callback that does not hand the
// buffer over zeroes it in place, in the goroutine that owns it, and nothing
// else ever touches it. A handoff fills the slot, and Execute drains it after
// the run, both under the slot's lock — the only two actors that ever meet the
// buffer, so the late goroutine's fill and Execute's drain of a timeout can
// never share a byte without the lock. That is the race a shared outer
// variable had: the timeout's return read the buffer the late callback was
// still writing. A handoff that lands after Execute gave up is still correct:
// the slot outlives Execute, the fill and the drain that already ran both take
// the lock, and the buffer the drain did not collect is one no one reads — it
// is the entry's twin on the disk, and it dies with the slot.
type verifiedResultHandoff struct {
	mu         sync.Mutex
	output     []byte
	outputType string
}

// handOffVerifiedResult is the callback's last act with the buffer it made:
// a late run — the run's context ended before the token answered, and Execute
// has given up or is giving up — zeroes the buffer here, in the goroutine that
// owns it: nothing will hand it back, nothing else will zero it, and the bytes
// it holds (a secret a refused caller never received, a signature its entry
// stands beside) must not outlive the run in a named variable. An in-time run
// hands the buffer over, and Execute owns it from the lock's release.
func handOffVerifiedResult(ctx context.Context, handoff *verifiedResultHandoff, output []byte, outputType string) {
	if ctx.Err() != nil {
		zero(output)
		return
	}
	handoff.mu.Lock()
	handoff.output, handoff.outputType = output, outputType
	handoff.mu.Unlock()
}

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
// lease named at that same commit, stamped into the reservation beside it by
// the policy engine at the reservation — beside the reservation's match key
// and its expiry, and with it the created marker, which outlives the entry's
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
// THE COPIES. The buffer is the callback's, and the request's seal buffers are
// the handler's: the handler zeroes them after the response, and the late
// callback zeroes its own buffer in its own goroutine, so this function copies
// the result and the seal's nonce, ciphertext and AAD into the entry it stores,
// never the caller's slices — a stored entry must not read zeroed because the
// response that served it went home, and a signature must not be corrupted in
// place by a zeroing that runs in another goroutine after Execute gave up.
//
// THE ZEROING. The result is not zeroed here: the callback owns the buffer it
// made, and it zeroes it itself, in the goroutine that owns it, on every path
// that does not hand the buffer over — a refused commit, any error, a late run
// (handOffVerifiedResult, in coordinator.go). A zeroing in this function, on
// the shared buffer it used to do, would race that goroutine's write on the
// late run, and the buffer no longer stands outside the callback at all.
func (coordinator *Coordinator) storeVerifiedResult(ctx context.Context, request api.Request, policyRequest policy.Request, decision policy.Decision, contentType string, output []byte, outputType string) error {
	if !policy.StorableResultOperation(request.Operation) {
		// THE STORE NEVER HOLDS THE SECRET. A released secret outlives its one
		// delivery nowhere, and its buffer is the callback's: the handoff, after this
		// return, zeroes it on the late run — nothing will hand it back, nothing else
		// will zero it — and hands it over on the in-time one, where the response
		// carries it, as before the store existed.
		return nil
	}
	if len(output) == 0 || outputType == "" || coordinator.resultStore == nil {
		return nil
	}
	reservation := decision.Reservation
	entry := policy.ResultStoreEntry{
		PolicyID: decision.PolicyID,
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: policyRequest.PayloadSHA256,
			Sequence: reservation.Sequence,
			Purpose:  request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: contentType,
			SealNonce:   append([]byte(nil), request.SealNonce...), SealCiphertext: append([]byte(nil), request.SealCiphertext...),
			ExpiresAt: request.Context.ExpiresAt,
		},
		FencingEpoch: reservation.Epoch,
		// THE STATE EPOCH IS THE RESERVATION'S, CAPTURED AT ITS COMMIT: the engine
		// stamped it into the reservation beside the fencing epoch, from the same lease
		// facts the state gate judges — never read here, at the write, where a lease
		// that lapsed mid-run would stamp zero and one that renewed would stamp the new
		// epoch, both at the wrong moment for an entry that records the facts of the
		// commit.
		StateEpoch:      reservation.StateEpoch,
		Result:          append([]byte(nil), output...), ResultContentType: outputType,
	}
	// A wrap's result is wrapped under the request's envelope AAD: it opens only
	// under it, so the key binds it and a retry with a changed AAD can never
	// match. Every other operation's result stands without one. It is the
	// request's slice, and the handler zeroes it after the response — the copy is
	// why the stored binding outlives the request.
	if request.Operation == "wrap" {
		entry.EnvelopeAAD = append([]byte(nil), request.EnvelopeAAD...)
	}
	if err := persistVerifiedResult(ctx, coordinator.resultStore, entry); err != nil {
		// THE WRITE FAILED: the error goes back, and the callback — the buffer's owner —
		// zeroes it on this path, in its own goroutine, before the error returns. No
		// zeroing in this function: the shared-buffer zeroing it used to do would race
		// the write's goroutine on the late run.
		return fmt.Errorf("%w: %v", errResultStoreWriteFailed, err)
	}
	return nil
}
