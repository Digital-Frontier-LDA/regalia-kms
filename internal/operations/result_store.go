package operations

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// ResultStore persists the verified, non-secret result of an operation beside
// the policy journal the reservation was committed to. policy.FileState is the
// implementation the daemon wires: the entry stands on the journal's disk, under
// the journal's lock, so a reservation and the result it produced are on one
// disk, and a lost disk loses them together (the single-node limit, not a new
// one). The write is a required durability step: when it fails, the operation
// is refused with the result zeroed, and no "success" stands for it (the
// design's P16). The leftover a failure leaves is the write's own: a known
// failure of the marker's write records nothing, a known failure of the
// entry's write leaves the marker standing with no entry — the marker is not
// removed — and an ambiguous one may leave the entry standing beside it.
type ResultStore interface {
	StoreResult(context.Context, policy.ResultStoreEntry) error
}

// resultStoreWriteTimeout bounds the store write's own lifetime (below): the
// write takes the operation's context without its cancellation or deadline,
// and this is its own. It is long enough for the two files' fsyncs on the
// journal's disk — the write is a local durability step, not a hardware call
// — and short enough that a wedged write is the write's own refusal (the
// operation's 503, the result zeroed with it), not a goroutine that stands
// for the process's life.
const resultStoreWriteTimeout = 10 * time.Second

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
// token's answer to its own last act: every path of the callback that does not
// hand the buffer over zeroes it in place, in the goroutine that owns it, and
// nothing else ever touches it. The callback's fill and Execute's drain after
// the run take the slot's one lock — the only two actors that ever meet the
// buffer, so a late fill and a drain can never share a byte without it — and
// the drain leaves drained standing under that same lock: a callback that
// finds the drain already run, or its own context ended, hands nothing over
// and zeroes the buffer itself, after the lock. That is the case the context
// check outside the lock used to miss: a callback whose context was still
// live at its check, and whose fill ran after the drain, left a buffer no one
// ever zeroed — and for the secret-bearing operations, one stored nowhere, so
// a secret a refused caller never received would have stood for the slot's
// life.
type verifiedResultHandoff struct {
	mu         sync.Mutex
	output     []byte
	outputType string
	// drained stands once Execute has run the drain: the late callback that
	// finds it cannot hand the buffer over, so it zeroes its own slice.
	drained bool
}

// handOffVerifiedResult is the callback's last act with the buffer it made, and
// it takes the slot's lock first, before it asks the context anything: the
// drain it can race is under that same lock, and a context read outside it
// could be answered by a drain that has already run. Late — the drain has
// drained the slot, or the run's context has ended — it hands nothing over and
// zeroes the buffer here, in the goroutine that owns it: nothing will hand it
// back, nothing else will zero it, and the bytes it holds (a secret a refused
// caller never received, a signature its entry stands beside) must not
// outlive the run in a named variable. An in-time run — the drain has not run
// and the context is live — hands the buffer over, and Execute owns it from
// the lock's release.
func handOffVerifiedResult(ctx context.Context, handoff *verifiedResultHandoff, output []byte, outputType string) {
	handoff.mu.Lock()
	late := handoff.drained || ctx.Err() != nil
	if !late {
		handoff.output, handoff.outputType = output, outputType
	}
	handoff.mu.Unlock()
	if late {
		zero(output)
	}
}

// resultSealFacts is the request's seal facts as the store binds them: the
// clones Execute makes before the run, never the request's own slices — the
// handler zeroes those after the response, on a timeout while the late
// callback is still running, and the entry must stand on its own bytes.
// EnvelopeAAD stands for the wrap alone, the binding context its result opens
// under; every other operation's entry records none.
type resultSealFacts struct {
	SealNonce      []byte
	SealCiphertext []byte
	EnvelopeAAD    []byte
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
// THE WRITE'S OWN LIFETIME. The store write does not take the operation's
// context as its lifetime: the executor's timeout ends the delivery, not the
// durability. A verified, storable result whose caller timed out is either
// stored — the marker, then the entry — or refused by the write's own failure
// (a standing void, the disk), never dropped by a deadline the write does not
// belong to. The write runs under the operation's context without its
// cancellation or deadline, under resultStoreWriteTimeout. Delivery still
// honours the original deadline: the timeout refuses the response and zeroes
// its buffer exactly as before the write had its own lifetime, and a void
// still refuses the write under the state's lock, exactly as before.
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
// the handler's: the handler zeroes them after the response, on a timeout
// while the late callback is still running, so the entry takes the clones
// Execute made before the run (resultSealFacts) — this function never reads
// the request's seal slices — and it copies the result into the entry itself,
// never aliasing the callback's slice: a stored entry must not read zeroed
// because the response that served it went home, and a signature must not be
// corrupted in place by a zeroing that runs in another goroutine after Execute
// gave up.
//
// THE ZEROING. The result is not zeroed here: the callback owns the buffer it
// made, and it zeroes it itself, in the goroutine that owns it, on every path
// that does not hand the buffer over — a refused commit, any error, a late run
// (handOffVerifiedResult, above). A zeroing in this function, on the shared
// buffer it used to do, would race that goroutine's write on the late run, and
// the buffer no longer stands outside the callback at all.
func (coordinator *Coordinator) storeVerifiedResult(ctx context.Context, request api.Request, policyRequest policy.Request, decision policy.Decision, contentType string, output []byte, outputType string, seal resultSealFacts) error {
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
			SealNonce:   seal.SealNonce, SealCiphertext: seal.SealCiphertext,
			ExpiresAt: request.Context.ExpiresAt,
		},
		FencingEpoch: reservation.Epoch,
		// THE STATE EPOCH IS THE RESERVATION'S, CAPTURED AT ITS COMMIT: the engine
		// stamped it into the reservation beside the fencing epoch, from the same lease
		// facts the state gate judges — never read here, at the write, where a lease
		// that lapsed mid-run would stamp zero and one that renewed would stamp the new
		// epoch, both at the wrong moment for an entry that records the facts of the
		// commit.
		StateEpoch: reservation.StateEpoch,
		Result:     append([]byte(nil), output...), ResultContentType: outputType,
	}
	// A wrap's result is wrapped under the request's envelope AAD: it opens only
	// under it, so the key binds it and a retry with a changed AAD can never
	// match. Every other operation's result stands without one. The facts are
	// the clones Execute made before the run (resultSealFacts): the request's
	// own slices are the handler's, and they die with the response.
	if request.Operation == "wrap" {
		entry.EnvelopeAAD = seal.EnvelopeAAD
	}
	// THE WRITE'S OWN LIFETIME: the executor's timeout ends the delivery, not
	// the durability — a verified, storable result whose caller timed out is
	// still a verified result, and it is either stored (the marker, then the
	// entry) or refused by the write's own failure — a standing void, the
	// disk — never dropped by a deadline the write does not belong to. The
	// write takes the operation's context without its cancellation or
	// deadline, under its own bound; the void's re-check under the state's
	// lock is the store's own, and delivery still honours the original
	// deadline.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), resultStoreWriteTimeout)
	defer cancel()
	if err := persistVerifiedResult(writeCtx, coordinator.resultStore, entry); err != nil {
		// THE WRITE FAILED: the error goes back, and the callback — the buffer's owner —
		// zeroes it on this path, in its own goroutine, before the error returns. No
		// zeroing in this function: the shared-buffer zeroing it used to do would race
		// the write's goroutine on the late run.
		return fmt.Errorf("%w: %v", errResultStoreWriteFailed, err)
	}
	return nil
}
