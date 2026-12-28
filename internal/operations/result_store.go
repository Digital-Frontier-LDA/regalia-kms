package operations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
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

// resultStoreWriteTimeout is the store's budget as one swappable variable: the
// caller's bound on the wait for the write's outcome (below), and a test
// replaces it with a short budget, restored with t.Cleanup, so its waits stay
// bounded. In production it is long enough for the two files' fsyncs on the
// journal's disk — the write is a local durability step, not a hardware call
// — and short enough that a wedged write is the write's own refusal (the
// operation's 503, the result zeroed with it), not a caller that waits for the
// process's life.
var resultStoreWriteTimeout = 10 * time.Second

// persistVerifiedResult is the store's write as one swappable function: a test
// replaces it with a failing write, restored with t.Cleanup, to prove that a
// failed write after verification refuses the operation. Production always
// runs the direct call.
var persistVerifiedResult = func(ctx context.Context, store ResultStore, entry policy.ResultStoreEntry) error {
	return store.StoreResult(ctx, entry)
}

// beforeResultStoreWait runs between the write's launch and the caller's wait
// for its outcome. Production runs nothing there; a test replaces it, restored
// with t.Cleanup, to hold the caller until the write has answered and the
// budget has run out, so both outcomes stand ready at the wait.
var beforeResultStoreWait = func() {}

var drawOperationID = randomID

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

type authorizedSequenceLookup interface {
	AuthorizedSequenceForResult(context.Context, string, string) (uint64, error)
}

type resultAuthorizationEvidence struct {
	OriginalRequestID      string
	AuthorizedSequence     uint64
	AuthorizedAcknowledged bool
}

type releaseResultStore interface {
	ReadResultStoreEntry(policy.ResultStoreEntry) (policy.ResultStoreEntry, error)
	PrepareRelease(context.Context, policy.ResultStoreMarker) (policy.ResultStoreEntry, error)
}

type reservationLookup interface {
	HasReservation(policy.ResultStoreMarker) (bool, error)
}

type releaseAuditLookup interface {
	AuthorizationConfirmed(context.Context, uint64, string, string, string, string, string, string) (bool, error)
	SuccessStatusForAuthorization(context.Context, uint64, string) (bool, bool, error)
}

type freshnessPolicy interface {
	MaxFuture(objectID, operation string) (time.Duration, bool)
}

func (coordinator *Coordinator) releaseFresh(objectID, operation string, requestExpires, entryExpires time.Time) bool {
	fp, ok := coordinator.policy.(freshnessPolicy)
	if !ok {
		return false
	}
	maxFuture, exists := fp.MaxFuture(objectID, operation)
	if !exists || maxFuture <= 0 {
		return false
	}
	now := coordinator.now().UTC()
	limit := now.Add(maxFuture)
	return requestExpires.After(now) && !requestExpires.After(limit) &&
		entryExpires.After(now) && !entryExpires.After(limit)
}

type authorizedAuditDetail struct {
	ResultKey string `json:"result_key"`
}

type successAuditDetail struct {
	AuthorizedSequence uint64 `json:"authorized_sequence"`
}

func marshalAuthorizedDetail(resultKey string) ([]byte, error) {
	return json.Marshal(authorizedAuditDetail{ResultKey: resultKey})
}

func marshalSuccessDetail(authorizedSequence uint64) ([]byte, error) {
	return json.Marshal(successAuditDetail{AuthorizedSequence: authorizedSequence})
}

func releaseMatchKey(request api.Request, policyRequest policy.Request, contentType string) policy.ResultStoreMarker {
	var sequence *uint64
	if policyRequest.Cosmos != nil {
		seq := policyRequest.Cosmos.Sequence
		sequence = &seq
	}
	matchKey := policy.ResultStoreMarker{
		ObjectID:       request.ObjectID,
		Operation:      request.Operation,
		Principal:      request.Principal,
		Nonce:          request.Context.Nonce,
		PayloadSHA256:  policyRequest.PayloadSHA256,
		Sequence:       sequence,
		Purpose:        request.Context.Purpose,
		Environment:    request.Context.Environment,
		ContentType:    contentType,
		SealNonce:      request.SealNonce,
		SealCiphertext: request.SealCiphertext,
		ExpiresAt:      request.Context.ExpiresAt,
	}
	if request.Operation == "wrap" {
		matchKey.EnvelopeAAD = request.EnvelopeAAD
	}
	return matchKey
}

type releaseAuditDetail struct {
	OriginalRequestID  string `json:"original_request_id"`
	AuthorizedSequence uint64 `json:"authorized_sequence"`
	ResultKey          string `json:"result_key"`
	NoSuccessRecorded  bool   `json:"no_success_recorded"`
	FencingEpoch       uint64 `json:"fencing_epoch"`
	StateEpoch         int64  `json:"state_epoch"`
	LiveFencingEpoch   uint64 `json:"live_fencing_epoch"`
	LiveStateEpoch     int64  `json:"live_state_epoch"`
}

func (coordinator *Coordinator) currentReleaseEpochs(ctx context.Context) (uint64, int64, bool) {
	if coordinator.releaseEpochs == nil {
		return 0, 0, true
	}
	return coordinator.releaseEpochs(ctx)
}

func resultStoreMarkerEqual(a, b policy.ResultStoreMarker) bool {
	if a.ObjectID != b.ObjectID || a.Operation != b.Operation || a.Principal != b.Principal ||
		a.Nonce != b.Nonce || a.PayloadSHA256 != b.PayloadSHA256 ||
		a.Purpose != b.Purpose || a.Environment != b.Environment || a.ContentType != b.ContentType {
		return false
	}
	if (a.Sequence == nil) != (b.Sequence == nil) {
		return false
	}
	if a.Sequence != nil && *a.Sequence != *b.Sequence {
		return false
	}
	if !bytes.Equal(a.SealNonce, b.SealNonce) || !bytes.Equal(a.SealCiphertext, b.SealCiphertext) ||
		!bytes.Equal(a.EnvelopeAAD, b.EnvelopeAAD) {
		return false
	}
	return a.ExpiresAt.Equal(b.ExpiresAt)
}

func (coordinator *Coordinator) tryReleaseStoredResult(ctx context.Context, request api.Request, route registry.Route, policyRequest policy.Request, contentType string, started time.Time) (api.Result, bool, error) {
	store, ok := coordinator.resultStore.(releaseResultStore)
	if !ok {
		return api.Result{}, false, nil
	}
	matchKey := releaseMatchKey(request, policyRequest, contentType)
	if lookup, ok := coordinator.resultStore.(reservationLookup); ok {
		reserved, err := lookup.HasReservation(matchKey)
		if err != nil {
			return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
		if !reserved {
			return api.Result{}, false, nil
		}
	}
	resultKey := policy.ResultStoreKey(matchKey)
	entry, err := store.ReadResultStoreEntry(policy.ResultStoreEntry{ResultStoreMarker: matchKey})
	defer zero(entry.Result)
	if err != nil {
		if errors.Is(err, policy.ErrNoStoredResult) {
			return api.Result{}, false, nil
		}
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if !resultStoreMarkerEqual(entry.ResultStoreMarker, matchKey) {
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if len(entry.Result) == 0 || entry.ResultContentType == "" ||
		!entry.AuthorizedAcknowledged || entry.AuthorizedSequence == 0 || entry.OriginalRequestID == "" {
		zero(entry.Result)
		return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
	}
	zero(entry.Result)
	if !coordinator.releaseFresh(matchKey.ObjectID, matchKey.Operation, request.Context.ExpiresAt, entry.ExpiresAt) {
		zero(entry.Result)
		return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
	}
	if ctx.Err() != nil {
		zero(entry.Result)
		coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, false, policyRequest.VerifiedApprovers)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if coordinator.releaseStandby != nil {
		if !coordinator.releaseStandby.Ready(context.WithoutCancel(ctx)) {
			zero(entry.Result)
			return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
		if ctx.Err() != nil {
			zero(entry.Result)
			coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, false, policyRequest.VerifiedApprovers)
			return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
	}
	liveFence, liveState, liveAdmitted := coordinator.currentReleaseEpochs(context.WithoutCancel(ctx))
	if ctx.Err() != nil {
		zero(entry.Result)
		coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, false, policyRequest.VerifiedApprovers)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if !liveAdmitted {
		zero(entry.Result)
		if coordinator.admission != nil {
			_ = coordinator.admission.Ready(context.WithoutCancel(ctx))
		}
		coordinator.recordOrCount(ctx, request, route, "deny", "not-admitted", started, false, policyRequest.VerifiedApprovers)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if entry.FencingEpoch != liveFence || entry.StateEpoch != liveState ||
		(entry.FencingEpoch != 0 && coordinator.releaseStandby == nil) {
		zero(entry.Result)
		return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
	}
	auditLookup, ok := coordinator.audit.(releaseAuditLookup)
	if !ok {
		zero(entry.Result)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	confirmed, err := auditLookup.AuthorizationConfirmed(ctx, entry.AuthorizedSequence, entry.OriginalRequestID, matchKey.Principal, matchKey.ObjectID, matchKey.Purpose, matchKey.Operation, resultKey)
	if err != nil {
		zero(entry.Result)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if !confirmed {
		zero(entry.Result)
		return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
	}
	successRecorded, successAcknowledged, err := auditLookup.SuccessStatusForAuthorization(ctx, entry.AuthorizedSequence, entry.OriginalRequestID)
	if err != nil {
		zero(entry.Result)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if successRecorded && !successAcknowledged {
		zero(entry.Result)
		return api.Result{}, true, failure("RESULT_NOT_YET_ACKNOWLEDGED", http.StatusServiceUnavailable, true)
	}
	zero(entry.Result)
	prepared, err := store.PrepareRelease(ctx, matchKey)
	deliver := false
	defer func() {
		if !deliver {
			zero(prepared.Result)
		}
	}()
	if err != nil {
		if errors.Is(err, policy.ErrNoStoredResult) {
			return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
		}
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if len(prepared.Result) == 0 || prepared.ResultContentType == "" ||
		!prepared.AuthorizedAcknowledged || prepared.AuthorizedSequence == 0 || prepared.OriginalRequestID == "" ||
		prepared.OriginalRequestID != entry.OriginalRequestID || prepared.AuthorizedSequence != entry.AuthorizedSequence ||
		prepared.FencingEpoch != liveFence || prepared.StateEpoch != liveState ||
		!coordinator.releaseFresh(matchKey.ObjectID, matchKey.Operation, request.Context.ExpiresAt, prepared.ExpiresAt) ||
		!resultStoreMarkerEqual(prepared.ResultStoreMarker, matchKey) {
		zero(prepared.Result)
		return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
	}
	detail, err := json.Marshal(releaseAuditDetail{
		OriginalRequestID:  prepared.OriginalRequestID,
		AuthorizedSequence: prepared.AuthorizedSequence,
		ResultKey:          resultKey,
		NoSuccessRecorded:  !successRecorded,
		FencingEpoch:       prepared.FencingEpoch,
		StateEpoch:         prepared.StateEpoch,
		LiveFencingEpoch:   liveFence,
		LiveStateEpoch:     liveState,
	})
	if err != nil {
		zero(prepared.Result)
		return api.Result{}, true, failure("INTERNAL", http.StatusInternalServerError, false)
	}
	draft := audit.Draft{
		Timestamp:           coordinator.now(),
		RequestID:           request.RequestID,
		Principal:           request.Principal,
		Decision:            "allow",
		ObjectID:            request.ObjectID,
		Purpose:             request.Context.Purpose,
		Operation:           request.Operation,
		DeviceID:            route.Binding.DeviceID,
		Outcome:             "release",
		LatencyMilliseconds: max(coordinator.now().Sub(started).Milliseconds(), 0),
		RegistryDigest:      coordinator.router.Digest(),
		PolicyDigest:        coordinator.policyDigest,
		RBACDigest:          coordinator.authorizerDigest,
		Detail:              detail,
	}
	if err := coordinator.audit.Record(ctx, draft, true); err != nil {
		zero(prepared.Result)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	operationID, err := drawOperationID()
	if err != nil {
		return api.Result{}, true, failure("INTERNAL", http.StatusInternalServerError, false)
	}
	if err := coordinator.checkFinalReadiness(ctx, request, route, started, policyRequest.VerifiedApprovers, coordinator.releaseStandby, prepared.Result); err != nil {
		return api.Result{}, true, err
	}
	postFence, postState, postAdmitted := coordinator.currentReleaseEpochs(context.WithoutCancel(ctx))
	if ctx.Err() != nil {
		zero(prepared.Result)
		coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, true, policyRequest.VerifiedApprovers)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if !postAdmitted {
		zero(prepared.Result)
		if coordinator.admission != nil {
			_ = coordinator.admission.Ready(context.WithoutCancel(ctx))
		}
		coordinator.recordOrCount(ctx, request, route, "deny", "not-admitted", started, true, policyRequest.VerifiedApprovers)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if prepared.FencingEpoch != postFence || prepared.StateEpoch != postState ||
		(prepared.FencingEpoch != 0 && coordinator.releaseStandby == nil) {
		return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
	}
	if !coordinator.releaseFresh(matchKey.ObjectID, matchKey.Operation, request.Context.ExpiresAt, prepared.ExpiresAt) {
		return api.Result{}, true, failure("DENIED", http.StatusForbidden, false)
	}
	if ctx.Err() != nil {
		zero(prepared.Result)
		coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, true, policyRequest.VerifiedApprovers)
		return api.Result{}, true, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	deliver = true
	return api.Result{OperationID: operationID, ContentType: prepared.ResultContentType, Data: prepared.Result}, true, nil
}

// storeVerifiedResult persists the verified, non-secret result beside the
// policy journal, keyed by the reservation the policy committed. It runs
// inside the runner's callback, at the moment the output is verified: the
// seal's result when it is sealed, a chain's result when its signature
// verifies, every other result when it is in hand. The write lands before the
// runner's check that the operation has finished, before the "success" record
// and before the response is written: a refusal at any of those points finds
// the entry already durable, and that is what makes the recovery of a refused
// answer possible. The entry records the two epoch facts read immediately
// before the commit — the reservation's fencing epoch, and the state epoch
// the serving lease named at that read, stamped into the reservation beside
// it by the policy engine at the reservation — beside the reservation's match
// key and its expiry, and with it the created marker, which outlives the
// entry's collection.
//
// THE WRITE'S OWN LIFETIME AND ITS BOUNDED WAIT. The store write does not
// take the operation's context as its lifetime: the executor's timeout ends
// the delivery, not the durability. A verified, storable result whose caller
// timed out is either stored — the marker, then the entry — or refused by the
// write's own failure (a standing void, the disk), never dropped by a
// deadline the write does not belong to. And the wait for its outcome is
// bounded even though its context is not: a context deadline cannot wake a
// waiter on the state's lock or interrupt a sync that stands in it, so the
// locked write (the lock, the void's re-check, the parent's sync, the marker,
// the entry) runs in its own goroutine, and the caller waits for the outcome
// on a buffered channel, timed by resultStoreWriteTimeout. On the budget the
// caller returns the write's own refusal and never delivers; the goroutine
// still finishes, releases the lock, and its result drops into the buffered
// channel. A write that completes after the caller gave up is the design's
// ambiguous outcome: the entry may stand beside a refused operation, and the
// void's guard and the trail read the files, not the answer.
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
func (coordinator *Coordinator) storeVerifiedResult(ctx context.Context, request api.Request, policyRequest policy.Request, decision policy.Decision, contentType string, output []byte, outputType string, seal resultSealFacts, authorization resultAuthorizationEvidence) error {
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
		// THE STATE EPOCH IS THE RESERVATION'S, CAPTURED AT THE READ IMMEDIATELY BEFORE
		// ITS COMMIT: the engine stamped it into the reservation beside the fencing
		// epoch, from the same lease facts the state gate judges — never read here,
		// at the write, where a lease that lapsed mid-run would stamp zero and one
		// that renewed would stamp the new epoch, both at the wrong moment for an
		// entry that records the facts of the commit.
		StateEpoch: reservation.StateEpoch,
		Result:     append([]byte(nil), output...), ResultContentType: outputType,
		// Evidence of the original request and its off-host confirmed authorization.
		OriginalRequestID:      authorization.OriginalRequestID,
		AuthorizedSequence:     authorization.AuthorizedSequence,
		AuthorizedAcknowledged: authorization.AuthorizedAcknowledged,
	}
	// A wrap's result is wrapped under the request's envelope AAD: it opens only
	// under it, so the key binds it and a retry with a changed AAD can never
	// match. Every other operation's result stands without one. The facts are
	// the clones Execute made before the run (resultSealFacts): the request's
	// own slices are the handler's, and they die with the response.
	if request.Operation == "wrap" {
		entry.EnvelopeAAD = seal.EnvelopeAAD
	}
	// THE WRITE'S OWN LIFETIME AND ITS BOUNDED WAIT: a context deadline cannot
	// wake a waiter on the state's lock or interrupt a sync that stands in it,
	// so the locked write runs in its own goroutine, which owns this entry —
	// the private copy the store writes, the result already copied out of the
	// callback's buffer — and the lock it takes inside, until it finishes. The
	// caller waits for the outcome on a buffered channel, timed by the store's
	// budget: on the budget it returns the write's own refusal (the trail's
	// "store-write-failed", the caller's retryable 503, the result zeroed with
	// the refusal) and never delivers; the goroutine still finishes, releases
	// the lock, zeroes the copy it owned before sending its outcome, and its
	// result drops into the buffered channel, where no one reads it. Zeroing
	// before the channel send ensures the caller receives the outcome only
	// after the private clone is cleared, so no subsequent refusal or audit
	// record can run while that clone still holds result bytes. A write that
	// completes after the caller gave up is the design's ambiguous outcome: the
	// entry may stand beside a refused operation, and the void's guard and the
	// trail read the files, not the answer.
	//
	// ONE DEADLINE, FIXED BEFORE THE WRITE STARTS, judges both outcomes: the
	// timer bounds the wait, and a success that arrives at or after the
	// deadline is refused like a write that never answered. Go picks either
	// ready case of a select, so a timer alone would let a late success through
	// whenever both stand ready at once.
	deadline := time.Now().Add(resultStoreWriteTimeout)
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	writeCtx := context.WithoutCancel(ctx)
	result := make(chan error, 1)
	go func() {
		err := persistVerifiedResult(writeCtx, coordinator.resultStore, entry)
		zero(entry.Result)
		result <- err
	}()
	beforeResultStoreWait()
	select {
	case err := <-result:
		// THE WRITE FAILED: the error goes back, and the callback — the
		// buffer's owner — zeroes it on this path, in its own goroutine, before
		// the error returns. No zeroing in this function: the shared-buffer
		// zeroing it used to do would race the write's goroutine on the late
		// run.
		if err != nil {
			return fmt.Errorf("%w: %v", errResultStoreWriteFailed, err)
		}
		// A SUCCESS PAST THE DEADLINE IS NOT ACCEPTED: the entry stands (the
		// design's ambiguous outcome), but the operation is refused and
		// nothing is delivered.
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: the store's write answered after its budget", errResultStoreWriteFailed)
		}
		return nil
	case <-timer.C:
		// THE BUDGET RAN OUT BEFORE THE WRITE ANSWERED: a refusal with the
		// write's own identity — the write may still be running in its
		// goroutine, and it will finish, but the operation does not wait for
		// it, and nothing is delivered on this path.
		return fmt.Errorf("%w: the store's write did not answer within its budget", errResultStoreWriteFailed)
	}
}

// VerifyReleaseTrail checks every "release" event in a verified audit trail
// against its referenced "authorized" event, any matching "success" event for
// the original request, and the result store's evidence (including after entry
// collection).
func VerifyReleaseTrail(events []audit.Event, state *policy.FileState) error {
	bySequence := make(map[uint64]audit.Event, len(events))
	for _, event := range events {
		bySequence[event.Sequence] = event
	}
	for _, event := range events {
		if event.Outcome != "release" {
			continue
		}
		if event.Decision != "allow" {
			return fmt.Errorf("release event %d has decision %q", event.Sequence, event.Decision)
		}
		var ref struct {
			OriginalRequestID  string `json:"original_request_id"`
			AuthorizedSequence uint64 `json:"authorized_sequence"`
			ResultKey          string `json:"result_key"`
			NoSuccessRecorded  bool   `json:"no_success_recorded"`
		}
		if len(event.Detail) == 0 || json.Unmarshal(event.Detail, &ref) != nil {
			return fmt.Errorf("release event %d has malformed detail", event.Sequence)
		}
		if ref.OriginalRequestID == "" || ref.AuthorizedSequence == 0 || ref.ResultKey == "" {
			return fmt.Errorf("release event %d is missing reservation reference fields", event.Sequence)
		}
		authorized, ok := bySequence[ref.AuthorizedSequence]
		if !ok || authorized.Sequence >= event.Sequence ||
			authorized.Decision != "allow" || authorized.Outcome != "authorized" ||
			authorized.RequestID != ref.OriginalRequestID ||
			authorized.Principal != event.Principal || authorized.ObjectID != event.ObjectID ||
			authorized.Purpose != event.Purpose || authorized.Operation != event.Operation {
			return fmt.Errorf("release event %d does not match authorized event %d", event.Sequence, ref.AuthorizedSequence)
		}
		var authDetail authorizedAuditDetail
		if len(authorized.Detail) == 0 || json.Unmarshal(authorized.Detail, &authDetail) != nil || authDetail.ResultKey != ref.ResultKey {
			return fmt.Errorf("release event %d authorized event %d lacks matching result key binding", event.Sequence, ref.AuthorizedSequence)
		}
		hasSuccess := false
		for _, prior := range events {
			if prior.Sequence <= authorized.Sequence || prior.Sequence >= event.Sequence {
				continue
			}
			if prior.Decision == "allow" && prior.Outcome == "success" &&
				prior.RequestID == ref.OriginalRequestID &&
				prior.Principal == event.Principal && prior.ObjectID == event.ObjectID &&
				prior.Purpose == event.Purpose && prior.Operation == event.Operation {
				var succDetail successAuditDetail
				if len(prior.Detail) == 0 || json.Unmarshal(prior.Detail, &succDetail) != nil || succDetail.AuthorizedSequence != ref.AuthorizedSequence {
					continue
				}
				hasSuccess = true
				break
			}
		}
		if state == nil {
			return fmt.Errorf("release event %d has no result store to inspect", event.Sequence)
		}
		evidence, err := state.InspectResultStoreKey(ref.ResultKey)
		if err != nil {
			return fmt.Errorf("release event %d result store evidence: %w", event.Sequence, err)
		}
		if evidence.HasMarker && evidence.MarkerState != "created" {
			return fmt.Errorf("release event %d stands beside non-created marker %q for result %s", event.Sequence, evidence.MarkerState, ref.ResultKey)
		}
		if evidence.HasEntry && !evidence.HasMarker {
			return fmt.Errorf("release event %d stands beside unmarked entry for result %s", event.Sequence, ref.ResultKey)
		}
		if evidence.HasMarker {
			if evidence.Marker.Principal != event.Principal || evidence.Marker.ObjectID != event.ObjectID ||
				evidence.Marker.Purpose != event.Purpose || evidence.Marker.Operation != event.Operation {
				return fmt.Errorf("release event %d marker does not match release identity", event.Sequence)
			}
			continue
		}
		if !hasSuccess {
			return fmt.Errorf("release event %d lacks a matching success or created marker for result %s", event.Sequence, ref.ResultKey)
		}
	}
	return nil
}
