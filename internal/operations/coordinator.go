// Package operations coordinates authorization, policy, audit, bounded device
// execution, and safe API results in one fail-closed path.
package operations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/approval"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/auth"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/envelope"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/executor"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/secrets"
)

type Authorizer interface {
	Allowed(principal, object, operation, environment string) bool
	Digest() string
}

type Router interface {
	Route(context.Context, string, string, string) (registry.Route, error)
	// RouteForSeal selects the seal-envelope binding: seal writes an envelope whose
	// lifecycle outlives the call, so its eligibility is not the same as routability.
	RouteForSeal(context.Context, string, string) (registry.Route, error)
	// RouteForUnwrap selects the binding holding the KEK generation an existing envelope
	// names, which is not necessarily the active one — a retired KEK still opens what it
	// sealed. The trailing string is that kek_version.
	RouteForUnwrap(context.Context, string, string, string) (registry.Route, error)
	Digest() string
}

type Policy interface {
	Evaluate(context.Context, policy.Request) policy.Decision
	// ReservesCosmosSequence is the single-node collector requirement's view of the policy:
	// will an allowed request of this content reserve a Cosmos account sequence?
	ReservesCosmosSequence(objectID, operation, contentType string) bool
}

type Auditor interface {
	Record(context.Context, audit.Draft, bool) error
}

type Runner interface {
	Run(context.Context, func(context.Context) error) error
}

// Hardware is the only interface allowed to touch device middleware. Backend
// implementations receive a server-selected binding, never client slot data.
type Hardware interface {
	Execute(context.Context, registry.Route, string, string, string, []byte, []byte) ([]byte, string, error)
}

type Coordinator struct {
	authorizer   Authorizer
	router       Router
	policy       Policy
	audit        Auditor
	runner       Runner
	hardware     Hardware
	policyDigest string
	// policyHead reports the policy spend journal's head for the authorized record; nil records none.
	policyHead func() (uint64, string)
	// resultStore persists a verified non-secret result beside the policy journal the
	// reservation was committed to (SetResultStore); nil writes no entry.
	resultStore      ResultStore
	approvers        *approval.KeySet
	authorizerDigest string
	now              func() time.Time
	// admission is nil unless the configuration requires a runtime lease (RequireAdmission).
	admission Admission
	// fencing is nil unless the deployment fences its site by lease (RequireFencing): the same
	// lease the runner may already ask while an operation runs, asked by the final readiness
	// check as well.
	fencing LeaseHolder
	// nodeID is this node as the membership manifest spells it (SetNodeID): the only signer an
	// approval is verified for here (#432 G3).
	nodeID string
	// The single-node collector requirement (regalia-kms-dx7.9, SetSingleNodeCollectorRequirement):
	// under the single-node profile's self-issued lease a stateful operation is refused before policy
	// while no audit collector is configured. The mode is the LIVE admission, read from the gate's own answer
	// on each request (singleNodeMode: admission.ModeSingle when admitted): a node the lease service
	// admits single AFTER the daemon started is refused from the first stateful operation, and a node
	// the lease service stops admitting is no longer refused at all (it is not-admitted, and that
	// refusal comes first). collectorConfigured is the configured sink, reachable or not: an outage is
	// refused later, at the authorized record (Execute). statelessOperations names what this requirement
	// lets through to that record (SetStatelessOperations).
	singleNodeMode      func(context.Context) bool
	collectorConfigured bool
	statelessOperations map[string]bool

	// droppedMu guards droppedRecords, which Execute writes from concurrent request
	// goroutines and the metrics handler reads.
	droppedMu      sync.Mutex
	droppedRecords map[string]uint64
	// releaseStandby and releaseEpochs supply the live site-fencing standby
	// gate and current (fencing, state) epochs for stored-result releases.
	releaseStandby Admission
	releaseEpochs  func(context.Context) (uint64, int64, bool)
}

// New constructs a Coordinator. It returns an error (not a panic) when any
// required dependency is nil or the authorizer reports an empty digest; the
// caller decides whether that error is fatal. Capturing the authorizer digest
// here, after the nil check, keeps a misconfigured Authorizer a handled
// startup failure rather than a constructor-time panic — a panic would be
// fail-unpredictable, while a returned error is fail-closed and the daemon's
// usual startup path will surface it.
//
// The empty-digest refusal is duplicated in Execute: a future code path that
// builds a Coordinator some other way must not be able to start with an
// authorizer that has no digest to stamp onto its drafts.
// approvers may be nil: a deployment with no dual-control policy configures no key set.
// A nil set verifies nothing and counts nobody, so RequiredApprovals stays unsatisfiable
// exactly as it is today. That is the safe direction, and it is why this is not a required
// dependency -- making it one would stop every existing deployment from starting in order
// to enable a feature none of them use.
func New(authorizer Authorizer, router Router, semantic Policy, recorder Auditor, runner Runner, hardware Hardware, policyDigest string, approvers *approval.KeySet, now func() time.Time) (*Coordinator, error) {
	if authorizer == nil || router == nil || semantic == nil || recorder == nil || runner == nil || hardware == nil || now == nil || policyDigest == "" {
		return nil, errors.New("operations: required dependency is missing")
	}
	digest := authorizer.Digest()
	if digest == "" {
		return nil, errors.New("operations: authorizer reports an empty digest")
	}
	return &Coordinator{authorizer: authorizer, router: router, policy: semantic, audit: recorder, runner: runner, hardware: hardware, policyDigest: policyDigest, authorizerDigest: digest, approvers: approvers, now: now}, nil
}

// Admission answers whether this node holds a runtime trust lease right now (internal/admission).
type Admission interface {
	Ready(context.Context) bool
}

// ObjectAdmission is an Admission that can also refuse one key by name: a lone survivor's gate refuses the keys the
// owner's directives disabled, and every key when those cannot be read (internal/admission, regalia-j18). It
// returns the audit outcome of the refusal, or "" to serve.
type ObjectAdmission interface {
	RefusesObject(ctx context.Context, objectID string) string
}

// ModeAdmission is an Admission that also reports the mode its answer was made under
// (admission.Status.Mode: ModeLease, ModeRecovery, ModeSingle). The coordinator reads it to apply
// the single-node collector requirement (regalia-kms-dx7.9) to the same answer it already checks,
// without a second read of the file. An Admission that does not report a mode is not one: the
// requirement is set only by SetSingleNodeCollectorRequirement, and only against a gate that does.
type ModeAdmission interface {
	Admission
	Mode(ctx context.Context) string
}

// RequireAdmission makes every operation need a runtime lease. Call it before the coordinator
// serves. The runner the coordinator was built with must be an admission runner over the same gate:
// this check refuses before any policy state is spent, that one stops an operation whose lease
// lapsed while it ran.
func (coordinator *Coordinator) RequireAdmission(gate Admission) {
	coordinator.admission = gate
}

// LeaseHolder answers whether this site holds its site lease right now (internal/fencing). It is
// the gate the runner may already be fenced by, and RequireFencing gives the final readiness
// check the same gate, so the check asks every serving gate, not the runtime admission alone.
type LeaseHolder interface {
	Ready(context.Context) bool
}

// RequireFencing gives the final readiness check the site's lease holder, next to the runtime
// admission RequireAdmission gives it. A gate that is not ready there has its operation refused
// the way the other post-token refusals are (Execute). A deployment with no fencing configured
// gives nothing, and its check asks no lease.
func (coordinator *Coordinator) RequireFencing(gate LeaseHolder) {
	coordinator.fencing = gate
}

// SetNodeID names this node, the one signer this coordinator verifies approvals for (#432 G3):
// an approval naming another node does not count here, and a request whose context names
// another signer is refused by name.
func (coordinator *Coordinator) SetNodeID(nodeID string) {
	coordinator.nodeID = nodeID
}

// SetSingleNodeCollectorRequirement turns on the single-node collector requirement (regalia-kms-dx7.9,
// PA decision D2): while the gate reports the single-node profile's self-issued lease (admission.ModeSingle)
// and no audit collector is configured, a STATEFUL operation is refused, before any policy state is
// reserved. The mode is read from the gate's own answer on every request, not snapshotted at startup:
// the lease service writes the admission file after the daemon opens (main.go: the gate is opened
// before the file exists), so a single node that starts unadmitted is still refused once it is
// admitted, and a node that is no longer admitted is refused "not-admitted" instead, by the earlier
// check, whatever it served as. The collector's presence is the configured sink (auditSinkFor), so
// this requirement does not see an outage. That does not make an outage serve: every allowed
// operation needs its authorized record acknowledged by the collector (Execute), and is refused there
// while the collector is unreachable. The operations that reserve state are the stateless-operation
// set's complement, named by SetStatelessOperations; everything the daemon serves that is not named
// there is stateful.
// The gate must report its mode (ModeAdmission): the production gate does, and so does the test's.
func (coordinator *Coordinator) SetSingleNodeCollectorRequirement(gate ModeAdmission, collectorConfigured bool) {
	coordinator.singleNodeMode = func(ctx context.Context) bool {
		return gate.Mode(ctx) == admission.ModeSingle
	}
	coordinator.collectorConfigured = collectorConfigured
}

// SetStatelessOperations names the operations the single-node collector requirement does not refuse
// (regalia-kms-dx7.9): a sign and a decrypt reserve nothing beyond the nonce and quota that decision
// accepts. The exception is a sign that carries a Cosmos transaction: it also reserves the account
// sequence, so the requirement refuses it although its operation is named here (Execute). Not refused
// by the requirement is not served: with no collector configured they are
// refused at the authorized record, which nothing can acknowledge (Execute). Every other operation
// this daemon serves is stateful — it reserves a spend-once nonce and quota, a Cosmos sequence, or a
// data key bound to that spend — and is refused before policy instead.
func (coordinator *Coordinator) SetStatelessOperations(operations ...string) {
	set := make(map[string]bool, len(operations))
	for _, operation := range operations {
		set[operation] = true
	}
	coordinator.statelessOperations = set
}

// RecordAdmission writes the audit event for a change in this node's admission: it began to hold a
// runtime lease, or stopped. The epoch is the manifest epoch the lease service decided under.
func (coordinator *Coordinator) RecordAdmission(ctx context.Context, nodeID string, admitted bool, epoch uint64) error {
	requestID, err := randomID()
	if err != nil {
		return err
	}
	decision, outcome := "deny", "not-admitted"
	if admitted {
		decision, outcome = "allow", "admitted"
	}
	return coordinator.audit.Record(ctx, audit.Draft{
		Timestamp: coordinator.now(), RequestID: requestID, Principal: "system:runtime-admission",
		Decision: decision, ObjectID: nodeID, Purpose: "epoch-" + strconv.FormatUint(epoch, 10),
		Operation: "runtime-admission", Outcome: outcome,
		RegistryDigest: coordinator.router.Digest(), PolicyDigest: coordinator.policyDigest, RBACDigest: coordinator.authorizerDigest,
	}, false)
}

func (coordinator *Coordinator) Execute(ctx context.Context, request api.Request) (api.Result, error) {
	if coordinator == nil || coordinator.authorizer == nil || coordinator.router == nil || coordinator.policy == nil ||
		coordinator.audit == nil || coordinator.runner == nil || coordinator.hardware == nil || coordinator.now == nil ||
		coordinator.policyDigest == "" || coordinator.authorizerDigest == "" {
		return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	started := coordinator.now()
	// An agent principal is never served release-secret, whatever the RBAC policy says (regalia-kms-sv3.2): checked
	// before the grant, so the trail records this rule and not a generic rbac-denied, and so a policy loaded by some
	// other path than auth.LoadPolicy still cannot hand an agent a secret.
	if auth.AgentRefuses(request.Principal, request.Operation) {
		coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", auth.AgentReleaseRefused, started, false, nil)
		return api.Result{}, failure("DENIED", http.StatusForbidden, false)
	}
	if !coordinator.authorizer.Allowed(request.Principal, request.ObjectID, request.Operation, request.Context.Environment) {
		coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", "rbac-denied", started, false, nil)
		return api.Result{}, failure("DENIED", http.StatusForbidden, false)
	}
	// NOT ADMITTED: REFUSED BEFORE ROUTING AND BEFORE ANY POLICY STATE IS SPENT (regalia-kms#74). A
	// node with no runtime lease must not consume a nonce or a quota for work it will not do, and it
	// is refused HERE rather than after routing because routing asks the token whether it is healthy:
	// a token waiting for a fresh lease (#72) is not, and the caller and the trail would then be told
	// "backend unavailable" for what is really "this node is not admitted". The runner checks again
	// while the operation runs and after it.
	if coordinator.admission != nil && !coordinator.admission.Ready(ctx) {
		coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", "not-admitted", started, false, nil)
		return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	// A SINGLE NODE'S ONE DISK IS ITS ONLY HISTORY (regalia-kms-dx7.9, PA decision D2). Under the
	// single-node profile's self-issued lease a STATEFUL operation — one that reserves policy or
	// opstate state: a spend-once nonce and quota, a Cosmos sequence, a data key bound to that spend —
	// is refused while no audit collector is configured, BEFORE any of that state is reserved: a
	// replayed disk would replay the spend, and with no off-host copy nothing could ever say so. The
	// mode is the gate's LIVE answer, read above (the same answer whose admission this check just
	// passed, and the same one the runner re-checks while the operation runs): the refusal follows
	// the admission, not a startup reading of it. A stateless operation (named by
	// SetStatelessOperations) is not refused HERE; ONE operation that name is not enough for — a sign
	// that carries a Cosmos transaction also reserves the policy's state (the account sequence the
	// trail records as spent), so it is refused like the rest, before the reservation.
	//
	// THIS IS THE EARLY REFUSAL, NOT THE ONLY ONE. Whatever passes it, in every admission mode, still
	// needs the collector to acknowledge its authorized record below before the token is used. With no
	// collector configured, or one that is unreachable, that record fails and the operation is refused
	// there, stateless ones included, after policy reserved its nonce and quota.
	contentType := request.ContentType
	if contentType == "" {
		contentType = DataKeyContentType
	}
	// The requirement is one: single admission, no configured collector. Under it a request is
	// refused when the POLICY says it will reserve a spend the trail records — a nonce, a quota,
	// a Cosmos sequence, a data key — and the stateless set is that spend's own acceptance:
	// what the PA decided a node without the collector may still spend (its nonce and quota are the
	// accepted spend, although the authorized record then refuses the operation). The one shape the name
	// cannot cover is the sign that carries a Cosmos transaction: it is named stateless, but
	// its policy also reserves the account sequence, and the sequence is the spend a replayed
	// disk can make.
	if coordinator.singleNodeMode != nil && !coordinator.collectorConfigured && coordinator.singleNodeMode(ctx) &&
		(!coordinator.statelessOperations[request.Operation] ||
			coordinator.policy.ReservesCosmosSequence(request.ObjectID, request.Operation, contentType)) {
		coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", "collector-not-configured", started, false, nil)
		return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	// A KEY THE OWNER DISABLED ON A LONE SURVIVOR IS NOT SERVED (owner item 212), and no key is while the survivor's
	// directives cannot be read. Before routing and policy, as above: a refused key spends no policy state. A
	// disabled key is permanent here (re-enabling it is the majority's act), so a 403; an unreadable store may be
	// repaired, so a retryable 503.
	if objects, ok := coordinator.admission.(ObjectAdmission); ok {
		switch outcome := objects.RefusesObject(ctx, request.ObjectID); outcome {
		case "":
		case "survivor-directive-disabled":
			coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", outcome, started, false, nil)
			return api.Result{}, failure("DENIED", http.StatusForbidden, false)
		default:
			coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", outcome, started, false, nil)
			return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
	}
	// Seal routes differently: RouteForSeal admits standby and qualified bindings, because an
	// envelope sealed today must open after tomorrow's rotation. Release routes differently
	// again: it must reach the KEK the envelope names, which after a rotation is not the active
	// one. Everything else takes the currently-serving route.
	var route registry.Route
	var err error
	switch request.Operation {
	case "seal-envelope":
		route, err = coordinator.router.RouteForSeal(ctx, request.ObjectID, request.Context.Purpose)
	case "release-secret":
		// The envelope is parsed here only to learn which KEK generation it claims. Its contents
		// are not trusted on the strength of this — the releaser parses it again and checks it
		// properly, and the unwrap fails unless the wrapped key really does unwrap under the key
		// in the slot this selects.
		//
		// A MALFORMED ENVELOPE IS A 400, NOT A ROUTING DENIAL. Reporting it as DENIED would tell
		// a caller with a corrupt envelope that they lack authorization, sending them to an
		// operator to widen a policy that was never the problem.
		var claimed envelope.KeyRef
		var sealedAt time.Time
		claimed, sealedAt, err = envelope.Peek(request.Data)
		if err != nil {
			coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", "malformed-envelope", started, false, nil)
			return api.Result{}, failure("INVALID_ARGUMENT", http.StatusBadRequest, false)
		}
		route, err = coordinator.router.RouteForUnwrap(ctx, request.ObjectID, request.Context.Purpose, claimed.Version)
		if err == nil {
			// AN ENVELOPE OLDER THAN ITS OBJECT ALLOWS IS REFUSED, AND THE REFUSAL IS NAMED.
			//
			// created_at was authenticated and compared to nothing, so an envelope sealed years
			// ago released exactly like one sealed this morning -- the "bounded by lifetime" half
			// of #6 held only for the plaintext in memory, never for the ciphertext at rest.
			//
			// Checked AFTER routing on purpose: the bound belongs to the object, and until the
			// route resolves there is nothing to read it from. A caller cannot dodge it by naming
			// a generation, because an unroutable generation is already denied above.
			//
			// Recorded as its own outcome rather than folded into "routing-denied". An operator
			// woken by a release that stopped working needs to see that the envelope aged out --
			// which is fixed by re-sealing it -- and not go looking through RBAC for a grant
			// nobody removed.
			if route.EnvelopeMaxAge > 0 && coordinator.now().Sub(sealedAt) > route.EnvelopeMaxAge {
				coordinator.recordOrCount(ctx, request, route, "deny", "envelope-expired", started, false, nil)
				return api.Result{}, failure("DENIED", http.StatusForbidden, false)
			}
		}
	default:
		route, err = coordinator.router.Route(ctx, request.ObjectID, request.Context.Purpose, request.Operation)
	}
	if err != nil {
		// THE CALLER LEARNED WHICH OF THREE THINGS HAPPENED AND THE AUDIT DID NOT.
		//
		// This returned DENIED, NOT_FOUND or a retryable BACKEND_UNAVAILABLE, and then recorded
		// the single outcome "routing-denied" for all of them. So an unreachable HSM and a policy
		// refusal were byte-identical in the trail: same decision, same outcome, nothing else in
		// the event to separate them. An operator cannot count availability incidents, a spike of
		// denials caused by a dead card reads as an authorization problem, and real denials are
		// diluted by outage noise.
		//
		// This is the argument the envelope-expired branch above already makes -- an operator
		// woken by a failure needs to see which failure -- one branch further up and not applied.
		code, status, retryable := "DENIED", http.StatusForbidden, false
		outcome := "routing-denied"
		if registry.IsCode(err, registry.CodeNotFound) {
			code, status = "NOT_FOUND", http.StatusNotFound
			outcome = "routing-object-unknown"
		} else if registry.IsCode(err, registry.CodeDependencyUnavailable) {
			code, status, retryable = "BACKEND_UNAVAILABLE", http.StatusServiceUnavailable, true
			outcome = "routing-backend-unavailable"
		} else if registry.RefusalReason(err) == registry.ReasonRevoked {
			// #160: a release refused because the matched KEK generation is in state `revoked`
			// is data loss by deliberate operator decision, not a routing failure. The HTTP code
			// stays 403 (non-retryable: the state change is permanent), but the audit record names
			// the cause so the responder at 3am reads `denied-kek-revoked`, sees what the runbook
			// says happens next, and does not start widening RBAC grants.
			outcome = "denied-kek-revoked"
		}
		coordinator.recordOrCount(ctx, request, registry.Route{}, "deny", outcome, started, false, nil)
		return api.Result{}, failure(code, status, retryable)
	}
	policyRequest := policy.Request{
		RequestID: request.RequestID, Principal: request.Principal, ObjectID: request.ObjectID,
		Purpose: request.Context.Purpose, Environment: request.Context.Environment, Operation: request.Operation,
		Algorithm: route.Algorithm, ContentType: contentType, PayloadBytes: payloadBytes(request),
		ExpiresAt: request.Context.ExpiresAt, Nonce: request.Context.Nonce,
	}
	payloadDigest := sha256.Sum256(approvalPayload(request))
	policyRequest.PayloadSHA256 = hex.EncodeToString(payloadDigest[:])
	// THE APPROVERS ARE VERIFIED HERE, NOT ASSERTED BY THE CALLER.
	//
	// request.Approvals is the raw header: attacker-controlled bytes. Verify returns only
	// the identities whose ed25519 signature over this exact request holds against the
	// operator-managed key set, deduplicated -- so two signatures from one key satisfy
	// RequiredApprovals: 1 and never 2. Evidence that fails any check is not an error; it
	// is simply not an approver, because rejecting the request on bad evidence would let
	// anyone who can reach the endpoint deny a valid request by appending garbage.
	//
	// AN APPROVAL IS FOR ONE NODE (#432 G3). The binding's signer is this node, never what the
	// caller says, so another node's approvals simply do not verify here. A request whose context
	// names another signer is refused by name first: sent to the wrong node, not under-approved.
	if request.Context.Signer != "" && request.Context.Signer != coordinator.nodeID {
		coordinator.recordOrCount(ctx, request, route, "deny", "approval-signer-other-node", started, false, nil)
		return api.Result{}, failure("INVALID_ARGUMENT", http.StatusBadRequest, false)
	}
	policyRequest.VerifiedApprovers = coordinator.approvers.Verify(request.Approvals, approval.Binding{
		ObjectID: request.ObjectID, Purpose: request.Context.Purpose,
		Environment: request.Context.Environment, Nonce: request.Context.Nonce,
		ExpiresAt: request.Context.ExpiresAt, Payload: approvalPayload(request), Signer: coordinator.nodeID,
	})
	// THE CONTENT TYPE SELECTS THE CHAIN (docs/design/chain-signing-dispatch.md, regalia-kms-bze.8).
	// A chain payload is parsed in full before policy; a chain this build cannot parse is refused here,
	// before anything is reserved or signed. The Cosmos row is exactly ParseCosmosSignDoc, with the
	// same refusal outcome as before.
	if _, chain := policy.ChainContentFor(contentType); chain {
		transaction, err := policy.ParseChainTransaction(contentType, request.Data)
		if errors.Is(err, policy.ErrChainUnsupported) {
			coordinator.recordOrCount(ctx, request, route, "deny", "policy-chain-unsupported", started, false, policyRequest.VerifiedApprovers)
			return api.Result{}, failure("INVALID_ARGUMENT", http.StatusBadRequest, false)
		}
		if err != nil {
			coordinator.recordOrCount(ctx, request, route, "deny", "policy-cosmos-malformed", started, false, policyRequest.VerifiedApprovers)
			return api.Result{}, failure("INVALID_ARGUMENT", http.StatusBadRequest, false)
		}
		parsed := transaction.Cosmos
		policyRequest.Cosmos = parsed
		// A SIGNATURE ONLY COUNTS IF IT CAN BE CHECKED AGAINST A KEY THE TOKEN DOES NOT CHOOSE
		// (regalia-kms-35b AC4): the SignDoc's own signer key, or the binding's pin. With neither,
		// refuse here -- before policy reserves a sequence and before the token is called -- rather
		// than sign and then have nothing to check the answer against. See cosmosSignerBound.
		if !cosmosSignerBound(route.Algorithm, route.Binding.PublicKeySHA256, parsed.SignerPublicKey) {
			coordinator.recordOrCount(ctx, request, route, "deny", "cosmos-signer-key-unbound", started, false, policyRequest.VerifiedApprovers)
			return api.Result{}, failure("INVALID_ARGUMENT", http.StatusBadRequest, false)
		}
	}
	if policy.StorableResultOperation(request.Operation) {
		if released, handled, releaseErr := coordinator.tryReleaseStoredResult(ctx, request, route, policyRequest, contentType, started); handled {
			return released, releaseErr
		}
	}
	decision := coordinator.policy.Evaluate(ctx, policyRequest)
	if !decision.Allowed {
		// RECORD WHICH RULE, NOT ONLY THAT POLICY SAID NO.
		//
		// Decision.Rule names the specific rule that fired — replay, quota, durable-state,
		// unknown-object, invalid-context and the rest. It is set at every decision site in the
		// policy engine and, until now, read at none: the audit reason was "policy-" plus the
		// CODE, so every distinct denial reason collapsed into policy-DENIED.
		//
		// "Policy denied it" is not an answer anybody can act on. The engine already knew which
		// rule, and threw it away one line before it would have been recorded.
		coordinator.recordOrCount(ctx, request, route, "deny", policyReason(decision), started, false, policyRequest.VerifiedApprovers)
		code, status, retryable := "DENIED", http.StatusForbidden, false
		if decision.Code == policy.CodeStateUnavailable {
			code, status, retryable = "DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true
		} else if decision.Code == policy.CodeReplay {
			code, status = "CONFLICT", http.StatusConflict
		} else if decision.Code == policy.CodeLimitExceeded {
			code, status, retryable = "RESOURCE_EXHAUSTED", http.StatusTooManyRequests, true
		}
		return api.Result{}, failure(code, status, retryable)
	}
	// NO ACKNOWLEDGEMENT, NO OPERATION. This record must be acknowledged by the collector before the
	// token is used, for every operation and in every admission mode. With no collector configured it
	// fails at once; with one that is unreachable it fails at the first failed attempt or when the
	// request ends, and the event stays queued and ships once the collector answers. The reservation
	// policy just made stands either way.
	var authorization resultAuthorizationEvidence
	if policy.StorableResultOperation(request.Operation) {
		resultKey := policy.ResultStoreKey(releaseMatchKey(request, policyRequest, contentType))
		authDetail, detailErr := marshalAuthorizedDetail(resultKey)
		if detailErr != nil {
			return api.Result{}, failure("INTERNAL", http.StatusInternalServerError, false)
		}
		if err := coordinator.recordWithDetail(ctx, request, route, "allow", "authorized", started, true, policyRequest.VerifiedApprovers, authDetail); err != nil {
			return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
		authorization = resultAuthorizationEvidence{OriginalRequestID: request.RequestID}
		if lookup, ok := coordinator.audit.(authorizedSequenceLookup); ok {
			authorizedSequence, lookupErr := lookup.AuthorizedSequenceForResult(ctx, resultKey, request.RequestID)
			if lookupErr != nil {
				return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
			}
			if authorizedSequence > 0 {
				authorization.AuthorizedSequence = authorizedSequence
				authorization.AuthorizedAcknowledged = true
			}
		}
	} else {
		if err := coordinator.record(ctx, request, route, "allow", "authorized", started, true, policyRequest.VerifiedApprovers); err != nil {
			return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
	}
	// THE HANDOFF. The callback owns the output buffer from the token to its own last
	// act, and the executor's timeout does not end its goroutine: a late run still
	// writes its result, and Execute — which has already answered the caller — must
	// never touch a buffer the late callback still owns. The handoff is the one
	// transfer between the two, locked (verifiedResultHandoff, result_store.go): the
	// late goroutine's fill and Execute's drain are the only two actors that ever meet
	// the buffer, so neither reads or zeroes a byte the other still holds.
	//
	// THE SEAL FACTS THE STORE BINDS ARE CLONED HERE, BEFORE THE RUN: the
	// handler zeroes the request's seal buffers after the response — on a
	// timeout, in the request's own goroutine, while the late callback is still
	// running — so the entry takes clones made now, and the callback never reads
	// the request's buffers after the token's answer: a stored binding must not
	// read zeroed because the response went home, and a copy in the late
	// goroutine races the zeroing it reads. EnvelopeAAD stands for the wrap
	// alone: it is the binding context the wrap's result opens under, and no
	// other operation's entry records one.
	sealFacts := resultSealFacts{
		SealNonce:      append([]byte(nil), request.SealNonce...),
		SealCiphertext: append([]byte(nil), request.SealCiphertext...),
	}
	if request.Operation == "wrap" {
		sealFacts.EnvelopeAAD = append([]byte(nil), request.EnvelopeAAD...)
	}
	handoff := &verifiedResultHandoff{}
	err = coordinator.runner.Run(ctx, func(operationCtx context.Context) error {
		// THE CALLBACK'S OWN BUFFERS: output, outputType and every error are local to
		// this closure. The shared outer variables the callback used to write are the
		// race: the timeout's return read them while the late callback's goroutine was
		// still writing them.
		var output []byte
		var outputType string
		if request.Operation == "seal-envelope" {
			var sealErr error
			output, outputType, sealErr = coordinator.seal(operationCtx, route, request)
			if sealErr != nil {
				// A REFUSED SEAL: the buffer is the callback's, and it dies here, in the
				// goroutine that owns it — Execute never holds it, so nothing else zeroes it.
				zero(output)
				return sealErr
			}
			// THE SEALED ENVELOPE IS THE RESULT, AND IT IS PERSISTED THE MOMENT IT IS SEALED:
			// before the runner's check that the operation has finished, before the "success"
			// record and before the response is written, so a refusal at any of those points
			// finds the entry already durable.
			if err := coordinator.storeVerifiedResult(operationCtx, request, policyRequest, decision, contentType, output, outputType, sealFacts, authorization); err != nil {
				// A REFUSED COMMIT: the buffer is zeroed here, on the callback's own slice,
				// in the goroutine that owns it — the write's own goroutine, where a zeroing
				// from Execute would race it on the late run.
				zero(output)
				return err
			}
			handOffVerifiedResult(operationCtx, handoff, output, outputType)
			return nil
		}
		var backendErr error
		data := request.Data
		content, chain := policy.ChainContentFor(contentType)
		if chain {
			// WHAT THE TOKEN SIGNS IS DERIVED HERE, NEVER CHOSEN BY THE CALLER. For a Cosmos SignDoc it
			// is the digest a verifier recomputes: ParseChainTransaction refused every encoding but the
			// canonical one, so request.Data is the canonical SignDoc and sha256 of it is what a chain
			// checks the signature against. The token signs it with pre-hashed ECDSA (CKM_ECDSA), which
			// hashes nothing further (regalia-kms-35b). A raw-message chain (Ed25519) is handed the
			// payload itself.
			data = content.SigningBytes(data)
		}
		output, outputType, backendErr = coordinator.hardware.Execute(operationCtx, route, request.Operation, request.Format, contentType, data, request.EnvelopeAAD)
		if backendErr != nil {
			// THE BACKEND'S FAILURE: any buffer it returned is the callback's, and it dies
			// here, in the goroutine that owns it.
			zero(output)
			return backendErr
		}
		if !chain {
			// THE OUTPUT IS IN HAND, AND IT IS PERSISTED NOW: before the runner's check that the
			// operation has finished, as the seal's result is above.
			if err := coordinator.storeVerifiedResult(operationCtx, request, policyRequest, decision, contentType, output, outputType, sealFacts, authorization); err != nil {
				zero(output)
				return err
			}
			handOffVerifiedResult(operationCtx, handoff, output, outputType)
			return nil
		}
		// A CHAIN SIGNATURE WITH NO VERIFIER IS NEVER SUCCESS. Only Cosmos has one in this build, and
		// every other chain is refused before policy; this is the second lock should that change.
		if content.Chain != policy.ChainCosmos || policyRequest.Cosmos == nil {
			// AN UNVERIFIED CHAIN SIGNATURE IS NEVER SUCCESS, NEVER STORED, AND IT DIES HERE.
			zero(output)
			return errCosmosSignatureUnverified
		}
		// A COSMOS SIGNATURE IS VERIFIED BEFORE IT COUNTS (regalia-kms-35b): see verifyCosmosSignature.
		// The key is read inside the same run, from the same route, so it is the key of the binding
		// that just signed; it must match the pin and the SignDoc's signer key wherever they exist.
		// A failed read is the token's outage, returned as such (retryable), not a bad signature.
		publicKey, _, keyErr := coordinator.hardware.Execute(operationCtx, route, "public-key", "", "", nil, nil)
		if keyErr != nil {
			zero(output)
			return keyErr
		}
		// A COSMOS SIGNATURE IS VERIFIED BEFORE IT IS PERSISTED: the store holds only what the
		// verification passed, so the write is the verifier's own last act, inside this run.
		if err := verifyCosmosSignature(route.Algorithm, route.Binding.PublicKeySHA256, publicKey, policyRequest.Cosmos.SignerPublicKey, data, output); err != nil {
			// AN UNVERIFIED SIGNATURE IS NEVER STORED (the design's P5), AND IT DIES HERE: the
			// verifier's refusal is the buffer's zeroing, in the goroutine that owns it.
			zero(output)
			return err
		}
		if err := coordinator.storeVerifiedResult(operationCtx, request, policyRequest, decision, contentType, output, outputType, sealFacts, authorization); err != nil {
			zero(output)
			return err
		}
		handOffVerifiedResult(operationCtx, handoff, output, outputType)
		return nil
	})
	// THE DRAIN: the handoff is the only place the buffer stands outside the
	// callback, and this read takes the same lock as the callback's fill — on
	// a timeout the late goroutine may still be filling the slot when Execute
	// reaches this, and neither may meet the other's bytes without it. drained
	// stands under the same lock, so a fill that arrives after this drain sees
	// it and zeroes its own buffer: the late result the drain cannot collect is
	// zeroed by the goroutine that made it, not left standing.
	handoff.mu.Lock()
	output, outputType := handoff.output, handoff.outputType
	handoff.output, handoff.outputType = nil, ""
	handoff.drained = true
	handoff.mu.Unlock()
	if err != nil {
		// THE REFUSAL PATH ZEROES WHAT THE DRAIN GAVE IT: a callback error handed nothing
		// over (its own zeroing ran before it returned), so this is a no-op there; a
		// timeout may collect a late handoff — the buffer the late callback handed over
		// rather than kept — which dies here.
		zero(output)
		// An integrity failure is the caller's bytes failing the AEAD proof — a 400, not a
		// backend fault; the distinction is what tells tampering apart from an outage.
		//
		// AND THE TRAIL HAS TO CARRY THAT DISTINCTION, NOT JUST THE RESPONSE. Both of these were
		// recorded as "failure", so a tampered envelope and an unreachable card produced the same
		// audit event in a system whose purpose is a tamper-evident record. Ciphertext failing its
		// AEAD proof is a security event someone should see as one; a backend fault is an
		// availability event. They are not the same thing to anyone reading this trail afterwards.
		if errors.Is(err, envelope.ErrInvalidEnvelope) {
			coordinator.recordOrCount(ctx, request, route, "allow", "integrity-failed", started, true, policyRequest.VerifiedApprovers)
			return api.Result{}, failure("INVALID_ARGUMENT", http.StatusBadRequest, false)
		}
		// THE LEASE LAPSED WHILE THE OPERATION WAITED OR RAN. Policy had allowed it and the token may
		// even have signed; the output is discarded above. Recorded as what it is, not as a backend
		// fault: an operator reading "backend-failed" would go and look at a healthy token.
		if errors.Is(err, admission.ErrNotAdmitted) {
			coordinator.recordOrCount(ctx, request, route, "deny", "not-admitted", started, true, policyRequest.VerifiedApprovers)
			return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
		// THE TOKEN ANSWERED AND THE ANSWER DOES NOT VERIFY under the object's registered key: a
		// wrong key, a corrupted or high-S signature, or a public key that is not the pinned one.
		// Never success, and not retryable as an outage: it is a defect in the token or this daemon
		// that an operator must look at. Policy's reservation stands (the sequence was spent on the
		// attempt), and there is no supported re-initialisation yet: the account stays blocked at that
		// sequence (regalia-kms-4t4). See COSMOS-SUPPORT.md for what an operator does meanwhile.
		if errors.Is(err, errCosmosSignatureUnverified) {
			coordinator.recordOrCount(ctx, request, route, "allow", "signature-unverified", started, true, policyRequest.VerifiedApprovers)
			return api.Result{}, failure("INTERNAL", http.StatusInternalServerError, false)
		}
		// THE VERIFIED RESULT COULD NOT BE PERSISTED (the design's P16): the operation is refused
		// before the "success" record, and nothing left the host — the result the callback made
		// is zeroed there, on its own buffer, in its own goroutine. The write's known failures
		// leave the store's two states — the marker's, no entry and no marker, the entry's, the
		// marker standing with no entry — and its ambiguous one (a rename committed before the
		// failure) may leave the entry standing beside it. A retryable 503, as the other
		// post-verification refusals: the write is a durability step, and a durability failure
		// is an availability answer.
		if errors.Is(err, errResultStoreWriteFailed) {
			coordinator.recordOrCount(ctx, request, route, "allow", "store-write-failed", started, true, policyRequest.VerifiedApprovers)
			return api.Result{}, failure("BACKEND_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
		coordinator.recordOrCount(ctx, request, route, "allow", "backend-failed", started, true, policyRequest.VerifiedApprovers)
		return api.Result{}, classifyExecution(err)
	}
	if len(output) == 0 || outputType == "" {
		zero(output)
		// Neither the caller's fault nor the card's: the operation reported success and produced
		// nothing. Recorded as its own outcome because it is a defect in this daemon, and one
		// indistinguishable from an outage if it is filed under the same word.
		coordinator.recordOrCount(ctx, request, route, "allow", "empty-output", started, true, policyRequest.VerifiedApprovers)
		return api.Result{}, failure("INTERNAL", http.StatusInternalServerError, false)
	}
	var successDetail []byte
	if authorization.AuthorizedSequence > 0 {
		var detailErr error
		successDetail, detailErr = marshalSuccessDetail(authorization.AuthorizedSequence)
		if detailErr != nil {
			zero(output)
			return api.Result{}, failure("INTERNAL", http.StatusInternalServerError, false)
		}
	}
	if err := coordinator.recordWithDetail(ctx, request, route, "allow", "success", started, true, policyRequest.VerifiedApprovers, successDetail); err != nil {
		zero(output)
		return api.Result{}, failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	operationID, err := drawOperationID()
	if err != nil {
		zero(output)
		return api.Result{}, failure("INTERNAL", http.StatusInternalServerError, false)
	}
	// THE FINAL READINESS CHECK, AFTER THE SUCCESS RECORD IS ACKNOWLEDGED AND BEFORE THE OUTPUT IS HANDED BACK:
	// IT ASKS EVERY SERVING GATE, THE RUNTIME ADMISSION AND THE SITE'S LEASE. A gate can answer not-ready
	// while Execute waited for the collector, and the token may already have signed. The output is discarded,
	// and the refusal is recorded as the other post-token refusals are: the success record stands, and so does
	// the reservation the policy spent.
	// Check cancellation before evaluating either gate and detach cancellation during
	// the local checks so a client cancel cannot poison shared admission or fencing state.
	// Re-check cancellation after each check returns true so a cancel during the check
	// still withholds output.
	if err := coordinator.checkFinalReadiness(ctx, request, route, started, policyRequest.VerifiedApprovers, coordinator.fencing, output); err != nil {
		zero(output)
		return api.Result{}, err
	}
	return api.Result{OperationID: operationID, ContentType: outputType, Data: output}, nil
}

// QuietAdmission is an Admission whose readiness can be queried without
// updating transition state or invoking synchronous transition hooks (such as
// auditing) while sensitive output bytes are still held.
type QuietAdmission interface {
	ReadyQuiet(context.Context) bool
}

// checkFinalReadiness runs the post-acknowledgement readiness and cancellation
// checks shared by fresh executions and stored-result releases. It refuses an
// already-cancelled request before consulting any gate, detaches cancellation
// with context.WithoutCancel(ctx) when calling admission and leaseGate so a
// client cancel cannot poison shared gate state, uses QuietAdmission.ReadyQuiet
// when available so no transition hook audits while output is live, zeroes
// output before calling the ordinary audited Ready on refusal and recording
// the denial, and re-checks cancellation after each gate returns true.
func (coordinator *Coordinator) checkFinalReadiness(ctx context.Context, request api.Request, route registry.Route, started time.Time, approvers []string, leaseGate LeaseHolder, output []byte) error {
	if ctx.Err() != nil {
		zero(output)
		coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, true, approvers)
		return failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
	}
	if coordinator.admission != nil {
		detached := context.WithoutCancel(ctx)
		quiet, isQuiet := coordinator.admission.(QuietAdmission)
		var ready bool
		if isQuiet {
			ready = quiet.ReadyQuiet(detached)
		} else {
			ready = coordinator.admission.Ready(detached)
		}
		if !ready {
			zero(output)
			if isQuiet {
				_ = coordinator.admission.Ready(detached)
			}
			coordinator.recordOrCount(ctx, request, route, "deny", "not-admitted", started, true, approvers)
			return failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
		if ctx.Err() != nil {
			zero(output)
			coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, true, approvers)
			return failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
	}
	if leaseGate != nil {
		if !leaseGate.Ready(context.WithoutCancel(ctx)) {
			zero(output)
			coordinator.recordOrCount(ctx, request, route, "deny", "fenced", started, true, approvers)
			return failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
		if ctx.Err() != nil {
			zero(output)
			coordinator.recordOrCount(ctx, request, route, "deny", "request-cancelled", started, true, approvers)
			return failure("DEPENDENCY_UNAVAILABLE", http.StatusServiceUnavailable, true)
		}
	}
	return nil
}

// approvers is the set the policy engine was actually given, passed in rather than
// re-derived here. Verifying a second time would put the same rule in two places and let
// the journal disagree with the decision it is supposed to record -- the audit would say
// who approved while the engine counted someone else.
// recordOrCount writes an audit record and, when the write fails, counts the drop instead of
// discarding the error. It replaces nine `_ = coordinator.record(...)` sites (#279).
//
// THE NINE DISCARDS ARE CORRECT AND STAY. The rule is output release, not deny-versus-allow --
// three `allow` paths discard too. The two sites that DO check gate bytes reaching the caller: the
// pre-operation `authorized` record refuses before the card is touched, and the post-operation
// `success` record zeroes the output. Every site below already returns an error, so a failed record
// here cannot produce an unrecorded release. Making them fail closed would convert an audit-sink
// outage into a denial of service on the refusal path and buy no integrity.
//
// WHAT WAS ACTUALLY WRONG IS THAT THE DROP WAS INVISIBLE. `Recorder.Record` advances its sequence
// only after Write and Sync both succeed, so a failed record leaves NO gap: the next event reuses
// the number, the hash chain stays valid, verification passes, and not one of the existing
// regalia_audit_* series moves -- every one of them describes events that reached the journal. A
// tamper-evident record cannot show an event that was never appended. So degrading the sink and
// then probing costs an attacker nothing: the refusals still happen, and the record of having
// probed does not exist. Counting the drop is what turns that into something an operator can alert
// on, without changing what the daemon does.
//
// Counted here rather than at the nine sites so the behaviour cannot drift apart between them.
func (coordinator *Coordinator) recordOrCount(ctx context.Context, request api.Request, route registry.Route, decision, outcome string, started time.Time, requireRemote bool, approvers []string) {
	// NOT EVERY ERROR IS A LOST RECORD. Record advances its sequence only after Write and Sync
	// both succeed, and three of its failure returns come after that: the high-water-mark write,
	// the no-shipper case under requireRemote, and a remote acknowledgement that does not arrive.
	// In all three the event is on disk, and ships when the collector recovers if one is configured --
	// the operation still fails closed, but nothing was lost. Counting those would make this metric measure
	// collector latency and call it data loss, and three of the sites below pass requireRemote,
	// so it is reachable rather than theoretical. Raised in review on #315.
	if err := coordinator.record(ctx, request, route, decision, outcome, started, requireRemote, approvers); err != nil && !audit.Durable(err) {
		coordinator.droppedMu.Lock()
		if coordinator.droppedRecords == nil {
			coordinator.droppedRecords = make(map[string]uint64)
		}
		coordinator.droppedRecords[outcome]++
		coordinator.droppedMu.Unlock()
	}
}

// DroppedAuditRecords reports audit writes that never reached the journal, keyed by the outcome
// that was lost. Errors returned after the event became durable are excluded -- see audit.Durable.
//
// LABELLED BY OUTCOME, and the cardinality is bounded by construction rather than by hope: every
// value is a compile-time literal. Ten are fixed strings at the call sites, four come from the
// routing branch, and the policy reasons are `policy-<Code>:<Rule>` where Code is one of five
// constants and Rule one of twelve, all of them literals in internal/policy. None derives from
// request data, configuration, or anything a caller controls -- which is the property that makes an
// outcome label safe here and would not survive a rule name read from an operator's policy file.
//
// A copy, because the caller is the metrics handler on another goroutine.
func (coordinator *Coordinator) DroppedAuditRecords() map[string]uint64 {
	coordinator.droppedMu.Lock()
	defer coordinator.droppedMu.Unlock()
	dropped := make(map[string]uint64, len(coordinator.droppedRecords))
	for outcome, count := range coordinator.droppedRecords {
		dropped[outcome] = count
	}
	return dropped
}

// SetPolicyHead gives the coordinator the policy spend journal's head (policy.FileState.Head), which
// the "authorized" record then carries off-host (epic #40 gap .1.2): that record is acknowledged
// before the card is touched, so the collector's copy says how far the journal had reached.
func (coordinator *Coordinator) SetPolicyHead(head func() (uint64, string)) {
	coordinator.policyHead = head
}

// SetResultStore binds the store a verified non-secret result is persisted to,
// beside the policy journal the reservation was committed to (the daemon's
// policy.FileState). It is set after construction, once the journal is opened;
// a coordinator that never gets one writes no entry. The write is a required
// durability step: a failure refuses the operation with the result zeroed — in
// the callback, on the callback's own buffer — and no "success" (the design's
// P16).
func (coordinator *Coordinator) SetResultStore(store ResultStore) {
	coordinator.resultStore = store
}

// SetReleaseLease supplies the live site-fencing standby gate and current
// (fencing, state) epochs for stored-result release checks.
func (coordinator *Coordinator) SetReleaseLease(standby Admission, epochs func(context.Context) (uint64, int64)) {
	coordinator.releaseStandby = standby
	if epochs == nil {
		coordinator.releaseEpochs = nil
		return
	}
	coordinator.releaseEpochs = func(ctx context.Context) (uint64, int64, bool) {
		fence, state := epochs(ctx)
		return fence, state, true
	}
}

// SetReleaseLeaseReader supplies the live site-fencing standby gate and an
// admission-aware reader of the current (fencing, state) epochs for
// stored-result release checks. Reporting ok=false refuses release even
// when the stored epochs are zero.
func (coordinator *Coordinator) SetReleaseLeaseReader(standby Admission, epochs func(context.Context) (uint64, int64, bool)) {
	coordinator.releaseStandby = standby
	coordinator.releaseEpochs = epochs
}

func (coordinator *Coordinator) record(ctx context.Context, request api.Request, route registry.Route, decision, outcome string, started time.Time, requireRemote bool, approvers []string) error {
	return coordinator.recordWithDetail(ctx, request, route, decision, outcome, started, requireRemote, approvers, nil)
}

func (coordinator *Coordinator) recordWithDetail(ctx context.Context, request api.Request, route registry.Route, decision, outcome string, started time.Time, requireRemote bool, approvers []string, detail []byte) error {
	draft := audit.Draft{
		Timestamp: coordinator.now(), RequestID: request.RequestID, Principal: request.Principal,
		Decision: decision, ObjectID: request.ObjectID, Purpose: request.Context.Purpose,
		Operation: request.Operation, DeviceID: route.Binding.DeviceID, Outcome: outcome,
		LatencyMilliseconds: max(coordinator.now().Sub(started).Milliseconds(), 0),
		RegistryDigest:      coordinator.router.Digest(), PolicyDigest: coordinator.policyDigest,
		RBACDigest: coordinator.authorizerDigest, VerifiedApprovers: approvers,
		Detail: detail,
	}
	// The authorized record only: it is written after policy reserved, and acknowledged off-host
	// before the card is touched. An empty journal (sequence 0) has no position to carry.
	if outcome == "authorized" && coordinator.policyHead != nil {
		if sequence, hash := coordinator.policyHead(); sequence > 0 {
			draft.PolicySequence, draft.PolicyHash = sequence, hash
		}
	}
	return coordinator.audit.Record(ctx, draft, requireRemote)
}

// payloadBytes measures what policy's payload cap should govern: the ciphertext for a
// seal, the payload otherwise. Seal carries no Data — its three parts are sized at the
// boundary already, and the cap belongs on the bytes that actually arrived.
func payloadBytes(request api.Request) int64 {
	if request.Operation == "seal-envelope" {
		return int64(len(request.SealCiphertext))
	}
	return int64(len(request.Data))
}

// approvalPayload is the bytes an approver's signature commits to.
//
// THIS MUST BE ASKED OF EVERY OPERATION, NOT ASSUMED TO BE Request.Data.
//
// It was `request.Data` directly, which is correct for the five operations whose body arrives
// there and silently wrong for seal-envelope, whose parts arrive in their own fields: Data is
// empty for a seal, so every seal-envelope approval committed to sha256 of nothing and an
// approval issued for one ciphertext counted for any other under the same object, context and
// nonce. The approver believed they had approved sealing particular bytes and had approved
// sealing anything. Answering it here, beside payloadBytes, is what makes the next operation
// with a differently-named body a visible omission rather than a silent one.
//
// THE DATA KEY IS DELIBERATELY EXCLUDED. An approver has to be able to compute this digest to
// sign it, so everything named here is something they must be shown. Ciphertext and nonce are
// ciphertext. The data key is the secret being wrapped, and requiring an approver to hold it in
// order to authorise the wrap would defeat the point of wrapping it. Substituting the data key
// alone produces an envelope that opens to nothing -- it forges no content and spends the
// single-use nonce doing it -- so the exposure it leaves is not one worth showing the key to
// close.
func approvalPayload(request api.Request) []byte {
	if request.Operation != "seal-envelope" {
		return request.Data
	}
	// Length-framed, so that a nonce and ciphertext boundary cannot be shifted to produce the
	// same digest from different parts.
	payload := make([]byte, 0, 8+len(request.SealNonce)+len(request.SealCiphertext))
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(request.SealNonce)))
	payload = append(payload, length[:]...)
	payload = append(payload, request.SealNonce...)
	return append(payload, request.SealCiphertext...)
}

// seal assembles an envelope the KMS can later release. The KEK identity and the
// binding context are the SERVER's, taken from the route: the envelope's account of
// what protects it is checked against the manifest, not asserted by the caller, and
// the context digest is derived by the one function the release path uses.
func (coordinator *Coordinator) seal(ctx context.Context, route registry.Route, request api.Request) ([]byte, string, error) {
	wrapper, err := secrets.NewSealWrapper(coordinator.hardware, route)
	if err != nil {
		zero(request.SealDataKey)
		return nil, "", err
	}
	sealed, err := envelope.SealAssembled(ctx, wrapper,
		envelope.KeyRef{Backend: route.Binding.Backend, ID: route.ObjectID, Version: route.KEKVersion},
		route.ObjectID, envelope.ReleaseContext(route.ObjectID, route.Purpose, route.Environment),
		request.SealCiphertext, request.SealNonce, request.SealDataKey, coordinator.now())
	// SealAssembled zeroes the caller's data key on every path; the ciphertext and nonce
	// are not secret and are copied, not referenced.
	if err != nil {
		return nil, "", err
	}
	encoded, err := sealed.Marshal()
	if err != nil {
		return nil, "", err
	}
	return encoded, "application/vnd.regalia.envelope", nil
}

func classifyExecution(err error) error {
	var executionError *executor.Error
	if errors.As(err, &executionError) {
		status := http.StatusInternalServerError
		if executionError.Code == executor.CodeBusy {
			status = http.StatusTooManyRequests
		} else if executionError.Code == executor.CodeTimeout || executionError.Code == executor.CodeCanceled {
			status = http.StatusGatewayTimeout
		}
		return failure(string(executionError.Code), status, executionError.Retryable)
	}
	return failure("BACKEND_UNAVAILABLE", http.StatusServiceUnavailable, true)
}

func failure(code string, status int, retryable bool) error {
	return &api.Failure{Code: code, Status: status, Retryable: retryable}
}

func randomID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(value)
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32], nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

// policyReason renders a denial as its code and the rule that produced it. The code stays first
// because it is the stable enum clients match on; the rule follows because it is what a reviewer
// reading the trail actually needs.
func policyReason(decision policy.Decision) string {
	reason := "policy-" + string(decision.Code)
	if decision.Rule != "" {
		reason += ":" + decision.Rule
	}
	return reason
}
