// Package policy evaluates server-owned, purpose-bound rules before any
// hardware operation is invoked.
//
// No blind chain signing: a policy that admits Cosmos SignDocs must carry a Cosmos section, and a
// secp256k1 sign policy must carry one whatever it admits. One residual is known and documented
// (COSMOS-SUPPORT.md): a p256 sign policy with no Cosmos section still loads, because p256 also
// signs release digests, so a p256 key that is a Cosmos secp256r1 account is protected only if its
// policy names the section.
package policy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"sync/atomic"
	"time"
)

var (
	ErrReplay   = errors.New("request nonce already reserved")
	ErrLimit    = errors.New("durable quota exceeded")
	ErrSequence = errors.New("Cosmos account sequence is not the next expected value")
	// ErrOrphanedSlot is the refusal for a slot a below-first-reservation re-anchor orphaned
	// (regalia-kms-n4xu): the slot was signed before the re-anchor, it stays valid on chain, and
	// it must never be signed again.
	ErrOrphanedSlot = errors.New("Cosmos account sequence is an orphaned slot and must never be signed again")
	// ErrEpoch is the stale-leader refusal (#428): a reservation whose fencing epoch is
	// below the highest the journal has already recorded comes from a site that was
	// promoted away from. The quota is a GLOBAL budget on one journal, so a leader that
	// was replaced mid-window must not keep spending from it.
	ErrEpoch     = errors.New("stale fencing epoch")
	noncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	// CosmosSignDocContentType is the ONE content type a policy that names a Cosmos section
	// signs: a SignDoc. The loader refuses a Cosmos policy that does not list it, or that lists
	// application/octet-stream, and refuses it in a policy with no Cosmos section. Any other type a
	// Cosmos policy lists is denied per request, because it carries no parsed transaction
	// (validateCosmos). So the sign that carries this type is the sign that can reserve a Cosmos
	// sequence.
	CosmosSignDocContentType = "application/vnd.cosmos.tx+protobuf"
)

type Code string

const (
	CodeAllowed          Code = "ALLOWED"
	CodeDenied           Code = "DENIED"
	CodeReplay           Code = "REPLAY"
	CodeLimitExceeded    Code = "LIMIT_EXCEEDED"
	CodeStateUnavailable Code = "STATE_UNAVAILABLE"
)

type Coin struct {
	Denom  string
	Amount uint64
}

// CosmosMessage is one parsed message. Source is the account whose authority it uses; Destination is
// the type's counterparty (MsgSend's recipient, MsgDelegate's validator, a grant's grantee, a lease's
// provider, ...; COSMOS-SUPPORT.md lists it per type) and is empty for a type that has none. Amounts
// are the coins it moves or grants authority over.
//
// The last four fields are set only by the types that carry them (regalia-kms-bze.1), and each is
// judged against the type's MessageRules entry (regalia-kms-bze.2): Authorization is a MsgGrant's
// authorization type, a MsgGrantAllowance's allowance type, or the msg_type_url a MsgRevoke revokes;
// Scopes are escrow scopes (a DepositAuthorization's, a MsgAccountDeposit account's); DepositSources
// are where a deposit's funds come from; Inner are the messages a MsgExec executes, parsed by the
// same rules, one level deep.
type CosmosMessage struct {
	Type           string
	Source         string
	Destination    string
	Amounts        []Coin
	Authorization  string
	Scopes         []string
	DepositSources []string
	Inner          []CosmosMessage
}

// CosmosTransaction must be produced by a trusted parser from the complete
// canonical sign bytes. It must never be populated from client assertions.
type CosmosTransaction struct {
	ChainID       string
	AccountNumber uint64
	Sequence      uint64
	Fee           []Coin
	GasLimit      uint64
	Messages      []CosmosMessage
	// SignerPublicKey is the single signer's SignerInfo.public_key, nil when the SignDoc leaves it
	// out (the Cosmos SDK allows that once the key is on chain). The coordinator verifies the
	// token's signature under it before success (regalia-kms-35b).
	SignerPublicKey *CosmosPublicKey
}

type CosmosPolicy struct {
	ChainIDs          []string
	AccountNumbers    []uint64
	MessageTypes      []string
	Destinations      []string
	Sources           []string
	MaxGasLimit       uint64
	MaxFee            map[string]uint64
	MaxPerTransaction map[string]uint64
	MaxPerDay         map[string]uint64
	// MessageRules gives every listed message type other than MsgSend and MsgDelegate its explicit
	// dimensions (regalia-kms-bze.2), keyed by type URL. MsgSend and MsgDelegate keep the top-level
	// Destinations; every other type is judged by its own rule and nothing else, so a listed type with
	// no rule refuses to load, and so does a rule that leaves one of its type's dimensions empty.
	MessageRules map[string]CosmosMessageRule
}

// CosmosMessageRule is one message type's dimensions. A dimension the type does not have must be left
// empty, and one it has must be listed, with no wildcard and no duplicate (the loader refuses
// otherwise). Which dimensions each type has is cosmosMessageSpecs, documented in COSMOS-SUPPORT.md.
type CosmosMessageRule struct {
	// Counterparties are the allowed values of the type's counterparty (CosmosMessage.Destination): a
	// grant's grantee, a lease's provider, MsgMintACT's recipient, a deposit's escrow-account owner.
	// For MsgExec they are the granters whose authority it may exercise, judged against each executed
	// message's own source.
	Counterparties []string `json:"counterparties,omitempty"`
	// Authorizations are the authorization types a MsgGrant may grant, the allowance types a
	// MsgGrantAllowance may grant, or the msg_type_urls a MsgRevoke may revoke.
	Authorizations []string `json:"authorizations,omitempty"`
	// Scopes are the escrow scopes ("deployment", "bid") a DepositAuthorization or a MsgAccountDeposit
	// may name.
	Scopes []string `json:"scopes,omitempty"`
	// DepositSources are the deposit sources ("balance", "grant") a deposit may draw on.
	DepositSources []string `json:"deposit_sources,omitempty"`
	// InnerTypes are the message types a MsgExec may execute. Each needs its own rule, and none may be
	// MsgExec, MsgSend or MsgDelegate.
	InnerTypes []string `json:"inner_types,omitempty"`
	// ZeroValue must be true for a type that moves no coins, and false for every other: a type is
	// allowed to move nothing only where the policy says so by name.
	ZeroValue bool `json:"zero_value,omitempty"`
}

type Policy struct {
	ID                string
	ObjectID          string
	Purpose           string
	Environment       string
	Operation         string
	Algorithm         string
	ContentTypes      []string
	MaxPayloadBytes   int64
	MaxFuture         time.Duration
	RequiredApprovals int
	Approvers         []string
	Cosmos            *CosmosPolicy
}

type Request struct {
	RequestID         string
	Principal         string
	ObjectID          string
	Purpose           string
	Environment       string
	Operation         string
	Algorithm         string
	ContentType       string
	PayloadBytes      int64
	ExpiresAt         time.Time
	Nonce             string
	VerifiedApprovers []string
	Cosmos            *CosmosTransaction
	// PayloadSHA256 is the SHA-256 of what the approvers signed (approval.Binding's payload), hex: the
	// operational state's spend binds it (ADR-0002 D32, #432), so one approval spends for one payload.
	PayloadSHA256 string
}

type Reservation struct {
	PolicyID string `json:"policy_id"`
	ObjectID string `json:"object_id"`
	// Epoch is the fencing lease epoch the site held when it made this reservation.
	// omitempty is load-bearing, not cosmetic: the field is part of the hashed event
	// bytes, so epoch-0 (unfenced) reservations must marshal exactly as pre-epoch
	// journals did or every existing journal stops verifying at the next open — the
	// RBACDigest lesson, applied at the field's birth rather than after the breakage.
	Epoch uint64 `json:"epoch,omitempty"`
	// StateEpoch is the operational-state state epoch the serving lease named when this
	// reservation committed: the state fact beside the fencing Epoch above, sampled from
	// the per-reservation read (SetStateEpochSource) under the state's commit lock — a
	// lease can advance while the reservation waits for that lock, and the lease's
	// answer at the commit is the one the event records — never read at the result
	// store's write, which runs after the token and must not stamp the lease's epoch at
	// the wrong moment. A node without operational state, or an unadmitted lease, stamps
	// 0, and omitempty keeps its events marshalling exactly as they did before the field.
	StateEpoch int64             `json:"state_epoch,omitempty"`
	Principal  string            `json:"principal"`
	Nonce      string            `json:"nonce"`
	UTCDate    string            `json:"utc_date"`
	Amounts    map[string]uint64 `json:"amounts"`
	DailyCaps  map[string]uint64 `json:"daily_caps"`
	Sequence   *uint64           `json:"sequence,omitempty"`
	// D25's facts the operational state's spend binds (D32, #432). omitempty: a FileState journal's events
	// marshal as they did before (the RBACDigest lesson, as Epoch's).
	Purpose       string   `json:"purpose,omitempty"`
	Environment   string   `json:"environment,omitempty"`
	PayloadSHA256 string   `json:"payload_sha256,omitempty"`
	Approvers     []string `json:"approvers,omitempty"`
	// ApproverSet and ApprovalsSHA256 name the set the approvals were judged under and the approvals counted
	// (opstate's approver_set_digest and approvals_digest), so a collector can re-verify them (1e, #492).
	ApproverSet     string    `json:"approver_set,omitempty"`
	ApprovalsSHA256 string    `json:"approvals_sha256,omitempty"`
	ExpiresAt       time.Time `json:"expires_at,omitzero"`
	SequenceKey     string    `json:"sequence_key,omitempty"`
}

type State interface {
	// Reserve atomically consumes the nonce and quota before hardware use. It
	// must durably commit before returning nil.
	Reserve(context.Context, Reservation) error
}

// stateEpochState is a State whose commit is behind its own lock, and which can
// therefore sample the serving lease's state epoch under that lock, at the
// commit: the epoch the committed event carries is the one the lease names at
// the commit, returned beside it (ReserveWithStateEpoch). A lease can advance
// while a reservation waits for the lock, and the read before the call would
// commit the older one. A state without this capability keeps that earlier
// read: once, before its Reserve, as close to its commit as its own API allows.
type stateEpochState interface {
	ReserveWithStateEpoch(context.Context, Reservation, func(context.Context) int64) (int64, error)
}

type readyState interface {
	Ready(context.Context) bool
}

type Decision struct {
	Allowed  bool
	Code     Code
	PolicyID string
	Rule     string
	// Reservation is the committed reservation an allow stands on: its identity, its
	// fencing epoch, its sequence and its expiry. The result store persists a verified
	// result beside the journal keyed by it (result_store.go), and the coordinator reads
	// the two epoch facts the entry records from it. Zero on every refusal: a refusal
	// commits nothing, and there is nothing to persist for one.
	Reservation Reservation
}

type Engine struct {
	policies map[string]compiledPolicy
	state    State
	now      func() time.Time
	// epochSource names the fencing lease epoch this site currently holds, read PER
	// reservation: failover changes the epoch under a running daemon, and a value
	// captured at construction would stamp the old epoch onto the new leader's first
	// reservation. Nil means unfenced, which stamps 0.
	epochSource func() uint64
	// stateEpochSource names the operational-state state epoch the serving lease names,
	// read per reservation, the way the fencing epoch is read: the daemon binds it to
	// the same lease facts the state gate judges (cmd/regalia-kms), and a value read at
	// the result store's write would stamp the lease's epoch at the wrong moment — zero
	// where the lease lapsed mid-run (the refusal the store exists to recover) and the
	// new one where it renewed under a higher epoch. When the state's commit is behind
	// its own lock (stateEpochState), the read runs under that lock, at the commit;
	// otherwise it runs once, just before the state's Reserve. Nil means no
	// operational state.
	stateEpochSource func(context.Context) int64
	// quotaRejections counts limit-exceeded decisions only: it is the operator's
	// "a workload hit its cap" signal, and counting any other denial class would
	// make it indistinguishable from the noise those classes already raise.
	quotaRejections atomic.Uint64
}

// QuotaRejections reports how many operations have been refused for exceeding a
// daily cap since the engine started.
func (engine *Engine) QuotaRejections() uint64 {
	if engine == nil {
		return 0
	}
	return engine.quotaRejections.Load()
}

type compiledPolicy struct {
	policy Policy
	// cosmos is true when the policy names a Cosmos section: its content is CosmosSignDocContentType
	// and it reserves a Cosmos sequence for an allowed request. The coordinator reads it through
	// ReservesCosmosSequence (the single-node collector requirement, regalia-kms-dx7.9): the sign
	// that can spend a Cosmos account sequence is refused without the off-host witness.
	cosmos       bool
	contentTypes map[string]struct{}
	approvers    map[string]struct{}
	chains       map[string]struct{}
	accounts     map[uint64]struct{}
	messages     map[string]struct{}
	destinations map[string]struct{}
	sources      map[string]struct{}
	rules        map[string]compiledMessageRule
}

type compiledMessageRule struct {
	counterparties map[string]struct{}
	authorizations map[string]struct{}
	scopes         map[string]struct{}
	depositSources map[string]struct{}
	innerTypes     map[string]struct{}
}

func New(policies []Policy, state State, now func() time.Time) (*Engine, error) {
	if len(policies) == 0 || state == nil || now == nil {
		return nil, errors.New("policy engine requires policies, durable state and a clock")
	}
	engine := &Engine{policies: make(map[string]compiledPolicy, len(policies)), state: state, now: now}
	seenIDs := make(map[string]struct{}, len(policies))
	for _, policy := range policies {
		if policy.ID == "" || policy.ObjectID == "" || policy.Purpose == "" || policy.Environment == "" ||
			policy.Operation == "" || policy.Algorithm == "" || policy.MaxPayloadBytes < 1 || policy.MaxFuture <= 0 {
			return nil, errors.New("policy contains an empty or unsafe required field")
		}
		if _, exists := seenIDs[policy.ID]; exists {
			return nil, fmt.Errorf("duplicate policy id %q", policy.ID)
		}
		key := policyKey(policy.ObjectID, policy.Operation)
		if _, exists := engine.policies[key]; exists {
			return nil, fmt.Errorf("object %q has ambiguous %s policies", policy.ObjectID, policy.Operation)
		}
		seenIDs[policy.ID] = struct{}{}
		compiled := compiledPolicy{
			policy: policy, contentTypes: stringSet(policy.ContentTypes), approvers: stringSet(policy.Approvers),
		}
		if len(compiled.contentTypes) != len(policy.ContentTypes) || len(policy.ContentTypes) == 0 ||
			len(compiled.approvers) != len(policy.Approvers) || policy.RequiredApprovals < 0 || policy.RequiredApprovals > len(compiled.approvers) {
			return nil, errors.New("policy lists are empty, duplicated or inconsistent")
		}
		if err := checkChainContent(policy); err != nil { // no blind signing (chain.go, regalia-kms-bze.8)
			return nil, err
		}
		if policy.Cosmos != nil {
			compiled.cosmos = true
			if _, generic := compiled.contentTypes["application/octet-stream"]; generic {
				return nil, errors.New("Cosmos policy cannot allow opaque content")
			}
			if _, canonical := compiled.contentTypes[CosmosSignDocContentType]; !canonical {
				return nil, errors.New("Cosmos policy requires canonical protobuf content")
			}
			compiled.chains = stringSet(policy.Cosmos.ChainIDs)
			compiled.accounts = uintSet(policy.Cosmos.AccountNumbers)
			compiled.messages = stringSet(policy.Cosmos.MessageTypes)
			compiled.destinations = stringSet(policy.Cosmos.Destinations)
			compiled.sources = stringSet(policy.Cosmos.Sources)
			// THE TOP-LEVEL DESTINATIONS ARE MsgSend's AND MsgDelegate's (regalia-kms-bze.2). Every other
			// type names its counterparties in its own message rule, so a policy listing neither of the
			// two transfer types has no top-level destination to require, and may not set one: a list
			// that governs nothing would read as a control.
			transfers := listsLegacyTransfer(policy.Cosmos.MessageTypes)
			if len(compiled.chains) == 0 || len(compiled.accounts) == 0 || len(compiled.messages) == 0 || (transfers && len(compiled.destinations) == 0) || len(compiled.sources) == 0 ||
				policy.Cosmos.MaxGasLimit == 0 || len(policy.Cosmos.MaxFee) == 0 || len(policy.Cosmos.MaxPerTransaction) == 0 || len(policy.Cosmos.MaxPerDay) == 0 {
				return nil, errors.New("Cosmos policy dimensions must be explicit")
			}
			if !transfers && len(policy.Cosmos.Destinations) != 0 {
				return nil, errors.New("Cosmos destinations govern only MsgSend and MsgDelegate; name other types' counterparties in their message rules")
			}
			if len(compiled.chains) != len(policy.Cosmos.ChainIDs) || len(compiled.accounts) != len(policy.Cosmos.AccountNumbers) ||
				len(compiled.messages) != len(policy.Cosmos.MessageTypes) || len(compiled.destinations) != len(policy.Cosmos.Destinations) || len(compiled.sources) != len(policy.Cosmos.Sources) {
				return nil, errors.New("Cosmos policy dimensions must not contain duplicates or wildcards")
			}
			for denom, transactionCap := range policy.Cosmos.MaxPerTransaction {
				dailyCap, exists := policy.Cosmos.MaxPerDay[denom]
				if denom == "" || transactionCap == 0 || !exists || dailyCap < transactionCap {
					return nil, errors.New("Cosmos denomination caps are incomplete or inconsistent")
				}
			}
			for denom, feeCap := range policy.Cosmos.MaxFee {
				if denom == "" || feeCap == 0 {
					return nil, errors.New("Cosmos fee caps are incomplete")
				}
				// A fee-only denomination — one with a fee cap but no per-transaction
				// transfer cap — is refused at load. Without a transfer cap the
				// denomination has no per-day bound, so cumulative daily fee spend in
				// it is unbounded; the rule forces every fee denom to also be a
				// transfer-capped denom (see cosmos-fee-policy spec, "Fee
				// denominations are bounded by transfer denominations for daily caps").
				if _, capped := policy.Cosmos.MaxPerTransaction[denom]; !capped {
					return nil, fmt.Errorf("Cosmos fee cap for %q has no matching per-transaction transfer cap", denom)
				}
			}
			if len(policy.Cosmos.MaxPerTransaction) != len(policy.Cosmos.MaxPerDay) {
				return nil, errors.New("Cosmos daily and transaction denominations must match")
			}
			rules, err := compileMessageRules(policy.Cosmos)
			if err != nil {
				return nil, err
			}
			compiled.rules = rules
		} else if _, cosmosContent := compiled.contentTypes[CosmosSignDocContentType]; cosmosContent {
			// NO BLIND COSMOS SIGNING (regalia-kms-bze.2). A policy that admits SignDocs with no Cosmos
			// section would load with no chain, account, message, destination, amount or fee limit applied:
			// every transaction the key's caller builds. Such a policy is refused here, not merely denied
			// request by request, so it cannot be deployed. This holds for every key type. (chain.go's
			// checkChainContent, regalia-kms-bze.8, leaves Cosmos content to this block.)
			return nil, fmt.Errorf("policy %q lists %s with no Cosmos section: a SignDoc would be signed unread", policy.ID, CosmosSignDocContentType)
		} else if policy.Operation == "sign" && policy.Algorithm == "secp256k1" {
			// A secp256k1 KEY IS A CHAIN KEY, AND SIGNS ONLY WHAT A CHAIN SECTION HAS READ (regalia-kms-bze.2,
			// the #806 review). The token signs secp256k1 with pre-hashed ECDSA, so a section-less policy
			// admitting a digest or opaque bytes would sign SHA-256(SignDoc) handed over as a digest: a valid
			// Cosmos signature over a transaction no policy read. This KMS has no non-chain secp256k1 use
			// (CONFIGURATIONS.md: "secp256k1 sign (Cosmos)"), so the key type alone decides it.
			//
			// p256 IS NOT REFUSED HERE, AND THAT IS A RESIDUAL. p256 signs release and artifact digests, so
			// a section-less p256 sign policy still loads -- and a Cosmos chain can accept secp256r1 account
			// keys. A p256 key that is a chain account must carry a Cosmos section; nothing here can tell
			// such a key from a release key (COSMOS-SUPPORT.md, "Blind-signing residual").
			return nil, fmt.Errorf("policy %q signs with secp256k1, a chain key, with no Cosmos section: a transaction digest would be signed unread", policy.ID)
		}
		engine.policies[key] = compiled
	}
	return engine, nil
}

func (engine *Engine) Ready(ctx context.Context) bool {
	if engine == nil || len(engine.policies) == 0 {
		return false
	}
	state, ok := engine.state.(readyState)
	return ok && state.Ready(ctx)
}

// GoverningPolicyID reports the id of the policy that would actually be applied to an operation on
// an object, or false when none exists. The daemon uses it to check the custody manifest's declared
// policy_id against the policy that is really enforced.
func (engine *Engine) GoverningPolicyID(objectID, operation string) (string, bool) {
	if engine == nil {
		return "", false
	}
	compiled, exists := engine.policies[policyKey(objectID, operation)]
	if !exists {
		return "", false
	}
	return compiled.policy.ID, true
}

// ReservesCosmosSequence says whether the policy governing this object and operation, IF this
// request is allowed, will reserve a Cosmos account sequence: it is true for exactly one shape
// of request — a sign whose content is a Cosmos SignDoc under a policy that names a Cosmos
// section. The single-node collector requirement (regalia-kms-dx7.9, PA decision D2) refuses
// that shape without an off-host witness, before the reservation: a sequence is spend-once state
// whose replay a disk can make, and the trail is the only witness. It is NOT true for a plain
// sign or a decrypt: they spend a nonce and quota only, and that spend is the D2 set's own
// acceptance — the refusal is for the sequence, which only this shape can reserve.
func (engine *Engine) ReservesCosmosSequence(objectID, operation, contentType string) bool {
	if engine == nil {
		return false
	}
	compiled, exists := engine.policies[policyKey(objectID, operation)]
	if !exists || !compiled.cosmos {
		return false
	}
	_, named := compiled.contentTypes[contentType]
	return named
}

func (engine *Engine) Evaluate(ctx context.Context, request Request) Decision {
	policy, exists := engine.policies[policyKey(request.ObjectID, request.Operation)]
	if !exists {
		return denied("unknown-object")
	}
	decision := Decision{PolicyID: policy.policy.ID}
	if request.Principal == "" || request.RequestID == "" || !noncePattern.MatchString(request.Nonce) {
		return decision.deny("invalid-context")
	}
	if request.Purpose != policy.policy.Purpose || request.Environment != policy.policy.Environment ||
		request.Operation != policy.policy.Operation || request.Algorithm != policy.policy.Algorithm {
		return decision.deny("binding-mismatch")
	}
	if _, ok := policy.contentTypes[request.ContentType]; !ok || request.PayloadBytes < 0 || request.PayloadBytes > policy.policy.MaxPayloadBytes {
		return decision.deny("content")
	}
	now := engine.now().UTC()
	if !request.ExpiresAt.After(now) || request.ExpiresAt.After(now.Add(policy.policy.MaxFuture)) {
		return decision.deny("freshness")
	}
	if !policy.approvalsSatisfied(request.VerifiedApprovers) {
		return decision.deny("approval")
	}
	amounts := map[string]uint64{}
	if policy.policy.Cosmos != nil {
		// THE RULE NAMES THE DIMENSION. This used to deny every Cosmos refusal as "cosmos", so the
		// audit record of a refused transfer could not say whether the chain, the destination or
		// the fee was wrong — the same collapse policyReason was written to end, one level down.
		var refusal string
		amounts, refusal = policy.validateCosmos(request.Cosmos)
		if refusal != "" {
			return decision.deny(refusal)
		}
	} else if request.Cosmos != nil {
		return decision.deny("unexpected-domain-data")
	}
	var sequence *uint64
	if request.Cosmos != nil {
		value := request.Cosmos.Sequence
		sequence = &value
	}
	sequenceKey := ""
	if request.Cosmos != nil {
		sequenceKey = request.Cosmos.ChainID + "\x00" + strconv.FormatUint(request.Cosmos.AccountNumber, 10)
	}
	reservation := Reservation{
		PolicyID: policy.policy.ID, ObjectID: request.ObjectID, Principal: request.Principal,
		Nonce: request.Nonce, UTCDate: now.Format(utcDateLayout), Amounts: amounts,
		Epoch:       engine.currentEpoch(),
		Sequence:    sequence,
		SequenceKey: sequenceKey,
		DailyCaps:   cloneAmounts(policy.dailyCaps()),
		Purpose:     request.Purpose, Environment: request.Environment, PayloadSHA256: request.PayloadSHA256,
		Approvers: request.VerifiedApprovers, ExpiresAt: request.ExpiresAt,
	}
	var err error
	if sampler, ok := engine.state.(stateEpochState); ok {
		// THE COMMIT IS BEHIND THE STATE'S OWN LOCK: the source is sampled under it, at
		// the commit, and the fact the event carries is returned to stand in the
		// decision — the reservation the allow stands on carries the committed epoch.
		var stamped int64
		stamped, err = sampler.ReserveWithStateEpoch(ctx, reservation, engine.currentStateEpoch)
		reservation.StateEpoch = stamped
	} else {
		// A state whose commit is not behind an in-process lock keeps the read from just
		// before its commit: once, here, as close to it as that state's API allows.
		reservation.StateEpoch = engine.currentStateEpoch(ctx)
		err = engine.state.Reserve(ctx, reservation)
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrReplay):
			return Decision{Code: CodeReplay, PolicyID: policy.policy.ID, Rule: "replay"}
		case errors.Is(err, ErrLimit):
			engine.quotaRejections.Add(1)
			return Decision{Code: CodeLimitExceeded, PolicyID: policy.policy.ID, Rule: "quota"}
		case errors.Is(err, ErrEpoch):
			return Decision{Code: CodeDenied, PolicyID: policy.policy.ID, Rule: "epoch"}
		case errors.Is(err, ErrOrphanedSlot):
			return Decision{Code: CodeDenied, PolicyID: policy.policy.ID, Rule: "orphaned-slot"}
		case errors.Is(err, ErrSequence):
			return Decision{Code: CodeDenied, PolicyID: policy.policy.ID, Rule: "sequence"}
		default:
			return Decision{Code: CodeStateUnavailable, PolicyID: policy.policy.ID, Rule: "durable-state"}
		}
	}
	return Decision{Allowed: true, Code: CodeAllowed, PolicyID: policy.policy.ID, Rule: "allow", Reservation: reservation}
}

// SetEpochSource binds the fencing epoch the daemon stamps into every reservation. It is
// set after construction because the standby the epoch comes from is built later in the
// daemon's startup than the engine is. Calling it twice or after serving starts is a
// wiring error the daemon does not make; the engine does not defend against it.
func (engine *Engine) SetEpochSource(source func() uint64) {
	engine.epochSource = source
}

// SetStateEpochSource binds the source of the state epoch the engine stamps into every
// reservation beside its fencing epoch (the design's state-epoch fact, captured at the
// reservation's commit, not at the result store's write). It is set after construction,
// as the fencing epoch's source is, and an unadmitted lease stamps 0, the way an
// unheld lease stamps fencing epoch 0.
func (engine *Engine) SetStateEpochSource(source func(context.Context) int64) {
	engine.stateEpochSource = source
}

func (engine *Engine) currentEpoch() uint64 {
	if engine.epochSource == nil {
		return 0
	}
	return engine.epochSource()
}

func (engine *Engine) currentStateEpoch(ctx context.Context) int64 {
	if engine.stateEpochSource == nil {
		return 0
	}
	return engine.stateEpochSource(ctx)
}

func policyKey(objectID, operation string) string { return objectID + "\x00" + operation }

func (policy compiledPolicy) approvalsSatisfied(values []string) bool {
	if policy.policy.RequiredApprovals == 0 {
		return true
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, allowed := policy.approvers[value]; allowed {
			seen[value] = struct{}{}
		}
	}
	return len(seen) >= policy.policy.RequiredApprovals
}

// The Cosmos refusal rules. Each names the one dimension of the transaction the policy refused, and
// is what the audit record carries after "policy-DENIED:". The API answer does not change with it:
// a caller is told DENIED and nothing else (API.md), so the rule is evidence for the operator, never
// an oracle for the client. The checks run in this order and the first refusal is the one reported.
const (
	RuleCosmosTransaction = "cosmos-transaction" // no parsed transaction, or one carrying no messages
	RuleCosmosChain       = "cosmos-chain"       // a chain ID the policy does not list
	RuleCosmosAccount     = "cosmos-account"     // an account number the policy does not list
	RuleCosmosMessage     = "cosmos-message"     // a message type the policy does not list, a value-bearing one moving no coins, or a type-specific dimension (authorization, scope, deposit source, executed type) its rule does not list
	RuleCosmosDestination = "cosmos-destination" // a destination or per-type counterparty the policy does not list
	RuleCosmosSource      = "cosmos-source"      // a source the policy does not list, or a MsgExec granter its rule does not list
	RuleCosmosAmount      = "cosmos-amount"      // an unknown denomination, a zero amount, or more than the per-transaction cap
	RuleCosmosGas         = "cosmos-gas"         // no gas limit, or one over the cap
	RuleCosmosFee         = "cosmos-fee"         // a fee in an unknown denomination, of zero, or over the cap
)

// CosmosRules lists every rule validateCosmos can return, in the order it checks them. Each rule is
// checked across ALL of the transaction's messages before the next one is looked at.
func CosmosRules() []string {
	return []string{RuleCosmosTransaction, RuleCosmosChain, RuleCosmosAccount, RuleCosmosMessage, RuleCosmosDestination,
		RuleCosmosSource, RuleCosmosAmount, RuleCosmosGas, RuleCosmosFee}
}

// validateCosmos returns the amounts the transaction moves, per denomination, and "" — or nil and the
// rule that refuses it.
func (policy compiledPolicy) validateCosmos(transaction *CosmosTransaction) (map[string]uint64, string) {
	if transaction == nil || len(transaction.Messages) == 0 {
		return nil, RuleCosmosTransaction
	}
	if _, ok := policy.chains[transaction.ChainID]; !ok {
		return nil, RuleCosmosChain
	}
	if _, ok := policy.accounts[transaction.AccountNumber]; !ok {
		return nil, RuleCosmosAccount
	}
	// ONE DIMENSION AT A TIME, ACROSS EVERY MESSAGE. A single loop that checked each message in full
	// would report the first message's amount before the second message's destination, and the rule
	// order CosmosRules promises would hold only for single-message transactions.
	//
	// A MsgExec's executed messages are judged in the same passes as the message carrying them
	// (regalia-kms-bze.2): their shape under cosmos-message, their counterparties under
	// cosmos-destination, their granters under cosmos-source, and their coins in the same totals.
	for _, message := range transaction.Messages {
		if _, ok := policy.messages[message.Type]; !ok || !policy.messageShapeAllowed(message) {
			return nil, RuleCosmosMessage
		}
	}
	for _, message := range transaction.Messages {
		for _, judged := range withExecuted(message) {
			if !policy.destinationAllowed(judged) {
				return nil, RuleCosmosDestination
			}
		}
	}
	for _, message := range transaction.Messages {
		if _, ok := policy.sources[message.Source]; !ok {
			return nil, RuleCosmosSource
		}
		// AN EXECUTED MESSAGE'S SOURCE IS THE GRANTER whose authority the MsgExec exercises, not this
		// key: it is judged against the MsgExec rule's counterparties, never the policy's sources.
		for _, executed := range message.Inner {
			if _, ok := policy.rules[typeMsgExec].counterparties[executed.Source]; !ok {
				return nil, RuleCosmosSource
			}
		}
	}
	totals := make(map[string]uint64)
	var moving []CosmosMessage
	for _, message := range transaction.Messages {
		moving = append(moving, withExecuted(message)...)
	}
	for _, message := range moving {
		for _, coin := range message.Amounts {
			maximum, known := policy.policy.Cosmos.MaxPerTransaction[coin.Denom]
			if !known || coin.Amount == 0 || coin.Amount > maximum || ^uint64(0)-totals[coin.Denom] < coin.Amount {
				return nil, RuleCosmosAmount
			}
			totals[coin.Denom] += coin.Amount
			if totals[coin.Denom] > maximum {
				return nil, RuleCosmosAmount
			}
		}
	}
	if transaction.GasLimit == 0 || transaction.GasLimit > policy.policy.Cosmos.MaxGasLimit {
		return nil, RuleCosmosGas
	}
	feeTotals := make(map[string]uint64)
	for _, coin := range transaction.Fee {
		maximum, known := policy.policy.Cosmos.MaxFee[coin.Denom]
		if !known || coin.Amount == 0 || ^uint64(0)-feeTotals[coin.Denom] < coin.Amount {
			return nil, RuleCosmosFee
		}
		feeTotals[coin.Denom] += coin.Amount
		if feeTotals[coin.Denom] > maximum {
			return nil, RuleCosmosFee
		}
	}
	return totals, ""
}

func (policy compiledPolicy) dailyCaps() map[string]uint64 {
	if policy.policy.Cosmos == nil {
		return map[string]uint64{}
	}
	return policy.policy.Cosmos.MaxPerDay
}

func denied(rule string) Decision { return Decision{Code: CodeDenied, Rule: rule} }
func (decision Decision) deny(rule string) Decision {
	decision.Code, decision.Rule = CodeDenied, rule
	return decision
}

func stringSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" || value == "*" {
			continue
		}
		result[value] = struct{}{}
	}
	return result
}

func uintSet(values []uint64) map[uint64]struct{} {
	result := make(map[uint64]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

func cloneAmounts(values map[string]uint64) map[string]uint64 {
	result := make(map[string]uint64, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}
