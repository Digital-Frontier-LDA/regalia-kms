package policy

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type reservationState struct {
	err          error
	reservations []Reservation
}

func (state *reservationState) Reserve(_ context.Context, reservation Reservation) error {
	if state.err != nil {
		return state.err
	}
	state.reservations = append(state.reservations, reservation)
	return nil
}

func basePolicy() Policy {
	return Policy{
		ID: "cosmos-hot-wallet", ObjectID: "production-wallet-signer", Purpose: "cosmos-transaction",
		Environment: "production", Operation: "sign", Algorithm: "secp256k1",
		ContentTypes: []string{"application/vnd.cosmos.tx+protobuf"}, MaxPayloadBytes: 100_000,
		MaxFuture: 5 * time.Minute, RequiredApprovals: 1, Approvers: []string{"spiffe://regalia/approver/treasury"},
		Cosmos: &CosmosPolicy{
			ChainIDs: []string{"cosmoshub-4"}, AccountNumbers: []uint64{42},
			MessageTypes: []string{"/cosmos.bank.v1beta1.MsgSend"},
			Sources:      []string{"cosmos1source"}, Destinations: []string{"cosmos1destination"}, MaxPerTransaction: map[string]uint64{"uatom": 1_000_000},
			MaxGasLimit: 500_000, MaxFee: map[string]uint64{"uatom": 10_000},
			MaxPerDay: map[string]uint64{"uatom": 5_000_000},
		},
	}
}

func baseRequest(now time.Time) Request {
	return Request{
		RequestID: "018f0000-0000-7000-8000-000000000001", Principal: "spiffe://regalia/workload/tx-signer",
		ObjectID: "production-wallet-signer", Purpose: "cosmos-transaction", Environment: "production",
		Operation: "sign", Algorithm: "secp256k1", ContentType: "application/vnd.cosmos.tx+protobuf",
		PayloadBytes: 512, ExpiresAt: now.Add(time.Minute), Nonce: "nonce_0123456789abcdef",
		VerifiedApprovers: []string{"spiffe://regalia/approver/treasury"},
		Cosmos: &CosmosTransaction{
			ChainID: "cosmoshub-4", AccountNumber: 42, Sequence: 7, GasLimit: 200_000,
			Fee:      []Coin{{Denom: "uatom", Amount: 1_000}},
			Messages: []CosmosMessage{{Type: "/cosmos.bank.v1beta1.MsgSend", Source: "cosmos1source", Destination: "cosmos1destination", Amounts: []Coin{{Denom: "uatom", Amount: 900_000}}}},
		},
	}
}

// spec: policy-state-journal/sequence-gap
func TestEvaluateRejectsOutOfOrderCosmosSequenceBeforeHardwareReservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	engine, err := New([]Policy{basePolicy()}, state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	first := baseRequest(now)
	if decision := engine.Evaluate(context.Background(), first); !decision.Allowed {
		t.Fatalf("baseline Cosmos sequence was refused: %#v", decision)
	}
	second := baseRequest(now)
	second.RequestID = "018f0000-0000-7000-8000-000000000002"
	second.Nonce = "nonce_0123456789abcde2"
	second.Cosmos.Sequence = 9
	decision := engine.Evaluate(context.Background(), second)
	if decision.Allowed || decision.Rule != "sequence" || decision.Code != CodeDenied {
		t.Fatalf("DEFECT: out-of-order Cosmos sequence produced %#v; expected a sequence denial", decision)
	}
}

// spec: cosmos-fee-policy/gas-limit-above-configured-maximum
// spec: cosmos-fee-policy/fee-exceeds-per-transaction-cap
func TestEvaluateRejectsCosmosFeeAndGasOutsidePolicy(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		mutate func(*CosmosTransaction)
		rule   string
	}{
		"gas limit":        {func(tx *CosmosTransaction) { tx.GasLimit = 500_001 }, RuleCosmosGas},
		"no gas limit":     {func(tx *CosmosTransaction) { tx.GasLimit = 0 }, RuleCosmosGas},
		"fee cap":          {func(tx *CosmosTransaction) { tx.Fee[0].Amount = 10_001 }, RuleCosmosFee},
		"fee denomination": {func(tx *CosmosTransaction) { tx.Fee[0].Denom = "uunknown" }, RuleCosmosFee},
		"zero fee":         {func(tx *CosmosTransaction) { tx.Fee[0].Amount = 0 }, RuleCosmosFee},
	} {
		mutate := test.mutate
		t.Run(name, func(t *testing.T) {
			engine, err := New([]Policy{basePolicy()}, &reservationState{}, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			request := baseRequest(now)
			mutate(request.Cosmos)
			decision := engine.Evaluate(context.Background(), request)
			if decision.Allowed || decision.Code != CodeDenied || decision.Rule != test.rule {
				t.Fatalf("DEFECT: %s outside policy produced %#v; expected a denial under rule %q", name, decision, test.rule)
			}
		})
	}
}

func TestEvaluateAcceptsInclusiveCosmosGasAndFeeCaps(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	configured := basePolicy()
	configured.Cosmos.MaxGasLimit = 200_000
	configured.Cosmos.MaxFee["uatom"] = 1_000
	state := &reservationState{}
	engine, err := New([]Policy{configured}, state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	request := baseRequest(now)
	if decision := engine.Evaluate(context.Background(), request); !decision.Allowed {
		t.Fatalf("DEFECT: values exactly at the declared gas and fee caps were refused: %#v", decision)
	}
}

func TestEvaluateAllowsMsgDelegateOnlyWhenExplicitlyAllowlisted(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	configured := basePolicy()
	configured.Cosmos.MessageTypes = []string{"/cosmos.staking.v1beta1.MsgDelegate"}
	configured.Cosmos.Sources = []string{"akash1source"}
	configured.Cosmos.Destinations = []string{"akashvaloper1validator"}
	state := &reservationState{}
	engine, err := New([]Policy{configured}, state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	request := baseRequest(now)
	request.Cosmos = &CosmosTransaction{
		ChainID: "cosmoshub-4", AccountNumber: 42, Sequence: 7, GasLimit: 200_000,
		Fee:      []Coin{{Denom: "uatom", Amount: 1_000}},
		Messages: []CosmosMessage{{Type: "/cosmos.staking.v1beta1.MsgDelegate", Source: "akash1source", Destination: "akashvaloper1validator", Amounts: []Coin{{Denom: "uatom", Amount: 900_000}}}},
	}
	if decision := engine.Evaluate(context.Background(), request); !decision.Allowed {
		t.Fatalf("explicitly allowlisted MsgDelegate was refused: %#v", decision)
	}
}

func TestFileStateSequencesAreScopedToChainAndAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	reserve := func(key string, nonce string, sequence uint64) error {
		return state.Reserve(context.Background(), Reservation{
			PolicyID: "wallet", ObjectID: "wallet", Principal: "test", Nonce: nonce,
			UTCDate: "2026-09-12", Sequence: &sequence, SequenceKey: key,
		})
	}
	if err := reserve("akashnet-2\x0042", "nonce_sequence_0001", 7); err != nil {
		t.Fatal(err)
	}
	if err := reserve("akashnet-2\x0043", "nonce_sequence_0002", 7); err != nil {
		t.Fatalf("DEFECT: a distinct Cosmos account was treated as sharing account 42's sequence: %v", err)
	}
}

func TestCosmosSequenceReservationsFollowActivePassiveEpochs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cosmos-failover.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	engine, err := New([]Policy{basePolicy()}, state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	epoch := uint64(1)
	engine.SetEpochSource(func() uint64 { return epoch })

	first := baseRequest(now)
	if decision := engine.Evaluate(context.Background(), first); !decision.Allowed {
		t.Fatalf("active site refused the initial Cosmos reservation: %#v", decision)
	}

	// Promotion changes the fencing epoch and the Cosmos account sequence together. The promoted
	// site must be able to continue with sequence 8, while an old leader holding epoch 1 must not
	// spend sequence 9 after the promotion.
	epoch = 2
	promoted := baseRequest(now)
	promoted.RequestID = "018f0000-0000-7000-8000-000000000002"
	promoted.Nonce = "nonce_0123456789abcde2"
	promoted.Cosmos.Sequence = 8
	if decision := engine.Evaluate(context.Background(), promoted); !decision.Allowed {
		t.Fatalf("promoted site refused the next Cosmos sequence: %#v", decision)
	}

	epoch = 1
	stale := baseRequest(now)
	stale.RequestID = "018f0000-0000-7000-8000-000000000003"
	stale.Nonce = "nonce_0123456789abcde3"
	stale.Cosmos.Sequence = 9
	decision := engine.Evaluate(context.Background(), stale)
	if decision.Allowed || decision.Code != CodeDenied || decision.Rule != "epoch" {
		t.Fatalf("DEFECT: stale Cosmos leader decision = %#v; want an epoch denial before hardware", decision)
	}
}

// spec: policy-state-journal/sequence-repeat
// spec: policy-state-journal/next-sequence-is-accepted
func TestCosmosSequenceStateSurvivesSignerRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	sequence := uint64(7)
	reservation := Reservation{PolicyID: "wallet", ObjectID: "wallet", Principal: "spiffe://regalia/test", Nonce: "nonce_restart_0001", UTCDate: "2026-09-12", Sequence: &sequence, SequenceKey: "akashnet-2\x0042"}
	if err := state.Reserve(context.Background(), reservation); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	sequence = 8
	reservation.Nonce = "nonce_restart_0002"
	if err := reopened.Reserve(context.Background(), reservation); err != nil {
		t.Fatalf("next sequence was not accepted after restart: %v", err)
	}
	sequence = 7
	reservation.Nonce = "nonce_restart_0003"
	if err := reopened.Reserve(context.Background(), reservation); !errors.Is(err, ErrSequence) {
		t.Fatalf("DEFECT: failover/restart accepted a reused Cosmos sequence: %v", err)
	}
}

func TestEvaluateAllowsExactPolicyAndReservesReplayAndQuota(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	state := &reservationState{}
	engine, err := New([]Policy{basePolicy()}, state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	decision := engine.Evaluate(context.Background(), baseRequest(now))
	if !decision.Allowed || decision.Code != CodeAllowed || decision.PolicyID != "cosmos-hot-wallet" {
		t.Fatalf("decision = %#v", decision)
	}
	if len(state.reservations) != 1 || state.reservations[0].Amounts["uatom"] != 901_000 {
		t.Fatalf("reservations = %#v", state.reservations)
	}
}

func TestEvaluateRejectsMismatchesBeforeState(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	tests := map[string]func(*Request){
		"unknown object":    func(r *Request) { r.ObjectID = "unknown-key" },
		"wrong purpose":     func(r *Request) { r.Purpose = "release-artifact" },
		"wrong environment": func(r *Request) { r.Environment = "staging" },
		"wrong operation":   func(r *Request) { r.Operation = "unwrap" },
		"wrong algorithm":   func(r *Request) { r.Algorithm = "ed25519" },
		"unknown content":   func(r *Request) { r.ContentType = "application/octet-stream" },
		"oversized":         func(r *Request) { r.PayloadBytes = 100_001 },
		"expired":           func(r *Request) { r.ExpiresAt = now.Add(-time.Nanosecond) },
		"too far future":    func(r *Request) { r.ExpiresAt = now.Add(6 * time.Minute) },
		"missing approval":  func(r *Request) { r.VerifiedApprovers = nil },
		"unapproved source": func(r *Request) { r.Cosmos.Messages[0].Source = "cosmos1attacker" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			state := &reservationState{}
			engine, err := New([]Policy{basePolicy()}, state, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			request := baseRequest(now)
			mutate(&request)
			decision := engine.Evaluate(context.Background(), request)
			if decision.Allowed || len(state.reservations) != 0 {
				t.Fatalf("decision/state = %#v/%#v", decision, state.reservations)
			}
		})
	}
}

// Every dimension a Cosmos policy controls is refused when it is wrong — and refused UNDER ITS OWN
// RULE. The rule is what the audit record carries ("policy-DENIED:cosmos-destination"), so a denial
// that named the wrong dimension, or the old catch-all "cosmos", would send whoever reads it to the
// wrong line of the policy. The table must cover every rule CosmosRules lists.
// spec: cosmos-fee-policy/transfer-exceeds-per-transaction-cap
func TestCosmosPolicyRejectsEveryControlledDimension(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		mutate func(*Request)
		rule   string
	}{
		"no transaction":    {func(r *Request) { r.Cosmos = nil }, RuleCosmosTransaction},
		"no messages":       {func(r *Request) { r.Cosmos.Messages = nil }, RuleCosmosTransaction},
		"chain":             {func(r *Request) { r.Cosmos.ChainID = "evil-1" }, RuleCosmosChain},
		"account":           {func(r *Request) { r.Cosmos.AccountNumber = 43 }, RuleCosmosAccount},
		"message":           {func(r *Request) { r.Cosmos.Messages[0].Type = "/cosmos.staking.v1beta1.MsgDelegate" }, RuleCosmosMessage},
		"destination":       {func(r *Request) { r.Cosmos.Messages[0].Destination = "cosmos1attacker" }, RuleCosmosDestination},
		"source":            {func(r *Request) { r.Cosmos.Messages[0].Source = "cosmos1someoneelse" }, RuleCosmosSource},
		"denomination":      {func(r *Request) { r.Cosmos.Messages[0].Amounts[0].Denom = "uunknown" }, RuleCosmosAmount},
		"transaction limit": {func(r *Request) { r.Cosmos.Messages[0].Amounts[0].Amount = 1_000_001 }, RuleCosmosAmount},
		"gas":               {func(r *Request) { r.Cosmos.GasLimit = 500_001 }, RuleCosmosGas},
		"fee":               {func(r *Request) { r.Cosmos.Fee[0].Amount = 10_001 }, RuleCosmosFee},
	}
	covered := map[string]bool{}
	for name, test := range tests {
		covered[test.rule] = true
		t.Run(name, func(t *testing.T) {
			state := &reservationState{}
			engine, _ := New([]Policy{basePolicy()}, state, func() time.Time { return now })
			request := baseRequest(now)
			test.mutate(&request)
			decision := engine.Evaluate(context.Background(), request)
			if decision.Allowed || decision.Code != CodeDenied || decision.Rule != test.rule || len(state.reservations) != 0 {
				t.Fatalf("want a denial under %q with nothing reserved; decision/state = %#v/%#v", test.rule, decision, state.reservations)
			}
		})
	}
	for _, rule := range CosmosRules() {
		if !covered[rule] {
			t.Errorf("rule %q is never produced by this table: a rule nothing provokes is a name, not a check", rule)
		}
	}
	if len(covered) != len(CosmosRules()) {
		t.Errorf("the table produced %d rules, CosmosRules lists %d", len(covered), len(CosmosRules()))
	}
}

// When several dimensions are wrong at once, the first in CosmosRules' order is the one reported.
// The order is part of the contract: an operator who fixes the named dimension and retries is told
// the next one, never an arbitrary one. Every rule is in the table, cosmos-transaction first, so
// moving any check ahead of another fails here.
func TestTheFirstRefusingCosmosDimensionIsTheOneReported(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	wrong := []struct {
		rule   string
		mutate func(*Request)
	}{
		{RuleCosmosTransaction, func(r *Request) { r.Cosmos.Messages = nil }},
		{RuleCosmosChain, func(r *Request) { r.Cosmos.ChainID = "evil-1" }},
		{RuleCosmosAccount, func(r *Request) { r.Cosmos.AccountNumber = 43 }},
		{RuleCosmosMessage, func(r *Request) { r.Cosmos.Messages[0].Type = "/cosmos.staking.v1beta1.MsgDelegate" }},
		{RuleCosmosDestination, func(r *Request) { r.Cosmos.Messages[0].Destination = "cosmos1attacker" }},
		{RuleCosmosSource, func(r *Request) { r.Cosmos.Messages[0].Source = "cosmos1someoneelse" }},
		{RuleCosmosAmount, func(r *Request) { r.Cosmos.Messages[0].Amounts[0].Amount = 1_000_001 }},
		{RuleCosmosGas, func(r *Request) { r.Cosmos.GasLimit = 500_001 }},
		{RuleCosmosFee, func(r *Request) { r.Cosmos.Fee[0].Amount = 10_001 }},
	}
	if len(wrong) != len(CosmosRules()) {
		t.Fatalf("the table has %d rules, CosmosRules lists %d", len(wrong), len(CosmosRules()))
	}
	for index, rule := range CosmosRules() {
		if wrong[index].rule != rule {
			t.Fatalf("row %d is %q, CosmosRules has %q there: the table must follow the documented order", index, wrong[index].rule, rule)
		}
	}
	for first := range wrong {
		engine, _ := New([]Policy{basePolicy()}, &reservationState{}, func() time.Time { return now })
		request := baseRequest(now)
		// Applied last-to-first, so the mutation that empties the message list runs after the ones
		// that edit a message.
		for index := len(wrong) - 1; index >= first; index-- {
			wrong[index].mutate(&request)
		}
		if decision := engine.Evaluate(context.Background(), request); decision.Rule != wrong[first].rule {
			t.Fatalf("with %s and everything after it wrong, the refusal named %q", wrong[first].rule, decision.Rule)
		}
	}
}

// The order holds ACROSS messages, not only inside one. A first message that is wrong in a later
// dimension must not hide a second message that is wrong in an earlier one.
func TestTheCosmosRuleOrderHoldsAcrossMessages(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	second := map[string]func(*CosmosMessage){
		RuleCosmosMessage:     func(m *CosmosMessage) { m.Type = "/cosmos.staking.v1beta1.MsgDelegate" },
		RuleCosmosDestination: func(m *CosmosMessage) { m.Destination = "cosmos1attacker" },
		RuleCosmosSource:      func(m *CosmosMessage) { m.Source = "cosmos1someoneelse" },
	}
	for rule, breakSecond := range second {
		t.Run(rule, func(t *testing.T) {
			engine, _ := New([]Policy{basePolicy()}, &reservationState{}, func() time.Time { return now })
			request := baseRequest(now)
			first := request.Cosmos.Messages[0]
			other := CosmosMessage{Type: first.Type, Source: first.Source, Destination: first.Destination,
				Amounts: append([]Coin(nil), first.Amounts...)}
			breakSecond(&other)
			request.Cosmos.Messages = append(request.Cosmos.Messages, other)
			request.Cosmos.Messages[0].Amounts[0].Amount = 1_000_001 // the FIRST message is over the cap
			if decision := engine.Evaluate(context.Background(), request); decision.Rule != rule {
				t.Fatalf("the second message's %s was reported as %q: the first message's amount hid it", rule, decision.Rule)
			}
		})
	}
}

func TestReplayQuotaStateFailureFailsClosed(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	state := &reservationState{err: errors.New("state unavailable")}
	engine, _ := New([]Policy{basePolicy()}, state, func() time.Time { return now })
	decision := engine.Evaluate(context.Background(), baseRequest(now))
	if decision.Allowed || decision.Code != CodeStateUnavailable {
		t.Fatalf("decision = %#v", decision)
	}
}

func TestNewRejectsDuplicateAndUnsafePolicy(t *testing.T) {
	policy := basePolicy()
	if _, err := New([]Policy{policy, policy}, &reservationState{}, time.Now); err == nil {
		t.Fatal("duplicate policy accepted")
	}
	policy.ContentTypes = append(policy.ContentTypes, "application/octet-stream")
	if _, err := New([]Policy{policy}, &reservationState{}, time.Now); err == nil {
		t.Fatal("generic content type accepted for Cosmos policy")
	}
}

func TestOneObjectCanHaveDistinctWrapAndUnwrapPolicies(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	wrap := Policy{ID: "sops-wrap", ObjectID: "production-sops", Purpose: "sops-data-key", Environment: "production", Operation: "wrap", Algorithm: "rsa2048", ContentTypes: []string{"application/vnd.regalia.data-key"}, MaxPayloadBytes: 4096, MaxFuture: time.Minute}
	unwrap := wrap
	unwrap.ID, unwrap.Operation = "sops-unwrap", "unwrap"
	engine, err := New([]Policy{wrap, unwrap}, &reservationState{}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for index, operation := range []string{"wrap", "unwrap"} {
		request := Request{RequestID: "018f0000-0000-7000-8000-000000000001", Principal: "spiffe://regalia/workload/sops", ObjectID: "production-sops", Purpose: "sops-data-key", Environment: "production", Operation: operation, Algorithm: "rsa2048", ContentType: "application/vnd.regalia.data-key", PayloadBytes: 32, ExpiresAt: now.Add(time.Minute), Nonce: "nonce_0123456789abcde" + string(rune('a'+index))}
		if decision := engine.Evaluate(context.Background(), request); !decision.Allowed {
			t.Fatalf("%s decision = %#v", operation, decision)
		}
	}
}

// A zero-value message moves no coins, so its transaction fee is the only spend it makes. Once
// fees alone exhaust the day's cap, further zero-value messages must be refused with quota
// (regalia-kms-t71i).
func TestZeroValueMessageRefusedOnceFeesExhaustDailyCap(t *testing.T) {
	state, err := OpenFileState(filepath.Join(t.TempDir(), "policy-state.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	configured := loadConsolePolicy(t)
	configured.Cosmos.MaxPerTransaction["uakt"] = 10_000
	configured.Cosmos.MaxPerDay["uakt"] = 10_000
	engine, err := New([]Policy{configured}, state, func() time.Time { return consoleNow })
	if err != nil {
		t.Fatal(err)
	}

	for i, seq := range []uint64{7, 8} {
		req := consoleRequest(t, "msgclosedeployment")
		req.RequestID = "018f0000-0000-7000-8000-00000000f00" + string(rune('1'+i))
		req.Nonce = "nonce_zero_val_fee_000" + string(rune('1'+i))
		req.Cosmos.Sequence = seq
		if decision := engine.Evaluate(context.Background(), req); !decision.Allowed {
			t.Fatalf("zero-value request %d (fee 5000 uakt) was refused within 10000 uakt daily cap: %#v", i+1, decision)
		}
	}

	third := consoleRequest(t, "msgclosedeployment")
	third.RequestID = "018f0000-0000-7000-8000-00000000f003"
	third.Nonce = "nonce_zero_val_fee_0003"
	third.Cosmos.Sequence = 9
	decision := engine.Evaluate(context.Background(), third)
	if decision.Allowed || decision.Code != CodeLimitExceeded || decision.Rule != "quota" {
		t.Fatalf("DEFECT: zero-value message after fees exhausted daily cap produced %#v; want LIMIT_EXCEEDED/quota", decision)
	}
	if got := engine.QuotaRejections(); got != 1 {
		t.Fatalf("QuotaRejections = %d, want 1", got)
	}
}

// Fee and moved coins in the same denomination are summed against max_per_day: a request whose
// moved amount and fee each fit on their own but whose sum crosses the day's cap is refused, both
// on a single transaction and across cumulative transactions in the same UTC day (regalia-kms-t71i).
func TestFeeAndMovedCoinsInSameDenomSumAgainstDailyCap(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)

	t.Run("single transaction over daily cap in sum", func(t *testing.T) {
		state, err := OpenFileState(filepath.Join(t.TempDir(), "policy-state.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = state.Close() })
		configured := basePolicy()
		configured.Cosmos.MaxPerTransaction["uatom"] = 1_000_000
		configured.Cosmos.MaxFee["uatom"] = 10_000
		configured.Cosmos.MaxPerDay["uatom"] = 1_000_000
		engine, err := New([]Policy{configured}, state, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		req := baseRequest(now)
		req.Cosmos.Messages[0].Amounts[0].Amount = 995_000
		req.Cosmos.Fee[0].Amount = 10_000
		decision := engine.Evaluate(context.Background(), req)
		if decision.Allowed || decision.Code != CodeLimitExceeded || decision.Rule != "quota" {
			t.Fatalf("DEFECT: 995000 moved + 10000 fee against 1000000 daily cap produced %#v; want LIMIT_EXCEEDED/quota", decision)
		}
		if got := engine.QuotaRejections(); got != 1 {
			t.Fatalf("QuotaRejections = %d, want 1", got)
		}
	})

	t.Run("cumulative across transactions in one day", func(t *testing.T) {
		state, err := OpenFileState(filepath.Join(t.TempDir(), "policy-state.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = state.Close() })
		configured := basePolicy()
		configured.Cosmos.MaxPerTransaction["uatom"] = 1_000_000
		configured.Cosmos.MaxFee["uatom"] = 10_000
		configured.Cosmos.MaxPerDay["uatom"] = 1_500_000
		engine, err := New([]Policy{configured}, state, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		first := baseRequest(now)
		first.Cosmos.Messages[0].Amounts[0].Amount = 900_000
		first.Cosmos.Fee[0].Amount = 10_000 // reserves 910_000; 590_000 remaining
		if decision := engine.Evaluate(context.Background(), first); !decision.Allowed {
			t.Fatalf("first transaction was refused: %#v", decision)
		}

		over := baseRequest(now)
		over.RequestID = "018f0000-0000-7000-8000-000000000002"
		over.Nonce = "nonce_0123456789abcde2"
		over.Cosmos.Sequence = 8
		over.Cosmos.Messages[0].Amounts[0].Amount = 585_000
		over.Cosmos.Fee[0].Amount = 10_000 // each alone <= 590_000, sum 595_000 > 590_000
		decision := engine.Evaluate(context.Background(), over)
		if decision.Allowed || decision.Code != CodeLimitExceeded || decision.Rule != "quota" {
			t.Fatalf("DEFECT: 585000 moved + 10000 fee with 590000 left produced %#v; want LIMIT_EXCEEDED/quota", decision)
		}

		exact := baseRequest(now)
		exact.RequestID = "018f0000-0000-7000-8000-000000000003"
		exact.Nonce = "nonce_0123456789abcde3"
		exact.Cosmos.Sequence = 8
		exact.Cosmos.Messages[0].Amounts[0].Amount = 580_000
		exact.Cosmos.Fee[0].Amount = 10_000 // sum 590_000 == remaining
		if decision := engine.Evaluate(context.Background(), exact); !decision.Allowed {
			t.Fatalf("exact remaining budget (580000 + 10000) was refused: %#v", decision)
		}
	})

	t.Run("merge overflow refuses without reserving", func(t *testing.T) {
		state, err := OpenFileState(filepath.Join(t.TempDir(), "policy-state.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = state.Close() })
		configured := basePolicy()
		configured.Cosmos.MaxPerTransaction["uatom"] = math.MaxUint64
		configured.Cosmos.MaxFee["uatom"] = 10_000
		configured.Cosmos.MaxPerDay["uatom"] = math.MaxUint64
		engine, err := New([]Policy{configured}, state, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		req := baseRequest(now)
		req.Cosmos.Messages[0].Amounts[0].Amount = math.MaxUint64
		req.Cosmos.Fee[0].Amount = 1
		decision := engine.Evaluate(context.Background(), req)
		if decision.Allowed || decision.Code != CodeLimitExceeded || decision.Rule != "quota" {
			t.Fatalf("DEFECT: MaxUint64 moved + 1 fee produced %#v; want LIMIT_EXCEEDED/quota", decision)
		}
		if got := engine.QuotaRejections(); got != 1 {
			t.Fatalf("QuotaRejections = %d, want 1", got)
		}
		if len(state.totals) != 0 || state.sequence != 0 {
			t.Fatalf("DEFECT: overflow refusal mutated state: totals=%v sequence=%d", state.totals, state.sequence)
		}
	})
}

// The per-transaction max_fee check and max_per_transaction check remain separate and unchanged:
// a fee over max_fee is still denied under cosmos-fee even with ample daily cap, and a transaction
// at both per-transaction ceilings (whose sum exceeds max_per_transaction alone) is still allowed
// when max_per_day accommodates the sum (regalia-kms-t71i).
func TestPerTransactionMaxFeeCapIsUnchanged(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)

	t.Run("fee over max_fee is denied under cosmos-fee", func(t *testing.T) {
		state := &reservationState{}
		engine, err := New([]Policy{basePolicy()}, state, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		req := baseRequest(now)
		req.Cosmos.Messages[0].Amounts[0].Amount = 1_000
		req.Cosmos.Fee[0].Amount = 10_001
		decision := engine.Evaluate(context.Background(), req)
		if decision.Allowed || decision.Code != CodeDenied || decision.Rule != RuleCosmosFee || len(state.reservations) != 0 {
			t.Fatalf("DEFECT: fee over max_fee produced %#v with %d reservations; want DENIED/%s", decision, len(state.reservations), RuleCosmosFee)
		}
	})

	t.Run("max_per_transaction and max_fee stay separate per transaction", func(t *testing.T) {
		state := &reservationState{}
		engine, err := New([]Policy{basePolicy()}, state, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		req := baseRequest(now)
		req.Cosmos.Messages[0].Amounts[0].Amount = 1_000_000 // exact max_per_transaction
		req.Cosmos.Fee[0].Amount = 10_000                    // exact max_fee
		decision := engine.Evaluate(context.Background(), req)
		if !decision.Allowed {
			t.Fatalf("DEFECT: transaction at exact max_per_transaction and max_fee was refused: %#v", decision)
		}
		if len(state.reservations) != 1 || state.reservations[0].Amounts["uatom"] != 1_010_000 {
			t.Fatalf("reserved = %#v; want 1010000 uatom (1000000 moved + 10000 fee)", state.reservations)
		}
	})
}

// Journal compatibility: reservation records written before regalia-kms-t71i (whose amounts hold
// only moved coins, or {} for zero-value messages, with no fee field) still verify, load, and
// count their recorded amounts toward the same day's cap alongside new fee-inclusive reservations.
func TestLegacyJournalReservationWithoutFeeLoadsAndCounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	seq7, seq8 := uint64(7), uint64(8)

	legacyMoved := stateEvent{
		Sequence: 1, PreviousHash: stateGenesisHash,
		Reservation: Reservation{
			PolicyID: "cosmos-hot-wallet", ObjectID: "production-wallet-signer",
			Principal: "spiffe://regalia/workload/tx-signer", Nonce: "nonce_legacy_000000001",
			UTCDate: "2026-09-03", Amounts: map[string]uint64{"uatom": 900_000},
			DailyCaps: map[string]uint64{"uatom": 1_000_000}, Sequence: &seq7,
			SequenceKey: "cosmoshub-4\x0042",
		},
	}
	legacyMoved.Hash = stateEventHash(legacyMoved)

	legacyZero := stateEvent{
		Sequence: 2, PreviousHash: legacyMoved.Hash,
		Reservation: Reservation{
			PolicyID: "cosmos-hot-wallet", ObjectID: "production-wallet-signer",
			Principal: "spiffe://regalia/workload/tx-signer", Nonce: "nonce_legacy_000000002",
			UTCDate: "2026-09-03", Amounts: map[string]uint64{},
			DailyCaps: map[string]uint64{"uatom": 1_000_000}, Sequence: &seq8,
			SequenceKey: "cosmoshub-4\x0042",
		},
	}
	legacyZero.Hash = stateEventHash(legacyZero)

	line1, err := json.Marshal(legacyMoved)
	if err != nil {
		t.Fatal(err)
	}
	line2, err := json.Marshal(legacyZero)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(append(line1, '\n'), append(line2, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeHighWater(path, highWaterMark{Sequence: 2, Hash: legacyZero.Hash}); err != nil {
		t.Fatal(err)
	}

	summary, err := VerifyState(path)
	if err != nil || summary.Reservations != 2 {
		t.Fatalf("legacy journal failed VerifyState: summary=%+v err=%v", summary, err)
	}
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatalf("legacy journal failed OpenFileState: %v", err)
	}
	t.Cleanup(func() { _ = state.Close() })

	configured := basePolicy()
	configured.Cosmos.MaxPerTransaction["uatom"] = 1_000_000
	configured.Cosmos.MaxFee["uatom"] = 10_000
	configured.Cosmos.MaxPerDay["uatom"] = 1_000_000
	engine, err := New([]Policy{configured}, state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	over := baseRequest(now)
	over.RequestID = "018f0000-0000-7000-8000-000000000009"
	over.Nonce = "nonce_after_legacy_0001"
	over.Cosmos.Sequence = 9
	over.Cosmos.Messages[0].Amounts[0].Amount = 95_000
	over.Cosmos.Fee[0].Amount = 10_000 // 900_000 legacy + 105_000 new > 1_000_000
	decision := engine.Evaluate(context.Background(), over)
	if decision.Allowed || decision.Code != CodeLimitExceeded || decision.Rule != "quota" {
		t.Fatalf("DEFECT: legacy 900000 + new 105000 against 1000000 cap produced %#v; want LIMIT_EXCEEDED/quota", decision)
	}

	fits := baseRequest(now)
	fits.RequestID = "018f0000-0000-7000-8000-000000000010"
	fits.Nonce = "nonce_after_legacy_0002"
	fits.Cosmos.Sequence = 9
	fits.Cosmos.Messages[0].Amounts[0].Amount = 90_000
	fits.Cosmos.Fee[0].Amount = 10_000 // 900_000 legacy + 100_000 new == 1_000_000
	if decision := engine.Evaluate(context.Background(), fits); !decision.Allowed {
		t.Fatalf("exact remaining budget after legacy reservations was refused: %#v", decision)
	}
}
