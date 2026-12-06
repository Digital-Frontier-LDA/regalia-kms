package policy

// regalia-kms-bze.2 (G-C2): explicit per-type dimensions for the console funding-wallet set, no
// wildcards; zero-value types admitted only when named; MsgExec's executed messages judged by the
// same passes, one level deep; and load guards that refuse an incomplete or over-broad rule.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var consoleNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// loadConsolePolicy loads testdata/cosmos-msgs/console-policy.json through Load, so the JSON shape
// operators write (message_rules) is what these tests judge, and each call returns a fresh copy a
// test may edit.
func loadConsolePolicy(t *testing.T) Policy {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "cosmos-msgs", "console-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	policies, _, err := Load(bytes.NewReader(raw))
	if err != nil || len(policies) != 1 {
		t.Fatalf("the console policy did not load as one policy: %v", err)
	}
	return policies[0]
}

func withRule(p *Policy, messageType string, change func(*CosmosMessageRule)) {
	rule := p.Cosmos.MessageRules[messageType]
	change(&rule)
	p.Cosmos.MessageRules[messageType] = rule
}

func consoleRequest(t *testing.T, fixture string) Request {
	t.Helper()
	raw := consoleFixture(t, fixture)
	transaction, err := ParseCosmosSignDoc(raw)
	if err != nil {
		t.Fatalf("fixture %s refused: %v", fixture, err)
	}
	return Request{
		RequestID: "018f0000-0000-7000-8000-00000000c001", Principal: "spiffe://regalia/workload/tx-signer",
		ObjectID: "console-funding-wallet", Purpose: "cosmos-transaction", Environment: "staging",
		Operation: "sign", Algorithm: "secp256k1", ContentType: CosmosSignDocContentType,
		PayloadBytes: int64(len(raw)), ExpiresAt: consoleNow.Add(time.Minute), Nonce: "nonce_console_0123456789",
		Cosmos: transaction,
	}
}

func evaluateConsole(t *testing.T, configured Policy, request Request) (Decision, *reservationState) {
	t.Helper()
	state := &reservationState{}
	engine, err := New([]Policy{configured}, state, func() time.Time { return consoleNow })
	if err != nil {
		t.Fatalf("the console policy did not compile: %v", err)
	}
	return engine.Evaluate(context.Background(), request), state
}

// Every console type is admitted by the policy that names it, and its coins -- the coins it moves or
// the authority it grants, an executed message's included -- are what the reservation spends.
func TestTheConsolePolicyAdmitsEveryConsoleMessageType(t *testing.T) {
	want := map[string]map[string]uint64{
		typeMsgGrant: {"uact": 5_000_000}, typeMsgGrantAllowance: {"uakt": 1_000_000}, typeMsgMintACT: {"uakt": 1_000_000},
		typeMsgAccountDeposit: {"uact": 5_000_000}, typeMsgCreateDeployment: {"uact": 5_000_000}, typeMsgExec: {"uact": 5_000_000},
		typeMsgRevoke: {}, typeMsgRevokeAllowance: {}, typeMsgCloseDeployment: {}, typeMsgUpdateDeployment: {},
		typeMsgCreateLease: {}, typeMsgCreateCertificate: {},
	}
	for messageType, fixture := range consoleFixtures {
		t.Run(fixture, func(t *testing.T) {
			decision, state := evaluateConsole(t, loadConsolePolicy(t), consoleRequest(t, fixture))
			if !decision.Allowed {
				t.Fatalf("DEFECT: the console policy refused its own %s: %#v", messageType, decision)
			}
			if len(state.reservations) != 1 || !reflect.DeepEqual(state.reservations[0].Amounts, want[messageType]) {
				t.Fatalf("reserved %#v, want amounts %v", state.reservations, want[messageType])
			}
		})
	}
}

// Each dimension a console type has is refused when it is wrong, under the rule that names it, with
// nothing reserved. Rows change the POLICY where a policy edit can express the fault, and the parsed
// request only where no policy that loads could (an unbounded allowance, an executed type no rule
// names, a zero-value type carrying coins).
func TestEachConsoleDimensionIsRefusedUnderItsRule(t *testing.T) {
	other := "akash1" + strings.Repeat("x", 38)
	for name, test := range map[string]struct {
		fixture string
		policy  func(*Policy)
		request func(*Request)
		rule    string
	}{
		"a grant to an unlisted grantee": {"msggrant-depositauthorization", func(p *Policy) {
			withRule(p, typeMsgGrant, func(r *CosmosMessageRule) { r.Counterparties = []string{other} })
		}, nil, RuleCosmosDestination},
		"a grant in an unlisted scope": {"msggrant-depositauthorization", func(p *Policy) {
			withRule(p, typeMsgGrant, func(r *CosmosMessageRule) { r.Scopes = []string{"bid"} })
		}, nil, RuleCosmosMessage},
		"a grant of an unlisted authorization": {"msggrant-depositauthorization", nil, func(r *Request) {
			r.Cosmos.Messages[0].Authorization = "/cosmos.authz.v1beta1.GenericAuthorization"
		}, RuleCosmosMessage},
		"a grant over the per-transaction cap": {"msggrant-depositauthorization", func(p *Policy) {
			p.Cosmos.MaxPerTransaction["uact"] = 4_999_999
		}, nil, RuleCosmosAmount},
		"an unlimited fee allowance": {"msggrantallowance-basicallowance", nil, func(r *Request) {
			r.Cosmos.Messages[0].Amounts = nil
		}, RuleCosmosMessage},
		"a revoke of an unlisted grant type": {"msgrevoke", func(p *Policy) {
			withRule(p, typeMsgRevoke, func(r *CosmosMessageRule) { r.Authorizations = []string{"/cosmos.bank.v1beta1.MsgSend"} })
		}, nil, RuleCosmosMessage},
		"an allowance revoked from an unlisted grantee": {"msgrevokeallowance", func(p *Policy) {
			withRule(p, typeMsgRevokeAllowance, func(r *CosmosMessageRule) { r.Counterparties = []string{other} })
		}, nil, RuleCosmosDestination},
		"a mint to an unlisted recipient": {"msgmintact", func(p *Policy) {
			withRule(p, typeMsgMintACT, func(r *CosmosMessageRule) { r.Counterparties = []string{other} })
		}, nil, RuleCosmosDestination},
		"a deposit from an unlisted source of funds": {"msgaccountdeposit", func(p *Policy) {
			withRule(p, typeMsgAccountDeposit, func(r *CosmosMessageRule) { r.DepositSources = []string{"balance"} })
		}, nil, RuleCosmosMessage},
		"a deployment from an unlisted source": {"msgcreatedeployment", func(p *Policy) {
			p.Cosmos.Sources = []string{other}
		}, nil, RuleCosmosSource},
		"a lease with an unlisted provider": {"msgcreatelease", func(p *Policy) {
			withRule(p, typeMsgCreateLease, func(r *CosmosMessageRule) { r.Counterparties = []string{other} })
		}, nil, RuleCosmosDestination},
		"a certificate for an unlisted owner": {"msgcreatecertificate", func(p *Policy) {
			p.Cosmos.Sources = []string{other}
		}, nil, RuleCosmosSource},
		"a zero-value type carrying coins": {"msgclosedeployment", nil, func(r *Request) {
			r.Cosmos.Messages[0].Amounts = []Coin{{Denom: "uakt", Amount: 1}}
		}, RuleCosmosMessage},
		"an exec for an unlisted granter": {"msgexec-msgaccountdeposit", func(p *Policy) {
			withRule(p, typeMsgExec, func(r *CosmosMessageRule) { r.Counterparties = []string{other} })
		}, nil, RuleCosmosSource},
		"an executed deposit to an unlisted account": {"msgexec-msgaccountdeposit", func(p *Policy) {
			withRule(p, typeMsgAccountDeposit, func(r *CosmosMessageRule) { r.Counterparties = []string{fixtureFunding} })
		}, nil, RuleCosmosDestination},
		"an executed deposit over the cap": {"msgexec-msgaccountdeposit", func(p *Policy) {
			p.Cosmos.MaxPerTransaction["uact"] = 4_999_999
		}, nil, RuleCosmosAmount},
		"an executed deposit from an unlisted source of funds": {"msgexec-msgaccountdeposit", func(p *Policy) {
			withRule(p, typeMsgAccountDeposit, func(r *CosmosMessageRule) { r.DepositSources = []string{"balance"} })
		}, nil, RuleCosmosMessage},
		"an executed type the exec rule does not list": {"msgexec-msgaccountdeposit", nil, func(r *Request) {
			r.Cosmos.Messages[0].Inner[0].Type = typeMsgMintACT
		}, RuleCosmosMessage},
		"an exec two levels deep": {"msgexec-msgaccountdeposit", nil, func(r *Request) {
			r.Cosmos.Messages[0].Inner[0].Inner = []CosmosMessage{r.Cosmos.Messages[0].Inner[0]}
		}, RuleCosmosMessage},
		"an exec that executes nothing": {"msgexec-msgaccountdeposit", nil, func(r *Request) {
			r.Cosmos.Messages[0].Inner = nil
		}, RuleCosmosMessage},
	} {
		t.Run(name, func(t *testing.T) {
			configured, request := loadConsolePolicy(t), consoleRequest(t, test.fixture)
			if test.policy != nil {
				test.policy(&configured)
			}
			if test.request != nil {
				test.request(&request)
			}
			decision, state := evaluateConsole(t, configured, request)
			if decision.Allowed || decision.Code != CodeDenied || decision.Rule != test.rule || len(state.reservations) != 0 {
				t.Fatalf("want a denial under %q with nothing reserved; got %#v, %d reservations", test.rule, decision, len(state.reservations))
			}
		})
	}
}

// A deposit a policy allows only through MsgExec: its type is not listed on its own, its rule still
// governs the executed message, and the same deposit sent directly is refused.
func TestADepositAllowedOnlyThroughExec(t *testing.T) {
	configured := loadConsolePolicy(t)
	var listed []string
	for _, messageType := range configured.Cosmos.MessageTypes {
		if messageType != typeMsgAccountDeposit {
			listed = append(listed, messageType)
		}
	}
	configured.Cosmos.MessageTypes = listed
	if decision, _ := evaluateConsole(t, configured, consoleRequest(t, "msgexec-msgaccountdeposit")); !decision.Allowed {
		t.Fatalf("the executed deposit was refused: %#v", decision)
	}
	if decision, _ := evaluateConsole(t, configured, consoleRequest(t, "msgaccountdeposit")); decision.Allowed || decision.Rule != RuleCosmosMessage {
		t.Fatalf("DEFECT: a direct deposit was admitted by a policy that allows it only through MsgExec: %#v", decision)
	}
}

// Granted authority counts toward the daily cap like moved coins: a funding wallet cannot grant,
// across many transactions, more than the day allows.
func TestGrantedAuthorityCountsTowardTheDailyCap(t *testing.T) {
	state, err := OpenFileState(filepath.Join(t.TempDir(), "policy-state.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	configured := loadConsolePolicy(t)
	configured.Cosmos.MaxPerDay["uact"] = 9_000_000
	engine, err := New([]Policy{configured}, state, func() time.Time { return consoleNow })
	if err != nil {
		t.Fatal(err)
	}
	first := consoleRequest(t, "msggrant-depositauthorization")
	if decision := engine.Evaluate(context.Background(), first); !decision.Allowed {
		t.Fatalf("the first grant was refused: %#v", decision)
	}
	second := consoleRequest(t, "msggrant-depositauthorization")
	second.RequestID, second.Nonce, second.Cosmos.Sequence = "018f0000-0000-7000-8000-00000000c002", "nonce_console_0123456790", 8
	if decision := engine.Evaluate(context.Background(), second); decision.Allowed || decision.Code != CodeLimitExceeded {
		t.Fatalf("DEFECT: a second 5M uact grant passed a 9M uact daily cap: %#v", decision)
	}
}

// THE LOAD GUARDS. Each row breaks one thing in the console policy and must be refused at load with
// its own diagnosis; the control row proves the unbroken policy loads, so no row passes against a
// loader that refuses everything.
func TestMessageRuleLoadGuards(t *testing.T) {
	rule := func(messageType string, change func(*CosmosMessageRule)) func(*Policy) {
		return func(p *Policy) { withRule(p, messageType, change) }
	}
	for name, test := range map[string]struct {
		change func(*Policy)
		want   string
	}{
		"a listed type with no rule": {func(p *Policy) { delete(p.Cosmos.MessageRules, typeMsgMintACT) }, "has no message rule"},
		"an executed type with no rule": {func(p *Policy) {
			p.Cosmos.MessageTypes = []string{typeMsgExec}
			for messageType := range p.Cosmos.MessageRules {
				if messageType != typeMsgExec {
					delete(p.Cosmos.MessageRules, messageType)
				}
			}
		}, "has no message rule"},
		"a rule nothing lists": {func(p *Policy) {
			p.Cosmos.MessageTypes = []string{typeMsgGrant}
			for messageType := range p.Cosmos.MessageRules {
				if messageType != typeMsgGrant && messageType != typeMsgCreateLease {
					delete(p.Cosmos.MessageRules, messageType)
				}
			}
		}, "governs no listed message type"},
		"a listed type with no parser": {func(p *Policy) {
			p.Cosmos.MessageTypes = append(p.Cosmos.MessageTypes, "/cosmos.gov.v1beta1.MsgVote")
		}, "has no parser"},
		"an empty counterparty list":     {rule(typeMsgGrant, func(r *CosmosMessageRule) { r.Counterparties = nil }), "counterparties is empty"},
		"a wildcard counterparty":        {rule(typeMsgGrant, func(r *CosmosMessageRule) { r.Counterparties = []string{"*"} }), "must not contain duplicates or wildcards"},
		"an empty counterparty":          {rule(typeMsgCreateLease, func(r *CosmosMessageRule) { r.Counterparties = []string{""} }), "must not contain duplicates or wildcards"},
		"a duplicated scope":             {rule(typeMsgAccountDeposit, func(r *CosmosMessageRule) { r.Scopes = []string{"deployment", "deployment"} }), "must not contain duplicates or wildcards"},
		"no authorization":               {rule(typeMsgGrantAllowance, func(r *CosmosMessageRule) { r.Authorizations = nil }), "authorizations is empty"},
		"an uninspectable authorization": {rule(typeMsgGrant, func(r *CosmosMessageRule) { r.Authorizations = []string{"/cosmos.authz.v1beta1.GenericAuthorization"} }), "is not one the parser can produce"},
		"a revoke of no type URL":        {rule(typeMsgRevoke, func(r *CosmosMessageRule) { r.Authorizations = []string{"MsgSend"} }), "is not one the parser can produce"},
		"an unknown scope":               {rule(typeMsgGrant, func(r *CosmosMessageRule) { r.Scopes = []string{"everything"} }), "is not one the parser can produce"},
		"an unknown deposit source":      {rule(typeMsgCreateDeployment, func(r *CosmosMessageRule) { r.DepositSources = []string{"anywhere"} }), "is not one the parser can produce"},
		"a dimension the type lacks":     {rule(typeMsgCreateDeployment, func(r *CosmosMessageRule) { r.Counterparties = []string{fixtureFunding} }), "a dimension that type does not have"},
		"scopes on a mint":               {rule(typeMsgMintACT, func(r *CosmosMessageRule) { r.Scopes = []string{"deployment"} }), "a dimension that type does not have"},
		"a zero-value type not named":    {rule(typeMsgCloseDeployment, func(r *CosmosMessageRule) { r.ZeroValue = false }), "must name it zero_value"},
		"zero_value on a value type":     {rule(typeMsgGrant, func(r *CosmosMessageRule) { r.ZeroValue = true }), "must not set zero_value"},
		"zero_value on MsgExec":          {rule(typeMsgExec, func(r *CosmosMessageRule) { r.ZeroValue = true }), "must not set zero_value"},
		"an exec of nothing":             {rule(typeMsgExec, func(r *CosmosMessageRule) { r.InnerTypes = nil }), "inner_types is empty"},
		"an exec of an exec":             {rule(typeMsgExec, func(r *CosmosMessageRule) { r.InnerTypes = []string{typeMsgExec} }), "is not one MsgExec may carry"},
		"an exec of a transfer":          {rule(typeMsgExec, func(r *CosmosMessageRule) { r.InnerTypes = []string{typeMsgSend} }), "is not one MsgExec may carry"},
		"a rule for MsgSend": {func(p *Policy) {
			p.Cosmos.MessageTypes = append(p.Cosmos.MessageTypes, typeMsgSend)
			p.Cosmos.Destinations = []string{fixtureUser}
			p.Cosmos.MessageRules[typeMsgSend] = CosmosMessageRule{Counterparties: []string{fixtureUser}}
		}, "governed by destinations"},
		"destinations with no transfer type": {func(p *Policy) { p.Cosmos.Destinations = []string{fixtureUser} }, "destinations govern only MsgSend and MsgDelegate"},
		"a transfer type with no destinations": {func(p *Policy) {
			p.Cosmos.MessageTypes = append(p.Cosmos.MessageTypes, typeMsgSend)
		}, "dimensions must be explicit"},
	} {
		t.Run(name, func(t *testing.T) {
			configured := loadConsolePolicy(t)
			test.change(&configured)
			_, err := New([]Policy{configured}, &reservationState{}, func() time.Time { return consoleNow })
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want a load refusal naming %q, got %v", test.want, err)
			}
		})
	}
	if _, err := New([]Policy{loadConsolePolicy(t)}, &reservationState{}, func() time.Time { return consoleNow }); err != nil {
		t.Fatalf("the unmodified console policy was refused (%v): every row above would pass against a loader that refuses everything", err)
	}
}

// A misspelt dimension in the JSON refuses to load rather than loading as an empty one.
func TestAMisspeltMessageRuleKeyRefusesToLoad(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "cosmos-msgs", "console-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	misspelt := bytes.Replace(raw, []byte("\"deposit_sources\""), []byte("\"deposit_source\""), 1)
	if bytes.Equal(misspelt, raw) {
		t.Fatal("the fixture has no deposit_sources key to misspell: this test asserts nothing")
	}
	if _, _, err := Load(bytes.NewReader(misspelt)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("DEFECT: a policy with a misspelt rule key loaded (err=%v)", err)
	}
}

// NO BLIND COSMOS SIGNING (regalia-kms-bze.2; found by the bze.8 writer, extended to every key type
// in the #803 review). A policy that admits the SignDoc content type with no Cosmos section loaded
// before this change, with no chain, account, message, destination, amount or fee limit applied to
// what it admits. It must not load, WHATEVER THE KEY TYPE: the guard reads the content type, never
// the algorithm, and this table holds it to that for each key type the KMS signs with. The control
// per key type is the same policy admitting a digest instead, which still loads, so the refusal is
// about the content type and not about a missing section in general.
//
// The payload bound is 64 bytes and no row lists opaque content so that #803's ed25519 guard
// (checkChainContent: no opaque content, at most 64 bytes, with no chain section) passes every row
// and the refusal asserted here is this guard's own, on either merge order.
func TestASignDocPolicyWithNoCosmosSectionRefusesToLoadForEveryKeyType(t *testing.T) {
	const digest = "application/x-sha256-digest"
	sectionless := func(algorithm string, contentTypes ...string) Policy {
		p := basePolicy()
		p.Cosmos, p.Algorithm, p.ContentTypes, p.MaxPayloadBytes = nil, algorithm, contentTypes, 64
		return p
	}
	load := func(p Policy) error {
		_, err := New([]Policy{p}, &reservationState{}, func() time.Time { return consoleNow })
		return err
	}
	for _, algorithm := range []string{"secp256k1", "p256", "ed25519"} {
		t.Run(algorithm, func(t *testing.T) {
			for name, contentTypes := range map[string][]string{
				"the SignDoc type alone":         {CosmosSignDocContentType},
				"the SignDoc type beside digest": {digest, CosmosSignDocContentType},
			} {
				err := load(sectionless(algorithm, contentTypes...))
				if err == nil || !strings.Contains(err.Error(), "with no Cosmos section") {
					t.Errorf("DEFECT: a %s policy admitting %s with no Cosmos section loaded or was refused by another rule (err=%v): every transaction its caller builds would be signed unread", algorithm, name, err)
				}
			}
			if err := load(sectionless(algorithm, digest)); err != nil {
				t.Fatalf("a %s policy with no Cosmos section that does not admit SignDocs was refused (%v): the rows above would pass against a loader that refuses every section-less policy", algorithm, err)
			}
		})
	}
}
