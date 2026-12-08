package policy

// regalia-kms-bze.1 (G-C1): the console funding-wallet message set, parsed from fixtures the UPSTREAM
// bindings generated (testdata/cosmos-msgs; tools/cosmosmsgfixtures, checked in CI), never from an
// encoder in this repository. The hand-built bytes below are only ever MUTATIONS of those fixtures,
// or the smallest message showing one refusal.

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

var (
	fixtureFunding  = "akash1" + strings.Repeat("q", 38)
	fixtureUser     = "akash1" + strings.Repeat("v", 38)
	fixtureProvider = "akash1" + strings.Repeat("p", 38)
)

// consoleFixtures maps each console message type to its generated fixture.
var consoleFixtures = map[string]string{
	typeMsgGrant:             "msggrant-depositauthorization",
	typeMsgGrantAllowance:    "msggrantallowance-basicallowance",
	typeMsgMintACT:           "msgmintact",
	typeMsgAccountDeposit:    "msgaccountdeposit",
	typeMsgCreateDeployment:  "msgcreatedeployment",
	typeMsgExec:              "msgexec-msgaccountdeposit",
	typeMsgRevoke:            "msgrevoke",
	typeMsgRevokeAllowance:   "msgrevokeallowance",
	typeMsgCloseDeployment:   "msgclosedeployment",
	typeMsgUpdateDeployment:  "msgupdatedeployment",
	typeMsgCreateLease:       "msgcreatelease",
	typeMsgCreateCertificate: "msgcreatecertificate",
}

func consoleFixture(t *testing.T, name string) []byte {
	t.Helper()
	return readReferenceHex(t, "cosmos-msgs/"+name+".hex")
}

// splitFixture returns the one message's Any type URL and value, and the AuthInfo bytes, of a
// fixture SignDoc; rebuildFixture is its inverse. The round trip is asserted where it is used.
func splitFixture(t *testing.T, signDoc []byte) (string, []byte, []byte) {
	t.Helper()
	var body, auth []byte
	if err := walkFields(signDoc, func(tag, _ uint64, value []byte) error {
		switch tag {
		case 1:
			body = value
		case 2:
			auth = value
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var anyBytes []byte
	if err := walkFields(body, func(_, _ uint64, value []byte) error { anyBytes = value; return nil }); err != nil {
		t.Fatal(err)
	}
	typeURL, value, err := decodeAny(anyBytes)
	if err != nil {
		t.Fatal(err)
	}
	return typeURL, value, append([]byte(nil), auth...)
}

func rebuildFixture(typeURL string, value, auth []byte) []byte {
	anyBytes := append(encodeString(1, typeURL), encodeLengthDelimited(2, value)...)
	return canonicalSignDocBytes(encodeLengthDelimited(1, anyBytes), auth, "akashnet-2", 42)
}

// firstFieldOf re-encodes the first field of a message, for a duplicate-field mutation. Every console
// message's first field is length-delimited.
func firstFieldOf(t *testing.T, message []byte) []byte {
	t.Helper()
	var first []byte
	if err := walkFields(message, func(tag, wire uint64, value []byte) error {
		if first == nil {
			if wire != 2 {
				t.Fatalf("first field %d has wire %d", tag, wire)
			}
			first = encodeLengthDelimited(tag, value)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return first
}

func TestEveryConsoleMessageTypeParsesFromItsGeneratedFixture(t *testing.T) {
	deposit := CosmosMessage{Type: typeMsgAccountDeposit, Source: fixtureUser, Destination: fixtureUser,
		Amounts: []Coin{{Denom: "uact", Amount: 5_000_000}}, Scopes: []string{"deployment"}, DepositSources: []string{"grant"}}
	want := map[string]CosmosMessage{
		typeMsgGrant: {Type: typeMsgGrant, Source: fixtureFunding, Destination: fixtureUser,
			Amounts: []Coin{{Denom: "uact", Amount: 5_000_000}}, Authorization: typeDepositAuthorization, Scopes: []string{"deployment"}},
		typeMsgGrantAllowance: {Type: typeMsgGrantAllowance, Source: fixtureFunding, Destination: fixtureUser,
			Amounts: []Coin{{Denom: "uakt", Amount: 1_000_000}}, Authorization: typeBasicAllowance},
		typeMsgMintACT: {Type: typeMsgMintACT, Source: fixtureFunding, Destination: fixtureFunding,
			Amounts: []Coin{{Denom: "uakt", Amount: 1_000_000}}},
		typeMsgAccountDeposit: {Type: typeMsgAccountDeposit, Source: fixtureFunding, Destination: fixtureFunding,
			Amounts: []Coin{{Denom: "uact", Amount: 5_000_000}}, Scopes: []string{"deployment"}, DepositSources: []string{"grant"}},
		typeMsgCreateDeployment: {Type: typeMsgCreateDeployment, Source: fixtureFunding,
			Amounts: []Coin{{Denom: "uact", Amount: 5_000_000}}, DepositSources: []string{"grant"}},
		typeMsgExec:              {Type: typeMsgExec, Source: fixtureFunding, Inner: []CosmosMessage{deposit}},
		typeMsgRevoke:            {Type: typeMsgRevoke, Source: fixtureFunding, Destination: fixtureUser, Authorization: typeMsgAccountDeposit},
		typeMsgRevokeAllowance:   {Type: typeMsgRevokeAllowance, Source: fixtureFunding, Destination: fixtureUser},
		typeMsgCloseDeployment:   {Type: typeMsgCloseDeployment, Source: fixtureFunding},
		typeMsgUpdateDeployment:  {Type: typeMsgUpdateDeployment, Source: fixtureFunding},
		typeMsgCreateLease:       {Type: typeMsgCreateLease, Source: fixtureFunding, Destination: fixtureProvider},
		typeMsgCreateCertificate: {Type: typeMsgCreateCertificate, Source: fixtureFunding},
	}
	if len(want) != len(cosmosMessageSpecs) || len(consoleFixtures) != len(cosmosMessageSpecs) {
		t.Fatalf("%d expectations and %d fixtures for %d supported types: every type needs both", len(want), len(consoleFixtures), len(cosmosMessageSpecs))
	}
	for messageType := range cosmosMessageSpecs {
		t.Run(consoleFixtures[messageType], func(t *testing.T) {
			// regalia-kms-wx5y: the committed certificate fixture is a placeholder the parser now
			// refuses at the owner check (TestThePlaceholderCertificateIsRefused,
			// cosmos_certificate_test.go); the accepted shape is a runtime-built certificate (no key
			// or PEM is committed), covered there.
			if messageType == typeMsgCreateCertificate {
				t.Skip("placeholder certificate fixture: refused before policy, not parsed")
			}
			got, err := ParseCosmosSignDoc(consoleFixture(t, consoleFixtures[messageType]))
			if err != nil {
				t.Fatalf("DEFECT: the generated %s SignDoc was refused: %v", messageType, err)
			}
			if got.ChainID != "akashnet-2" || got.AccountNumber != 42 || got.Sequence != 7 || got.GasLimit != 200_000 ||
				len(got.Fee) != 1 || got.Fee[0] != (Coin{Denom: "uakt", Amount: 5000}) {
				t.Fatalf("envelope = %+v, want akashnet-2/42/7/200000 with a 5000uakt fee", got)
			}
			if len(got.Messages) != 1 || !reflect.DeepEqual(got.Messages[0], want[messageType]) {
				t.Fatalf("parsed\n  %+v\nwant\n  %+v", got.Messages, want[messageType])
			}
		})
	}
}

// Every console type refuses an unknown field and a repeated field in its own message, before
// policy: the parse fails with ErrCosmosSignDoc, which the coordinator turns into a refusal with no
// reservation and no token call (internal/operations, cosmos_console_messages_test.go).
func TestEveryConsoleMessageTypeRefusesUnknownAndDuplicateFields(t *testing.T) {
	for messageType, name := range consoleFixtures {
		t.Run(name, func(t *testing.T) {
			original := consoleFixture(t, name)
			typeURL, value, auth := splitFixture(t, original)
			if typeURL != messageType {
				t.Fatalf("fixture %s carries %s, not %s", name, typeURL, messageType)
			}
			if !bytes.Equal(rebuildFixture(typeURL, value, auth), original) {
				t.Fatal("the rebuild helper does not reproduce the fixture: the mutations below would test other bytes")
			}
			for mutation, test := range map[string]struct {
				value []byte
				want  string
			}{
				"an unknown field": {append(append([]byte(nil), value...), encodeTopVarint(15, 1)...), "field 15 not allowed"},
				"a repeated field": {append(append([]byte(nil), value...), firstFieldOf(t, value)...), "appears twice"},
			} {
				_, err := ParseCosmosSignDoc(rebuildFixture(typeURL, test.value, auth))
				if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), test.want) {
					t.Errorf("DEFECT: %s with %s was not refused as %q: %v", name, mutation, test.want, err)
				}
			}
		})
	}
}

// Unknown and repeated fields are refused at every depth, not only at the top of the message.
func TestNestedUnknownAndRepeatedFieldsAreRefused(t *testing.T) {
	coin := func(denom, amount string) []byte { return append(encodeString(1, denom), encodeString(2, amount)...) }
	account := append(encodeTopVarint(1, 1), encodeString(2, fixtureFunding+"/1234")...)
	deposit := func(extra []byte) []byte {
		return append(append(encodeLengthDelimited(1, coin("uact", "5")), encodeLengthDelimited(5, []byte{2})...), extra...)
	}
	accountDeposit := func(depositBytes []byte) []byte {
		out := encodeString(1, fixtureFunding)
		out = append(out, encodeLengthDelimited(2, account)...)
		return append(out, encodeLengthDelimited(3, depositBytes)...)
	}
	if _, err := decodeCosmosMessage(typeMsgAccountDeposit, accountDeposit(deposit(nil)), false); err != nil {
		t.Fatalf("the control MsgAccountDeposit was refused: %v", err)
	}
	for name, test := range map[string]struct {
		typeURL string
		inner   []byte
		want    string
	}{
		"an unknown Deposit field":   {typeMsgAccountDeposit, accountDeposit(deposit(encodeTopVarint(4, 1))), "Deposit.field 4 not allowed"},
		"Deposit.amount twice":       {typeMsgAccountDeposit, accountDeposit(deposit(encodeLengthDelimited(1, coin("uact", "5")))), "Deposit.amount appears twice"},
		"a Coin amount twice":        {typeMsgAccountDeposit, accountDeposit(append(encodeLengthDelimited(1, append(coin("uact", "5"), encodeString(2, "6")...)), encodeLengthDelimited(5, []byte{2})...)), "Coin.amount appears twice"},
		"MsgAccountDeposit.id twice": {typeMsgAccountDeposit, append(accountDeposit(deposit(nil)), encodeLengthDelimited(2, account)...), "MsgAccountDeposit.id appears twice"},
		"an unknown Account field":   {typeMsgAccountDeposit, append(append(encodeString(1, fixtureFunding), encodeLengthDelimited(2, append(append([]byte(nil), account...), encodeTopVarint(9, 1)...))...), encodeLengthDelimited(3, deposit(nil))...), "Account.field 9 not allowed"},
		"a wrong wire type":          {typeMsgRevokeAllowance, append(encodeTopVarint(1, 7), encodeString(2, fixtureUser)...), "MsgRevokeAllowance.granter wire 0 not allowed"},
		"a gseq over 32 bits":        {typeMsgCreateLease, encodeLengthDelimited(1, append(append(encodeString(1, fixtureFunding), encodeTopVarint(3, 1<<32)...), encodeString(5, fixtureProvider)...)), "BidID.gseq 4294967296 exceeds 32 bits"},
		"an unknown escrow scope":    {typeMsgAccountDeposit, append(append(encodeString(1, fixtureFunding), encodeLengthDelimited(2, append(encodeTopVarint(1, 3), encodeString(2, fixtureFunding+"/1")...))...), encodeLengthDelimited(3, deposit(nil))...), "Account.scope value 3"},
		"the invalid deposit source": {typeMsgAccountDeposit, accountDeposit(append(encodeLengthDelimited(1, coin("uact", "5")), encodeLengthDelimited(5, []byte{0})...)), "Deposit.sources value 0"},
		"no deposit source":          {typeMsgAccountDeposit, accountDeposit(encodeLengthDelimited(1, coin("uact", "5"))), "sources is empty"},
		"a deposit source twice":     {typeMsgAccountDeposit, accountDeposit(append(encodeLengthDelimited(1, coin("uact", "5")), encodeLengthDelimited(5, []byte{2, 2})...)), "names grant twice"},
		"an xid with no owner":       {typeMsgAccountDeposit, append(append(encodeString(1, fixtureFunding), encodeLengthDelimited(2, append(encodeTopVarint(1, 1), encodeString(2, "1234")...))...), encodeLengthDelimited(3, deposit(nil))...), "id.xid"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := decodeCosmosMessage(test.typeURL, test.inner, false)
			if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want a refusal naming %q, got %v", test.want, err)
			}
		})
	}
}

// The chain's gogoproto encoder packs a repeated enum; the console's TypeScript encoder writes one
// tagged varint per element (Deposit.sources, tag 40). Both are the same list, and both parse.
func TestRepeatedEnumsParsePackedAndUnpacked(t *testing.T) {
	coin := append(encodeString(1, "uact"), encodeString(2, "5")...)
	account := append(encodeTopVarint(1, 1), encodeString(2, fixtureFunding+"/1234")...)
	build := func(sources []byte) []byte {
		out := encodeString(1, fixtureFunding)
		out = append(out, encodeLengthDelimited(2, account)...)
		return append(out, encodeLengthDelimited(3, append(encodeLengthDelimited(1, coin), sources...))...)
	}
	packed, err := decodeCosmosMessage(typeMsgAccountDeposit, build(encodeLengthDelimited(5, []byte{1, 2})), false)
	if err != nil {
		t.Fatalf("packed sources refused: %v", err)
	}
	unpacked, err := decodeCosmosMessage(typeMsgAccountDeposit, build(append(encodeTopVarint(5, 1), encodeTopVarint(5, 2)...)), false)
	if err != nil {
		t.Fatalf("DEFECT: unpacked sources, as the console's encoder writes them, were refused: %v", err)
	}
	if !reflect.DeepEqual(packed, unpacked) || !reflect.DeepEqual(packed.DepositSources, []string{"balance", "grant"}) {
		t.Fatalf("packed %+v and unpacked %+v differ, or are not [balance grant]", packed, unpacked)
	}
}

func TestMsgExecInsideMsgExecIsRefused(t *testing.T) {
	_, inner, _ := splitFixture(t, consoleFixture(t, "msgexec-msgaccountdeposit"))
	nested := append(encodeString(1, fixtureFunding), encodeLengthDelimited(2, append(encodeString(1, typeMsgExec), encodeLengthDelimited(2, inner)...))...)
	if _, err := decodeCosmosMessage(typeMsgExec, inner, false); err != nil {
		t.Fatalf("the control MsgExec was refused: %v", err)
	}
	_, err := decodeCosmosMessage(typeMsgExec, nested, false)
	if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "MsgExec inside MsgExec") {
		t.Fatalf("DEFECT: a MsgExec executing a MsgExec was not refused by name: %v", err)
	}
	empty := encodeString(1, fixtureFunding)
	if _, err := decodeCosmosMessage(typeMsgExec, empty, false); !errors.Is(err, ErrCosmosSignDoc) {
		t.Fatalf("a MsgExec executing nothing was accepted: %v", err)
	}
}

// A grant whose authorization this parser cannot inspect is refused, not counted as a grant of
// nothing: a bank SendAuthorization measured as zero would bypass every cap.
func TestGrantsOfUninspectableAuthorityAreRefused(t *testing.T) {
	grant := func(authorization string) []byte {
		anyBytes := append(encodeString(1, authorization), encodeLengthDelimited(2, encodeLengthDelimited(1, append(encodeString(1, "uakt"), encodeString(2, "1")...)))...)
		out := append(encodeString(1, fixtureFunding), encodeString(2, fixtureUser)...)
		return append(out, encodeLengthDelimited(3, encodeLengthDelimited(1, anyBytes))...)
	}
	_, err := decodeCosmosMessage(typeMsgGrant, grant("/cosmos.bank.v1beta1.SendAuthorization"), false)
	if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "not one this parser can inspect") {
		t.Fatalf("DEFECT: a SendAuthorization grant was not refused: %v", err)
	}
	allowance := append(append(encodeString(1, fixtureFunding), encodeString(2, fixtureUser)...),
		encodeLengthDelimited(3, append(encodeString(1, "/cosmos.feegrant.v1beta1.PeriodicAllowance"), encodeLengthDelimited(2, []byte{0x0a, 0x00})...))...)
	_, err = decodeCosmosMessage(typeMsgGrantAllowance, allowance, false)
	if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "not one this parser can inspect") {
		t.Fatalf("DEFECT: a PeriodicAllowance was not refused: %v", err)
	}
}

// spend_limit is deprecated: a zero one grants nothing and is dropped, and a positive one is refused,
// as the chain refuses it (akash escrow v1 DepositAuthorization.ValidateBasic: "spend limit is
// deprecated and must be zero", at DeliverTx, after the fee and sequence are spent). spend_limits
// naming one denomination twice is refused.
func TestDepositAuthorizationSpendLimits(t *testing.T) {
	coin := func(denom, amount string) []byte { return append(encodeString(1, denom), encodeString(2, amount)...) }
	grant := func(authorization []byte) []byte {
		anyBytes := append(encodeString(1, typeDepositAuthorization), encodeLengthDelimited(2, authorization)...)
		out := append(encodeString(1, fixtureFunding), encodeString(2, fixtureUser)...)
		return append(out, encodeLengthDelimited(3, encodeLengthDelimited(1, anyBytes))...)
	}
	scopes := encodeLengthDelimited(2, []byte{1})
	positive := append(append(encodeLengthDelimited(1, coin("uakt", "7")), scopes...), encodeLengthDelimited(3, coin("uact", "5"))...)
	got, err := decodeCosmosMessage(typeMsgGrant, grant(positive), false)
	if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "deprecated") {
		t.Fatalf("DEFECT: a positive deprecated spend_limit, which the chain refuses, was accepted (%+v) or refused for another reason: %v", got.Amounts, err)
	}
	zero := append(append(encodeLengthDelimited(1, coin("uakt", "0")), scopes...), encodeLengthDelimited(3, coin("uact", "5"))...)
	if got, err := decodeCosmosMessage(typeMsgGrant, grant(zero), false); err != nil || !reflect.DeepEqual(got.Amounts, []Coin{{Denom: "uact", Amount: 5}}) {
		t.Fatalf("the control, a zero spend_limit, = %+v, %v; want 5uact alone", got.Amounts, err)
	}
	clash := append(append(append(encodeLengthDelimited(1, coin("uakt", "0")), scopes...), encodeLengthDelimited(3, coin("uact", "7"))...), encodeLengthDelimited(3, coin("uact", "5"))...)
	if _, err := decodeCosmosMessage(typeMsgGrant, grant(clash), false); !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("DEFECT: spend_limits naming uact twice was accepted: %v", err)
	}
	noScope := append(encodeLengthDelimited(1, coin("uakt", "0")), encodeLengthDelimited(3, coin("uact", "5"))...)
	if _, err := decodeCosmosMessage(typeMsgGrant, grant(noScope), false); !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "scopes is empty") {
		t.Fatalf("DEFECT: a DepositAuthorization with no scope was accepted: %v", err)
	}
}

// AN EMPTY spend_limit IS AN UNLIMITED FEE ALLOWANCE. It parses with no amounts; policy refuses it
// (the "an unlimited fee allowance" row of TestEachConsoleDimensionIsRefusedUnderItsRule).
func TestAnUnlimitedBasicAllowanceParsesWithNoAmounts(t *testing.T) {
	allowance := append(append(encodeString(1, fixtureFunding), encodeString(2, fixtureUser)...),
		encodeLengthDelimited(3, append(encodeString(1, typeBasicAllowance), encodeLengthDelimited(2, encodeLengthDelimited(2, encodeTopVarint(1, 1)))...))...)
	got, err := decodeCosmosMessage(typeMsgGrantAllowance, allowance, false)
	if err != nil || len(got.Amounts) != 0 || got.Authorization != typeBasicAllowance {
		t.Fatalf("an unlimited BasicAllowance parsed as %+v, %v", got, err)
	}
}

// A repeated Any.type_url is refused: it was last-wins, so the parser could dispatch on one type
// while another reader acted on the other.
func TestAnAnyWithTwoTypeURLsIsRefused(t *testing.T) {
	_, value, auth := splitFixture(t, consoleFixture(t, "msgrevokeallowance"))
	anyBytes := append(append(encodeString(1, "/cosmos.bank.v1beta1.MsgSend"), encodeString(1, typeMsgRevokeAllowance)...), encodeLengthDelimited(2, value)...)
	_, err := ParseCosmosSignDoc(canonicalSignDocBytes(encodeLengthDelimited(1, anyBytes), auth, "akashnet-2", 42))
	if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "Any.type_url appears twice") {
		t.Fatalf("DEFECT: an Any with two type_urls was not refused: %v", err)
	}
}
