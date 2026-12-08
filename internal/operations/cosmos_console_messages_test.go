package operations

// regalia-kms-bze.1 end to end, for every console funding-wallet message type: the upstream-generated
// SignDoc goes through the coordinator with the REAL policy engine under the console policy
// (internal/policy/testdata/cosmos-msgs/console-policy.json), is signed by a token holding a real
// secp256k1 key, verified by the daemon before success, and verified again here by a verifier that
// shares nothing with the signing path. And for every type, a malformed message and a policy
// refusal both stop before the token is called and before anything is reserved.
//
// regalia-kms-wx5y: MsgCreateCertificate is the one type whose committed fixture is a PLACEHOLDER: its
// owner is not valid bech32 and its cert and pubkey are the word "fixture", so the chain refuses it
// at its owner check and the parser refuses it before the token, asserted below. It therefore cannot
// be signed end to end; its accepted shape is covered by a runtime-built certificate in
// internal/policy (no key or PEM is committed). COSMOS-SUPPORT.md records the gap.

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

var consoleMessageFixtures = []string{
	"msggrant-depositauthorization", "msggrantallowance-basicallowance", "msgmintact", "msgaccountdeposit",
	"msgcreatedeployment", "msgexec-msgaccountdeposit", "msgrevoke", "msgrevokeallowance",
	"msgclosedeployment", "msgupdatedeployment", "msgcreatelease", "msgcreatecertificate",
}

var consoleSignNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func consoleMessageFixture(t *testing.T, name string) []byte {
	t.Helper()
	encoded, err := os.ReadFile(filepath.Join("..", "policy", "testdata", "cosmos-msgs", name+".hex"))
	if err != nil {
		t.Fatal(err)
	}
	signDoc, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	return signDoc
}

// consolePolicy is the console policy, moved onto the binding the fake router serves (cosmosRoute:
// production-sops, policy "wallet"); every Cosmos dimension is the file's own.
func consolePolicy(t *testing.T, change func(*policy.Policy)) policy.Policy {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "policy", "testdata", "cosmos-msgs", "console-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	policies, _, err := policy.Load(bytes.NewReader(raw))
	if err != nil || len(policies) != 1 {
		t.Fatalf("the console policy did not load as one policy: %v", err)
	}
	configured := policies[0]
	configured.ID, configured.ObjectID, configured.Purpose, configured.Environment = "wallet", "production-sops", "sops-data-key", "production"
	if change != nil {
		change(&configured)
	}
	return configured
}

func consoleCoordinator(t *testing.T, card *cosmosCard, configured policy.Policy) (*Coordinator, *recordingReservations, *fakeAudit) {
	t.Helper()
	state := &recordingReservations{}
	engine, err := policy.New([]policy.Policy{configured}, state, func() time.Time { return consoleSignNow })
	if err != nil {
		t.Fatal(err)
	}
	recorder := &fakeAudit{}
	route := cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey())))
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, engine, recorder, directRunner{}, card, "sha256:policy", nil, func() time.Time { return consoleSignNow })
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, state, recorder
}

func consoleSignRequest(signDoc []byte) api.Request {
	request := cosmosRequest(signDoc)
	request.Context.ExpiresAt = consoleSignNow.Add(30 * time.Second)
	return request
}

func TestEveryConsoleMessageTypeIsSignedAndVerifiedEndToEnd(t *testing.T) {
	for _, name := range consoleMessageFixtures {
		t.Run(name, func(t *testing.T) {
			// regalia-kms-wx5y: the committed certificate fixture is a placeholder the parser refuses
			// at the owner check (TestTheCertificateFixtureIsRefusedByTheOwnerCheckBeforeTheToken,
			// below); the accepted shape is a runtime-built certificate, which this hardware path
			// cannot commit.
			if name == "msgcreatecertificate" {
				t.Skip("placeholder certificate fixture: refused before the token, not signed")
			}
			signDoc := consoleMessageFixture(t, name)
			card := newCosmosCard(t)
			coordinator, state, recorder := consoleCoordinator(t, card, consolePolicy(t, nil))
			result, err := coordinator.Execute(context.Background(), consoleSignRequest(signDoc))
			if err != nil {
				t.Fatalf("DEFECT: the console policy's own %s was not signed: %v (audit %v)", name, err, outcomes(recorder))
			}
			if len(card.signed) != 1 || len(state.reserved) != 1 {
				t.Fatalf("token signed %d times and policy reserved %d times, want once each", len(card.signed), len(state.reserved))
			}
			if !textbookVerify(t, secp256k1SPKI(card.signer.PubKey()), signDoc, result.Data) {
				t.Fatalf("DEFECT: the %s signature does not verify against sha256 of the SignDoc under the token's key", name)
			}
			if got := outcomes(recorder); len(got) == 0 || got[len(got)-1] != "success" {
				t.Fatalf("audit outcomes = %v, want success last", got)
			}
		})
	}
}

func TestEveryConsoleMessageTypeIsRefusedBeforeTheToken(t *testing.T) {
	other := "akash1" + strings.Repeat("x", 38)
	for _, name := range consoleMessageFixtures {
		t.Run(name+"/an unknown field in the message", func(t *testing.T) {
			card := newCosmosCard(t)
			coordinator, state, recorder := consoleCoordinator(t, card, consolePolicy(t, nil))
			_, err := coordinator.Execute(context.Background(), consoleSignRequest(withUnknownMessageField(t, consoleMessageFixture(t, name))))
			failure, ok := err.(*api.Failure)
			if !ok || failure.Status != 400 || failure.Code != "INVALID_ARGUMENT" {
				t.Fatalf("DEFECT: a %s carrying an unknown field was not refused as malformed: %v", name, err)
			}
			if len(card.calls) != 0 || len(state.reserved) != 0 {
				t.Fatalf("DEFECT: a malformed %s reached the token (%v) or spent a reservation (%d)", name, card.calls, len(state.reserved))
			}
			if got := outcomes(recorder); len(got) != 1 || got[0] != "policy-cosmos-malformed" {
				t.Fatalf("audit outcomes = %v, want policy-cosmos-malformed", got)
			}
		})
		t.Run(name+"/a source the policy does not list", func(t *testing.T) {
			// regalia-kms-wx5y: the committed certificate fixture is a placeholder the parser refuses
			// at the owner check, before policy
			// (TestTheCertificateFixtureIsRefusedByTheOwnerCheckBeforeTheToken, below), so a policy
			// source-listing is never consulted for it. The other types parse to their policy.
			if name == "msgcreatecertificate" {
				t.Skip("placeholder certificate fixture is refused at parse, before policy")
			}
			card := newCosmosCard(t)
			coordinator, state, recorder := consoleCoordinator(t, card, consolePolicy(t, func(p *policy.Policy) { p.Cosmos.Sources = []string{other} }))
			if _, err := coordinator.Execute(context.Background(), consoleSignRequest(consoleMessageFixture(t, name))); err == nil {
				t.Fatalf("DEFECT: a %s from a source the policy does not list was signed", name)
			}
			if len(card.calls) != 0 || len(state.reserved) != 0 {
				t.Fatalf("DEFECT: a refused %s reached the token (%v) or spent a reservation (%d)", name, card.calls, len(state.reserved))
			}
			if got := outcomes(recorder); len(got) == 0 || got[len(got)-1] != "policy-DENIED:"+policy.RuleCosmosSource {
				t.Fatalf("audit outcomes = %v, want policy-DENIED:%s last", got, policy.RuleCosmosSource)
			}
		})
	}
}

// regalia-kms-wx5y: the committed certificate fixture is a placeholder, and the rule that refuses it
// is the owner check: the fixture's owner is `akash1` + 38 × `q`, which is not valid bech32, so the
// chain refuses the document at msgs.go:35-38 before it reaches a certificate rule, and so does this
// parser. Its cert and pubkey are placeholders too (the word "fixture"), which the certificate rules
// would refuse as well (internal/policy/cosmos_certificate_test.go). The fixture must stop before the
// token and before any reservation, with the malformed audit outcome: signing it would have spent a
// sequence the chain never moves at CheckTx.
func TestTheCertificateFixtureIsRefusedByTheOwnerCheckBeforeTheToken(t *testing.T) {
	fixture := consoleMessageFixture(t, "msgcreatecertificate")
	if _, err := policy.ParseCosmosSignDoc(fixture); err == nil ||
		!strings.Contains(err.Error(), "MsgCreateCertificate owner") {
		t.Fatalf("DEFECT: the fixture was not refused by the owner check: %v", err)
	}
	card := newCosmosCard(t)
	coordinator, state, recorder := consoleCoordinator(t, card, consolePolicy(t, nil))
	_, err := coordinator.Execute(context.Background(), consoleSignRequest(fixture))
	failure, ok := err.(*api.Failure)
	if !ok || failure.Status != 400 || failure.Code != "INVALID_ARGUMENT" {
		t.Fatalf("DEFECT: the placeholder certificate was not refused as malformed: %v", err)
	}
	if len(card.calls) != 0 || len(state.reserved) != 0 {
		t.Fatalf("DEFECT: a placeholder certificate reached the token (%v) or spent a reservation (%d)", card.calls, len(state.reserved))
	}
	if got := outcomes(recorder); len(got) != 1 || got[0] != "policy-cosmos-malformed" {
		t.Fatalf("audit outcomes = %v, want policy-cosmos-malformed", got)
	}
}

// A resource value the chain cannot decode (the #806 review, T1) is refused as malformed before the
// token and before any reservation: CheckTx would reject the transaction, and a sequence the KMS
// reserved for it would be spent. The generated fixture's CPU units, "100", become "1x0".
func TestAResourceValueTheChainCannotDecodeIsRefusedBeforeTheToken(t *testing.T) {
	signDoc := consoleMessageFixture(t, "msgcreatedeployment")
	needle := []byte("\x0a\x03100")
	if count := bytes.Count(signDoc, needle); count != 1 {
		t.Fatalf("the CPU units occur %d times in the fixture, want once", count)
	}
	malformed := bytes.Replace(signDoc, needle, []byte("\x0a\x031x0"), 1)
	card := newCosmosCard(t)
	coordinator, state, recorder := consoleCoordinator(t, card, consolePolicy(t, nil))
	_, err := coordinator.Execute(context.Background(), consoleSignRequest(malformed))
	failure, ok := err.(*api.Failure)
	if !ok || failure.Status != 400 || failure.Code != "INVALID_ARGUMENT" {
		t.Fatalf("DEFECT: CPU units the chain cannot decode were not refused as malformed: %v", err)
	}
	if len(card.calls) != 0 || len(state.reserved) != 0 {
		t.Fatalf("DEFECT: the undecodable deployment reached the token (%v) or spent a reservation (%d)", card.calls, len(state.reserved))
	}
	if got := outcomes(recorder); len(got) != 1 || got[0] != "policy-cosmos-malformed" {
		t.Fatalf("audit outcomes = %v, want policy-cosmos-malformed", got)
	}
}

// wireField is one top-level protobuf field of a fixture: its one-byte tag, and the value of a
// length-delimited field or the varint bytes of any other.
type wireField struct {
	tag     byte
	payload []byte
}

func readWireFields(t *testing.T, data []byte) []wireField {
	t.Helper()
	var fields []wireField
	for offset := 0; offset < len(data); {
		tag := data[offset]
		offset++
		if tag&0x80 != 0 {
			t.Fatal("a fixture field has a multi-byte tag")
		}
		start := offset
		var value uint64
		for shift := uint(0); ; shift += 7 {
			if offset >= len(data) || shift > 63 {
				t.Fatal("a fixture field has a truncated varint")
			}
			b := data[offset]
			offset++
			value |= uint64(b&0x7f) << shift
			if b&0x80 == 0 {
				break
			}
		}
		if tag&7 != 2 {
			fields = append(fields, wireField{tag: tag, payload: data[start:offset]})
			continue
		}
		end := offset + int(value)
		if end > len(data) {
			t.Fatal("a fixture field overruns its message")
		}
		fields = append(fields, wireField{tag: tag, payload: data[offset:end]})
		offset = end
	}
	return fields
}

func writeWireFields(fields []wireField) []byte {
	var out []byte
	for _, field := range fields {
		out = append(out, field.tag)
		if field.tag&7 == 2 {
			for length := uint64(len(field.payload)); ; length >>= 7 {
				if length < 0x80 {
					out = append(out, byte(length))
					break
				}
				out = append(out, byte(length)|0x80)
			}
		}
		out = append(out, field.payload...)
	}
	return out
}

// withUnknownMessageField appends field 15 (a varint) to the one message a fixture SignDoc carries and
// re-encodes the lengths around it, so the document is still canonical and only the message is wrong.
func withUnknownMessageField(t *testing.T, signDoc []byte) []byte {
	t.Helper()
	document := readWireFields(t, signDoc)
	if !bytes.Equal(writeWireFields(document), signDoc) || len(document) != 4 || document[0].tag != 0x0a {
		t.Fatal("the fixture does not round-trip through the test's own reader: the mutation would test other bytes")
	}
	body := readWireFields(t, document[0].payload)
	envelope := readWireFields(t, body[0].payload)
	if len(body) != 1 || len(envelope) != 2 || envelope[1].tag != 0x12 {
		t.Fatal("the fixture is not one Any of type_url and value")
	}
	envelope[1].payload = append(append([]byte(nil), envelope[1].payload...), 0x78, 0x01)
	body[0].payload = writeWireFields(envelope)
	document[0].payload = writeWireFields(body)
	return writeWireFields(document)
}
