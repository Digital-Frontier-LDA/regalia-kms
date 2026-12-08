package operations

import (
	"bytes"
	"context"
	"testing"
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// regalia-kms-6sn, AC1 end to end: a SignDoc whose ModeInfo names an unsupported sign mode is
// refused before the token is called and with no account sequence reserved, through the real
// policy engine. The parser (internal/policy/cosmos.go) reads the mode before policy is evaluated
// and before anything is reserved, so the refusal stops the request at the parse boundary — the
// same boundary the malformed-document refusals above use. This proves the ordering, not just the
// refusal: a parser that accepted the mode would let the engine reserve the sequence and the
// token sign it.

// signModeDirectSecp256r1 is the secp256r1 direct sign mode: the canonical SIGN_MODE_DIRECT
// ModeInfo (single{mode: 1}) with the SignMode enum value 3, the identical document with one
// byte changed.
func signModeDirectSecp256r1(signDoc []byte) []byte {
	const direct = "\x0a\x02\x08\x01"
	const r1 = "\x0a\x02\x08\x03"
	return bytes.Replace(signDoc, []byte(direct), []byte(r1), 1)
}

func TestCosmosUnsupportedSignModeIsRefusedBeforeTheToken(t *testing.T) {
	// Parse the canonical fixture so the real engine admits it, then refuse the same document
	// with an unsupported sign mode.
	transaction, err := policy.ParseCosmosSignDoc(cosmosFixture(t))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("secp256r1 sign mode", func(t *testing.T) {
		card := newCosmosCard(t)
		// A PINNED route, so the refusal is decided at the sign-mode rule and not at the
		// unpinned signer-key-unbound check: a pinned binding signs with or without the SignDoc's
		// own key, which this fixture does not carry.
		coordinator, state, recorder, now := realEngineCoordinator(t, transaction, cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey()))), card)
		request := cosmosRequest(signModeDirectSecp256r1(cosmosFixture(t)))
		request.Context.ExpiresAt = now.Add(30 * time.Second)
		result, err := coordinator.Execute(context.Background(), request)
		failure, ok := err.(*api.Failure)
		if !ok || failure.Status != 400 || failure.Code != "INVALID_ARGUMENT" || len(result.Data) != 0 {
			t.Fatalf("DEFECT: an unsupported sign mode was not refused as malformed: err=%v, %d bytes, audit %v", err, len(result.Data), outcomes(recorder))
		}
		if len(card.calls) != 0 || len(state.reserved) != 0 {
			t.Fatalf("DEFECT: an unsupported sign mode reached the token (%v) or spent a sequence/reservation (%d)", card.calls, len(state.reserved))
		}
		if got := outcomes(recorder); len(got) != 1 || got[0] != "policy-cosmos-malformed" {
			t.Fatalf("audit outcomes = %v, want policy-cosmos-malformed", got)
		}
	})

	// The control: the SIGN_MODE_DIRECT fixture is signed and reserves exactly one sequence, so
	// the refusal above is about the sign mode and nothing else.
	t.Run("the direct sign mode still signs", func(t *testing.T) {
		card := newCosmosCard(t)
		coordinator, state, _, now := realEngineCoordinator(t, transaction, cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey()))), card)
		request := cosmosRequest(cosmosFixture(t))
		request.Context.ExpiresAt = now.Add(30 * time.Second)
		if _, err := coordinator.Execute(context.Background(), request); err != nil || len(state.reserved) != 1 || len(card.signed) != 1 {
			t.Fatalf("DEFECT: the SIGN_MODE_DIRECT fixture was not signed (err=%v, reservations %d, token %v)", err, len(state.reserved), card.signed)
		}
	})
}
