package operations

// THE SIGN PATH DISPATCHES BY CONTENT TYPE (regalia-kms-bze.8). A chain with no parser in this build
// is refused before policy, before any reservation and before the token; the Cosmos row keeps its
// digest (covered by cosmos_signature_test.go) and its refusal outcomes.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
)

// recordingToken keeps each operation and a COPY of the data it is handed, so a test can assert the
// exact bytes the token signed (no re-hash, no truncation), not only that it was called.
type recordingToken struct {
	calls []string
	data  [][]byte
}

func (token *recordingToken) Execute(_ context.Context, _ registry.Route, operation, _, _ string, data, _ []byte) ([]byte, string, error) {
	token.calls = append(token.calls, operation)
	token.data = append(token.data, append([]byte(nil), data...))
	return make([]byte, 64), "application/octet-stream", nil
}

func TestSolanaMessageIsRefusedBeforePolicyAndTheToken(t *testing.T) {
	token := &recordingToken{}
	route := registry.Route{ObjectID: "production-sops", Purpose: "sops-data-key", Environment: "production", Algorithm: "ed25519",
		PolicyID: "wallet", Binding: registry.Binding{DeviceID: "piv-1"}}
	recorder := &fakeAudit{}
	semantic := &fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "wallet", Rule: "allow"}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, semantic, recorder, directRunner{}, token, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	request := operationRequest()
	request.Operation, request.Format, request.ContentType, request.Data = "sign", "", policy.SolanaMessageContentType, make([]byte, 200)
	_, err = coordinator.Execute(context.Background(), request)
	failure, ok := err.(*api.Failure)
	if !ok || failure.Status != 400 || failure.Code != "INVALID_ARGUMENT" || failure.Retryable {
		t.Fatalf("a Solana message was not refused as INVALID_ARGUMENT: %v", err)
	}
	if len(token.calls) != 0 || semantic.calls != 0 {
		t.Fatalf("DEFECT: a chain this build cannot parse reached the token (%v) or policy (%d calls)", token.calls, semantic.calls)
	}
	if got := outcomes(recorder); len(got) != 1 || got[0] != "policy-chain-unsupported" {
		t.Fatalf("audit outcomes = %v, want policy-chain-unsupported", got)
	}
}

// The control: a digest sign on the same Ed25519 route is not chain content, so it is not parsed,
// reaches policy, and the token is handed the payload as sent.
func TestNonChainContentIsNotParsedOrRehashed(t *testing.T) {
	token := &recordingToken{}
	route := registry.Route{ObjectID: "production-sops", Purpose: "sops-data-key", Environment: "production", Algorithm: "ed25519",
		PolicyID: "wallet", Binding: registry.Binding{DeviceID: "piv-1"}}
	coordinator, _ := allowingCoordinator(t, route, token)
	request := operationRequest()
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = 0xa0 + byte(i) // nonzero and position-dependent: a re-hash or a reorder cannot match it
	}
	request.Operation, request.Format, request.ContentType, request.Data = "sign", "", "application/vnd.regalia.digest", append([]byte(nil), digest...)
	if _, err := coordinator.Execute(context.Background(), request); err != nil {
		t.Fatalf("a digest sign on an Ed25519 route was refused: %v", err)
	}
	if len(token.calls) != 1 || token.calls[0] != "sign" {
		t.Fatalf("token calls = %v, want one sign and no public-key read (no chain verification)", token.calls)
	}
	if !bytes.Equal(token.data[0], digest) {
		t.Fatalf("DEFECT: the token was handed %x, want the payload as sent %x (non-chain content must not be re-hashed)", token.data[0], digest)
	}
}

// The Cosmos row's signing input, pinned: the token is handed SHA-256 of the canonical SignDoc (the
// pre-hashed CKM_ECDSA input), never the SignDoc itself.
func TestCosmosSignDocReachesTheTokenAsItsSHA256(t *testing.T) {
	card := newCosmosCard(t)
	registered := secp256k1SPKI(card.signer.PubKey())
	signDoc := cosmosFixture(t)
	coordinator, recorder := allowingCoordinator(t, cosmosRoute(spkiPin(registered)), card)
	if _, err := coordinator.Execute(context.Background(), cosmosRequest(signDoc)); err != nil {
		t.Fatalf("a canonical SignDoc signed by the registered key was refused: %v (audit %v)", err, outcomes(recorder))
	}
	want := sha256.Sum256(signDoc)
	if len(card.signed) != 1 || !bytes.Equal(card.signed[0], want[:]) {
		t.Fatalf("DEFECT: the token was handed %x, want sha256(SignDoc) = %x", card.signed, want)
	}
}
