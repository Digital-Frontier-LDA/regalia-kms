package operations

// THE SIGN PATH DISPATCHES BY CONTENT TYPE (regalia-kms-bze.8). A chain with no parser in this build
// is refused before policy, before any reservation and before the token; the Cosmos row keeps its
// digest (covered by cosmos_signature_test.go) and its refusal outcomes.

import (
	"context"
	"testing"
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
)

type recordingToken struct{ calls []string }

func (token *recordingToken) Execute(_ context.Context, _ registry.Route, operation, _, _ string, _, _ []byte) ([]byte, string, error) {
	token.calls = append(token.calls, operation)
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
	request.Operation, request.Format, request.ContentType, request.Data = "sign", "", "application/vnd.regalia.digest", make([]byte, 32)
	if _, err := coordinator.Execute(context.Background(), request); err != nil {
		t.Fatalf("a digest sign on an Ed25519 route was refused: %v", err)
	}
	if len(token.calls) != 1 || token.calls[0] != "sign" {
		t.Fatalf("token calls = %v, want one sign and no public-key read (no chain verification)", token.calls)
	}
}
