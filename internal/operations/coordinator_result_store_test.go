package operations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/envelope"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// storeDrillEngine is a real policy engine over a real FileState journal, admitting
// exactly the reference Cosmos transaction, the way realEngineCoordinator's policy
// does: the reservation the drill signs is a committed one, with the journal's
// sequence behind it. The engine stamps the fencing epoch from a fixed source, as
// the daemon's does from the site's lease.
func storeDrillEngine(t *testing.T, state *policy.FileState, now time.Time) *policy.Engine {
	t.Helper()
	transaction, err := policy.ParseCosmosSignDoc(cosmosFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	message, fee := transaction.Messages[0], transaction.Fee[0]
	engine, err := policy.New([]policy.Policy{{
		ID: "wallet", ObjectID: "production-sops", Purpose: "sops-data-key", Environment: "production",
		Operation: "sign", Algorithm: "secp256k1", ContentTypes: []string{cosmosContentType},
		MaxPayloadBytes: 10000, MaxFuture: time.Minute, Cosmos: &policy.CosmosPolicy{
			ChainIDs: []string{transaction.ChainID}, AccountNumbers: []uint64{transaction.AccountNumber},
			MessageTypes: []string{message.Type}, Sources: []string{message.Source}, Destinations: []string{message.Destination},
			MaxGasLimit: transaction.GasLimit, MaxFee: map[string]uint64{fee.Denom: fee.Amount},
			MaxPerTransaction: map[string]uint64{message.Amounts[0].Denom: message.Amounts[0].Amount},
			MaxPerDay:         map[string]uint64{message.Amounts[0].Denom: message.Amounts[0].Amount}},
	}}, state, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	const fencingEpoch = uint64(9)
	engine.SetEpochSource(func() uint64 { return fencingEpoch })
	return engine
}

// A VERIFIED RESULT IS PERSISTED AT THE MOMENT IT IS VERIFIED, AND IT OUTLIVES THE
// REFUSAL THAT WITHHELDS IT AND THE RESTART THAT FOLLOWS (the design's P9, held by
// the store). The signature the card made and the verification passed is on the
// journal's disk, under the reservation's key, with the two epoch facts in force at
// the commit — and with it the created marker, non-secret, the entry's key facts and
// nothing of the result — read back after the state is closed and reopened, which is
// the daemon restart.
func TestAVerifiedResultIsStoredBesideTheJournalAndSurvivesAReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	engine := storeDrillEngine(t, state, now)
	transaction, err := policy.ParseCosmosSignDoc(cosmosFixture(t))
	if err != nil {
		t.Fatal(err)
	}

	card := newCosmosCard(t)
	route := cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey())))
	recorder := &fakeAudit{}
	// P9: admitted at every check the daemon makes, refused at the last — the gate
	// asked after the "success" record is acknowledged, before the output is handed
	// back.
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, false}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, engine, recorder,
		admission.NewRunner(gate, directRunner{}), card, "sha256:policy", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	coordinator.RequireAdmission(gate)
	coordinator.SetResultStore(state)
	const stateEpoch = int64(42)
	coordinator.SetStateEpochSource(func(context.Context) int64 { return stateEpoch })

	request := cosmosRequest(cosmosFixture(t))
	request.Context.ExpiresAt = now.Add(30 * time.Second)
	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want the P9 refusal: a retryable 503 DEPENDENCY_UNAVAILABLE", result, err)
	}
	if result.Data != nil {
		t.Fatal("a refused operation returned the signature it withheld")
	}
	if got := outcomes(recorder); len(got) != 3 || got[0] != "authorized" || got[1] != "success" || got[2] != "not-admitted" {
		t.Fatalf("audit outcomes = %v, want authorized, success, not-admitted", got)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatalf("the state did not reopen: %v", err)
	}
	defer reopened.Close()

	payloadDigest := sha256.Sum256(request.Data)
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID:          request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce:             request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Sequence:          &transaction.Sequence,
			Purpose:           request.Context.Purpose, Environment: request.Context.Environment,
			ContentType:       cosmosContentType,
			ExpiresAt:         request.Context.ExpiresAt,
		},
	}
	entry, err := reopened.ReadResultStoreEntry(match)
	if err != nil {
		t.Fatalf("the store does not hold the verified result after the reopen: %v", err)
	}
	if entry.Operation != "sign" || entry.Principal != request.Principal || entry.Nonce != request.Context.Nonce ||
		entry.PayloadSHA256 != hex.EncodeToString(payloadDigest[:]) ||
		entry.Sequence == nil || *entry.Sequence != transaction.Sequence ||
		entry.Purpose != request.Context.Purpose || entry.Environment != request.Context.Environment ||
		entry.ContentType != cosmosContentType ||
		len(entry.SealNonce) != 0 || len(entry.SealCiphertext) != 0 ||
		entry.FencingEpoch != 9 || entry.StateEpoch != stateEpoch {
		t.Fatalf("stored entry = %#v — every field of the match key, both epoch facts, must stand", entry)
	}
	if !entry.ExpiresAt.Equal(request.Context.ExpiresAt) {
		t.Fatalf("stored expiry %v, want the reservation's %v", entry.ExpiresAt, request.Context.ExpiresAt)
	}
	// A textbook r||s is 63 or 64 bytes: each half is at most 32, and a leading zero byte
	// anywhere is a one-in-a-hundred-thousand event, not a fact to assert on.
	if len(entry.Result) < 63 || len(entry.Result) > 64 || !textbookVerify(t, secp256k1SPKI(card.signer.PubKey()), request.Data, entry.Result) {
		t.Fatal("the stored result is not the verified signature")
	}
	if entry.ResultContentType != "application/octet-stream" {
		t.Fatalf("stored content type = %q", entry.ResultContentType)
	}
	// THE CREATED MARKER STANDS WITH IT, AFTER THE REOPEN: the entry's key facts and
	// nothing of the result — the result's bytes are not in the marker's file.
	marker, err := reopened.ReadResultStoreMarker(match)
	if err != nil {
		t.Fatalf("the store does not hold the created marker after the reopen: %v", err)
	}
	if marker.Nonce != request.Context.Nonce || marker.PayloadSHA256 != hex.EncodeToString(payloadDigest[:]) ||
		marker.Sequence == nil || *marker.Sequence != transaction.Sequence || !marker.ExpiresAt.Equal(request.Context.ExpiresAt) {
		t.Fatalf("stored marker = %#v — the entry's key facts must stand beside the entry", marker)
	}
	// The key is the reservation's: one field off finds nothing.
	noSequence := match
	noSequence.Sequence = nil
	if _, err := reopened.ReadResultStoreEntry(noSequence); err == nil {
		t.Fatal("an entry stood under a key that does not name the reservation's sequence")
	}
	wrongPayload := match
	wrongPayload.PayloadSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := reopened.ReadResultStoreEntry(wrongPayload); err == nil {
		t.Fatal("an entry stood under a key that does not name the reservation's payload")
	}
}

// copyWrapper is a wrapper that "wraps" by copying: the release drill needs an
// envelope SealAssembled will stand, not a key the hardware holds.
type copyWrapper struct{ backend string }

func (w copyWrapper) Backend() string { return w.backend }

func (w copyWrapper) WrapKey(_ context.Context, _ envelope.KeyRef, key, _ []byte) ([]byte, error) {
	return append([]byte(nil), key...), nil
}

func (w copyWrapper) UnwrapKey(_ context.Context, _ envelope.KeyRef, wrapped, _ []byte) ([]byte, error) {
	return append([]byte(nil), wrapped...), nil
}

// A SECRET-BEARING OPERATION WRITES NO ENTRY AND NO MARKER, EVER (the design's
// exclusion, held by the drill and by the store alike). The same drill as the
// sign's — the answer withheld at P9, the state closed and reopened — run for
// release-secret: the store stands empty after it. And the store's write refuses
// the operation's result by name, not by the omission of a call site, for every
// operation whose result is the secret.
func TestASecretBearingOperationWritesNoStoreEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)

	// The release routes to the KEK the envelope names, and the hardware answers with
	// the secret: the operation reaches the refusal only after it would have handed
	// the secret back, and that is the case the store must not touch.
	route := sealRoute()
	ciphertext, nonce, dataKey := assembleSealInputs(t, route, []byte("the secret"))
	sealed, err := envelope.SealAssembled(context.Background(), copyWrapper{backend: "nitrokey-pkcs11"},
		envelope.KeyRef{Backend: "nitrokey-pkcs11", ID: route.ObjectID, Version: "k1"},
		route.ObjectID, envelope.ReleaseContext(route.ObjectID, route.Purpose, route.Environment),
		ciphertext, nonce, dataKey, now)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := sealed.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	recorder := &fakeAudit{}
	hardware := &fakeHardware{output: []byte("the-secret-plaintext")}
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, false}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route},
		&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
		recorder, admission.NewRunner(gate, directRunner{}), hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.RequireAdmission(gate)
	coordinator.SetResultStore(state)
	coordinator.SetStateEpochSource(func(context.Context) int64 { return 42 })

	request := operationRequest()
	request.Operation = "release-secret"
	request.Data = encoded
	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want the P9 refusal: a retryable 503 DEPENDENCY_UNAVAILABLE", result, err)
	}
	if result.Data != nil {
		t.Fatal("a refused release returned the secret it withheld")
	}
	if got := outcomes(recorder); len(got) != 3 || got[0] != "authorized" || got[1] != "success" || got[2] != "not-admitted" {
		t.Fatalf("audit outcomes = %v, want authorized, success, not-admitted", got)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatalf("the state did not reopen: %v", err)
	}
	defer reopened.Close()

	payloadDigest := sha256.Sum256(encoded)
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID:          request.ObjectID, Operation: "release-secret", Principal: request.Principal,
			Nonce:             request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Purpose:           request.Context.Purpose, Environment: request.Context.Environment,
			ContentType:       DataKeyContentType,
			ExpiresAt:         request.Context.ExpiresAt,
		},
	}
	if entry, err := reopened.ReadResultStoreEntry(match); err == nil {
		t.Fatalf("the store holds an entry for a release-secret: %#v", entry)
	}
	if marker, err := reopened.ReadResultStoreMarker(match); err == nil {
		t.Fatalf("the store holds a created marker for a release-secret: %#v", marker)
	}
	if names, err := os.ReadDir(path + ".results"); err == nil && len(names) != 0 {
		t.Fatalf("the store's directory holds %v after a release-secret", names)
	}
	// And the write refuses them by name — the assertion in code, not just by
	// omission — for every operation whose result is the secret.
	for _, operation := range []string{"release-secret", "unwrap", "key-agreement"} {
		if err := state.StoreResult(context.Background(), policy.ResultStoreEntry{
			ResultStoreMarker: policy.ResultStoreMarker{Operation: operation},
			Result:            []byte("x"),
		}); err == nil {
			t.Fatalf("the store accepted a %s result: it must refuse the operations whose result is the secret", operation)
		}
	}
}

// A FAILED STORE WRITE AFTER VERIFICATION REFUSES THE OPERATION (the design's P16):
// the signature is verified, the write fails, and the operation is refused — the
// result is zeroed with the refusal, the trail records its own bounded outcome, no
// "success" is written, and nothing is stored: no entry, no marker. The write fails
// through the swappable function, restored with t.Cleanup — a KNOWN failure, before
// any rename: nothing is committed, so the drill's assertions about the disk are the
// known failure's answer. The write's ambiguous outcome (a rename committed before
// the failure, where the entry may stand) is the store's own, held by its own tests.
func TestAFailedResultStoreWriteRefusesTheOperation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	engine := storeDrillEngine(t, state, now)
	transaction, err := policy.ParseCosmosSignDoc(cosmosFixture(t))
	if err != nil {
		t.Fatal(err)
	}

	card := newCosmosCard(t)
	route := cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey())))
	recorder := &fakeAudit{}
	// Admitted at every check: the refusal must come from the write itself, not from
	// the gate.
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, engine, recorder,
		admission.NewRunner(gate, directRunner{}), card, "sha256:policy", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	coordinator.RequireAdmission(gate)
	coordinator.SetResultStore(state)
	coordinator.SetStateEpochSource(func(context.Context) int64 { return 42 })

	original := persistVerifiedResult
	persistVerifiedResult = func(context.Context, ResultStore, policy.ResultStoreEntry) error {
		return errors.New("the journal's disk is full")
	}
	t.Cleanup(func() { persistVerifiedResult = original })

	request := cosmosRequest(cosmosFixture(t))
	request.Context.ExpiresAt = now.Add(30 * time.Second)
	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "BACKEND_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want a retryable 503 BACKEND_UNAVAILABLE", result, err)
	}
	if result.Data != nil {
		t.Fatal("a refused operation returned the verified signature")
	}
	if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "store-write-failed" {
		t.Fatalf("audit outcomes = %v, want authorized then store-write-failed — no success for a result that is not stored", got)
	}
	if _, err := os.Stat(path + ".results"); !errors.Is(err, os.ErrNotExist) {
		names, readErr := os.ReadDir(path + ".results")
		if readErr == nil && len(names) != 0 {
			t.Fatalf("a failed write left %v in the store", names)
		}
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	payloadDigest := sha256.Sum256(request.Data)
	// The reservation's own key, the one the write would have stood under: nothing
	// reads back under it, entry or marker.
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID:          request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce:             request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Sequence:          &transaction.Sequence,
			Purpose:           request.Context.Purpose, Environment: request.Context.Environment,
			ContentType:       cosmosContentType,
			ExpiresAt:         request.Context.ExpiresAt,
		},
	}
	if _, err := reopened.ReadResultStoreEntry(match); err == nil {
		t.Fatal("a failed write left an entry to be read back")
	}
	if _, err := reopened.ReadResultStoreMarker(match); err == nil {
		t.Fatal("a failed write left a marker to be read back")
	}
}

// A WRAP'S RESULT IS BOUND TO THE ENVELOPE AAD IT WAS WRAPPED UNDER: the
// entry's match key records the request's AAD, so the entry reads back under
// it, and a match with a changed AAD — the result could not open under one —
// finds nothing.
func TestAWrapEntryIsBoundToItsEnvelopeAAD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	semantic := &fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}}
	recorder := &fakeAudit{}
	hardware := &fakeHardware{output: []byte("wrapped-key-bytes")}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: guardRoute()}, semantic, recorder, directRunner{},
		hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.SetResultStore(state)
	coordinator.SetStateEpochSource(func(context.Context) int64 { return 42 })

	aad := []byte("the-envelope-context")
	request := operationRequest()
	request.Operation = "wrap"
	request.Format = "regalia-envelope-v2"
	request.Data = []byte("the-plaintext-data-key")
	request.EnvelopeAAD = aad
	result, err := coordinator.Execute(context.Background(), request)
	if err != nil || string(result.Data) != "wrapped-key-bytes" {
		t.Fatalf("wrap = %#v, %v: the operation succeeds and the store is asked", result, err)
	}

	payloadDigest := sha256.Sum256(request.Data)
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID:          request.ObjectID, Operation: "wrap", Principal: request.Principal,
			Nonce:             request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Purpose:           request.Context.Purpose, Environment: request.Context.Environment,
			ContentType:       DataKeyContentType,
			EnvelopeAAD:       aad,
			ExpiresAt:         request.Context.ExpiresAt,
		},
	}
	entry, err := state.ReadResultStoreEntry(match)
	if err != nil {
		t.Fatalf("the store does not hold the wrap's result under its key: %v", err)
	}
	if !bytes.Equal(entry.EnvelopeAAD, aad) {
		t.Fatalf("stored AAD = %q, want the request's %q — the result opens only under it", entry.EnvelopeAAD, aad)
	}
	changed := append([]byte(nil), aad...)
	changed[0] ^= 0x01
	wrong := match
	wrong.EnvelopeAAD = changed
	if _, err := state.ReadResultStoreEntry(wrong); err == nil {
		t.Fatal("an entry matched a changed envelope AAD: the stored result cannot open under one")
	}
}
