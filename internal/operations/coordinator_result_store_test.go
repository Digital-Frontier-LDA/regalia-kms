package operations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/envelope"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/executor"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
)

// drillStateEpoch is the state epoch the drill's engine stamps into a reservation
// at the read immediately before its commit: the source answers it once — the
// engine's read — and a different epoch after, the one a read at the store's
// write would take.
const drillStateEpoch = int64(42)

// storeDrillEngine is a real policy engine over a real FileState journal, admitting
// exactly the reference Cosmos transaction, the way realEngineCoordinator's policy
// does: the reservation the drill signs is a committed one, with the journal's
// sequence behind it. The engine stamps the fencing epoch from a fixed source, as
// the daemon's does from the site's lease — and the state epoch from a source it
// reads once, at the reservation, the way the daemon's reads it from the lease
// facts the state gate judges.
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
	// THE STATE EPOCH IS CAPTURED AT THE RESERVATION, NOT AT THE WRITE: the source
	// answers the commit's epoch once — the engine's read, at the reservation — and
	// a different epoch after, the one a read at the store's write would take. An
	// entry that holds the commit's epoch holds it because the engine captured it
	// there.
	var stateEpochReads int
	engine.SetStateEpochSource(func(context.Context) int64 {
		stateEpochReads++
		if stateEpochReads == 1 {
			return drillStateEpoch
		}
		return drillStateEpoch + 1
	})
	return engine
}

// A VERIFIED RESULT IS PERSISTED AT THE MOMENT IT IS VERIFIED, AND IT OUTLIVES THE
// REFUSAL THAT WITHHELDS IT AND THE RESTART THAT FOLLOWS (the design's P9, held by
// the store). The signature the card made and the verification passed is on the
// journal's disk, under the reservation's key, with the two epoch facts the lease
// named when read immediately before the reservation's commit — and with it the
// created marker, non-secret, the entry's key facts and nothing of the result —
// read back after the state is closed and reopened, which is the daemon restart.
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
	// THE ZEROING THE REFUSAL OWNS IS PROVEN ON THE CARD'S OWN SLICE: the
	// capture keeps the exact answer the card made, and the refusal's zeroing
	// runs on it — a build that dropped the zeroing leaves the signature
	// standing, and this assertion is the one that goes red.
	hardware := &captureHardware{inner: card}
	recorder := &fakeAudit{}
	// P9: admitted at every check the daemon makes, refused at the last — the gate
	// asked after the "success" record is acknowledged, before the output is handed
	// back.
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, false}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, engine, recorder,
		admission.NewRunner(gate, directRunner{}), hardware, "sha256:policy", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	coordinator.RequireAdmission(gate)
	coordinator.SetResultStore(state)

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
	// THE REFUSAL ZEROES WHAT IT WITHHOLDS: the card's exact answer slice — the
	// signature the gate's last check refused to hand back — is zeroed with the
	// refusal, in the goroutine that owns it.
	var signature *capturedCall
	for i := range hardware.calls {
		if hardware.calls[i].operation == "sign" {
			signature = &hardware.calls[i]
		}
	}
	if signature == nil {
		t.Fatal("the card signed nothing: the drill did not reach the token")
	}
	if !bytesAreZero(signature.output) {
		t.Fatalf("the P9 refusal did not zero the signature it withheld: %v", signature.output)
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
			ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Sequence: &transaction.Sequence,
			Purpose:  request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: cosmosContentType,
			ExpiresAt:   request.Context.ExpiresAt,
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
		entry.FencingEpoch != 9 || entry.StateEpoch != drillStateEpoch {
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
	// THE ZEROING THE REFUSAL OWNS IS PROVEN ON THE TOKEN'S OWN SLICE: the
	// capture keeps the exact answer the token made, and the refusal's zeroing
	// runs on it — a build that dropped the zeroing leaves the secret standing,
	// and this assertion is the one that goes red.
	hardware := &captureHardware{inner: &fakeHardware{output: []byte("the-secret-plaintext")}}
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, false}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route},
		&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
		recorder, admission.NewRunner(gate, directRunner{}), hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.RequireAdmission(gate)
	coordinator.SetResultStore(state)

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
	// THE REFUSAL ZEROES THE SECRET IT WITHHOLDS: the exact slice the token
	// handed back is zeroed with the refusal, in the goroutine that owns it.
	var secret *capturedCall
	for i := range hardware.calls {
		if hardware.calls[i].operation == "release-secret" {
			secret = &hardware.calls[i]
		}
	}
	if secret == nil {
		t.Fatal("the token answered nothing: the drill did not reach it")
	}
	if !bytesAreZero(secret.output) {
		t.Fatalf("the P9 refusal did not zero the secret it withheld: %v", secret.output)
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
			ObjectID: request.ObjectID, Operation: "release-secret", Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Purpose: request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: DataKeyContentType,
			ExpiresAt:   request.Context.ExpiresAt,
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
// "success" is written. The failure is the entry's own: a directory stands at the
// entry's name, so its rename cannot commit — a known failure, nothing renamed —
// while the marker has committed first and stands beside no entry: the marker-
// first order's third red, held here the way the store's own tests hold it.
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
	// THE ZEROING THE REFUSAL OWNS IS PROVEN ON THE CARD'S OWN SLICE: the
	// capture keeps the exact answer the card made, and the refusal's zeroing
	// runs on it — a build that dropped the zeroing leaves the verified
	// signature standing, and this assertion is the one that goes red.
	hardware := &captureHardware{inner: card}
	recorder := &fakeAudit{}
	// Admitted at every check: the refusal must come from the write itself, not from
	// the gate.
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, engine, recorder,
		admission.NewRunner(gate, directRunner{}), hardware, "sha256:policy", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	coordinator.RequireAdmission(gate)
	coordinator.SetResultStore(state)

	request := cosmosRequest(cosmosFixture(t))
	request.Context.ExpiresAt = now.Add(30 * time.Second)

	// THE ENTRY'S WRITE FAILS AT ITS OWN RENAME: a directory stands at the entry's
	// name, so the rename cannot commit — a known failure, nothing renamed — while
	// the marker commits first and stands beside it. The entry's name is the
	// reservation's key: stand a control entry under it to learn the name, collect
	// the control, and stand the directory where the entry must go.
	payloadDigest := sha256.Sum256(request.Data)
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Sequence: &transaction.Sequence,
			Purpose:  request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: cosmosContentType,
			ExpiresAt:   request.Context.ExpiresAt,
		},
		Result: []byte("the control entry"),
	}
	if err := state.StoreResult(context.Background(), match); err != nil {
		t.Fatal(err)
	}
	key := ""
	names, err := os.ReadDir(path + ".results")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if !strings.HasSuffix(name.Name(), ".created") {
			key = name.Name()
		}
	}
	if key == "" {
		t.Fatal("the control entry left no entry name to learn")
	}
	if err := os.Remove(path + ".results/" + key); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".results/" + key + ".created"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".results/"+key, 0o700); err != nil {
		t.Fatal(err)
	}

	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "BACKEND_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want a retryable 503 BACKEND_UNAVAILABLE", result, err)
	}
	if result.Data != nil {
		t.Fatal("a refused operation returned the verified signature")
	}
	// THE REFUSED WRITE ZEROES THE VERIFIED SIGNATURE: the card's exact answer
	// slice dies with the refusal, in the callback that owns it.
	var signature *capturedCall
	for i := range hardware.calls {
		if hardware.calls[i].operation == "sign" {
			signature = &hardware.calls[i]
		}
	}
	if signature == nil {
		t.Fatal("the card signed nothing: the drill did not reach the token")
	}
	if !bytesAreZero(signature.output) {
		t.Fatalf("the refused store write did not zero the verified signature it withheld: %v", signature.output)
	}
	if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "store-write-failed" {
		t.Fatalf("audit outcomes = %v, want authorized then store-write-failed — no success for a result that is not stored", got)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	// THE MARKER STANDS, BESIDE NO ENTRY: it committed before the entry's write was
	// attempted, and the entry's failure does not remove it — the leftover that
	// blocks a void, read back after the daemon restart.
	if _, err := reopened.ReadResultStoreMarker(match); err != nil {
		t.Fatalf("the marker did not stand beside no entry: %v", err)
	}
	if _, err := reopened.ReadResultStoreEntry(match); err == nil {
		t.Fatal("a failed write left an entry to be read back")
	}
	// The store holds exactly the obstructing directory and the marker beside it:
	// no torn file, no cleanup.
	names, err = os.ReadDir(path + ".results")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || !names[0].IsDir() || names[0].Name() != key || names[1].Name() != key+".created" {
		t.Fatalf("the store holds %v, want the directory at the entry's name and the marker beside it", names)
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
			ObjectID: request.ObjectID, Operation: "wrap", Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Purpose: request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: DataKeyContentType,
			EnvelopeAAD: aad,
			ExpiresAt:   request.Context.ExpiresAt,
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

// THE TIMED-OUT WRAP READS NO REQUEST BUFFER THE HANDLER ZEROES: the wrap
// whose timeout won still runs in its goroutine after the response, and the
// handler zeroes the request's buffers right after Execute returns — on the
// code that copied the seal facts from the request's own slices inside the
// late callback, that copy read the bytes the handler's zero was writing, and
// the race detector names the pair. The fix is the clone in Execute, before
// the run: the entry binds the copy the request is made from, and the
// callback never reads the request's buffers after the token's answer. The
// zero runs in the test's own goroutine, the way handler.go's defers run after
// the response, and the token is released in the other: the copy the old code
// made in the late callback is unordered with the zero, and the detector needs
// no more than that — and the wait on the zero's own completion at the end is
// what makes the pair certain, not a guess at the scheduler.
func TestATimedOutWrapReadsNoRequestBufferTheHandlerZeroes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	wrapped := []byte("the wrapped key the late token made")
	retainedWrapped := append([]byte(nil), wrapped...)
	hold := make(chan struct{})
	var holdOnce sync.Once
	release := func() { holdOnce.Do(func() { close(hold) }) }
	t.Cleanup(release)
	hardware := &lateHardware{hold: hold, answer: wrapped}
	recorder := &fakeAudit{}
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true, true, true, true}}
	done := make(chan struct{})
	executor := executor.New(1, 30*time.Millisecond)
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: guardRoute()},
		&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
		recorder, &doneWatcher{inner: admission.NewRunner(gate, executor), done: done}, hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.SetResultStore(state)

	aad := []byte("the envelope context the wrap binds to")
	request := operationRequest()
	request.Operation = "wrap"
	request.Data = []byte("the plaintext key the wrap wraps")
	request.EnvelopeAAD = aad
	// THE HANDLER ZEROES THESE BUFFERS AFTER THE RESPONSE: retain them before
	// the run, the way the entry retained its own copies.
	retainedData := append([]byte(nil), request.Data...)
	retainedAAD := append([]byte(nil), aad...)
	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "DEADLINE_EXCEEDED" || failure.Status != http.StatusGatewayTimeout || !failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want the timeout: a retryable 504 DEADLINE_EXCEEDED", result, err)
	}
	if result.Data != nil {
		t.Fatal("a timed-out operation returned the result")
	}
	// THE HANDLER ZEROES THE REQUEST'S BUFFERS RIGHT AFTER THE RESPONSE: zero
	// them now in the test's own goroutine, the way handler.go's defers run —
	// and release the token in the other, so the late callback's own acts run
	// against the buffers as they are being zeroed.
	zeroed := make(chan struct{})
	go func() {
		zero(request.Data)
		zero(request.EnvelopeAAD)
		zero(request.SealDataKey)
		zero(request.SealNonce)
		zero(request.SealCiphertext)
		close(zeroed)
	}()
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the late callback never returned")
	}
	<-zeroed
	// THE LATE WRITE STORES THE VERIFIED RESULT ANYWAY: the timeout refused
	// the delivery, not the durability — the wrap's result is storable, and
	// the write takes the operation's context without its deadline, under its
	// own. The entry stands intact beside the journal — on its own copies of
	// the buffers the handler zeroed — and the marker beside it.
	payloadDigest := sha256.Sum256(retainedData)
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Purpose: request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: DataKeyContentType,
			EnvelopeAAD: retainedAAD,
			ExpiresAt:   request.Context.ExpiresAt,
		},
	}
	entry, err := state.ReadResultStoreEntry(match)
	if err != nil {
		t.Fatalf("the verified result was lost to the caller's deadline: %v", err)
	}
	if !bytes.Equal(entry.Result, retainedWrapped) {
		t.Fatalf("the stored result = %q, want the wrap's answer — stored intact, not zeroed nor partial", entry.Result)
	}
	if !bytes.Equal(entry.EnvelopeAAD, retainedAAD) {
		t.Fatalf("the stored entry's AAD read zeroed after the handler's zeroing: it stood on the request's slices")
	}
	if _, err := state.ReadResultStoreMarker(match); err != nil {
		t.Fatalf("the marker did not stand beside the entry: %v", err)
	}
	if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "backend-failed" {
		t.Fatalf("audit outcomes = %v, want authorized then the timeout's own record — no success for a delivery the deadline refused", got)
	}
}

// lateHardware is a token that blocks its first answer on a channel the test
// holds: the operation that signs after the deadline. It returns the exact
// slice the test names — answer, not a copy — because the assertion is on
// those bytes: zeroed or not, after the run.
type lateHardware struct {
	hold   chan struct{}
	answer []byte
}

func (h *lateHardware) Execute(_ context.Context, _ registry.Route, _ string, _ string, _ string, _ []byte, _ []byte) ([]byte, string, error) {
	<-h.hold
	return h.answer, "application/octet-stream", nil
}

// capturedCall is one hardware answer the test holds the reference to: the
// exact slice the token returned, as it stands after the run — the zeroing a
// test cannot prove on a slice it never saw.
type capturedCall struct {
	operation string
	output    []byte
}

// captureHardware runs the inner hardware and keeps each answer's exact slice,
// so a test can assert on the bytes the token made after the run. The receiver
// is a pointer: the coordinator boxes the value it is given in its Hardware
// field, and a value receiver's appends would stand in the box's copy, never
// in the variable the test reads.
type captureHardware struct {
	inner Hardware
	calls []capturedCall
}

func (h *captureHardware) Execute(ctx context.Context, route registry.Route, operation, format, contentType string, data, aad []byte) ([]byte, string, error) {
	output, outputType, err := h.inner.Execute(ctx, route, operation, format, contentType, data, aad)
	if err == nil && output != nil {
		h.calls = append(h.calls, capturedCall{operation: operation, output: output})
	}
	return output, outputType, err
}

func bytesAreZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

// doneWatcher is the test's own runner: it runs the runner the coordinator is
// built with — the daemon's own admission runner over a real executor — and
// closes done when the operation's callback returns, after the callback's own
// last act with its buffer (the late zeroing, or the handoff's transfer under
// the lock). The executor's timeout returns before the callback does, so done
// is the callback's completion, not the runner's, and the test's wait on it
// is the happens-before edge a poll of the buffer's bytes never had: the
// zeroing the test asserts ran before done closed, in the callback's goroutine.
type doneWatcher struct {
	inner Runner
	done  chan struct{}
}

func (w *doneWatcher) Run(ctx context.Context, operation func(context.Context) error) error {
	return w.inner.Run(ctx, func(ctx context.Context) error {
		err := operation(ctx)
		close(w.done)
		return err
	})
}

// THE LATE SECRET IS ZEROED IN THE CALLBACK'S OWN GOROUTINE, ON THE EXACT SLICE
// THE BACKEND RETURNED: the executor's timeout does not end the operation's
// goroutine — a release-secret whose token answers after the deadline still
// runs, and its secret is zeroed where it is owned: nothing hands it back
// (Execute has given up), nothing else will zero it, and nothing is stored for
// an operation the store never holds. The runner is the daemon's own — a real
// executor under a short timeout — so this is the race the handoff fixes:
// without it the late callback writes the shared outer variables Execute
// already read, and -race names both.
func TestALateSecretBearingOutputIsZeroedInTheCallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	route := sealRoute()
	ciphertext, nonce, dataKey := assembleSealInputs(t, route, []byte("the secret"))
	sealed, err := envelope.SealAssembled(context.Background(), copyWrapper{backend: "nitrokey-pkcs11"},
		envelope.KeyRef{Backend: "nitrokey-pkcs11", ID: route.ObjectID, Version: "k1"},
		route.ObjectID, envelope.ReleaseContext(route.ObjectID, route.Purpose, route.Environment),
		ciphertext, nonce, dataKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := sealed.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	secret := []byte("the secret the token made")
	hold := make(chan struct{})
	var holdOnce sync.Once
	release := func() { holdOnce.Do(func() { close(hold) }) }
	t.Cleanup(release)
	hardware := &lateHardware{hold: hold, answer: secret}
	recorder := &fakeAudit{}
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true, true, true, true}}
	done := make(chan struct{})
	executor := executor.New(1, 30*time.Millisecond)
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route},
		&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
		recorder, &doneWatcher{inner: admission.NewRunner(gate, executor), done: done}, hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.SetResultStore(state)

	request := operationRequest()
	request.Operation = "release-secret"
	request.Data = encoded
	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "DEADLINE_EXCEEDED" || failure.Status != http.StatusGatewayTimeout || !failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want the timeout: a retryable 504 DEADLINE_EXCEEDED", result, err)
	}
	if result.Data != nil {
		t.Fatal("a timed-out operation returned the secret")
	}
	// THE LATE RUN HAS ANSWERED: release the token, and wait for the callback's
	// own completion — done closes after the callback's last act with its
	// buffer, the zeroing this test asserts — so the assertion reads the slice
	// it zeroed with a happens-before edge, not a poll of bytes the other
	// goroutine is still writing.
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the late callback never returned: its zeroing is its last act")
	}
	if !bytesAreZero(secret) {
		t.Fatalf("the late secret was not zeroed in the callback, on the slice the token handed back: %v", secret)
	}
	// NOTHING IS STORED FOR AN OPERATION THE STORE NEVER HOLDS — not even the
	// store's directory: the write is skipped for the operation's name, before
	// the directory is owed anything, and the late run owes it nothing.
	if _, err := os.Stat(path + ".results"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the store's directory stands after a late release-secret: the store never holds a secret, and it owes the directory nothing for one")
	}
	if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "backend-failed" {
		t.Fatalf("audit outcomes = %v, want authorized then the timeout's own record — no success, no release", got)
	}
}

// A VERIFIED RESULT IS NOT LOST TO THE CALLER'S DEADLINE (the design's P13,
// after verification): the sign whose timeout won still finishes in its
// goroutine, and the store's write does not take the run's ended context as
// its lifetime — it takes the operation's context without its cancellation
// or deadline, under its own bound. So the verified, storable result is
// either stored, no void standing for the reservation — the entry and its
// marker, intact, beside the journal — or refused by the void that does: the
// conditional commit's refusal, under the state's lock, not the deadline's.
// It is never dropped by a timeout the write does not belong to. The
// delivery still honours the original deadline: the 504 stands, the response
// carries nothing, and the buffer the token made dies in the callback. Under
// -race this is the race the handoff fixes: without it the late goroutine's
// write of the outer output races the timeout's read of it, and the detector
// names both.
func TestALateVerifiedResultIsStoredIntactOrRefusedByAStandingVoid(t *testing.T) {
	// lateSign runs the drill and returns its facts: a sign whose token
	// answers after the deadline, the void stood for its reservation where
	// named, the callback's own completion waited on, and the exact slice the
	// token made retained beside the one it zeroed.
	lateSign := func(t *testing.T, voidStands bool) (*policy.FileState, string, []byte, []byte, api.Request, *fakeAudit) {
		dir := t.TempDir()
		path := filepath.Join(dir, "policy-state.jsonl")
		state, err := policy.OpenFileState(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = state.Close() })

		signature := []byte("the verified signature the late token made")
		retained := append([]byte(nil), signature...)
		hold := make(chan struct{})
		var holdOnce sync.Once
		release := func() { holdOnce.Do(func() { close(hold) }) }
		t.Cleanup(release)
		hardware := &lateHardware{hold: hold, answer: signature}
		recorder := &fakeAudit{}
		gate := &scriptedAdmission{answers: []bool{true, true, true, true, true, true, true, true}}
		done := make(chan struct{})
		executor := executor.New(1, 30*time.Millisecond)
		coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: guardRoute()},
			&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
			recorder, &doneWatcher{inner: admission.NewRunner(gate, executor), done: done}, hardware, "sha256:policy", nil, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		coordinator.SetResultStore(state)

		request := operationRequest()
		request.Operation = "sign"
		result, err := coordinator.Execute(context.Background(), request)
		var failure *api.Failure
		if !errors.As(err, &failure) || failure.Code != "DEADLINE_EXCEEDED" || failure.Status != http.StatusGatewayTimeout || !failure.Retryable {
			t.Fatalf("Execute = %#v, %v; want the timeout: a retryable 504 DEADLINE_EXCEEDED", result, err)
		}
		if result.Data != nil {
			t.Fatal("a timed-out operation returned the signature")
		}
		// THE VOID STANDS BEFORE THE LATE WRITE REACHES IT: the reservation the
		// late write would land beside, voided — the conditional commit's own
		// ground, re-checked under the state's lock at the write.
		if voidStands {
			state.StandVoided(policy.Reservation{
				PolicyID: "sops", ObjectID: request.ObjectID, Principal: request.Principal, Nonce: request.Context.Nonce,
			})
		}
		// THE TOKEN ANSWERS AFTER THE DEADLINE: the operation's context is
		// ended, and the verified result meets the store's write — under the
		// write's own lifetime, not the run's ended context.
		release()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the late callback never returned")
		}
		return state, path, retained, signature, request, recorder
	}
	t.Run("no void stands: the result is stored intact", func(t *testing.T) {
		state, _, retained, signature, request, recorder := lateSign(t, false)
		payloadDigest := sha256.Sum256(request.Data)
		match := policy.ResultStoreEntry{
			ResultStoreMarker: policy.ResultStoreMarker{
				ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
				Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
				Purpose: request.Context.Purpose, Environment: request.Context.Environment,
				ContentType: DataKeyContentType,
				ExpiresAt:   request.Context.ExpiresAt,
			},
		}
		// THE VERIFIED RESULT LANDED: the write's lifetime is not the
		// run's ended context, so the deadline refused the delivery, not the
		// durability — the entry stands beside the journal, intact, and the
		// marker beside it.
		entry, err := state.ReadResultStoreEntry(match)
		if err != nil {
			t.Fatalf("the verified result was lost to the caller's deadline: %v", err)
		}
		if !bytes.Equal(entry.Result, retained) {
			t.Fatalf("the stored result = %q, want the signature it verified — stored intact, not zeroed nor partial", entry.Result)
		}
		if entry.Nonce != request.Context.Nonce || entry.PolicyID != "sops" || entry.ResultContentType != "application/octet-stream" {
			t.Fatalf("the stored entry = %#v, want the reservation it was verified under", entry)
		}
		if _, err := state.ReadResultStoreMarker(match); err != nil {
			t.Fatalf("the marker did not stand beside the entry: %v", err)
		}
		// THE DELIVERY STILL HONOURS THE DEADLINE: the response carried
		// nothing, and the buffer the token made died in the callback.
		if !bytesAreZero(signature) {
			t.Fatalf("the late signature was not zeroed in the callback, on the slice the token handed back: %v", signature)
		}
		if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "backend-failed" {
			t.Fatalf("audit outcomes = %v, want authorized then the timeout's own record — no success for a delivery the deadline refused", got)
		}
	})
	t.Run("a void stands: the write is refused, nothing lands", func(t *testing.T) {
		state, path, _, signature, request, recorder := lateSign(t, true)
		payloadDigest := sha256.Sum256(request.Data)
		match := policy.ResultStoreEntry{
			ResultStoreMarker: policy.ResultStoreMarker{
				ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
				Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
				Purpose: request.Context.Purpose, Environment: request.Context.Environment,
				ContentType: DataKeyContentType,
				ExpiresAt:   request.Context.ExpiresAt,
			},
		}
		// THE CONDITIONAL COMMIT REFUSES IT: a stored result beside a void is
		// the double execution the void exists to prevent — and the refusal
		// is the void's, under the state's lock, not the deadline's: the
		// write must still be refused where the void stands, once it no longer
		// dies on the run's ended context.
		if _, err := state.ReadResultStoreEntry(match); err == nil {
			t.Fatal("a verified result landed beside a standing void: the conditional commit was meant to refuse it")
		}
		if _, err := state.ReadResultStoreMarker(match); err == nil {
			t.Fatal("a marker landed beside a standing void")
		}
		if _, err := os.Stat(path + ".results"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the store's directory stands beside a standing void: the refusal writes nothing, not even the directory")
		}
		if !bytesAreZero(signature) {
			t.Fatalf("the late signature was not zeroed with the refusal, on the slice the token handed back: %v", signature)
		}
		if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "backend-failed" {
			t.Fatalf("audit outcomes = %v, want authorized then the timeout's own record — no success for a result the void refused", got)
		}
	})
}

// THE LATE HANDOFF THAT FINDS THE DRAIN ALREADY RUN LEAVES ITS BUFFER ZEROED,
// AND THE SLOT EMPTY: the timeout won — Execute drained the slot and answered
// the caller — and the callback's last act runs after it, with its context
// still live at its own check: the deadline had not fired when the callback
// read it, and the lock it takes next is the one the drain already ran. The
// drain leaves drained standing under that same lock, so the late transfer
// finds it, hands nothing over, and zeroes the buffer it holds: for a
// secret-bearing operation the buffer is stored nowhere, and this is its only
// zeroing. Without the fact the drain leaves, the check the callback ran
// outside the lock was answered by a drain that had already run, the fill
// landed in the slot the drain had drained, and the buffer it held — a secret
// a refused caller never received — stood unzeroed for the slot's life.
func TestALateHandoffFindsTheDrainAndZeroesItsOwnBuffer(t *testing.T) {
	handoff := &verifiedResultHandoff{}
	secret := []byte("the secret the late callback still holds")
	// THE DRAIN, AS EXECUTE RUNS IT ON THE TIMEOUT: the slot is still empty —
	// the late callback has not reached its transfer — and the drain stands
	// drained under the lock: the fact the late transfer is answered by.
	handoff.mu.Lock()
	output, _ := handoff.output, handoff.outputType
	handoff.output, handoff.outputType = nil, ""
	handoff.drained = true
	handoff.mu.Unlock()
	zero(output)

	// THE LATE CALLBACK'S LAST ACT: its context was live at its own check,
	// before the deadline — the transfer it runs now finds the drain.
	handOffVerifiedResult(context.Background(), handoff, secret, "application/octet-stream")

	// THE BUFFER DIES WITH THE RUN: zeroed by the callback that owns it, and
	// the slot holds nothing the drain did not already take.
	if !bytesAreZero(secret) {
		t.Fatalf("the late buffer was not zeroed by the callback that found the drain: %v", secret)
	}
	handoff.mu.Lock()
	leaked, leakedType := handoff.output, handoff.outputType
	handoff.mu.Unlock()
	if leaked != nil || leakedType != "" {
		t.Fatalf("the late handoff filled the slot the drain had already drained: %q", leakedType)
	}
}

// AN UNVERIFIED COSMOS SIGNATURE IS NEVER STORED (the design's P5, named in the
// design's test plan): the verifier's refusal is the write's refusal — the
// store's whole content is what the verification passed — no entry, no marker,
// no "success", the reservation standing behind it and nothing beside it. A
// build that moved the store before the verification is caught here: the
// signature would stand. And the signature the card made dies with the
// refusal, zeroed on the exact slice the card returned.
func TestAnUnverifiedCosmosSignatureIsNeverStored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	engine := storeDrillEngine(t, state, now)

	card := newCosmosCard(t)
	card.corrupt = true // the card's own answer fails the verification
	route := cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey())))
	hardware := &captureHardware{inner: card}
	recorder := &fakeAudit{}
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, engine, recorder,
		admission.NewRunner(gate, directRunner{}), hardware, "sha256:policy", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	coordinator.RequireAdmission(gate)
	coordinator.SetResultStore(state)

	request := cosmosRequest(cosmosFixture(t))
	request.Context.ExpiresAt = now.Add(30 * time.Second)
	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "INTERNAL" || failure.Status != http.StatusInternalServerError || failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want the unverified signature's own refusal: a 500, not retryable", result, err)
	}
	if result.Data != nil {
		t.Fatal("a refused operation returned the signature it refused")
	}
	if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "signature-unverified" {
		t.Fatalf("audit outcomes = %v, want authorized then signature-unverified — no success for a signature the verifier refused", got)
	}
	// NOTHING STANDS: the store holds no entry, no marker — not even the
	// store's directory — for a signature the verification did not pass: the
	// write is never attempted, so the directory is never owed.
	if _, err := os.Stat(path + ".results"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the store's directory stands for an unverified signature: the write is never attempted, and it owes the directory nothing")
	}
	// AND THE SIGNATURE DIES WITH THE REFUSAL: the card's exact answer slice is
	// zeroed — the verifier's refusal is the buffer's zeroing, in the goroutine
	// that owns it.
	var signature *capturedCall
	for i := range hardware.calls {
		if hardware.calls[i].operation == "sign" {
			signature = &hardware.calls[i]
		}
	}
	if signature == nil {
		t.Fatal("the card signed nothing: the drill did not reach the token")
	}
	if !bytesAreZero(signature.output) {
		t.Fatalf("the unverified signature was not zeroed with the refusal: %v", signature.output)
	}
}

// AN EMPTY OUTPUT STORES NOTHING (the design's P7, through Execute): an
// operation that reports success and produces nothing is refused as the
// empty-output refusal, and the store stands empty — no entry, no marker, not
// even the store's directory: an operation that produced nothing leaves no
// fact that one was attempted.
func TestAnEmptyOutputStoresNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	hardware := &fakeHardware{output: nil}
	recorder := &fakeAudit{}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: guardRoute()},
		&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
		recorder, directRunner{}, hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.SetResultStore(state)

	request := operationRequest()
	request.Operation = "sign"
	result, err := coordinator.Execute(context.Background(), request)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "INTERNAL" || failure.Status != http.StatusInternalServerError || failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want the empty-output refusal: a 500, not retryable", result, err)
	}
	if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "empty-output" {
		t.Fatalf("audit outcomes = %v, want authorized then empty-output", got)
	}
	// AN OPERATION THAT PRODUCED NOTHING OWES THE STORE NOTHING: the write is
	// skipped for the empty result, before the directory is owed anything —
	// not even the store's directory stands.
	if _, err := os.Stat(path + ".results"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the store's directory stands for an operation that produced nothing: the write is never attempted, and it owes the directory nothing")
	}
}

// A SEALED ENVELOPE'S ENTRY COPIES ITS SEAL, AND HOLDS NO DATA KEY: the entry
// stores the seal's nonce and ciphertext — the payload the approval committed
// to — and the result it opens, and it copies them, not aliases them: the
// handler zeroes the request's buffers after the response, and the stored
// entry must read intact after that zeroing, which it does because it stands
// on its own bytes. The data key is zeroed at the seal's assembly and never
// read again: it is checked out of the stored files' bytes, not assumed out
// of them. A build that stored the caller's slices is caught here: zero the
// buffers, read the entry back, and the entry that aliased them reads zero.
func TestASealedEnvelopeEntryCopiesItsSealAndHoldsNoDataKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	route := sealRoute()
	ciphertext, nonce, dataKey := assembleSealInputs(t, route, []byte("the secret itself"))
	// THE HANDLER ZEROES THE REQUEST'S BUFFERS AFTER THE RESPONSE: retain the
	// bytes before anything runs, and before the seal's assembly zeroes the
	// data key.
	retainedCiphertext := append([]byte(nil), ciphertext...)
	retainedNonce := append([]byte(nil), nonce...)
	retainedDataKey := append([]byte(nil), dataKey...)

	var captured *policy.ResultStoreEntry
	original := persistVerifiedResult
	persistVerifiedResult = func(ctx context.Context, store ResultStore, entry policy.ResultStoreEntry) error {
		// THE CAPTURE DEEP-COPIES THE RESULT: the write runs in its own
		// goroutine, which owns the entry it is given and zeroes the result it
		// carries once the write has run — the capture reads its own bytes,
		// not the goroutine's.
		capture := entry
		capture.Result = append([]byte(nil), entry.Result...)
		captured = &capture
		return original(ctx, store, entry)
	}
	t.Cleanup(func() { persistVerifiedResult = original })

	recorder := &fakeAudit{}
	hardware := &fakeHardware{output: []byte("wrapped-by-the-card")}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route},
		&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
		recorder, directRunner{}, hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.SetResultStore(state)

	request := sealRequest(route, ciphertext, nonce, dataKey)
	result, err := coordinator.Execute(context.Background(), request)
	if err != nil {
		t.Fatalf("seal-envelope = %v: the operation succeeds and the store is asked", err)
	}
	if captured == nil {
		t.Fatal("the store was never asked: the seal's result is the store's content")
	}
	retainedResult := append([]byte(nil), result.Data...)
	// THE PAYLOAD DIGEST STANDS IN THE MATCH KEY, AND IT IS FRAMED FROM THE
	// SEAL BUFFERS THE HANDLER ZEROES: retain it before the zeroing, the way
	// the write retained it — a digest computed after the zeroing would key
	// a different entry.
	payloadDigest := sha256.Sum256(approvalPayload(request))

	// THE HANDLER ZEROES THE REQUEST'S BUFFERS AND THE RESPONSE'S, AFTER THE
	// WRITE: zero them now, the way handler.go does in its defers — and the
	// stored entry must not have followed them to zero.
	zero(request.SealNonce)
	zero(request.SealCiphertext)
	zero(request.SealDataKey)
	zero(result.Data)

	if !bytes.Equal(captured.SealNonce, retainedNonce) {
		t.Fatal("the stored entry's seal nonce read zeroed: it aliased the request's buffer the handler zeroes")
	}
	if !bytes.Equal(captured.SealCiphertext, retainedCiphertext) {
		t.Fatal("the stored entry's seal ciphertext read zeroed: it aliased the request's buffer the handler zeroes")
	}
	if !bytes.Equal(captured.Result, retainedResult) {
		t.Fatal("the stored entry's result read zeroed: it aliased the response's buffer the handler zeroes")
	}

	// THE ENTRY READS BACK UNDER ITS OWN KEY, INTACT, AFTER THE ZEROINGS: the
	// file stands on its own bytes. The marker's content type is the request's
	// context (the match key's fact), not the served output type — the seal
	// request carries none, so it stands as the data key's.
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID: request.ObjectID, Operation: "seal-envelope", Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Purpose: request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: DataKeyContentType,
			SealNonce:   retainedNonce, SealCiphertext: retainedCiphertext,
			ExpiresAt: request.Context.ExpiresAt,
		},
	}
	entry, err := state.ReadResultStoreEntry(match)
	if err != nil {
		t.Fatalf("the store does not hold the sealed envelope under its key: %v", err)
	}
	if !bytes.Equal(entry.SealNonce, retainedNonce) || !bytes.Equal(entry.SealCiphertext, retainedCiphertext) ||
		!bytes.Equal(entry.Result, retainedResult) {
		t.Fatal("the entry read back zeroed after the handler's zeroings: it stood on the request's slices")
	}

	// NO DATA KEY IN ANY STORED FILE: the key is zeroed at the seal's assembly
	// and never read again; the store's two files are checked for its bytes, not
	// assumed clean.
	names, err := os.ReadDir(path + ".results")
	if err != nil || len(names) != 2 {
		t.Fatalf("the store holds %v, want the entry and its marker", names)
	}
	for _, name := range names {
		file, err := os.ReadFile(filepath.Join(path+".results", name.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(file, retainedDataKey) {
			t.Fatalf("the stored file %q holds the data key's bytes: the store holds the binding facts, never a key", name.Name())
		}
		// A []byte field marshals base64 in the entry's JSON: a key stored in
		// one stands encoded, not raw, so the check runs on the encoding too.
		if bytes.Contains(file, []byte(base64.StdEncoding.EncodeToString(retainedDataKey))) {
			t.Fatalf("the stored file %q holds the data key, base64: the store holds the binding facts, never a key", name.Name())
		}
	}
}

// THE STORE'S BUDGET BOUNDS THE CALLER'S WAIT, NOT THE WRITE: a write whose
// sync blocks while it holds the state's lock runs in its own goroutine —
// the context the write takes cannot wake that waiter, and no deadline can
// interrupt the sync that stands in the lock — and the caller waits for the
// outcome on a buffered channel, timed by the store's budget. On the budget
// the caller returns the write's own refusal: a retryable 503, the result
// zeroed, nothing delivered. The goroutine still finishes once the block
// clears: it owns the entry's private copy and the lock until it does, it
// writes the entry the refusal withheld from the caller — the design's
// ambiguous outcome, a stored result beside a refused operation — releases
// the lock, and its result drops into the buffered channel, where no one
// reads it. The lock is free for the next write.
func TestAWedgedStoreWriteRefusesWithinItsBudget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	// THE BUDGET, SHORT FOR THE TEST: the caller's wait is bounded by it.
	originalBudget := resultStoreWriteTimeout
	resultStoreWriteTimeout = 50 * time.Millisecond
	t.Cleanup(func() { resultStoreWriteTimeout = originalBudget })

	// THE WEDGED WRITE: the store's call blocks on a channel the test holds —
	// a sync that does not answer, in the middle of the locked write — and
	// stands in for any I/O the write runs while it holds the state's lock.
	original := persistVerifiedResult
	block := make(chan struct{})
	var blockOnce sync.Once
	release := func() { blockOnce.Do(func() { close(block) }) }
	t.Cleanup(release)
	persistVerifiedResult = func(ctx context.Context, store ResultStore, entry policy.ResultStoreEntry) error {
		<-block
		return original(ctx, store, entry)
	}
	t.Cleanup(func() { persistVerifiedResult = original })

	hardware := &captureHardware{inner: &fakeHardware{output: []byte("the verified signature the wedged write carried")}}
	recorder := &fakeAudit{}
	coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: guardRoute()},
		&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
		recorder, directRunner{}, hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.SetResultStore(state)

	request := operationRequest()
	request.Operation = "sign"
	started := time.Now()
	result, err := coordinator.Execute(context.Background(), request)
	elapsed := time.Since(started)
	// THE CALLER CAME BACK WITH THE REFUSAL, WHILE THE WRITE IS STILL WEDGED:
	// the release stands below, after this check, so a wait that ran to the
	// write's finish cannot have produced this refusal.
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "BACKEND_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		t.Fatalf("Execute = %#v, %v; want the wedged write's own refusal: a retryable 503 BACKEND_UNAVAILABLE", result, err)
	}
	if result.Data != nil {
		t.Fatal("a refused operation returned the signature it withheld")
	}
	if elapsed > 10*time.Second {
		t.Fatalf("the caller waited %v for the wedged write's outcome: the budget bounds the wait, and it is %v", elapsed, resultStoreWriteTimeout)
	}
	if got := outcomes(recorder); len(got) != 2 || got[0] != "authorized" || got[1] != "store-write-failed" {
		t.Fatalf("audit outcomes = %v, want authorized then store-write-failed — no success for a result the budget refused", got)
	}
	// THE REFUSAL ZEROES WHAT IT WITHHOLDS: the callback's own slice, in its
	// own goroutine.
	var signed *capturedCall
	for i := range hardware.calls {
		if hardware.calls[i].operation == "sign" {
			signed = &hardware.calls[i]
		}
	}
	if signed == nil {
		t.Fatal("the token signed nothing: the drill did not reach it")
	}
	if !bytesAreZero(signed.output) {
		t.Fatalf("the refused write did not zero the signature it withheld: %v", signed.output)
	}

	// THE WEDGED WRITE STILL FINISHES ONCE ITS BLOCK CLEARS: the goroutine
	// owns the entry's private copy and the lock until it does, and its
	// result drops into the buffered channel no one reads — so the entry it
	// withheld from the caller stands beside the refusal (the design's
	// ambiguous outcome), and the lock is free.
	payloadDigest := sha256.Sum256(request.Data)
	match := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce: request.Context.Nonce, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Purpose: request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: DataKeyContentType,
			ExpiresAt:   request.Context.ExpiresAt,
		},
	}
	release()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := state.ReadResultStoreEntry(match); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the wedged write never finished after its block cleared: the goroutine owns the write until it does")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// THE LOCK IS FREE: a second write takes it and stands, promptly — the
	// poll above read the store's lock after the first write released it, so
	// this one cannot wait on the goroutine that finished.
	second := policy.ResultStoreEntry{
		ResultStoreMarker: policy.ResultStoreMarker{
			ObjectID: request.ObjectID, Operation: request.Operation, Principal: request.Principal,
			Nonce: "nonce-the-second-write-names", PayloadSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
			Purpose: request.Context.Purpose, Environment: request.Context.Environment,
			ContentType: DataKeyContentType,
			ExpiresAt:   request.Context.ExpiresAt,
		},
		PolicyID: "sops",
		Result:   []byte("the second signature the free lock wrote"),
	}
	if err := state.StoreResult(context.Background(), second); err != nil {
		t.Fatalf("the second write could not take the state's lock after the wedged write finished: %v", err)
	}
}

// A SUCCESS THAT ANSWERS PAST THE BUDGET IS REFUSED, EVEN WHEN BOTH OUTCOMES
// STAND READY AT ONCE: the caller is held until the write has answered and
// the budget has run out, so the write's success and the budget's timer are
// both ready at the wait. A select picks either at random, so a build that
// judges the budget by its timer alone delivers some of these runs; the runs
// repeat so that such a build fails here with near certainty.
func TestASuccessPastTheStoreBudgetIsRefused(t *testing.T) {
	originalBudget := resultStoreWriteTimeout
	resultStoreWriteTimeout = 20 * time.Millisecond
	t.Cleanup(func() { resultStoreWriteTimeout = originalBudget })
	original := persistVerifiedResult
	t.Cleanup(func() { persistVerifiedResult = original })
	originalWait := beforeResultStoreWait
	t.Cleanup(func() { beforeResultStoreWait = originalWait })

	for run := 0; run < 64; run++ {
		dir := t.TempDir()
		state, err := policy.OpenFileState(filepath.Join(dir, "policy-state.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		written := make(chan struct{})
		persistVerifiedResult = func(ctx context.Context, store ResultStore, entry policy.ResultStoreEntry) error {
			defer close(written)
			return original(ctx, store, entry)
		}
		beforeResultStoreWait = func() {
			select {
			case <-written:
			case <-time.After(5 * time.Second):
				t.Error("the store's write did not answer within five seconds")
			}
			time.Sleep(2 * resultStoreWriteTimeout)
		}
		hardware := &captureHardware{inner: &fakeHardware{output: []byte("the verified signature that answered late")}}
		recorder := &fakeAudit{}
		coordinator, err := New(fakeAuthorizer{allowed: true}, &fakeRouter{route: guardRoute()},
			&fakePolicy{decision: policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}},
			recorder, directRunner{}, hardware, "sha256:policy", nil, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		coordinator.SetResultStore(state)
		request := operationRequest()
		request.Operation = "sign"
		result, err := coordinator.Execute(context.Background(), request)
		var failure *api.Failure
		if !errors.As(err, &failure) || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
			t.Fatalf("run %d: Execute = %#v, %v; want the budget's refusal: a retryable 503, nothing delivered", run, result, err)
		}
		if result.Data != nil {
			t.Fatalf("run %d: a refused operation returned the signature it withheld", run)
		}
		if err := state.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
