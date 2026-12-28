//go:build uyps_slice3

package operations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/approval"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/auth"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
)

const (
	retryID = "018f0000-0000-7000-8000-000000000002"
	otherID = "018f0000-0000-7000-8000-000000000008"
)

// Keep the real recorder and shipper. Change lease possession exactly when
// the record returns, or fail the local release append before it can commit.
type releaseAudit struct {
	*audit.Recorder
	t           *testing.T
	store       *releaseStore
	after       func(string)
	successID   string
	failRelease bool
	attempts    int
}

func (a *releaseAudit) Record(ctx context.Context, draft audit.Draft, remote bool) error {
	if draft.Outcome == "success" && a.successID != "" {
		// The trail verifier's negative twin changes only the success ID
		// before the recorder hashes the event.
		draft.RequestID = a.successID
	}
	if draft.Outcome == "release" {
		a.attempts++
		if !remote || !a.store.prepared {
			a.t.Errorf("release requires completed preparation and remote acknowledgement, prepared = %t, remote = %t", a.store.prepared, remote)
		}
		a.store.prepared = false
		if a.failRelease {
			return errors.New("release journal unavailable")
		}
	}
	err := a.Recorder.Record(ctx, draft, remote)
	if err == nil && a.after != nil {
		a.after(draft.Outcome)
	}
	return err
}

// Count entry into the durability step even when it would leave identical files.
type releaseStore struct {
	*policy.FileState
	lookups  int
	attempts int
	prepared bool
}

func (s *releaseStore) ReadResultStoreEntry(match policy.ResultStoreEntry) (policy.ResultStoreEntry, error) {
	s.lookups++
	return s.FileState.ReadResultStoreEntry(match)
}

// Execute can inspect ReadResultStoreEntry before the checks. Only
// PrepareRelease performs the locked lookup, sync and promotion.
func (s *releaseStore) PrepareRelease(ctx context.Context, key policy.ResultStoreMarker) (policy.ResultStoreEntry, error) {
	s.attempts++
	entry, err := s.FileState.PrepareRelease(ctx, key)
	s.prepared = err == nil
	return entry, err
}

type releasePolicy struct {
	*policy.Engine
	calls int
}

func (p *releasePolicy) Evaluate(ctx context.Context, request policy.Request) policy.Decision {
	p.calls++
	return p.Engine.Evaluate(ctx, request)
}

type releaseDrill struct {
	*Coordinator
	store      *releaseStore
	recorder   *releaseAudit
	collector  *committingCollector
	path       string
	journal    string
	results    string
	route      registry.Route
	rule       policy.Policy
	keys       *approval.KeySet
	semantic   *releasePolicy
	hardware   *captureHardware
	gate       *modeGate
	standby    *modeGate
	fence      uint64
	stateEpoch int64
	now        time.Time
	original   api.Request
	retry      api.Request
	match      policy.ResultStoreEntry
}

func newReleaseDrill(t *testing.T, operation string) *releaseDrill {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.journal")
	d := &releaseDrill{
		path: path, collector: &committingCollector{},
		journal: filepath.Join(dir, "audit.journal"), results: path + ".results", now: time.Now().UTC(),
		gate: &modeGate{ready: true}, standby: &modeGate{ready: true},
		fence: 9, stateEpoch: drillStateEpoch,
	}
	route := guardRoute()
	var sequence *uint64
	switch operation {
	case "cosmos", "approved":
		card := newCosmosCard(t)
		d.hardware = &captureHardware{inner: card}
		route = cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey())))
		d.original = cosmosRequest(cosmosFixture(t))
		tx, err := policy.ParseCosmosSignDoc(d.original.Data)
		if err != nil {
			t.Fatal(err)
		}
		sequence = &tx.Sequence
		message, fee := tx.Messages[0], tx.Fee[0]
		amount := message.Amounts[0]
		d.rule.Cosmos = &policy.CosmosPolicy{
			ChainIDs: []string{tx.ChainID}, AccountNumbers: []uint64{tx.AccountNumber},
			MessageTypes: []string{message.Type}, Sources: []string{message.Source}, Destinations: []string{message.Destination},
			MaxGasLimit: tx.GasLimit, MaxFee: map[string]uint64{fee.Denom: fee.Amount},
			MaxPerTransaction: map[string]uint64{amount.Denom: amount.Amount},
			MaxPerDay:         map[string]uint64{amount.Denom: amount.Amount},
		}
	case "seal-envelope":
		route = sealRoute()
		ciphertext, nonce, key := assembleSealInputs(t, route, []byte("seal this"))
		d.original = sealRequest(route, ciphertext, nonce, key)
		d.hardware = &captureHardware{inner: &fakeHardware{output: []byte("wrapped-by-the-card")}}
	case "sign", "wrap":
		d.hardware = &captureHardware{inner: &fakeHardware{output: []byte("verified result")}}
		d.original = operationRequest()
		d.original.Operation = operation
		d.original.Data = []byte("original bytes")
		d.original.ContentType = "application/octet-stream"
		d.original.Format = ""
		if operation == "wrap" {
			d.original.Format = "regalia-envelope-v2"
			d.original.ContentType = DataKeyContentType
			d.original.EnvelopeAAD = []byte("original binding")
		}
	default:
		t.Fatalf("unknown drill %q", operation)
	}
	d.original.Context.ExpiresAt = d.now.Add(30 * time.Second)
	r := d.original
	content := r.ContentType
	if content == "" {
		content = DataKeyContentType
	}
	d.route = route
	d.rule.ID, d.rule.ObjectID = route.PolicyID, route.ObjectID
	d.rule.Purpose, d.rule.Environment = route.Purpose, route.Environment
	d.rule.Operation, d.rule.Algorithm = r.Operation, route.Algorithm
	d.rule.ContentTypes = []string{content}
	d.rule.MaxPayloadBytes, d.rule.MaxFuture = 10000, time.Minute
	if operation == "approved" {
		keys, signers, ids := twoApprovers(t)
		d.keys, d.rule.RequiredApprovals, d.rule.Approvers = keys, len(ids), ids
		d.original.Approvals = approvalsHeader(t, approval.Binding{
			ObjectID: r.ObjectID, Purpose: r.Context.Purpose, Environment: r.Context.Environment,
			Nonce: r.Context.Nonce, ExpiresAt: r.Context.ExpiresAt, Payload: r.Data,
		}, signers, ids...)
	}
	d.retry = d.original
	d.retry.RequestID = retryID
	d.retry.SealDataKey = bytes.Clone(r.SealDataKey)
	digest := sha256.Sum256(approvalPayload(r))
	d.match.ResultStoreMarker = policy.ResultStoreMarker{
		ObjectID: r.ObjectID, Operation: r.Operation, Principal: r.Principal,
		Nonce: r.Context.Nonce, PayloadSHA256: hex.EncodeToString(digest[:]), Sequence: sequence,
		Purpose: r.Context.Purpose, Environment: r.Context.Environment, ContentType: content,
		SealNonce: r.SealNonce, SealCiphertext: r.SealCiphertext,
		EnvelopeAAD: r.EnvelopeAAD, ExpiresAt: r.Context.ExpiresAt,
	}
	d.open(t)
	return d
}

func (d *releaseDrill) open(t *testing.T) {
	t.Helper()
	state, err := policy.OpenFileState(d.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	recorder, err := audit.Open(d.journal, d.collector)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close() })
	d.store = &releaseStore{FileState: state}
	d.recorder = &releaseAudit{Recorder: recorder, t: t, store: d.store}
	clock := func() time.Time { return d.now }
	engine, err := policy.New([]policy.Policy{d.rule}, state, clock)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetEpochSource(func() uint64 { return d.fence })
	engine.SetStateEpochSource(func(context.Context) int64 { return d.stateEpoch })
	d.semantic = &releasePolicy{Engine: engine}
	d.Coordinator, err = New(fakeAuthorizer{allowed: true}, &fakeRouter{route: d.route}, d.semantic, d.recorder,
		admission.NewRunner(d.gate, directRunner{}), d.hardware, "sha256:policy", d.keys, clock)
	if err != nil {
		t.Fatal(err)
	}
	d.RequireAdmission(d.gate)
	d.SetPolicyHead(state.Head)
	d.SetResultStore(d.store)
	d.SetReleaseLease(d.standby, func(context.Context) (uint64, int64) { return d.fence, d.stateEpoch })
}

func (d *releaseDrill) restart(t *testing.T) {
	t.Helper()
	if err := d.recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.store.Close(); err != nil {
		t.Fatal(err)
	}
	d.open(t)
}

func (d *releaseDrill) events(t *testing.T) []audit.Event {
	t.Helper()
	events, err := audit.Verify(d.journal)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func (d *releaseDrill) stored(t *testing.T) policy.ResultStoreEntry {
	t.Helper()
	entry, err := d.store.ReadResultStoreEntry(d.match)
	if err != nil || len(entry.Result) == 0 || bytesAreZero(entry.Result) {
		t.Fatalf("no intact result under the original key, err = %v", err)
	}
	return entry
}

func (d *releaseDrill) execute(t *testing.T) policy.ResultStoreEntry {
	t.Helper()
	result, err := d.Execute(t.Context(), d.original)
	if err != nil || len(result.Data) == 0 {
		t.Fatalf("original operation failed, err = %v", err)
	}
	entry := d.stored(t)
	if !bytes.Equal(result.Data, entry.Result) {
		t.Fatal("original answer differs from the stored result")
	}
	return entry
}

func (d *releaseDrill) reask(t *testing.T, request api.Request) (api.Result, error) {
	t.Helper()
	calls, evaluations := len(d.hardware.calls), d.semantic.calls
	seq, hash := d.store.Head()
	d.store.prepared = false
	result, err := d.Execute(t.Context(), request)
	var f *api.Failure
	if errors.As(err, &f) && f.Code == "CONFLICT" {
		evaluations++
	}
	if d.semantic.calls != evaluations {
		t.Fatal("only a key mismatch should reach policy evaluation for these retries")
	}
	if n, h := d.store.Head(); n != seq || h != hash || len(d.hardware.calls) != calls {
		t.Fatal("the retry used the token or changed the reservation journal")
	}
	return result, err
}

func (d *releaseDrill) wantRefusal(t *testing.T, request api.Request, status int, code string) {
	t.Helper()
	steps, records := d.store.attempts, d.recorder.attempts
	result, err := d.reask(t, request)
	var f *api.Failure
	if !errors.As(err, &f) || f.Status != status || f.Code != code || f.Retryable != (status == http.StatusServiceUnavailable) || len(result.Data) != 0 {
		t.Fatalf("retry returned %d bytes, failure = %#v, want %d %s", len(result.Data), f, status, code)
	}
	if d.store.attempts != steps || d.recorder.attempts != records {
		t.Fatal("a refused precondition reached durability or the release record")
	}
}

type releaseReference struct {
	OriginalRequestID  string `json:"original_request_id"`
	AuthorizedSequence uint64 `json:"authorized_sequence"`
	ResultKey          string `json:"result_key"`
	NoSuccessRecorded  bool   `json:"no_success_recorded"`
}

func (d *releaseDrill) resultKey(t *testing.T) string {
	t.Helper()
	files, err := os.ReadDir(d.results)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[1].Name() != files[0].Name()+".created" {
		t.Fatalf("want exactly one entry and its marker, got %v", files)
	}
	return files[0].Name()
}

func (d *releaseDrill) wantDelivery(t *testing.T, entry policy.ResultStoreEntry) {
	t.Helper()
	before := len(d.events(t))
	steps, records := d.store.attempts, d.recorder.attempts
	result, err := d.reask(t, d.retry)
	if err != nil || !bytes.Equal(result.Data, entry.Result) || result.ContentType != entry.ResultContentType {
		t.Fatalf("retry did not return the stored bytes and content type, err = %v", err)
	}
	events := d.events(t)
	if len(events) != before+1 || d.store.attempts != steps+1 || d.recorder.attempts != records+1 {
		t.Fatal("one delivery must run one durability step and append one release")
	}
	event := events[before]
	var authorized uint64
	var success bool
	for _, prior := range events[:before] {
		if prior.RequestID == d.original.RequestID {
			switch prior.Outcome {
			case "authorized":
				authorized = prior.Sequence
			case "success":
				success = true
			}
		}
	}
	var ref releaseReference
	if event.Outcome != "release" || event.Decision != "allow" || event.RequestID != d.retry.RequestID ||
		event.Principal != d.original.Principal || event.ObjectID != d.original.ObjectID ||
		json.Unmarshal(event.Detail, &ref) != nil || ref.OriginalRequestID != d.original.RequestID ||
		authorized == 0 || ref.AuthorizedSequence != authorized || ref.ResultKey != d.resultKey(t) ||
		ref.NoSuccessRecorded != !success {
		t.Fatalf("release does not identify the original reservation, event = %#v", event)
	}
	committed := d.collector.committed()
	if len(committed) <= before || committed[before].Hash != event.Hash {
		t.Fatal("the collector did not confirm this release before delivery")
	}
}

// Coordinator.Execute must stop before FileState.PrepareRelease while the P9
// gate is closed. Recovering the runtime gate at the same epochs makes the retry safe.
func TestAClosedGateLeavesTheStoredSignatureUntouchedUntilTheLeaseIsRenewed(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	d.recorder.after = func(outcome string) {
		if outcome == "success" {
			d.gate.ready = false
		}
	}
	result, err := d.Execute(t.Context(), d.original)
	wantNotAdmitted(t, result, err)
	events := d.events(t)
	if len(events) != 3 || events[0].Outcome != "authorized" || events[1].Outcome != "success" || events[2].Outcome != "not-admitted" {
		t.Fatalf("did not reach the post-success refusal, events = %#v", events)
	}
	entry := d.stored(t)
	marker := filepath.Join(d.results, d.resultKey(t)+".created")
	before, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
	after, err := os.ReadFile(marker)
	if err != nil || !bytes.Equal(before, after) || !bytes.Equal(d.stored(t).Result, entry.Result) {
		t.Fatal("the closed gate changed the marker or stored signature")
	}
	d.gate.ready = true
	d.wantDelivery(t, entry)
}

// Coordinator.Execute needs a fresh acknowledged release even when the
// original success is already off-host.
func TestAReleaseRequiresBothLocalAppendAndRemoteAcknowledgement(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.execute(t)
	d.recorder.failRelease = true
	result, err := d.reask(t, d.retry)
	wantNotAdmitted(t, result, err)
	if d.recorder.attempts != 1 || len(d.events(t)) != 2 {
		t.Fatal("the failed local release append must withhold the signature")
	}
	d.recorder.failRelease = false
	d.collector.setUnreachable(true)
	d.wantUnshippedRelease(t, false)
	d.collector.setUnreachable(false)
	d.wantDelivery(t, entry)
}

func (d *releaseDrill) wantUnshippedRelease(t *testing.T, noSuccess bool) {
	t.Helper()
	before, records := len(d.events(t)), d.recorder.attempts
	result, err := d.reask(t, d.retry)
	wantNotAdmitted(t, result, err)
	events := d.events(t)
	var ref releaseReference
	if d.recorder.attempts != records+1 || len(events) <= before || events[before].Outcome != "release" ||
		json.Unmarshal(events[before].Detail, &ref) != nil || ref.OriginalRequestID != d.original.RequestID ||
		ref.NoSuccessRecorded != noSuccess || d.recorder.ShippingState().ShippedSequence >= events[before].Sequence {
		t.Fatalf("want a queued release for the original request, got %#v", events)
	}
	// A new HTTP attempt receives a fresh request ID for its own record.
	d.retry.RequestID = "018f0000-0000-7000-8000-000000000003"
}

// Coordinator.Execute sends a key mismatch through nonce replay. The wrap
// case changes only the binding outside the payload digest.
func TestChangedSignBytesOrWrapAADAreNonceReplaysWithoutARelease(t *testing.T) {
	for _, operation := range []string{"sign", "wrap"} {
		t.Run(operation, func(t *testing.T) {
			d := newReleaseDrill(t, operation)
			entry := d.execute(t)
			changed := d.retry
			if operation == "wrap" {
				changed.EnvelopeAAD = []byte("another binding")
			} else {
				changed.Data = []byte("changed bytes")
			}
			d.wantRefusal(t, changed, http.StatusConflict, "CONFLICT")
			events := d.events(t)
			if len(events) != 3 || events[2].Outcome != "policy-REPLAY:replay" || events[2].Decision != "deny" {
				t.Fatalf("want only the nonce replay after the original success, got %#v", events)
			}
			d.wantDelivery(t, entry)
		})
	}
}

// Coordinator.Execute binds each seal part even though Data is empty.
func TestAChangedSealNonceOrCiphertextCannotFetchAnEnvelope(t *testing.T) {
	for _, part := range []string{"nonce", "ciphertext"} {
		t.Run(part, func(t *testing.T) {
			d := newReleaseDrill(t, "seal-envelope")
			entry := d.execute(t)
			changed := d.retry
			if part == "nonce" {
				changed.SealNonce = bytes.Clone(changed.SealNonce)
				changed.SealNonce[0] ^= 1
			} else {
				changed.SealCiphertext = bytes.Clone(changed.SealCiphertext)
				changed.SealCiphertext[0] ^= 1
			}
			d.wantRefusal(t, changed, http.StatusConflict, "CONFLICT")
			if events := d.events(t); len(events) != 3 || events[2].Outcome != "policy-REPLAY:replay" {
				t.Fatalf("the seal mismatch did not reach nonce replay, got %#v", events)
			}
			d.wantDelivery(t, entry)
		})
	}
}

// Coordinator.Execute rechecks the grant for the exact stored request.
func TestARevokedGrantPreventsRelease(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.execute(t)
	d.authorizer = fakeAuthorizer{allowed: false}
	d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	if events := d.events(t); len(events) != 3 || events[2].Outcome != "rbac-denied" {
		t.Fatalf("missing grant refusal, got %#v", events)
	}
	d.authorizer = fakeAuthorizer{allowed: true}
	d.wantDelivery(t, entry)
}

// Coordinator.Execute must apply the agent rule before a store lookup.
// Only release-secret triggers it, so no legitimate entry can match.
func TestAnAgentCannotUseTheRetryPathToRequestASecret(t *testing.T) {
	d := newReleaseDrill(t, "sign")
	entry := d.execute(t)
	agent := d.retry
	agent.Principal, agent.Operation = "spiffe://regalia/agent/support-bot", auth.AgentRefusedOperation
	lookups := d.store.lookups
	d.wantRefusal(t, agent, http.StatusForbidden, "DENIED")
	if d.store.lookups != lookups {
		t.Fatal("agent refusal came after a result lookup")
	}
	if events := d.events(t); len(events) != 3 || events[2].Outcome != auth.AgentReleaseRefused || events[2].Principal != agent.Principal {
		t.Fatalf("missing agent refusal, got %#v", events)
	}
	d.wantDelivery(t, entry)
}

// Coordinator.Execute consults current survivor directives before preparing.
func TestADisabledObjectCannotReleaseItsStoredResult(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.execute(t)
	gate := &objectAdmission{
		scriptedAdmission: scriptedAdmission{answers: []bool{true, true, true}},
		refuse:            map[string]string{d.retry.ObjectID: admission.RefusedDisabled},
	}
	d.RequireAdmission(gate)
	d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	if len(gate.asked) != 1 || gate.asked[0] != d.retry.ObjectID {
		t.Fatalf("object admission asked about %v", gate.asked)
	}
	d.RequireAdmission(d.gate)
	d.wantDelivery(t, entry)
}

// Coordinator.Execute releases to the original principal without collecting
// the original approvals again, even after the approver keys are removed.
func TestAnApprovedSignatureNeedsNoNewApprovalsForRelease(t *testing.T) {
	d := newReleaseDrill(t, "approved")
	entry := d.execute(t)
	if events := d.events(t); len(events) != 2 || len(events[0].VerifiedApprovers) != 2 {
		t.Fatalf("original request did not use both approvals, got %#v", events)
	}
	d.approvers, d.retry.Approvals = nil, ""
	d.wantDelivery(t, entry)
}

// Insert a second request into the same ordered audit stream. A success
// cannot overtake the original once the latter has been queued.
func (d *releaseDrill) shipOtherSuccess(t *testing.T) {
	t.Helper()
	other := d.original
	other.RequestID, other.Context.Nonce = otherID, "nonce_0000000000000008"
	for _, outcome := range []string{"authorized", "success"} {
		if err := d.record(t.Context(), other, d.route, "allow", outcome, d.now, true, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// VerifyReleaseTrail checks the references in a hash-verified journal
// against the reservation's stored evidence, including after collection.
func TestAReleaseNeedsItsOwnSuccessOrEvidenceOfACreatedResult(t *testing.T) {
	for _, row := range []struct {
		name, marker string
		successID    string
		entry        bool
		valid        bool
	}{
		{"success alone", "", operationRequest().RequestID, false, true},
		{"another request's success", "", otherID, false, false},
		{"P4 stored", "created", "", true, true},
		{"P4 collected", "created", "", false, true},
		{"no evidence", "", "", false, false},
		{"pending alone", "pending", "", false, false},
		{"pending beside entry", "pending", "", true, false},
		{"missing marker beside entry", "", "", true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			if row.successID != "" {
				d.recorder.successID = row.successID
				d.execute(t)
			} else {
				gate := &scriptedAdmission{answers: []bool{true, true, true, false}}
				d.RequireAdmission(gate)
				d.runner = admission.NewRunner(gate, directRunner{})
				result, err := d.Execute(t.Context(), d.original)
				wantNotAdmitted(t, result, err)
				d.stored(t)
			}
			events := d.events(t)
			if len(events) != 2 || events[0].Outcome != "authorized" ||
				(row.successID != "" && (events[1].Outcome != "success" || events[1].RequestID != row.successID)) ||
				(row.successID == "" && events[1].Outcome != "not-admitted") {
				t.Fatalf("wrong original trail, got %#v", events)
			}
			key := d.resultKey(t)
			ref, err := json.Marshal(releaseReference{
				OriginalRequestID: d.original.RequestID, AuthorizedSequence: events[0].Sequence, ResultKey: key,
				NoSuccessRecorded: row.successID == "",
			})
			if err != nil {
				t.Fatal(err)
			}
			first := events[0]
			err = d.recorder.Recorder.Record(t.Context(), audit.Draft{
				Timestamp: d.now, RequestID: retryID, Decision: "allow", Outcome: "release", Detail: ref,
				Principal: first.Principal, ObjectID: first.ObjectID, Purpose: first.Purpose, Operation: first.Operation,
				DeviceID: first.DeviceID, RegistryDigest: first.RegistryDigest, PolicyDigest: first.PolicyDigest, RBACDigest: first.RBACDigest,
			}, true)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(d.results, key)
			if !row.entry {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			marker := path + ".created"
			switch row.marker {
			case "":
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			case "pending":
				if err := markPending(marker); err != nil {
					t.Fatal(err)
				}
			}
			err = VerifyReleaseTrail(d.events(t), d.store.FileState)
			if (err == nil) != row.valid {
				t.Fatalf("release trail error = %v, want valid = %t", err, row.valid)
			}
		})
	}
}

// Coordinator.Execute must fail closed when an Auditor can only append
// and cannot distinguish a queued success from a missing one.
func TestReleaseRequiresARecorderThatCanIdentifyTheOriginalSuccess(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.execute(t)
	d.audit = struct{ Auditor }{d.recorder}
	d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
	d.audit = d.recorder
	d.wantDelivery(t, entry)
}

// Coordinator.SetReleaseLease supplies the live Standby.Ready and the two
// current epochs to Coordinator.Execute. A stored result is released only
// while both stored epochs equal the live ones; either or both differing
// refuses it, and the state-epoch comparison must not depend on fencing.
func TestReleaseRefusedWhenEitherEpochDiffers(t *testing.T) {
	t.Run("unfenced", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.fence, d.stateEpoch = 0, 0
		d.SetReleaseLease(nil, nil)
		d.wantDelivery(t, d.execute(t))
	})
	t.Run("unfenced state epoch differs", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.fence = 0
		d.SetReleaseLease(nil, func(context.Context) (uint64, int64) { return 0, d.stateEpoch })
		entry := d.execute(t)
		if entry.FencingEpoch != 0 || entry.StateEpoch != drillStateEpoch {
			t.Fatalf("entry epochs = (%d, %d), want (0, %d)", entry.FencingEpoch, entry.StateEpoch, drillStateEpoch)
		}
		d.wantDelivery(t, entry)
		d.retry.RequestID = "018f0000-0000-7000-8000-000000000003"
		d.stateEpoch++
		for range 2 {
			d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
		}
	})
	// State epoch 0 is a real pre-restore epoch, not "unspecified": once the
	// first restore advances the live state epoch to 1 at the same fencing
	// epoch, release must be refused before PrepareRelease and the release record.
	t.Run("zero state epoch differs", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.stateEpoch = 0
		entry := d.execute(t)
		if entry.FencingEpoch != 9 || entry.StateEpoch != 0 {
			t.Fatalf("entry epochs = (%d, %d), want (9, 0)", entry.FencingEpoch, entry.StateEpoch)
		}
		d.wantDelivery(t, entry)
		d.retry.RequestID = "018f0000-0000-7000-8000-000000000003"
		d.stateEpoch = 1
		for range 2 {
			d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
		}
	})
	t.Run("lost epoch source", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)
		d.SetReleaseLease(nil, nil)
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	})
	for _, epoch := range []string{"fencing", "state", "both"} {
		name := epoch + " epoch differs"
		if epoch == "both" {
			name = "both epochs differ"
		}
		t.Run(name, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			entry := d.execute(t)
			d.standby.ready = false
			d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
			d.standby.ready = true
			d.wantDelivery(t, entry)
			d.retry.RequestID = "018f0000-0000-7000-8000-000000000003"
			switch epoch {
			case "fencing":
				d.fence++
			case "state":
				d.stateEpoch++
			case "both":
				d.fence++
				d.stateEpoch++
			}
			for range 2 {
				d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
			}
		})
	}
}

// Coordinator.Execute re-checks the admission gate, Standby, and both epochs
// after the release record is acknowledged off-host and directly before bytes
// leave. Any flip during that audit wait refuses delivery with no bytes out.
func TestReleaseRefusedWhenReadinessOrEpochChangesDuringReleaseAudit(t *testing.T) {
	for _, loss := range []string{"standby", "gate", "fencing epoch", "state epoch", "both epochs", "unfenced state epoch"} {
		t.Run(loss, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			if loss == "unfenced state epoch" {
				d.fence = 0
				d.SetReleaseLease(nil, func(context.Context) (uint64, int64) { return 0, d.stateEpoch })
			}
			d.execute(t)
			d.recorder.after = func(outcome string) {
				if outcome != "release" {
					return
				}
				d.recorder.after = nil
				switch loss {
				case "standby":
					d.standby.ready = false
				case "gate":
					d.gate.ready = false
				case "fencing epoch":
					d.fence++
				case "state epoch", "unfenced state epoch":
					d.stateEpoch++
				case "both epochs":
					d.fence++
					d.stateEpoch++
				}
			}
			result, err := d.reask(t, d.retry)
			switch loss {
			case "standby", "gate":
				wantNotAdmitted(t, result, err)
			default:
				var f *api.Failure
				if !errors.As(err, &f) || f.Status != http.StatusForbidden || f.Code != "DENIED" || f.Retryable || len(result.Data) != 0 {
					t.Fatalf("retry returned %d bytes, failure = %#v, want non-retryable 403 DENIED", len(result.Data), f)
				}
			}
			events := d.events(t)
			committed := d.collector.committed()
			if len(events) < 3 || events[2].Outcome != "release" || len(committed) <= 2 || committed[2].Hash != events[2].Hash {
				t.Fatalf("the change must happen after the release record is confirmed off-host, events = %#v", events)
			}
			if loss != "standby" && loss != "gate" {
				next := d.retry
				next.RequestID = "018f0000-0000-7000-8000-000000000003"
				d.wantRefusal(t, next, http.StatusForbidden, "DENIED")
			}
		})
	}
	// State epoch 0 is a real pre-restore epoch, not "unspecified": moving
	// the live state epoch from 0 to 1 at the same fencing epoch while the
	// release record waits for off-host acknowledgement must refuse delivery
	// with no bytes returned.
	t.Run("zero state epoch", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.stateEpoch = 0
		entry := d.execute(t)
		if entry.FencingEpoch != 9 || entry.StateEpoch != 0 {
			t.Fatalf("entry epochs = (%d, %d), want (9, 0)", entry.FencingEpoch, entry.StateEpoch)
		}
		d.recorder.after = func(outcome string) {
			if outcome != "release" {
				return
			}
			d.recorder.after = nil
			d.stateEpoch = 1
		}
		result, err := d.reask(t, d.retry)
		var f *api.Failure
		if !errors.As(err, &f) || f.Status != http.StatusForbidden || f.Code != "DENIED" || f.Retryable || len(result.Data) != 0 {
			t.Fatalf("retry returned %d bytes, failure = %#v, want non-retryable 403 DENIED", len(result.Data), f)
		}
		events := d.events(t)
		committed := d.collector.committed()
		if len(events) < 3 || events[2].Outcome != "release" || len(committed) <= 2 || committed[2].Hash != events[2].Hash {
			t.Fatalf("the change must happen after the release record is confirmed off-host, events = %#v", events)
		}
		next := d.retry
		next.RequestID = "018f0000-0000-7000-8000-000000000003"
		d.wantRefusal(t, next, http.StatusForbidden, "DENIED")
	})
}

// Coordinator.Execute checks freshness on an exact hit before preparation.
// Extending the expiry instead misses the key and reaches nonce replay.
func TestAReaskCannotExtendTheReservationOrIgnoreItsOwnExpiry(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.execute(t)
	d.wantDelivery(t, entry)
	d.now = entry.ExpiresAt.Add(time.Second)
	d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	later := d.retry
	later.Context.ExpiresAt = d.now.Add(15 * time.Second)
	d.wantRefusal(t, later, http.StatusConflict, "CONFLICT")
	if !bytes.Equal(d.stored(t).Result, entry.Result) {
		t.Fatal("the expiry refusal must hold even with the signature still present")
	}
}

// Coordinator.Execute needs an optional recorder lookup by original ID.
// SuccessStatus distinguishes no success, a local success and a shipped
// success. AuthorizedSequence identifies the confirmed authorization.
func TestAStoredSignatureWaitsForItsOwnSuccessToReachTheCollector(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	if err := d.RecordAdmission(t.Context(), "site-a", true, 9); err != nil {
		t.Fatal(err)
	}
	d.recorder.after = func(outcome string) {
		if outcome == "authorized" {
			d.recorder.after = nil
			d.shipOtherSuccess(t)
		}
	}
	card := d.hardware.inner.(*cosmosCard)
	d.hardware.inner = losingHardware{fakeHardware: &fakeHardware{signer: card.signer}, collector: d.collector}
	result, err := d.Execute(t.Context(), d.original)
	wantNotAdmitted(t, result, err)
	events := d.events(t)
	if len(events) != 5 || events[1].Outcome != "authorized" || events[1].RequestID != d.original.RequestID ||
		events[3].Outcome != "success" || events[3].RequestID != otherID ||
		events[4].Outcome != "success" || events[4].RequestID != d.original.RequestID ||
		d.recorder.ShippingState().ShippedSequence != events[3].Sequence {
		t.Fatalf("want unrelated success shipped and original success queued, events = %#v", events)
	}
	entry := d.stored(t)
	if !textbookVerify(t, secp256k1SPKI(card.signer.PubKey()), d.original.Data, entry.Result) {
		t.Fatal("the withheld result is not the verified signature")
	}
	for attempt := range 2 {
		if attempt == 1 {
			d.restart(t)
		}
		if seq, err := d.recorder.AuthorizedSequence(t.Context(), d.original.RequestID); err != nil || seq != events[1].Sequence {
			t.Fatalf("confirmed authorization sequence = %d, err = %v", seq, err)
		}
		d.wantSuccessStatus(t, otherID, true, true)
		d.wantSuccessStatus(t, d.original.RequestID, true, false)
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "RESULT_NOT_YET_ACKNOWLEDGED")
		stored := d.stored(t)
		if !bytes.Equal(stored.Result, entry.Result) || stored.OriginalRequestID != d.original.RequestID ||
			stored.AuthorizedSequence != events[1].Sequence || !stored.AuthorizedAcknowledged {
			t.Fatal("waiting for acknowledgement lost the result or its authorization evidence")
		}
	}
	d.collector.setUnreachable(false)
	deadline := time.Now().Add(10 * time.Second)
	for d.recorder.ShippingState().ShippedSequence < events[4].Sequence {
		if time.Now().After(deadline) {
			t.Fatal("the original success never shipped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	committed := d.collector.committed()
	if len(committed) < 5 || committed[3].Hash != events[3].Hash || committed[4].Hash != events[4].Hash {
		t.Fatal("the collector did not confirm the original success")
	}
	d.restart(t)
	d.wantSuccessStatus(t, d.original.RequestID, true, true)
	d.wantSuccessStatus(t, retryID, false, false)
	d.wantDelivery(t, entry)
}

func (d *releaseDrill) wantSuccessStatus(t *testing.T, id string, recorded, acknowledged bool) {
	t.Helper()
	local, remote, err := d.recorder.SuccessStatus(t.Context(), id)
	if err != nil || local != recorded || remote != acknowledged {
		t.Fatalf("success for %s recorded = %t, acknowledged = %t, err = %v", id, local, remote, err)
	}
}
