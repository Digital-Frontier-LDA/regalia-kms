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
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

const retryID = "018f0000-0000-7000-8000-000000000002"

// Keep the real recorder and shipper. Change lease possession exactly when
// the record returns, or fail the local release append before it can commit.
type releaseAudit struct {
	*audit.Recorder
	store       *releaseStore
	after       func(string)
	failRelease bool
	attempts    int
	outOfOrder  bool
}

func (a *releaseAudit) Record(ctx context.Context, draft audit.Draft, remote bool) error {
	if draft.Outcome == "release" {
		a.attempts++
		if !a.store.recording {
			a.outOfOrder = true
		}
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
	attempts  int
	recording bool
}

func (s *releaseStore) ReleaseResult(ctx context.Context, key policy.ResultStoreMarker, record func() error) (policy.ResultStoreEntry, error) {
	s.attempts++
	return s.FileState.ReleaseResult(ctx, key, func() error {
		s.recording = true
		defer func() { s.recording = false }()
		return record()
	})
}

type releaseDrill struct {
	*Coordinator
	store      *releaseStore
	recorder   *releaseAudit
	collector  *committingCollector
	journal    string
	results    string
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
	state, err := policy.OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	d := &releaseDrill{
		store: &releaseStore{FileState: state}, collector: &committingCollector{},
		journal: filepath.Join(dir, "audit.journal"), results: path + ".results", now: time.Now().UTC(),
		gate: &modeGate{ready: true}, standby: &modeGate{ready: true},
		fence: 9, stateEpoch: drillStateEpoch,
	}
	recorder, err := audit.Open(d.journal, d.collector)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close() })
	d.recorder = &releaseAudit{Recorder: recorder, store: d.store}
	clock := func() time.Time { return d.now }
	var engine *policy.Engine
	route := guardRoute()
	var sequence *uint64
	switch operation {
	case "cosmos":
		card := newCosmosCard(t)
		d.hardware = &captureHardware{inner: card}
		route = cosmosRoute(spkiPin(secp256k1SPKI(card.signer.PubKey())))
		d.original = cosmosRequest(cosmosFixture(t))
		tx, err := policy.ParseCosmosSignDoc(d.original.Data)
		if err != nil {
			t.Fatal(err)
		}
		sequence = &tx.Sequence
		engine = storeDrillEngine(t, state, d.now)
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
		engine, err = policy.New([]policy.Policy{{
			ID: route.PolicyID, ObjectID: route.ObjectID, Purpose: route.Purpose, Environment: route.Environment,
			Operation: operation, Algorithm: route.Algorithm, ContentTypes: []string{d.original.ContentType},
			MaxPayloadBytes: 1024, MaxFuture: time.Minute,
		}}, state, clock)
		if err != nil {
			t.Fatal(err)
		}
		engine.SetEpochSource(func() uint64 { return d.fence })
		engine.SetStateEpochSource(func(context.Context) int64 { return d.stateEpoch })
	default:
		t.Fatalf("unknown drill %q", operation)
	}
	d.Coordinator, err = New(fakeAuthorizer{allowed: true}, &fakeRouter{route: route}, engine, d.recorder,
		admission.NewRunner(d.gate, directRunner{}), d.hardware, "sha256:policy", nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	d.RequireAdmission(d.gate)
	d.SetPolicyHead(state.Head)
	d.SetResultStore(d.store)
	d.SetReleaseLease(d.standby, func(context.Context) (uint64, int64) { return d.fence, d.stateEpoch })
	d.original.Context.ExpiresAt = d.now.Add(30 * time.Second)
	d.retry = d.original
	d.retry.RequestID = retryID
	r := d.original
	digest := sha256.Sum256(r.Data)
	d.match.ResultStoreMarker = policy.ResultStoreMarker{
		ObjectID: r.ObjectID, Operation: r.Operation, Principal: r.Principal,
		Nonce: r.Context.Nonce, PayloadSHA256: hex.EncodeToString(digest[:]), Sequence: sequence,
		Purpose: r.Context.Purpose, Environment: r.Context.Environment, ContentType: r.ContentType,
		EnvelopeAAD: r.EnvelopeAAD, ExpiresAt: r.Context.ExpiresAt,
	}
	return d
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
	calls := len(d.hardware.calls)
	seq, hash := d.store.Head()
	result, err := d.Reask(t.Context(), request)
	if d.recorder.outOfOrder {
		t.Fatal("the release record was written outside the store's post-sync callback")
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
	var ref releaseReference
	if event.Outcome != "release" || event.Decision != "allow" || event.RequestID == d.original.RequestID ||
		event.Principal != d.original.Principal || event.ObjectID != d.original.ObjectID ||
		json.Unmarshal(event.Detail, &ref) != nil || ref.OriginalRequestID != d.original.RequestID ||
		ref.AuthorizedSequence != events[0].Sequence || events[0].Outcome != "authorized" || ref.ResultKey != d.resultKey(t) {
		t.Fatalf("release does not identify the original reservation, event = %#v", event)
	}
}

// Coordinator.Reask must stop before FileState.ReleaseResult while the P9
// gate is closed. Renewing the lease at the same epochs makes the retry safe.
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
	if err != nil || !bytes.Equal(before, after) || len(d.events(t)) != len(events) || !bytes.Equal(d.stored(t).Result, entry.Result) {
		t.Fatal("the closed gate changed the trail or stored signature")
	}
	d.gate.ready = true
	d.wantDelivery(t, entry)
	// A later delivery still needs its own successful local append.
	d.retry.RequestID = "018f0000-0000-7000-8000-000000000003"
	d.recorder.failRelease = true
	result, err = d.reask(t, d.retry)
	wantNotAdmitted(t, result, err)
	if d.recorder.attempts != 2 || len(d.events(t)) != len(events)+1 {
		t.Fatal("the failed local release append must withhold the signature")
	}
	d.recorder.failRelease = false
	d.wantDelivery(t, entry)
}

// Coordinator.Reask sends a key mismatch through nonce replay. The wrap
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

// VerifyReleaseTrail checks the references in a hash-verified journal.
// Construct a historical P4 record explicitly so verifying the trail does
// not depend on permission to deliver a new signature without a success.
func TestAReleaseNeedsItsOwnSuccessOrEvidenceOfACreatedResult(t *testing.T) {
	for _, row := range []struct {
		name, marker string
		success      bool
		entry        bool
		valid        bool
	}{
		{"success alone", "", true, false, true},
		{"P4 stored", "created", false, true, true},
		{"P4 collected", "created", false, false, true},
		{"no evidence", "", false, false, false},
		{"pending alone", "pending", false, false, false},
		{"pending beside entry", "pending", false, true, false},
		{"missing marker beside entry", "", false, true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			if row.success {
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
				(row.success && events[1].Outcome != "success") || (!row.success && events[1].Outcome != "not-admitted") {
				t.Fatalf("wrong original trail, got %#v", events)
			}
			key := d.resultKey(t)
			ref, err := json.Marshal(releaseReference{
				OriginalRequestID: d.original.RequestID, AuthorizedSequence: events[0].Sequence, ResultKey: key,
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
				raw, err := os.ReadFile(marker)
				if err != nil {
					t.Fatal(err)
				}
				var doc map[string]json.RawMessage
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				doc["state"] = json.RawMessage(`"pending"`)
				raw, err = json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(marker, raw, 0o600); err != nil {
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

// Coordinator.SetReleaseLease supplies the live Standby.Ready and the two
// current epochs to Coordinator.Reask, which runs outside the fenced runner.
func TestLeaseRenewalPermitsReleaseOnlyAtBothOriginalEpochs(t *testing.T) {
	for _, loss := range []string{"gate", "standby"} {
		t.Run("loss during audit/"+loss, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			d.execute(t)
			d.recorder.after = func(outcome string) {
				if outcome == "release" {
					if loss == "gate" {
						d.gate.ready = false
					} else {
						d.standby.ready = false
					}
				}
			}
			result, err := d.reask(t, d.retry)
			wantNotAdmitted(t, result, err)
			events := d.events(t)
			if len(events) < 3 || events[2].Outcome != "release" {
				t.Fatal("the lease must lapse after the release append")
			}
		})
	}
	for _, epoch := range []string{"fencing", "state"} {
		t.Run(epoch, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			entry := d.execute(t)
			d.standby.ready = false
			d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
			d.standby.ready = true
			d.wantDelivery(t, entry)
			if epoch == "fencing" {
				d.fence++
			} else {
				d.stateEpoch++
			}
			for range 2 {
				d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
			}
		})
	}
}

// Coordinator.Reask checks both clocks. A longer-lived request cannot keep
// a spent sequence's signature alive, and a stale retry has no claim on it.
func TestAReaskCannotExtendTheReservationOrIgnoreItsOwnExpiry(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.execute(t)
	stale := d.retry
	stale.Context.ExpiresAt = d.now.Add(-time.Second)
	d.wantRefusal(t, stale, http.StatusForbidden, "DENIED")
	d.now = entry.ExpiresAt.Add(time.Second)
	later := d.retry
	later.Context.ExpiresAt = d.now.Add(15 * time.Second)
	d.wantRefusal(t, later, http.StatusForbidden, "DENIED")
	if !bytes.Equal(d.stored(t).Result, entry.Result) {
		t.Fatal("the expiry refusal must hold even with the signature still present")
	}
}

// Coordinator.Reask needs audit.Recorder.SuccessAcknowledged(ctx, originalID).
// The shipped head alone cannot identify the original signing event.
func TestAStoredSignatureWaitsForItsOwnSuccessToReachTheCollector(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	card := d.hardware.inner.(*cosmosCard)
	d.hardware.inner = losingHardware{fakeHardware: &fakeHardware{signer: card.signer}, collector: d.collector}
	result, err := d.Execute(t.Context(), d.original)
	wantNotAdmitted(t, result, err)
	events := d.events(t)
	if len(events) != 2 || events[0].Outcome != "authorized" || events[1].Outcome != "success" ||
		events[1].RequestID != d.original.RequestID || d.recorder.ShippingState().ShippedSequence != events[0].Sequence {
		t.Fatalf("want only authorization acknowledged and success queued, events = %#v", events)
	}
	entry := d.stored(t)
	if !textbookVerify(t, secp256k1SPKI(card.signer.PubKey()), d.original.Data, entry.Result) {
		t.Fatal("the withheld result is not the verified signature")
	}
	for range 2 {
		if ack, err := d.recorder.SuccessAcknowledged(t.Context(), d.original.RequestID); err != nil || ack {
			t.Fatalf("unshipped success acknowledged = %t, err = %v", ack, err)
		}
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "RESULT_NOT_YET_ACKNOWLEDGED")
		if !bytes.Equal(d.stored(t).Result, entry.Result) {
			t.Fatal("waiting for acknowledgement lost the original result")
		}
	}
	d.collector.setUnreachable(false)
	deadline := time.Now().Add(10 * time.Second)
	for d.recorder.ShippingState().ShippedSequence < events[1].Sequence {
		if time.Now().After(deadline) {
			t.Fatal("the original success never shipped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	committed := d.collector.committed()
	if len(committed) < 2 || committed[1].Hash != events[1].Hash {
		t.Fatal("the collector did not confirm the original success")
	}
	if ack, err := d.recorder.SuccessAcknowledged(t.Context(), d.original.RequestID); err != nil || !ack {
		t.Fatalf("shipped success acknowledged = %t, err = %v", ack, err)
	}
	if ack, err := d.recorder.SuccessAcknowledged(t.Context(), retryID); err != nil || ack {
		t.Fatalf("the retry has no success of its own, acknowledged = %t, err = %v", ack, err)
	}
	d.wantDelivery(t, entry)
}
