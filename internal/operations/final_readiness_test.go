package operations

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/fencing"
)

// scriptLeaseHolder is a site lease that is held until the test says it is not, and counts every
// time it is asked, recording the context it received.
type scriptLeaseHolder struct {
	ready       bool
	calls       int
	sawCanceled bool
	lastCtx     context.Context
	onReady     func()
}

func (holder *scriptLeaseHolder) Ready(ctx context.Context) bool {
	holder.calls++
	holder.lastCtx = ctx
	if ctx != nil && ctx.Err() != nil {
		holder.sawCanceled = true
	}
	if holder.onReady != nil {
		holder.onReady()
	}
	return holder.ready
}

// onSuccessRecorder is the package's fake recorder with a hook invoked when the success record is
// written — the moment the daemon waits for the collector's acknowledgement. The hook runs in the
// request's own flow, so nothing waits on anything.
type onSuccessRecorder struct {
	fake      *fakeAudit
	onSuccess func()
}

func (recorder *onSuccessRecorder) Record(ctx context.Context, draft audit.Draft, requireRemote bool) error {
	recorder.fake.Record(ctx, draft, requireRemote)
	if draft.Decision == "allow" && draft.Outcome == "success" && recorder.onSuccess != nil {
		recorder.onSuccess()
	}
	return recorder.fake.err
}

func writeFencingLease(t *testing.T, path string, private ed25519.PrivateKey, site, digest string, epoch uint64, before, expiry time.Time) {
	t.Helper()
	payload := map[string]any{
		"version": 1, "site": site, "epoch": epoch,
		"not_before": before.UTC().Format(time.RFC3339Nano), "expires_at": expiry.UTC().Format(time.RFC3339Nano),
		"registry_digest": digest,
	}
	signed, _ := json.Marshal(struct {
		Version        int    `json:"version"`
		Site           string `json:"site"`
		Epoch          uint64 `json:"epoch"`
		NotBefore      string `json:"not_before"`
		ExpiresAt      string `json:"expires_at"`
		RegistryDigest string `json:"registry_digest"`
	}{1, site, epoch, payload["not_before"].(string), payload["expires_at"].(string), digest})
	payload["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(private, signed))
	contents, _ := json.Marshal(payload)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

// THE FINAL READINESS CHECK ASKS EVERY SERVING GATE: the site's lease as well as the runtime
// admission. The lease can stop being held while the success record waits on the collector — the
// recorder stands in for that wait, dropping the lease as it writes the success record — and the
// token may already have signed. The output is zeroed and not handed back, and the trail records
// the refusal the way it records the other post-token refusals, after the success record that
// already stands.
func TestTheFinalReadinessCheckRefusesWhenTheSiteLeaseIsNoLongerHeld(t *testing.T) {
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
	coordinator, _, _, hardware, _ := admissionFixture(t, gate)
	captured := &captureHardware{inner: hardware}
	coordinator.hardware = captured
	holder := &scriptLeaseHolder{ready: true}
	coordinator.RequireFencing(holder)
	recorder := &onSuccessRecorder{fake: &fakeAudit{}, onSuccess: func() { holder.ready = false }}
	coordinator.audit = recorder
	result, err := coordinator.Execute(context.Background(), operationRequest())
	wantNotAdmitted(t, result, err)
	if hardware.calls != 1 {
		t.Fatalf("the token was used %d times, want 1: the refusal is after the operation, not before it", hardware.calls)
	}
	if len(captured.calls) != 1 || len(captured.calls[0].output) == 0 || !bytesAreZero(captured.calls[0].output) {
		t.Fatalf("the fenced refusal did not zero the output slice: %#v", captured.calls)
	}
	if holder.calls != 1 {
		t.Fatalf("the lease was asked %d times, want 1: at the final readiness check, after the success record", holder.calls)
	}
	drafts := recorder.fake.drafts
	if len(drafts) != 3 || drafts[0].Outcome != "authorized" || drafts[1].Outcome != "success" ||
		drafts[2].Decision != "deny" || drafts[2].Outcome != "fenced" {
		t.Fatalf("audit events = %#v, want authorized, success, then deny/fenced", drafts)
	}
}

// When runtime admission lapses after the success record is written, the final readiness check
// zeroes the exact output slice returned by the token before refusing the operation.
func TestTheFinalReadinessCheckZeroesOutputWhenAdmissionLapses(t *testing.T) {
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, false}}
	coordinator, _, recorder, hardware, _ := admissionFixture(t, gate)
	captured := &captureHardware{inner: hardware}
	coordinator.hardware = captured
	result, err := coordinator.Execute(context.Background(), operationRequest())
	wantNotAdmitted(t, result, err)
	if hardware.calls != 1 {
		t.Fatalf("the token was used %d times, want 1: the refusal is after the operation, not before it", hardware.calls)
	}
	if gate.calls != 5 {
		t.Fatalf("admission was checked %d times, want 5", gate.calls)
	}
	if len(captured.calls) != 1 || len(captured.calls[0].output) == 0 || !bytesAreZero(captured.calls[0].output) {
		t.Fatalf("the admission refusal did not zero the output slice: %#v", captured.calls)
	}
	drafts := recorder.drafts
	if len(drafts) != 3 || drafts[0].Outcome != "authorized" || drafts[1].Outcome != "success" ||
		drafts[2].Decision != "deny" || drafts[2].Outcome != "not-admitted" {
		t.Fatalf("audit events = %#v, want authorized, success, then deny/not-admitted", drafts)
	}
}

// A client that cancels while the success record is written must not cause the final readiness
// check to pass a cancelled context to the site lease, which would overwrite the shared fencing
// snapshot as not held.
func TestTheFinalReadinessCheckDoesNotPassCanceledContextToTheLease(t *testing.T) {
	t.Run("fake lease holder", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
		coordinator, _, _, hardware, _ := admissionFixture(t, gate)
		captured := &captureHardware{inner: hardware}
		coordinator.hardware = captured
		holder := &scriptLeaseHolder{ready: true}
		coordinator.RequireFencing(holder)
		recorder := &onSuccessRecorder{fake: &fakeAudit{}, onSuccess: cancel}
		coordinator.audit = recorder
		result, err := coordinator.Execute(ctx, operationRequest())
		wantNotAdmitted(t, result, err)
		if hardware.calls != 1 {
			t.Fatalf("the token was used %d times, want 1", hardware.calls)
		}
		if len(captured.calls) != 1 || len(captured.calls[0].output) == 0 || !bytesAreZero(captured.calls[0].output) {
			t.Fatalf("the cancelled refusal did not zero the output slice: %#v", captured.calls)
		}
		if holder.calls != 0 || holder.sawCanceled {
			t.Fatalf("the lease was asked %d times (sawCanceled=%t), want 0 calls with no cancelled context", holder.calls, holder.sawCanceled)
		}
		drafts := recorder.fake.drafts
		if len(drafts) != 3 || drafts[0].Outcome != "authorized" || drafts[1].Outcome != "success" ||
			drafts[2].Decision != "deny" || drafts[2].Outcome != "request-cancelled" {
			t.Fatalf("audit events = %#v, want authorized, success, then deny/request-cancelled", drafts)
		}
	})
	t.Run("cancelled during lease check", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
		coordinator, _, recorder, hardware, _ := admissionFixture(t, gate)
		captured := &captureHardware{inner: hardware}
		coordinator.hardware = captured
		holder := &scriptLeaseHolder{ready: true, onReady: cancel}
		coordinator.RequireFencing(holder)
		result, err := coordinator.Execute(ctx, operationRequest())
		wantNotAdmitted(t, result, err)
		if hardware.calls != 1 {
			t.Fatalf("the token was used %d times, want 1", hardware.calls)
		}
		if len(captured.calls) != 1 || len(captured.calls[0].output) == 0 || !bytesAreZero(captured.calls[0].output) {
			t.Fatalf("the cancelled refusal did not zero the output slice: %#v", captured.calls)
		}
		if holder.calls != 1 || holder.sawCanceled || holder.lastCtx == nil || holder.lastCtx.Err() != nil {
			t.Fatalf("lease calls=%d sawCanceled=%t lastCtx=%v, want 1 call with detached context", holder.calls, holder.sawCanceled, holder.lastCtx)
		}
		drafts := recorder.drafts
		if len(drafts) != 3 || drafts[0].Outcome != "authorized" || drafts[1].Outcome != "success" ||
			drafts[2].Decision != "deny" || drafts[2].Outcome != "request-cancelled" {
			t.Fatalf("audit events = %#v, want authorized, success, then deny/request-cancelled", drafts)
		}
	})
	t.Run("detached context on live request", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
		coordinator, _, _, _, _ := admissionFixture(t, gate)
		holder := &scriptLeaseHolder{ready: true}
		coordinator.RequireFencing(holder)
		result, err := coordinator.Execute(ctx, operationRequest())
		if err != nil || string(result.Data) != "data-key" {
			t.Fatalf("Execute = %#v, %v: want data-key", result, err)
		}
		if holder.calls != 1 || holder.lastCtx == nil {
			t.Fatalf("the lease was asked %d times (lastCtx=%v), want 1 call with a context", holder.calls, holder.lastCtx)
		}
		cancel()
		if holder.lastCtx.Err() != nil {
			t.Fatalf("the lease received a cancellable request context: %v", holder.lastCtx.Err())
		}
	})
	t.Run("real standby snapshot stays held", func(t *testing.T) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		directory := filepath.Join(t.TempDir(), "fencing")
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		leasePath := filepath.Join(directory, "lease.json")
		statePath := filepath.Join(directory, "epochs.jsonl")
		digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		now := time.Now().UTC()
		writeFencingLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
		standby, err := fencing.NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if !standby.Ready(context.Background()) {
			t.Fatal("the site lease did not become held before the request")
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
		coordinator, _, _, hardware, _ := admissionFixture(t, gate)
		captured := &captureHardware{inner: hardware}
		coordinator.hardware = captured
		coordinator.RequireFencing(standby)
		recorder := &onSuccessRecorder{fake: &fakeAudit{}, onSuccess: cancel}
		coordinator.audit = recorder
		result, err := coordinator.Execute(ctx, operationRequest())
		wantNotAdmitted(t, result, err)
		if len(captured.calls) != 1 || len(captured.calls[0].output) == 0 || !bytesAreZero(captured.calls[0].output) {
			t.Fatalf("the cancelled refusal did not zero the output slice: %#v", captured.calls)
		}
		held, epoch, _, ok := standby.Snapshot()
		if !ok || !held || epoch != 1 {
			t.Fatalf("standby snapshot = (held=%t, epoch=%d, ok=%t), want (true, 1, true)", held, epoch, ok)
		}
		drafts := recorder.fake.drafts
		if len(drafts) != 3 || drafts[0].Outcome != "authorized" || drafts[1].Outcome != "success" ||
			drafts[2].Decision != "deny" || drafts[2].Outcome != "request-cancelled" {
			t.Fatalf("audit events = %#v, want authorized, success, then deny/request-cancelled", drafts)
		}
	})
}

// A coordinator that was never told to require a site lease behaves as before: a deployment
// with no fencing configured has no lease to ask, and the final readiness check asks nothing of
// it.
func TestWithoutRequireFencingTheFinalReadinessCheckAsksNoLease(t *testing.T) {
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
	coordinator, _, _, hardware, _ := admissionFixture(t, gate)
	if result, err := coordinator.Execute(context.Background(), operationRequest()); err != nil || string(result.Data) != "data-key" {
		t.Fatalf("Execute = %#v, %v: no lease was given, so the output is handed back", result, err)
	}
	if hardware.calls != 1 {
		t.Fatalf("the token was used %d times, want 1", hardware.calls)
	}
}
