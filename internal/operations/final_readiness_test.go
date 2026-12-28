package operations

import (
	"context"
	"testing"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
)

// scriptLeaseHolder is a site lease that is held until the test says it is not, and counts every
// time it is asked.
type scriptLeaseHolder struct {
	ready bool
	calls int
}

func (holder *scriptLeaseHolder) Ready(context.Context) bool {
	holder.calls++
	return holder.ready
}

// waitingRecorder is the package's fake recorder with one write that waits: the success record
// is appended and then held while the collector does not answer, the way the daemon's wait for
// the collector's acknowledgement holds a request (audit.Recorder.Record with the collector
// required).
type waitingRecorder struct {
	fake    *fakeAudit
	waiting chan struct{}
	release chan struct{}
}

func (recorder *waitingRecorder) Record(ctx context.Context, draft audit.Draft, requireRemote bool) error {
	recorder.fake.Record(ctx, draft, requireRemote)
	if draft.Outcome == "success" {
		close(recorder.waiting)
		<-recorder.release
	}
	return recorder.fake.err
}

// THE FINAL READINESS CHECK ASKS EVERY SERVING GATE: the site's lease as well as the runtime
// admission. The lease can stop being held while the success record waits on the collector, and
// the token may already have signed. The output is not handed back, and the trail records the
// refusal the way it records the other post-token refusals, after the success record that
// already stands.
func TestTheFinalReadinessCheckRefusesWhenTheSiteLeaseIsNoLongerHeld(t *testing.T) {
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
	coordinator, _, _, hardware, _ := admissionFixture(t, gate)
	holder := &scriptLeaseHolder{ready: true}
	coordinator.RequireFencing(holder)
	recorder := &waitingRecorder{fake: &fakeAudit{}, waiting: make(chan struct{}), release: make(chan struct{})}
	coordinator.audit = recorder
	go func() {
		<-recorder.waiting // the success record is in flight
		holder.ready = false
		close(recorder.release)
	}()
	result, err := coordinator.Execute(context.Background(), operationRequest())
	wantNotAdmitted(t, result, err)
	if hardware.calls != 1 {
		t.Fatalf("the token was used %d times, want 1: the refusal is after the operation, not before it", hardware.calls)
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

// A coordinator that was never told to require a site lease behaves as before: a deployment
// with no fencing configured has no lease to ask, and the final readiness check asks nothing of
// it.
func TestWithoutRequireFencingTheFinalReadinessCheckAsksNoLease(t *testing.T) {
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
	coordinator, _, _, hardware, _ := admissionFixture(t, gate)
	holder := &scriptLeaseHolder{ready: false}
	if result, err := coordinator.Execute(context.Background(), operationRequest()); err != nil || string(result.Data) != "data-key" {
		t.Fatalf("Execute = %#v, %v: no lease was given, so none is asked", result, err)
	}
	if holder.calls != 0 || hardware.calls != 1 {
		t.Fatalf("the lease was asked %d times, the token used %d times", holder.calls, hardware.calls)
	}
}
