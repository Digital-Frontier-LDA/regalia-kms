package operations

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
)

// WHAT AN OPERATION MEETS WHEN THE AUDIT COLLECTOR IS MISSING, UNREACHABLE, OR BACK (regalia-kms-k14e).
//
// collector_required_test.go drives the single-node requirement with a fake recorder that accepts
// every record, so an operation it reports as served is one that requirement did not refuse, and
// nothing more. These tests put the REAL audit.Recorder behind the coordinator. Every allowed
// operation, stateless ones included, writes an "authorized" record that the collector must
// acknowledge before the token is used, so with no acknowledgement there is no operation.
//
// The daemon's start in the same three cases is pinned in cmd/regalia-kms/collector_startup_test.go.

// outageNode is a coordinator over a real recorder and a real policy spend journal, admitted in the
// given mode.
type outageNode struct {
	journalPath string
	collector   *committingCollector // nil: no collector configured
	recorder    *audit.Recorder
	state       *policy.FileState
	hardware    *fakeHardware
	coordinator *Coordinator
}

func newOutageNode(t *testing.T, mode string, collector *committingCollector) *outageNode {
	t.Helper()
	dir := t.TempDir()
	node := &outageNode{journalPath: filepath.Join(dir, "audit.journal"), collector: collector, hardware: &fakeHardware{output: []byte("data-key")}}
	// Assigned only when there is one: a nil *committingCollector in the interface is not a nil sink.
	var sink audit.Sink
	if collector != nil {
		sink = collector
	}
	var err error
	if node.recorder, err = audit.Open(node.journalPath, sink); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.recorder.Close() })
	if node.state, err = policy.OpenFileState(filepath.Join(dir, "policy-state.journal")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.state.Close() })
	router := &fakeRouter{route: registry.Route{ObjectID: "production-sops", Purpose: "sops-data-key", Environment: "production",
		Algorithm: "rsa2048", PolicyID: "sops", Binding: registry.Binding{DeviceID: "hsm-sitea"}}}
	gate := &modeGate{ready: true, mode: mode}
	node.coordinator, err = New(fakeAuthorizer{allowed: true}, router, &reservingPolicy{state: node.state}, node.recorder,
		admission.NewRunner(gate, directRunner{}), node.hardware, "sha256:policy", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	node.coordinator.RequireAdmission(gate)
	node.coordinator.SetSingleNodeCollectorRequirement(gate, collector != nil)
	node.coordinator.SetStatelessOperations(api.StatelessOperations()...)
	node.coordinator.SetPolicyHead(node.state.Head)
	return node
}

// outageOperations is two stateful operations and every operation the daemon names stateless.
func outageOperations() []string {
	return append([]string{"wrap", "key-agreement"}, api.StatelessOperations()...)
}

func isStateless(operation string) bool {
	for _, name := range api.StatelessOperations() {
		if name == operation {
			return true
		}
	}
	return false
}

// wantRefused runs one operation and requires the caller's side of a refusal: a retryable 503, no
// data, and a token that was not used.
func (node *outageNode) wantRefused(t *testing.T, operation string) {
	t.Helper()
	before := node.hardware.calls
	result, err := node.coordinator.Execute(context.Background(), statelessNamedRequest(operation))
	wantCollectorNotConfigured(t, result, err) // the same answer to the caller, whichever refusal it is
	if node.hardware.calls != before {
		t.Fatalf("the token was used %d times for a refused %s", node.hardware.calls-before, operation)
	}
}

// wantJournal requires the local journal to hold exactly these outcomes, in order, and returns its
// events. No record may have been dropped on the way there.
func (node *outageNode) wantJournal(t *testing.T, outcomes ...string) []audit.Event {
	t.Helper()
	events, err := audit.Verify(node.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(outcomes) {
		t.Fatalf("the journal holds %d events, want %v: %#v", len(events), outcomes, events)
	}
	for index, event := range events {
		if event.Outcome != outcomes[index] {
			t.Fatalf("journal event %d is %q, want %q", index+1, event.Outcome, outcomes[index])
		}
	}
	if dropped := node.coordinator.DroppedAuditRecords(); len(dropped) != 0 {
		t.Fatalf("audit records were dropped: %v", dropped)
	}
	return events
}

func (collector *committingCollector) committed() []audit.Event {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	return append([]audit.Event(nil), collector.events...)
}

// NO COLLECTOR CONFIGURED: every allowed operation is refused, whatever the admission mode. Under a
// single-node admission a stateful operation is refused first, before policy, so it spends nothing.
// Everything else is refused at its authorized record, after policy reserved, so its nonce and quota
// are spent. Either way the event is in the local journal and is queued for nobody.
func TestWithNoCollectorConfiguredEveryAllowedOperationIsRefused(t *testing.T) {
	for _, mode := range []string{admission.ModeSingle, admission.ModeLease} {
		for _, operation := range outageOperations() {
			t.Run(mode+"/"+operation, func(t *testing.T) {
				node := newOutageNode(t, mode, nil)
				node.wantRefused(t, operation)

				outcome, reservations := "authorized", uint64(1)
				if mode == admission.ModeSingle && !isStateless(operation) {
					outcome, reservations = "collector-not-configured", 0
				}
				node.wantJournal(t, outcome)
				if spent := mustHead(node.state); spent != reservations {
					t.Fatalf("the policy journal holds %d reservations, want %d", spent, reservations)
				}
				if state := node.recorder.ShippingState(); state.Configured || state.Backlog != 0 {
					t.Fatalf("ShippingState = %+v: with no collector nothing is queued", state)
				}
			})
		}
	}
}

// CONFIGURED BUT UNREACHABLE: every allowed operation is refused, stateful and stateless alike, in
// both admission modes. The refusal comes after policy reserved, so the nonce and quota are spent.
// The event is in the local journal and stays queued for the collector.
func TestWhileTheCollectorIsUnreachableEveryAllowedOperationIsRefusedAndItsEventIsQueued(t *testing.T) {
	for _, mode := range []string{admission.ModeSingle, admission.ModeLease} {
		for _, operation := range outageOperations() {
			t.Run(mode+"/"+operation, func(t *testing.T) {
				node := newOutageNode(t, mode, &committingCollector{unreachable: true})
				node.wantRefused(t, operation)

				node.wantJournal(t, "authorized")
				if spent := mustHead(node.state); spent != 1 {
					t.Fatalf("the policy journal holds %d reservations, want 1", spent)
				}
				if state := node.recorder.ShippingState(); !state.Configured || state.Backlog != 1 || state.ShippedSequence != 0 {
					t.Fatalf("ShippingState = %+v, want the one event queued and none acknowledged", state)
				}
				if committed := node.collector.committed(); len(committed) != 0 {
					t.Fatalf("an unreachable collector committed %#v", committed)
				}
			})
		}
	}
}

// losingHardware is a token during whose operation the collector stops answering.
type losingHardware struct {
	*fakeHardware
	collector *committingCollector
}

func (value losingHardware) Execute(ctx context.Context, route registry.Route, operation, format, contentType string, data, aad []byte) ([]byte, string, error) {
	value.collector.setUnreachable(true)
	return value.fakeHardware.Execute(ctx, route, operation, format, contentType, data, aad)
}

// UNREACHABLE FROM THE MIDDLE OF AN OPERATION: the authorized record was acknowledged and the token
// was used, but the success record was not acknowledged, so the caller gets the refusal and not the
// output. The success record stays queued.
func TestWhenTheCollectorIsLostDuringAnOperationItsOutputIsWithheld(t *testing.T) {
	for _, operation := range []string{"wrap", "sign"} {
		t.Run(operation, func(t *testing.T) {
			node := newOutageNode(t, admission.ModeSingle, &committingCollector{})
			node.coordinator.hardware = losingHardware{fakeHardware: node.hardware, collector: node.collector}
			result, err := node.coordinator.Execute(context.Background(), statelessNamedRequest(operation))
			wantCollectorNotConfigured(t, result, err)
			if node.hardware.calls != 1 {
				t.Fatalf("the token was used %d times, want 1: this case is the loss after the authorized record", node.hardware.calls)
			}
			node.wantJournal(t, "authorized", "success")
			if state := node.recorder.ShippingState(); state.Backlog != 1 || state.ShippedSequence != 1 {
				t.Fatalf("ShippingState = %+v, want the authorized record acknowledged and the success record queued", state)
			}
		})
	}
}

// REACHABLE AGAIN: the same process ships what it queued, in journal order, and then serves every
// operation. Nothing is reopened or restarted.
func TestOnceTheCollectorAnswersAgainQueuedEventsShipAndServingResumesWithoutARestart(t *testing.T) {
	node := newOutageNode(t, admission.ModeSingle, &committingCollector{unreachable: true})
	node.wantRefused(t, "wrap")
	node.wantRefused(t, "sign")
	outcomes := []string{"authorized", "authorized"}
	node.wantJournal(t, outcomes...)

	node.collector.setUnreachable(false)
	deadline := time.Now().Add(10 * time.Second)
	for node.recorder.ShippingState().Backlog != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the events queued during the outage never shipped: %+v", node.recorder.ShippingState())
		}
		time.Sleep(5 * time.Millisecond)
	}

	for _, operation := range outageOperations() {
		before := node.hardware.calls
		result, err := node.coordinator.Execute(context.Background(), statelessNamedRequest(operation))
		if err != nil || string(result.Data) != "data-key" || node.hardware.calls != before+1 {
			t.Fatalf("%s after the collector came back = %#v, %v; token used %d times: it should have served", operation, result, err, node.hardware.calls-before)
		}
		outcomes = append(outcomes, "authorized", "success")
	}

	events := node.wantJournal(t, outcomes...)
	committed := node.collector.committed()
	if len(committed) != len(events) {
		t.Fatalf("the collector holds %d events and the journal %d", len(committed), len(events))
	}
	for index, event := range events {
		if committed[index].Hash != event.Hash {
			t.Fatalf("the collector's event %d is not the journal's: the outage left a hole or reordered the trail", index+1)
		}
	}
}
