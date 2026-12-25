package audit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A COLLECTOR BEHIND THE JOURNAL (regalia-kms-l7kx, docs/design/journal-collector-recovery.md): each case the startup
// comparison tells apart, over a scripted collector that can also give receipts, lie in them and take alarms. The
// owner's step and the daemon's startup are in cmd/regalia-kms, over the real one.

type scriptedCollector struct {
	mu          sync.Mutex
	held        []Event
	certificate string
	refuses     bool
	receipt     func(sequence uint64) (string, error)
	alarm       func(reason string) error
	alarms      []string
	asked       int
}

func (collector *scriptedCollector) Send(_ context.Context, event Event) error {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.refuses {
		return ErrSinkUnavailable
	}
	if event.Sequence == uint64(len(collector.held))+1 {
		collector.held = append(collector.held, event)
	}
	return nil
}

func (collector *scriptedCollector) Ready(context.Context) bool { return true }

func (collector *scriptedCollector) CommittedHead(context.Context, string) (uint64, string, error) {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if len(collector.held) == 0 {
		return 0, "", nil
	}
	last := collector.held[len(collector.held)-1]
	return last.Sequence, last.Hash, nil
}

func (collector *scriptedCollector) Receipt(_ context.Context, sequence uint64) (Receipt, error) {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.asked++
	if collector.receipt != nil {
		hash, err := collector.receipt(sequence)
		return Receipt{Sequence: sequence, EventHash: hash}, err
	}
	if sequence > uint64(len(collector.held)) {
		return Receipt{}, ErrSinkUnavailable
	}
	return Receipt{Sequence: sequence, EventHash: collector.held[sequence-1].Hash}, nil
}

func (collector *scriptedCollector) ReportAlarm(_ context.Context, _ uint64, _, reason string) error {
	collector.alarms = append(collector.alarms, reason)
	if collector.alarm != nil {
		return collector.alarm(reason)
	}
	return nil
}

func (collector *scriptedCollector) ClientCertificateSHA256() string { return collector.certificate }

// forked is a chain that is events up to first-1 and another history from first to last.
func forked(events []Event, first, last int) []Event {
	other := append([]Event(nil), events[:first-1]...)
	previous := genesisHash
	if first > 1 {
		previous = events[first-2].Hash
	}
	for sequence := first; sequence <= last; sequence++ {
		event := events[0]
		event.Sequence, event.Principal, event.PreviousHash = uint64(sequence), "another", previous
		event.Hash = eventHash(event)
		previous = event.Hash
		other = append(other, event)
	}
	return other
}

func markShipped(t *testing.T, path string, events []Event, through int, certificate string) {
	t.Helper()
	mark := highWaterMark{Sequence: uint64(through), Hash: events[through-1].Hash, ClientCertSHA256: certificate}
	if err := writeShippedMark(path, mark); err != nil {
		t.Fatal(err)
	}
}

// CHAINS THAT DIFFER: refused, and the point is named when the collector gives receipts. What it says about the point
// never changes the refusal.
func TestARefusedChainNamesWhereItFirstDiffers(t *testing.T) {
	path, events := reconcileJournal(t, 9)
	const refusal = "does not match what this site already shipped"
	for _, first := range []int{1, 4, 7} {
		t.Run(fmt.Sprintf("from event %d", first), func(t *testing.T) {
			collector := &scriptedCollector{held: forked(events, first, 7)}
			err := ReconcileContinuity(t.Context(), path, collector, "sitea")
			want := fmt.Sprintf("the collector reports they first differ at event %d: ours %s, the collector's %s", first, events[first-1].Hash, collector.held[first-1].Hash)
			if err == nil || !strings.Contains(err.Error(), refusal) || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want a refusal that says %q", err, want)
			}
			if collector.asked > 3 {
				t.Fatalf("%d receipts for 7 events: the search is not a binary one", collector.asked)
			}
		})
	}
	answers := 0
	for name, row := range map[string]struct {
		receipt func(uint64) (string, error)
		want    string
	}{
		"no receipts":                 {func(uint64) (string, error) { return "", ErrSinkUnavailable }, "they differ at or before event 7"},
		"a receipt without an answer": {func(uint64) (string, error) { return "", nil }, "they differ at or before event 7"},
		"receipts that stop half way": {func(sequence uint64) (string, error) {
			if answers++; answers > 1 {
				return "", ErrSinkUnavailable
			}
			return events[sequence-1].Hash, nil
		}, "they differ at or before event 7"},
		"receipts that lie": {func(sequence uint64) (string, error) { return events[sequence-1].Hash, nil }, "first differ at event 7"},
	} {
		t.Run(name, func(t *testing.T) {
			collector := &scriptedCollector{held: forked(events, 2, 7), receipt: row.receipt}
			err := ReconcileContinuity(t.Context(), path, collector, "sitea")
			if err == nil || !strings.Contains(err.Error(), refusal) || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("got %v, want the refusal and %q", err, row.want)
			}
			if errors.Is(err, ErrCollectorUnreachable) {
				t.Fatalf("a collector that answered is reported as unreachable: %v", err)
			}
		})
	}
}

// A COLLECTOR AHEAD OF THE JOURNAL: refused, and whether the two agree at our last event is said.
func TestACollectorAheadSaysWhetherTheTwoAgree(t *testing.T) {
	path, events := reconcileJournal(t, 4)
	ahead := forked(events, 5, 6)
	for name, row := range map[string]struct {
		collector *scriptedCollector
		want      string
	}{
		"the same history, longer": {&scriptedCollector{held: ahead}, "the collector reports the same event 4"},
		"another history":          {&scriptedCollector{held: forked(events, 3, 6)}, "the collector reports they first differ at event 3"},
		"no receipts": {&scriptedCollector{held: ahead, receipt: func(uint64) (string, error) { return "", ErrSinkUnavailable }},
			"whether the two agree at event 4 is not known"},
	} {
		t.Run(name, func(t *testing.T) {
			err := ReconcileContinuity(t.Context(), path, row.collector, "sitea")
			if err == nil || !strings.Contains(err.Error(), "less history than it already shipped") || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("got %v, want the refusal and %q", err, row.want)
			}
		})
	}
}

// THE MARK DECIDES between ordinary lag and a loss, at every position of the collector; a loss raises an alarm, and an
// alarm that cannot be raised changes nothing.
func TestOnlyACollectorAtOrAfterTheMarkCatchesUp(t *testing.T) {
	for held := 0; held <= 6; held++ {
		path, events := reconcileJournal(t, 6)
		markShipped(t, path, events, 4, "")
		for _, delivered := range []bool{true, false} {
			collector := &scriptedCollector{held: events[:held], alarm: func(string) error {
				if delivered {
					return nil
				}
				return ErrSinkUnavailable
			}}
			err := ReconcileContinuity(t.Context(), path, collector, "sitea")
			if lost := held < 4; lost != (err != nil) || lost != (len(collector.alarms) == 1) {
				t.Errorf("the collector holds %d, our mark is 4: err = %v with %d alarms", held, err, len(collector.alarms))
			}
			if err != nil && !strings.Contains(err.Error(), "-collector-recovery-request") {
				t.Errorf("the collector holds %d: the refusal does not name the way forward: %v", held, err)
			}
			if err != nil && !delivered && !strings.Contains(err.Error(), "the alarm could not be raised") {
				t.Errorf("the collector holds %d: an alarm that did not land is not said: %v", held, err)
			}
			for _, reason := range collector.alarms {
				if len(reason) > 512 {
					t.Errorf("an alarm of %d bytes: the collector takes 512", len(reason))
				}
			}
		}
	}
}

// ANOTHER CLIENT CERTIFICATE THAN THE MARK'S explains a loss, and only a loss: after a hand-over the stream is there. A
// mark from before the field says nothing.
func TestAChangedClientCertificateIsNamedOnlyWhenTheStreamIsShort(t *testing.T) {
	for name, row := range map[string]struct {
		marked string
		held   int
		want   string
	}{
		"changed, and the stream is empty":    {"old", 0, "the client certificate changed"},
		"changed, and the stream is short":    {"old", 2, "the client certificate changed"},
		"changed, and the stream is there":    {"old", 5, ""},
		"unchanged, and the stream is short":  {"new", 2, "a mark ahead of the collector"},
		"not recorded, the stream is short":   {"", 2, "a mark ahead of the collector"},
		"not recorded, the stream is there":   {"", 5, ""},
		"unchanged, and the stream is longer": {"new", 5, ""},
	} {
		t.Run(name, func(t *testing.T) {
			path, events := reconcileJournal(t, 5)
			markShipped(t, path, events, 3, row.marked)
			err := ReconcileContinuity(t.Context(), path, &scriptedCollector{held: events[:row.held], certificate: "new"}, "sitea")
			if row.want == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if row.want != "" && (err == nil || !strings.Contains(err.Error(), row.want)) {
				t.Fatalf("got %v, want %q", err, row.want)
			}
		})
	}
}

// THE RECORD OF AN ORDINARY LAG: one, with both positions, and none when the collector holds everything.
func TestAnOrdinaryLagIsRecordedOnce(t *testing.T) {
	digests := RecordDigests{Registry: "r", Policy: "p", RBAC: "b"}
	path, events := reconcileJournal(t, 5)
	markShipped(t, path, events, 2, "old")
	collector := &scriptedCollector{held: events[:5], certificate: "new"}
	found, err := RecordCatchUp(t.Context(), path, collector, "sitea", digests)
	if err != nil || found != (CatchUp{Held: 5, Journal: 5}) {
		t.Fatalf("nothing behind: %+v, %v", found, err)
	}
	if mark, err := readShippedMark(path); err != nil || mark.ClientCertSHA256 != "new" || mark.Sequence != 2 {
		t.Fatalf("continuity under a new certificate left the mark %+v, %v", mark, err)
	}
	collector.held = events[:3:3]
	if found, err = RecordCatchUp(t.Context(), path, collector, "sitea", digests); err != nil || found != (CatchUp{Held: 3, Journal: 5, Recorded: true}) {
		t.Fatalf("two behind: %+v, %v", found, err)
	}
	after, err := VerifyIntegrity(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 6 {
		t.Fatalf("the journal holds %d events, want 6", len(after))
	}
	var detail map[string]any
	if err := json.Unmarshal(after[5].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if after[5].Operation != CollectorBehindOperation || after[5].RBACDigest != "b" || detail["collector_sequence"] != 3.0 ||
		detail["collector_hash"] != events[2].Hash || detail["journal_sequence"] != 5.0 || detail["shipped_sequence"] != 2.0 {
		t.Fatalf("the record is %+v with %s", after[5], after[5].Detail)
	}
	// Part of it arrives, and the daemon starts again: the record is still on its way, so it covers this start.
	collector.held = after[:4:4]
	if found, err = RecordCatchUp(t.Context(), path, collector, "sitea", digests); err != nil || found != (CatchUp{Held: 4, Journal: 6}) {
		t.Fatalf("after partial progress: %+v, %v", found, err)
	}
	// It arrives; a later lag is another one.
	collector.held = after[:6:6]
	if err := appendRecoveryRecord(path, "op", "ok", digests, nil); err != nil {
		t.Fatal(err)
	}
	if found, err = RecordCatchUp(t.Context(), path, collector, "sitea", digests); err != nil || !found.Recorded {
		t.Fatalf("a second lag: %+v, %v", found, err)
	}
}

// ORDINARY LAG ONLY: the daemon's step refuses what needs the owner, whoever calls it.
func TestTheDaemonNeverRecordsAnOwnersCaseAsLag(t *testing.T) {
	path, events := reconcileJournal(t, 4)
	markShipped(t, path, events, 3, "")
	for _, held := range []int{0, 2} {
		if found, err := RecordCatchUp(t.Context(), path, &scriptedCollector{held: events[:held]}, "sitea", RecordDigests{"r", "p", "b"}); err == nil {
			t.Errorf("the collector holds %d of 4 and our mark is 3: %+v", held, found)
		}
	}
	if after, err := Verify(path); err != nil || len(after) != 4 {
		t.Fatalf("a refused start wrote to the journal: %d events, %v", len(after), err)
	}
}

// MORE THAN 4,096 EVENTS BEHIND: the daemon runs, is not ready until they have shipped, and then is.
func TestALongLagIsNotReadyUntilItHasShipped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeChainFixture(t, path, 4200)
	events, err := Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	collector := &scriptedCollector{held: events[:1:1], refuses: true}
	if err := ReconcileContinuity(t.Context(), path, collector, "sitea"); err != nil {
		t.Fatal(err)
	}
	if found, err := RecordCatchUp(t.Context(), path, collector, "sitea", RecordDigests{"r", "p", "b"}); err != nil || !found.Recorded {
		t.Fatalf("%+v, %v", found, err)
	}
	recorder, err := Open(path, collector)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	if recorder.Ready(t.Context()) {
		t.Fatal("ready with 4,200 events unsent")
	}
	collector.mu.Lock()
	collector.refuses = false
	collector.mu.Unlock()
	waitForProgress(t, "a collector that answers again never got the lag", 20*time.Second,
		func() int { return int(recorder.ShippingState().ShippedSequence) },
		func() bool { return recorder.ShippingState().Backlog == 0 })
	if !recorder.Ready(t.Context()) {
		t.Fatal("not ready with nothing left to send")
	}
	if last := collector.held[len(collector.held)-1]; len(collector.held) != 4201 || last.Operation != CollectorBehindOperation {
		t.Fatalf("the collector holds %d events, the last one %q", len(collector.held), last.Operation)
	}
}

// AN AUTHORIZED RECOVERY THAT DID NOT FINISH keeps the daemon out, however much of it was sent.
func TestAnUnfinishedRecoveryIsNotOrdinaryLag(t *testing.T) {
	digests := RecordDigests{Registry: "r", Policy: "p", RBAC: "b"}
	path, _ := reconcileJournal(t, 3)
	if err := AuthorizeCollectorRecovery(path, digests, json.RawMessage(`{"recovery":{"collector_sequence":0}}`)); err != nil {
		t.Fatal(err)
	}
	events, err := Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	collector := &scriptedCollector{certificate: "new"}
	for held := 0; held <= 4; held++ {
		collector.held = events[:held:held]
		if err := ReconcileContinuity(t.Context(), path, collector, "sitea"); err == nil || !strings.Contains(err.Error(), "is not finished") {
			t.Errorf("the collector holds %d of 4: %v", held, err)
		}
	}
	collector.held = events[:1:1]
	if err := FinishCollectorRecovery(t.Context(), path, collector, "sitea", digests); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileContinuity(t.Context(), path, collector, "sitea"); err != nil {
		t.Fatalf("a finished recovery is refused: %v", err)
	}
	mark, err := readShippedMark(path)
	if err != nil || mark.Sequence != 5 || mark.ClientCertSHA256 != "new" || len(collector.held) != 5 {
		t.Fatalf("the mark is %+v (%v) and the collector holds %d, want 5 and 5", mark, err, len(collector.held))
	}
	if err := FinishCollectorRecovery(t.Context(), path, collector, "sitea", digests); err != nil || len(collector.held) != 5 {
		t.Fatalf("finishing it again: %v, and the collector holds %d", err, len(collector.held))
	}
}

// AN UNFINISHED RECOVERY NAMES THE WAY ON: the same file while the collector stands where that file still finishes it, and a
// new request once it does not. An alarm is raised for events our mark says it confirmed, unless the owner signed for that loss.
func TestAnUnfinishedRecoveryNamesTheFileOrANewRequest(t *testing.T) {
	digests := RecordDigests{Registry: "r", Policy: "p", RBAC: "b"}
	const signed = 2 // of a journal of 3; the authorization is event 4
	for _, row := range []struct {
		name         string
		marked, held int
		sameFile     bool
		alarms       int
	}{
		{"at the signed position", 3, 2, true, 0},
		{"part of it was sent", 3, 3, true, 0},
		{"below the signed position", 3, 1, false, 1},
		{"below the signed position, at our mark", 1, 1, false, 0},
		{"it confirmed the authorization and holds it", 4, 4, true, 0},
		{"it confirmed the authorization and lost it", 4, 3, false, 1},
		{"it confirmed the authorization and lost everything", 4, 0, false, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			path, _ := reconcileJournal(t, 3)
			statement := json.RawMessage(fmt.Sprintf(`{"recovery":{"collector_sequence":%d}}`, signed))
			if err := AuthorizeCollectorRecovery(path, digests, statement); err != nil {
				t.Fatal(err)
			}
			events, err := Verify(path)
			if err != nil {
				t.Fatal(err)
			}
			markShipped(t, path, events, row.marked, "")
			collector := &scriptedCollector{held: events[:row.held:row.held]}
			err = ReconcileContinuity(t.Context(), path, collector, "sitea")
			if err == nil || !strings.Contains(err.Error(), "authorized at event 4 and is not finished") {
				t.Fatalf("got %v, want the refusal of an unfinished recovery", err)
			}
			if same := strings.Contains(err.Error(), "again with the same signed file"); same != row.sameFile {
				t.Errorf("the refusal says to run the same file again: %v, want %v: %v", same, row.sameFile, err)
			}
			if request := strings.Contains(err.Error(), "-collector-recovery-request"); request == row.sameFile || errors.Is(err, ErrCollectorLostAgain) == row.sameFile {
				t.Errorf("the refusal names a new request: %v, want %v: %v", request, !row.sameFile, err)
			}
			if len(collector.alarms) != row.alarms {
				t.Errorf("%d alarms, want %d: %v", len(collector.alarms), row.alarms, collector.alarms)
			}
		})
	}
}

// WHATEVER FOLLOWS THE AUTHORIZATION, the recovery is unfinished until collector-recovered does: a record another offline
// command adds does not turn it into ordinary lag, and does not stop it from being finished.
func TestLaterRecordsDoNotLiftAnUnfinishedRecovery(t *testing.T) {
	digests := RecordDigests{Registry: "r", Policy: "p", RBAC: "b"}
	path, _ := reconcileJournal(t, 3)
	if err := AuthorizeCollectorRecovery(path, digests, json.RawMessage(`{"recovery":{"collector_sequence":0}}`)); err != nil {
		t.Fatal(err)
	}
	another := func() {
		t.Helper()
		if err := appendRecoveryRecord(path, "op", "ok", digests, nil); err != nil {
			t.Fatal(err)
		}
	}
	another()
	another()
	events, err := Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	collector := &scriptedCollector{}
	for held := 0; held <= 6; held++ {
		collector.held = events[:held:held]
		if err := ReconcileContinuity(t.Context(), path, collector, "sitea"); err == nil || !strings.Contains(err.Error(), "authorized at event 4 and is not finished") {
			t.Errorf("the collector holds %d of 6: %v", held, err)
		}
		if found, err := RecordCatchUp(t.Context(), path, collector, "sitea", digests); err == nil {
			t.Fatalf("the collector holds %d of 6, and the daemon's step took it for ordinary lag: %+v", held, found)
		}
	}
	collector.held = events[:1:1]
	if err := FinishCollectorRecovery(t.Context(), path, collector, "sitea", digests); err != nil {
		t.Fatal(err)
	}
	if last := collector.held[len(collector.held)-1]; len(collector.held) != 7 || last.Operation != CollectorRecoveredOperation {
		t.Fatalf("the collector holds %d events, the last one %q", len(collector.held), last.Operation)
	}
	another()
	if err := ReconcileContinuity(t.Context(), path, collector, "sitea"); err != nil {
		t.Fatalf("a finished recovery is refused after a later record: %v", err)
	}
	if err := FinishCollectorRecovery(t.Context(), path, collector, "sitea", digests); err == nil || len(collector.held) != 7 {
		t.Fatalf("a finished recovery sent what came after it: %v, and the collector holds %d", err, len(collector.held))
	}
}

// THE FLOOR OF A RECOVERY. Nothing is sent to a collector that ends before the position the owner signed or, once it
// confirmed the authorization, before anything it confirmed.
func TestARecoverySendsNothingBelowItsFloor(t *testing.T) {
	digests := RecordDigests{Registry: "r", Policy: "p", RBAC: "b"}
	const signed = 2 // of a journal of 3; the authorization is event 4 and collector-recovered event 5
	for _, row := range []struct {
		name         string
		marked, held int
		ended        bool
		refused      bool
	}{
		{"at the signed position", 3, 2, false, false},
		{"below the signed position", 3, 1, false, true},
		{"it confirmed the authorization and lost it", 4, 3, false, true},
		{"the closing record never arrived", 4, 4, true, false},
		{"it confirmed the closing record and lost it", 5, 4, true, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			path, _ := reconcileJournal(t, 3)
			statement := json.RawMessage(fmt.Sprintf(`{"recovery":{"collector_sequence":%d}}`, signed))
			if err := AuthorizeCollectorRecovery(path, digests, statement); err != nil {
				t.Fatal(err)
			}
			if row.ended {
				if err := appendRecoveryRecord(path, CollectorRecoveredOperation, "complete", digests, nil); err != nil {
					t.Fatal(err)
				}
			}
			events, err := Verify(path)
			if err != nil {
				t.Fatal(err)
			}
			markShipped(t, path, events, row.marked, "")
			collector := &scriptedCollector{held: events[:row.held:row.held]}
			err = FinishCollectorRecovery(t.Context(), path, collector, "sitea", digests)
			if !row.refused {
				if err != nil || len(collector.held) != 5 {
					t.Fatalf("got %v, and the collector holds %d, want 5", err, len(collector.held))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "it lost events again") || len(collector.held) != row.held {
				t.Fatalf("got %v, and the collector holds %d, want a refusal and %d", err, len(collector.held), row.held)
			}
			if after, err := Verify(path); err != nil || len(after) != len(events) {
				t.Fatalf("the refusal wrote to the journal: %d events, %v", len(after), err)
			}
		})
	}
}

// NOTHING IS SENT WITHOUT AN AUTHORIZATION at the journal's end.
func TestFinishingARecoveryNobodyAuthorizedSendsNothing(t *testing.T) {
	path, _ := reconcileJournal(t, 3)
	collector := &scriptedCollector{}
	if err := FinishCollectorRecovery(t.Context(), path, collector, "sitea", RecordDigests{"r", "p", "b"}); err == nil || len(collector.held) != 0 {
		t.Fatalf("got %v, and the collector holds %d events", err, len(collector.held))
	}
}

// A RECORD'S DETAIL is chained as every other field is, and held to the collector's own bounds before it is written.
func TestARecordCarriesItsDetail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	recorder, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	item := draft("018f0000-0000-7000-8000-000000000001", "allow")
	for _, refused := range []string{`[]`, `"text"`, `{"key":"-----BEGIN PRIVATE KEY-----"}`, `{"long":"` + strings.Repeat("x", maxDetail) + `"}`} {
		item.Detail = json.RawMessage(refused)
		if err := recorder.Record(t.Context(), item, false); err == nil {
			t.Errorf("a detail of %.40s… was recorded", refused)
		}
	}
	item.Detail = json.RawMessage(`{"a": "<1>"}`)
	if err := recorder.Record(t.Context(), item, false); err != nil {
		t.Fatal(err)
	}
	events, err := VerifyIntegrity(path)
	if err != nil {
		t.Fatal(err)
	}
	var detail map[string]string
	if len(events) != 1 || json.Unmarshal(events[0].Detail, &detail) != nil || detail["a"] != "<1>" {
		t.Fatalf("the journal holds %+v", events)
	}
}

// THE TWO CERTIFICATES of the collector's connection, as the sink reports them, and a pin that holds on every connection.
func TestASinkNamesBothCertificatesAndCanBePinned(t *testing.T) {
	authority, clientCertificate, clientKey, serverTLS := collectorTestTLS(t)
	collector, err := OpenCollector(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	server := httptest.NewUnstartedServer(collector.Handler())
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	client, err := NewMTLSHTTPClient(tls.Certificate{Certificate: [][]byte{clientCertificate.Raw}, PrivateKey: clientKey}, authority, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := NewHTTPSink(server.URL, client, 5*time.Second, "sitea")
	if err != nil {
		t.Fatal(err)
	}
	if got := sink.ClientCertificateSHA256(); got != fingerprintOf(clientCertificate) {
		t.Fatalf("our certificate is %q, but the collector files us under %q", got, fingerprintOf(clientCertificate))
	}
	presented, err := sink.CollectorCertificateSHA256(t.Context())
	if err != nil || presented != certificateSHA256(serverTLS.Certificates[0].Certificate[0]) {
		t.Fatalf("the collector's certificate is %q, %v", presented, err)
	}
	pinned, err := sink.PinnedTo(presented)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pinned.CommittedHead(t.Context(), "sitea"); err != nil {
		t.Fatalf("pinned to the certificate it presents: %v", err)
	}
	if pinned.ClientCertificateSHA256() != sink.ClientCertificateSHA256() {
		t.Fatal("the pinned sink presents another client certificate")
	}
	elsewhere, err := sink.PinnedTo(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := elsewhere.CommittedHead(t.Context(), "sitea"); err == nil {
		t.Fatal("a sink pinned to another certificate talked to this collector")
	}
	if _, _, err := sink.CommittedHead(t.Context(), "sitea"); err != nil {
		t.Fatalf("pinning a copy changed the sink itself: %v", err)
	}
	server.Close()
	if _, err := sink.CollectorCertificateSHA256(t.Context()); err == nil {
		t.Fatal("a collector that does not answer has a certificate")
	}
}
