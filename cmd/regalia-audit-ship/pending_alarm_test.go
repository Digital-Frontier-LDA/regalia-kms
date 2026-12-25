package main

// THE PENDING ALARM, RAISED FOR THE RECORD, NOT FOR THE MEMORY: a record that is deleted and
// re-created, or a pending state that ends and comes back, is reported again — the in-process
// memory of a raised alarm is bound to the exact record it was raised for, and a new record is
// not the record it was raised for. A report that failed is neither remembered nor recorded, so
// it is raised again. And the reason the alarm carries names its remedy's condition whole,
// within the bound, for the longest trail name the registry holds.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
)

// writePendingRecord puts the scenario's pending record on disk with its first seen at when, the
// way the loop's passes keep it (the state's tie: the head file's certificate and mark, and this
// certificate).
func writePendingRecord(t *testing.T, head string, when time.Time) {
	t.Helper()
	rec := pendingRecordFile{
		Previous:  strings.Repeat("aa", 32),
		Mark:      1,
		Identity:  strings.Repeat("bb", 32),
		FirstSeen: when.Unix(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingRecordPath(head), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestARemovedPendingRecordIsReportedAgain: the alarm reaches the collector, the record that
// says so is not saved, and the record on disk is deleted. The state is now held by a new
// record — a new hour, and a report: the alarm is raised for the record, not remembered from it,
// and a removed record does not keep the new one silent.
func TestARemovedPendingRecordIsReportedAgain(t *testing.T) {
	_, path, headPath, sink := pendingStateScenario(t)
	head, herr := readHeadFile(headPath, "sync", "sitea.sync")
	if herr != nil {
		t.Fatal(herr)
	}
	o := options{trail: "sync", path: path, site: "sitea", head: headPath, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	reported := &pendingAlarmReported{} // the process's memory, shared by the passes, as the loop's are
	writePendingRecord(t, headPath, time.Now().Add(-time.Hour-30*time.Minute))
	// the record's save fails: a refused save, deterministic for any user — root ignores the
	// directory mode that used to make the rename fail
	save := handoverPendingSave
	handoverPendingSave = func(string, handoverPendingRecord) error { return errors.New("the record's save is refused") }
	t.Cleanup(func() { handoverPendingSave = save })
	if err := handoverPending(context.Background(), sink, o, head, reported); err == nil || !strings.Contains(err.Error(), "the hand-over pending record") {
		t.Fatalf("the pass with a failed save: %v, want the record-save error", err)
	}
	if len(sink.alarms) != 1 {
		t.Fatalf("the pass with a failed save raised %d alarms, want 1", len(sink.alarms))
	}
	var rec pendingRecordFile
	if raw, rerr := os.ReadFile(pendingRecordPath(headPath)); rerr != nil {
		t.Fatal(rerr)
	} else if jerr := json.Unmarshal(raw, &rec); jerr != nil || rec.Alarm {
		t.Fatalf("the failed save recorded Alarm:true: %s %v", raw, jerr)
	}
	// the record is deleted from disk: the state now lives in the record the next pass writes
	handoverPendingSave = save
	if err := os.Remove(pendingRecordPath(headPath)); err != nil {
		t.Fatal(err)
	}
	if err := handoverPending(context.Background(), sink, o, head, reported); !errors.Is(err, errHandoverPending) {
		t.Fatalf("the pass that re-creates the record: %v, want errHandoverPending", err)
	}
	if len(sink.alarms) != 1 {
		t.Fatalf("re-creating a young record raised an alarm: %d, want 1", len(sink.alarms))
	}
	// the new record's hour runs: a required alarm is not answered by the old record's memory
	writePendingRecord(t, headPath, time.Now().Add(-time.Hour-30*time.Minute))
	if err := handoverPending(context.Background(), sink, o, head, reported); err == nil || !strings.Contains(err.Error(), "alarm raised at the collector") {
		t.Fatalf("the pass past the new record's hour: %v, want the alarm to go", err)
	}
	if len(sink.alarms) != 2 {
		t.Fatalf("the removed record's state was not reported again: %d alarms, want 2 (a new record is reported)", len(sink.alarms))
	}
	if raw, rerr := os.ReadFile(pendingRecordPath(headPath)); rerr != nil {
		t.Fatal(rerr)
	} else if jerr := json.Unmarshal(raw, &rec); jerr != nil || !rec.Alarm {
		t.Fatalf("the re-reported alarm is not recorded: %s %v", raw, jerr)
	}
}

// TestAResolvedPendingStateThatReturnsIsReportedAgain: the pending state ends (the collector
// holds the stream), the record goes with it, and the state comes back in the same process. The
// returned state is reported again: the memory of the alarm that went is cleared when the state
// ends and when the record is re-created, so the alarm is one per pending state, not one per
// process.
func TestAResolvedPendingStateThatReturnsIsReportedAgain(t *testing.T) {
	_, path, headPath, sink := pendingStateScenario(t)
	head, herr := readHeadFile(headPath, "sync", "sitea.sync")
	if herr != nil {
		t.Fatal(herr)
	}
	o := options{trail: "sync", path: path, site: "sitea", head: headPath, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	reported := &pendingAlarmReported{} // the process's memory, shared by the passes, as the loop's are
	// past the hour: the report goes and is recorded
	writePendingRecord(t, headPath, time.Now().Add(-time.Hour-30*time.Minute))
	if err := handoverPending(context.Background(), sink, o, head, reported); err == nil || !strings.Contains(err.Error(), "alarm raised at the collector") {
		t.Fatalf("the pass past the hour: %v, want the alarm to go", err)
	}
	if len(sink.alarms) != 1 {
		t.Fatalf("the pass past the hour raised %d alarms, want 1", len(sink.alarms))
	}
	// the state ends: the hand-over is done, and the collector holds the stream
	sink.head = 1
	if err := handoverPending(context.Background(), sink, o, head, reported); err != nil {
		t.Fatalf("the resolved state: %v, want the pass to go on", err)
	}
	// the successful pass removes the record, and the state comes back: the head records the
	// other certificate again, and the collector knows nothing for this one
	if err := os.Remove(pendingRecordPath(headPath)); err != nil {
		t.Fatal(err)
	}
	sink.head = 0
	if err := handoverPending(context.Background(), sink, o, head, reported); !errors.Is(err, errHandoverPending) {
		t.Fatalf("the returned state: %v, want errHandoverPending", err)
	}
	if len(sink.alarms) != 1 {
		t.Fatalf("the returned state's young record raised an alarm: %d, want 1", len(sink.alarms))
	}
	// the returned state's hour runs: it is reported again, not answered by the old state's memory
	writePendingRecord(t, headPath, time.Now().Add(-time.Hour-30*time.Minute))
	if err := handoverPending(context.Background(), sink, o, head, reported); err == nil || !strings.Contains(err.Error(), "alarm raised at the collector") {
		t.Fatalf("the pass past the returned state's hour: %v, want the alarm to go", err)
	}
	if len(sink.alarms) != 2 {
		t.Fatalf("a state that resolved and returned was not reported again: %d alarms, want 2", len(sink.alarms))
	}
}

// failingAlarmSink is a fakeSink whose ReportAlarm refuses: the report did not reach the
// collector.
type failingAlarmSink struct {
	fakeSink
	raises int
}

func (sink *failingAlarmSink) ReportAlarm(_ context.Context, _ uint64, _ string, _ string) error {
	sink.raises++
	return errors.New("the collector is unreachable")
}

// TestAFailedAlarmReportIsNotRemembered: a report that fails is not the alarm having gone. It
// sets no in-process memory (the next pass raises it again) and records nothing (the record on
// disk still says Alarm:false), so later passes keep raising it until the collector holds it.
func TestAFailedAlarmReportIsNotRemembered(t *testing.T) {
	_, path, headPath, _ := pendingStateScenario(t)
	head, herr := readHeadFile(headPath, "sync", "sitea.sync")
	if herr != nil {
		t.Fatal(herr)
	}
	o := options{trail: "sync", path: path, site: "sitea", head: headPath, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	sink := &failingAlarmSink{}
	reported := &pendingAlarmReported{} // the process's memory, shared by the passes, as the loop's are
	writePendingRecord(t, headPath, time.Now().Add(-time.Hour-30*time.Minute))
	err := handoverPending(context.Background(), sink, o, head, reported)
	if err == nil || !errors.Is(err, errHandoverPending) || !strings.Contains(err.Error(), "could not be raised") {
		t.Fatalf("the pass with a failed report: %v, want errHandoverPending and the failed raise", err)
	}
	if sink.raises != 1 {
		t.Fatalf("the pass with a failed report made %d raises, want 1", sink.raises)
	}
	// nothing is recorded: the record says Alarm:false
	var rec pendingRecordFile
	if raw, rerr := os.ReadFile(pendingRecordPath(headPath)); rerr != nil {
		t.Fatal(rerr)
	} else if jerr := json.Unmarshal(raw, &rec); jerr != nil || rec.Alarm {
		t.Fatalf("a failed report recorded Alarm:true: %s %v", raw, jerr)
	}
	// and nothing is remembered: the next pass raises it again
	if err := handoverPending(context.Background(), sink, o, head, reported); err == nil || !errors.Is(err, errHandoverPending) || !strings.Contains(err.Error(), "could not be raised") {
		t.Fatalf("the next pass: %v, want the failed report to be raised again", err)
	}
	if sink.raises != 2 {
		t.Fatalf("a failed report set the memory: %d raises over two passes, want 2", sink.raises)
	}
}

// TestTheHandOverPendingAlarmNamesTheConditionWhole: the worst inputs the shipper accepts — the
// longest trail name the registry holds (deploy/baremetal/trails.py), a full 64-hex identity,
// and the largest mark — and the alarm the pass actually raises: at most 512 bytes, with the
// remedy's condition and its pointer whole. On the pre-fix text this fails: the text ran 522
// bytes for these inputs, was cut to 512 mid-word, and lost "while the trail holds line 1" and
// the pointer with it.
func TestTheHandOverPendingAlarmNamesTheConditionWhole(t *testing.T) {
	dir := t.TempDir()
	const trail = "recovery-reconcile" // the longest trail name the registry holds
	path := filepath.Join(dir, trail+"-audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"at":1,"event":"e","prev":"","seq":1}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	identity := strings.Repeat("c3", 32) // a full 64-hex identity
	mark := uint64(math.MaxUint64)       // the largest mark
	head := filepath.Join(dir, trail+".head.json")
	if err := os.WriteFile(head, []byte(fmt.Sprintf(`{"identity":"%s","trail":"%s","stream":"sitea.%s","committed":%d,"archives":[]}`, identity, trail, trail, mark)), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := pendingRecordFile{Previous: identity, Mark: mark, Identity: strings.Repeat("bb", 32), FirstSeen: time.Now().Add(-time.Hour - 30*time.Minute).Unix()}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingRecordPath(head), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	sink := &fakeSink{}
	o := options{trail: trail, path: path, site: "sitea", head: head, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	var out bytes.Buffer
	if err := loop(context.Background(), sink, o, &out, audit.TrailRecord{}); !errors.Is(err, errHandoverPending) {
		t.Fatalf("the pass: %v\n%s", err, out.String())
	}
	if len(sink.alarms) != 1 {
		t.Fatalf("the pass raised %d alarms, want 1: %s", len(sink.alarms), out.String())
	}
	alarm := sink.alarms[0]
	if len(alarm) > 512 {
		t.Fatalf("the alarm is %d bytes, over the 512 bound: %q", len(alarm), alarm)
	}
	for _, phrase := range []string{"committed 0", "while the trail holds line 1", "AUDIT-COLLECTOR.md 4.4"} {
		if !strings.Contains(alarm, phrase) {
			t.Fatalf("the alarm does not hold %q whole (a cut would lose the condition or its pointer): %q", phrase, alarm)
		}
	}
}
