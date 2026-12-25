package main

// THE PENDING HAND-OVER STATE, KEPT TO WHAT THE LOOP CAN PROVE: a FIFO at the record path is
// refused, not waited on; a record with anything after its JSON is corrupt; and a report whose
// record save failed is re-saved, not re-raised.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
)

// TestAFIFOPendingRecordDoesNotHangTheLoop: a FIFO at the pending-record path used to reach a
// blocking open that waits forever for a writer, so the loop could never stop or report. The
// shared opener is now O_NONBLOCK, so the record is refused as not one this shipper wrote and the
// loop stops (exit 3). The test runs the loop in a goroutine with its own timeout, so on a build
// that still blocks it fails by timeout instead of hanging the whole run.
func TestAFIFOPendingRecordDoesNotHangTheLoop(t *testing.T) {
	dir, path, head, sink := pendingStateScenario(t)
	if err := syscall.Mkfifo(pendingRecordPath(head), 0o644); err != nil {
		t.Fatal(err)
	}
	metrics := filepath.Join(dir, "sync.prom")
	o := options{trail: "sync", path: path, site: "sitea", head: head, identity: strings.Repeat("bb", 32), metrics: metrics, interval: time.Hour, once: true}
	done := make(chan error, 1)
	go func() { done <- loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop hung opening a FIFO at the pending-record path")
	}
	if !errors.Is(err, errPendingRecordCorrupt) {
		t.Fatalf("a FIFO pending record: %v, want errPendingRecordCorrupt", err)
	}
	if len(sink.alarms) != 0 || sink.sends != 0 {
		t.Fatalf("%d alarms, %d sends: the loop acted on a record it refused", len(sink.alarms), sink.sends)
	}
	m, merr := os.ReadFile(metrics)
	if merr != nil || !strings.Contains(string(m), `regalia_audit_trail_tampered{trail="sync"} 1`) {
		t.Fatalf("the loop did not stop: %s %v", m, merr)
	}
}

// TestAPendingRecordWithTrailingDataIsCorrupt: a record with anything after its JSON — a stray
// `]` or `}` — is not one this shipper wrote. `More()` alone misses them, so the reader requires
// a second decode to be io.EOF: trailing whitespace is still fine, and the loop then stops (exit 3)
// instead of returning the pending refusal.
func TestAPendingRecordWithTrailingDataIsCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rec.json")
	base := `{"previous":"` + strings.Repeat("aa", 32) + `","mark":1,"identity":"` + strings.Repeat("bb", 32) + `","first_seen":1790000000,"alarm":false}`
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// a valid record, with or without trailing whitespace, is one this shipper wrote
	write(base)
	rec, err := readHandoverPendingRecord(path)
	if err != nil || rec.Mark != 1 || rec.Alarm || rec.Previous != strings.Repeat("aa", 32) {
		t.Fatalf("a valid record: %v %+v", err, rec)
	}
	write(base + " \n\t")
	if _, err := readHandoverPendingRecord(path); err != nil {
		t.Fatalf("a valid record with trailing whitespace: %v", err)
	}
	// anything else after the record is corrupt
	for _, suffix := range []string{"}", "]"} {
		write(base + suffix)
		if _, err := readHandoverPendingRecord(path); err == nil || !errors.Is(err, errPendingRecordCorrupt) {
			t.Fatalf("a record with a trailing %q: %v, want errPendingRecordCorrupt", suffix, err)
		}
	}
}

// TestAFailedPendingRecordSaveIsNotReReported: the alarm reaches the collector, but writing the
// record that says so fails. The next pass of the same shipper must retry only the save: the
// report is remembered by the running process (the pendingAlarmReported the loop keeps), not
// raised again, and Alarm:true is written only once the report is made. The two passes share that
// memory, the way the loop's passes do; a restart would be a new memory and re-raise.
func TestAFailedPendingRecordSaveIsNotReReported(t *testing.T) {
	_, path, headPath, sink := pendingStateScenario(t)
	head, herr := readHeadFile(headPath, "sync", "sitea.sync")
	if herr != nil {
		t.Fatal(herr)
	}
	o := options{trail: "sync", path: path, site: "sitea", head: headPath, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	movePendingRecordFirstSeen(t, headPath, time.Now().Add(-time.Hour-30*time.Minute))
	// the record's save fails: a refused save, deterministic for any user — root ignores the
	// directory mode that used to make the rename fail
	save := handoverPendingSave
	handoverPendingSave = func(string, handoverPendingRecord) error { return errors.New("the record's save is refused") }
	t.Cleanup(func() { handoverPendingSave = save })
	// the process's memory, shared by both passes
	reported := &pendingAlarmReported{}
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
		t.Fatalf("the save failed but the record says Alarm: %s %v", raw, jerr)
	}
	// the save can succeed again: only it is retried, not the report (same process, same memory)
	handoverPendingSave = save
	if err := handoverPending(context.Background(), sink, o, head, reported); !errors.Is(err, errHandoverPending) {
		t.Fatalf("the retrying pass: %v, want errHandoverPending", err)
	}
	if len(sink.alarms) != 1 {
		t.Fatalf("the retrying pass raised %d alarms, want 1 (the report went once)", len(sink.alarms))
	}
	raw, rerr := os.ReadFile(pendingRecordPath(headPath))
	if rerr != nil {
		t.Fatal(rerr)
	}
	if jerr := json.Unmarshal(raw, &rec); jerr != nil || !rec.Alarm {
		t.Fatalf("the retried save did not record Alarm:true: %s %v", raw, jerr)
	}
}
