package main

// THE PENDING HAND-OVER STATE, KEPT TO WHAT THE LOOP CAN PROVE: a FIFO at the record path is
// refused, not waited on; a record with anything after its JSON is corrupt; and a report whose
// record save failed is re-saved, not re-raised.

import (
	"bytes"
	"context"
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
