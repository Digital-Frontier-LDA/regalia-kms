package main

// THE PRUNE HOLD: a stop leaves the head file's receipts unverified against the collector's
// present position, and a collector rolled back behind them no longer holds the lines: the
// archives the receipts name are then the host's only copy, and the daily prune
// (deploy/baremetal/trails.py) must not remove them. The stopped shipper writes <head>.held
// beside the head file before it exits, and the prune removes nothing while the file stands;
// the successful pass — the same place the pending record is removed — removes the hold, and
// the prune resumes. A failed pass never touches it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
)

// preHeld writes a hold at the head file's hold path, the way an earlier stop left it: the
// Go side never reads the hold, only its presence and removal matter to the shipper.
func preHeld(t *testing.T, head, reason string) string {
	t.Helper()
	path := head + ".held"
	record := fmt.Sprintf(`{"reason":%q,"time":"%s"}`, reason, time.Now().UTC().Format(time.RFC3339))
	if err := os.WriteFile(path, []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestTheCollectorBehindStopWritesThePruneHold: the stop the hold exists for — a collector
// behind the trail's own mark — writes the hold beside the head file before the exit: the
// reason is the stop's error, the time is when the stop wrote it, and the head file itself is
// untouched (its mark never lowers).
func TestTheCollectorBehindStopWritesThePruneHold(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if !errors.Is(err, audit.ErrTrailCollectorBehind) {
		t.Fatalf("a collector behind the trail's own mark: %v, want ErrTrailCollectorBehind (exit %d)", err, exitTampered)
	}
	hold := head + ".held"
	raw, rerr := os.ReadFile(hold)
	if rerr != nil {
		t.Fatalf("the stop did not write the prune hold beside the head file: %v\n%s", rerr, out.String())
	}
	var rec struct {
		Reason string `json:"reason"`
		Time   string `json:"time"`
	}
	if jerr := json.Unmarshal(raw, &rec); jerr != nil || rec.Reason == "" || rec.Time == "" {
		t.Fatalf("the hold names no reason or time: %s %v", raw, jerr)
	}
	if !strings.Contains(rec.Reason, "lost lines it confirmed") {
		t.Fatalf("the hold's reason is not the stop: %q", rec.Reason)
	}
	if _, perr := time.Parse(time.RFC3339, rec.Time); perr != nil {
		t.Fatalf("the hold's time is not RFC 3339: %q %v", rec.Time, perr)
	}
	var headRec struct {
		Committed uint64 `json:"committed"`
	}
	if hraw, herr := os.ReadFile(head); herr != nil || json.Unmarshal(hraw, &headRec) != nil || headRec.Committed != 5 {
		t.Fatalf("the stop touched the head file's mark: %s %v", hraw, herr)
	}
}

// TestASuccessfulPassRemovesThePruneHold: the hold is the stop's, and the successful pass is
// what ends the stop: it removes the hold the same place the pending record goes, and the
// prune resumes.
func TestASuccessfulPassRemovesThePruneHold(t *testing.T) {
	o, sink, events, head := behindTrailHost(t)
	sink.head, sink.hash = 5, events[4].Hash // the collector holds every line the mark records
	hold := preHeld(t, head, "the collector stood behind the trail's own mark")
	var out bytes.Buffer
	if err := loop(context.Background(), sink, o, &out, audit.TrailRecord{}); err != nil {
		t.Fatalf("the pass at the mark: %v\n%s", err, out.String())
	}
	if sink.sends != 0 || len(sink.alarms) != 0 {
		t.Fatalf("%d sends, %d alarms: the pass at the mark ships nothing and says nothing", sink.sends, len(sink.alarms))
	}
	if _, err := os.Stat(hold); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the successful pass did not remove the prune hold: %v\n%s", err, out.String())
	}
}

// TestAFailedPassKeepsThePruneHold: a pass that fails without stopping (the collector
// unreachable) is a retry, not an end of state: it neither writes the hold nor removes one
// that stands — only a stop writes it, and only a successful pass removes it.
func TestAFailedPassKeepsThePruneHold(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	hold := preHeld(t, head, "the collector stood behind the trail's own mark")
	before, berr := os.ReadFile(hold)
	if berr != nil {
		t.Fatal(berr)
	}
	sink.unreachable = true
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if err == nil || !errors.Is(err, audit.ErrSinkUnavailable) {
		t.Fatalf("the pass with an unreachable collector: %v, want the retry", err)
	}
	after, aerr := os.ReadFile(hold)
	if aerr != nil || string(after) != string(before) {
		t.Fatalf("the failed pass touched the prune hold: %q to %q %v", before, after, aerr)
	}
}
