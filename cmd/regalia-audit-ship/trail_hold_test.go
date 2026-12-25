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
	"path/filepath"
	"strings"
	"syscall"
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

// TestAFailedHoldWriteIsRetriedUntilItStands: a hold write that fails — the state directory's
// file system full for the moment — does not let the stop exit without the hold: the write is
// retried on the pass's own interval (no new pass, no new alarm, the metric already says
// stopped), and only when it stands does the stop return the error the unit does not restart,
// with the hold on disk.
func TestAFailedHoldWriteIsRetriedUntilItStands(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	o.once = false
	o.interval = 10 * time.Millisecond
	save := trailHoldWrite
	attempts := 0
	trailHoldWrite = func(path, reason string) error {
		attempts++
		if attempts <= 2 {
			return errors.New("the state directory is full")
		}
		return save(path, reason)
	}
	t.Cleanup(func() { trailHoldWrite = save })
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if !errors.Is(err, audit.ErrTrailCollectorBehind) {
		t.Fatalf("the stop after the hold stood: %v, want the stop's error (exit %d)", err, exitTampered)
	}
	if attempts != 3 {
		t.Fatalf("the hold write was tried %d times, want the two failures and the one that stood", attempts)
	}
	if raw, rerr := os.ReadFile(head + ".held"); rerr != nil {
		t.Fatalf("the stop returned without the hold on disk: %v\n%s", rerr, out.String())
	} else if !strings.Contains(string(raw), "lost lines it confirmed") {
		t.Fatalf("the hold's reason is not the stop: %s", raw)
	}
	if sink.sends != 0 || len(sink.alarms) != 1 {
		t.Fatalf("%d sends, %d alarms: the retries are the hold's alone — one pass, one alarm", sink.sends, len(sink.alarms))
	}
}

// TestAFailedDirectorySyncFailsTheHoldWriteUntilItStands: the hold's directory sync — the
// rename's entry standing through a power loss — can fail in its turn, and a failed write is
// the retry's: the stop does not exit until the hold stands, sync and all, the way a failed
// write is (the state directory's file system full or unwritable is the same state).
func TestAFailedDirectorySyncFailsTheHoldWriteUntilItStands(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	o.once = false
	o.interval = 10 * time.Millisecond
	save := syncFileDirectory
	attempts := 0
	syncFileDirectory = func(path string) error {
		attempts++
		if attempts <= 2 {
			return errors.New("the state directory's sync fails")
		}
		return save(path)
	}
	t.Cleanup(func() { syncFileDirectory = save })
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if !errors.Is(err, audit.ErrTrailCollectorBehind) {
		t.Fatalf("the stop after the hold stood: %v, want the stop's error (exit %d)", err, exitTampered)
	}
	if attempts != 3 {
		t.Fatalf("the directory sync was tried %d times, want the two failures and the one that stood", attempts)
	}
	if raw, rerr := os.ReadFile(head + ".held"); rerr != nil {
		t.Fatalf("the stop returned without the hold on disk: %v\n%s", rerr, out.String())
	} else if !strings.Contains(string(raw), "lost lines it confirmed") {
		t.Fatalf("the hold's reason is not the stop: %s", raw)
	}
	if sink.sends != 0 || len(sink.alarms) != 1 {
		t.Fatalf("%d sends, %d alarms: the retries are the hold's alone — one pass, one alarm", sink.sends, len(sink.alarms))
	}
}

// TestTheHoldWriteWaitsForThePrunesLock: the hold's publication and the prune's removals stand
// under one lock, the flock on the head file's parent directory (deploy/baremetal/trails.py's
// prune holds it through its removals). A prune that holds it stands the hold write in wait,
// and the write goes on when the prune lets go — the stop's exit stands on the hold, and the
// wait is part of the write, not a way past it.
func TestTheHoldWriteWaitsForThePrunesLock(t *testing.T) {
	_, _, _, head := behindTrailHost(t)
	directory, err := os.Open(filepath.Dir(head))
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- writeTrailHold(head+".held", "the collector stands behind the trail's own mark") }()
	select {
	case err := <-done:
		t.Fatalf("the hold write went on while the prune's lock stood: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the hold write after the lock let go: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hold write did not finish after the lock let go")
	}
	raw, rerr := os.ReadFile(head + ".held")
	if rerr != nil {
		t.Fatalf("the hold is not on disk: %v", rerr)
	}
	if !strings.Contains(string(raw), "the collector stands behind the trail's own mark") {
		t.Fatalf("the hold names no reason: %s", raw)
	}
}

// TestAStopThatEndsBeforeItsHoldStandsExitsForARestart: the context ends while the hold write
// still fails: the exit is not the tampered one — that would stand the stop down with the
// prune free to run over the stale receipts — but the one the unit restarts, so the next run
// stops again and writes the hold before its own exit.
func TestAStopThatEndsBeforeItsHoldStandsExitsForARestart(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	o.once = false
	o.interval = 10 * time.Millisecond
	save := trailHoldWrite
	attempts := 0
	trailHoldWrite = func(string, string) error {
		attempts++
		return errors.New("the state directory is full")
	}
	t.Cleanup(func() { trailHoldWrite = save })
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- loop(ctx, sink, o, &out, audit.TrailRecord{}) }()
	select {
	case err := <-done:
		if errors.Is(err, audit.ErrTrailTampered) || errors.Is(err, audit.ErrTrailCollectorBehind) ||
			errors.Is(err, errHeadFileCorrupt) || errors.Is(err, errPendingRecordCorrupt) {
			t.Fatalf("the stop exited the tampered way without its hold: %v (exit %d)", err, exitTampered)
		}
		if !errors.Is(err, errHoldUnwritten) {
			t.Fatalf("the stop that ended before its hold: %v, want the exit the unit restarts", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end with its context")
	}
	if attempts < 2 {
		t.Fatalf("the stop did not retry the hold before its context ended: %d attempts", attempts)
	}
	if _, rerr := os.Stat(head + ".held"); !errors.Is(rerr, os.ErrNotExist) {
		t.Fatalf("the hold stands without its write ever having succeeded: %v", rerr)
	}
}

// TestAOnePassStopThatCannotWriteItsHoldExitsForARestart: -owner-step is one pass: the stop
// cannot wait out the hold write, and an exit 3 would stand the stop down with the prune free.
// The exit is the one the unit restarts (not the tampered 3), so a restarted run stops again
// and writes the hold before its own exit.
func TestAOnePassStopThatCannotWriteItsHoldExitsForARestart(t *testing.T) {
	o, sink, _, head := behindTrailHost(t) // -once: the owner step's one pass
	save := trailHoldWrite
	trailHoldWrite = func(string, string) error { return errors.New("the state directory is full") }
	t.Cleanup(func() { trailHoldWrite = save })
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if errors.Is(err, audit.ErrTrailTampered) || errors.Is(err, audit.ErrTrailCollectorBehind) ||
		errors.Is(err, errHeadFileCorrupt) || errors.Is(err, errPendingRecordCorrupt) {
		t.Fatalf("the one-pass stop exited the tampered way without its hold: %v (exit %d)", err, exitTampered)
	}
	if !errors.Is(err, errHoldUnwritten) {
		t.Fatalf("the one-pass stop without its hold: %v, want the exit the unit restarts", err)
	}
	if _, rerr := os.Stat(head + ".held"); !errors.Is(rerr, os.ErrNotExist) {
		t.Fatalf("the hold stands without its write ever having succeeded: %v", rerr)
	}
}

// TestEveryStopWritesThePruneHold: the four errors that stop the shipper (exit 3) are four
// ways the same state is reached — the trail no longer holds what the collector committed, the
// collector stands behind the trail's own mark, the head file is not the shipper's, or the
// pending record is not — and the hold is the state's, not one error's: whichever stopped the
// pass, the hold is written before the exit.
func TestEveryStopWritesThePruneHold(t *testing.T) {
	stops := []struct {
		name    string
		err     error
		prepare func(t *testing.T, o options, sink *recoveryCollector, head string)
	}{
		{
			"a trail the file no longer holds",
			audit.ErrTrailTampered,
			func(t *testing.T, o options, sink *recoveryCollector, head string) {
				// a prune marker the shipper would not read: the trail's own state is not its own
				if err := os.WriteFile(o.path+".pruned", []byte("not a prune marker"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			"a collector behind the trail's own mark",
			audit.ErrTrailCollectorBehind,
			func(t *testing.T, o options, sink *recoveryCollector, head string) {},
		},
		{
			"a head file that is not one this shipper wrote",
			errHeadFileCorrupt,
			func(t *testing.T, o options, sink *recoveryCollector, head string) {
				if err := os.WriteFile(head, []byte(`{"committed": 5`), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			"a pending record that is not one this shipper wrote",
			errPendingRecordCorrupt,
			func(t *testing.T, o options, sink *recoveryCollector, head string) {
				// the head ships under another certificate, the collector holds nothing for
				// this one: the state is pending, and the record that is not the shipper's
				// stops the pass
				headJSON := fmt.Sprintf(`{"identity":%q,"trail":"sync","stream":"sitea.sync","committed":5,"archives":[]}`, strings.Repeat("bb", 32))
				if err := os.WriteFile(head, []byte(headJSON), 0o644); err != nil {
					t.Fatal(err)
				}
				sink.head = 0
				if err := os.WriteFile(handoverPendingRecordPath(head), []byte(`{"previous":"bb",`), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, stop := range stops {
		t.Run(stop.name, func(t *testing.T) {
			o, sink, _, head := behindTrailHost(t)
			stop.prepare(t, o, sink, head)
			var out bytes.Buffer
			err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
			if err == nil || !errors.Is(err, stop.err) {
				t.Fatalf("the stop: %v, want %v (exit %d)", err, stop.err, exitTampered)
			}
			if sink.sends != 0 {
				t.Fatalf("%d sends: nothing ships before the refusal", sink.sends)
			}
			raw, rerr := os.ReadFile(head + ".held")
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
			if !strings.Contains(rec.Reason, stop.err.Error()) {
				t.Fatalf("the hold's reason is not the stop: %q", rec.Reason)
			}
		})
	}
}
