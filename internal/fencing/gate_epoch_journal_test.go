package fencing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// These tests pin the epoch journal path to the standard the lease path already
// meets: a non-regular file planted where the journal lives must be refused
// without blocking the gate — the gate holds its lock for the whole evaluation,
// so a blocking open at the journal wedges readiness — and the gate's in-memory
// epoch must never diverge from the journal it verifies against.

// TestGateRefusesFIFOAtJournalPathWithoutBlocking: a FIFO at the journal path
// must not make the gate block, and the advance must record nothing.
func TestGateRefusesFIFOAtJournalPathWithoutBlocking(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	gate, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !gate.Ready(context.Background()) {
		t.Fatalf("initial gate open/ready = %v", err)
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 1 {
		t.Fatalf("epoch 1 journal = %d err=%v, want a verified chain at 1", maxEpoch, err)
	}
	original, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(statePath, 0o600); err != nil {
		t.Fatal(err)
	}
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))

	done := make(chan bool, 1)
	go func() { done <- gate.Ready(context.Background()) }()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case ready := <-done:
		if ready {
			t.Fatal("gate accepted an epoch advance it could not record in a FIFO")
		}
	case <-timer.C:
		t.Fatal("gate.Ready blocked on a FIFO at the journal path")
	}

	// Restore the journal as it was and show nothing was recorded while the
	// FIFO stood in its place: the chain still ends at epoch 1.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 1 {
		t.Fatalf("journal after FIFO refusal = %d err=%v, want epoch 1 unharmed", maxEpoch, err)
	}

	// The refusal must not wedge the gate: with the journal back, the same
	// advance records cleanly, exactly once, and the chain still verifies.
	if !gate.Ready(context.Background()) {
		t.Fatal("gate stayed refused after the FIFO was removed and the journal restored")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after recovery = %d err=%v, want the epoch 2 record exactly once", maxEpoch, err)
	}
}

// TestGateRecordsEpochAdvancesInRegularJournal is the control for the journal
// open rework: with a plain regular file the advance must still be recorded,
// verified and served — and presenting the same epoch again must not append a
// second record. It passes on the unfixed code and must keep passing.
func TestGateRecordsEpochAdvancesInRegularJournal(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	gate, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !gate.Ready(context.Background()) {
		t.Fatalf("initial gate open/ready = %v", err)
	}
	if maxEpoch, head, err := VerifyEpochs(statePath); err != nil || maxEpoch != 1 || head == "" {
		t.Fatalf("epoch 1 journal = %d %q err=%v, want a verified chain at 1", maxEpoch, head, err)
	}

	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if !gate.Ready(context.Background()) {
		t.Fatal("advance in a regular journal was refused")
	}
	maxEpoch, head, err := VerifyEpochs(statePath)
	if err != nil || maxEpoch != 2 || head == "" {
		t.Fatalf("epoch 2 journal = %d %q err=%v, want the advance verified", maxEpoch, head, err)
	}
	if held, epoch, _ := gate.snapshot(); !held || epoch != 2 {
		t.Fatalf("snapshot = held:%t epoch:%d, want held:true epoch:2", held, epoch)
	}

	// Presenting the epoch it already holds appends nothing.
	if !gate.Ready(context.Background()) {
		t.Fatal("gate refused the epoch it already holds")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after re-presenting epoch 2 = %d err=%v, want it unharmed", maxEpoch, err)
	}
	contents, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if records := bytes.Count(contents, []byte("\n")); records != 2 {
		t.Fatalf("journal holds %d records, want exactly two", records)
	}
}

// TestGateRefusesSymlinkAtJournalPath: following the link would let the
// advance land wherever the link points, outside the journal the gate
// verifies on every open. The symlink must be refused promptly and the
// target left untouched.
func TestGateRefusesSymlinkAtJournalPath(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	gate, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !gate.Ready(context.Background()) {
		t.Fatalf("initial gate open/ready = %v", err)
	}
	original, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(directory, "journal-target.jsonl")
	if err := os.WriteFile(targetPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, statePath); err != nil {
		t.Fatal(err)
	}
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))

	done := make(chan bool, 1)
	go func() { done <- gate.Ready(context.Background()) }()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case ready := <-done:
		if ready {
			t.Fatal("gate accepted an epoch advance through a symlink at the journal path")
		}
	case <-timer.C:
		t.Fatal("gate.Ready blocked on a symlink at the journal path")
	}

	target, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(target, original) {
		t.Fatal("the journal's symlink target was written through the link")
	}

	// With the journal back as a regular file the same advance records cleanly.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if !gate.Ready(context.Background()) {
		t.Fatal("gate stayed refused after the symlink was removed and the journal restored")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after recovery = %d err=%v, want the epoch 2 record exactly once", maxEpoch, err)
	}
}

// TestGateRecoversFromFailedJournalSyncWithoutTrustingStaleMemory: an
// ambiguous append — the record reached the journal but the sync reported an
// error — must not leave the gate serving on, or extending from, a stale
// in-memory epoch, and after storage recovers the state must agree with the
// journal.
func TestGateRecoversFromFailedJournalSyncWithoutTrustingStaleMemory(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	gate, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !gate.Ready(context.Background()) {
		t.Fatalf("initial gate open/ready = %v", err)
	}

	// Fail exactly the sync: the write below lands in the journal, the sync
	// reports an error — the ambiguous case.
	originalSync := syncEpochJournal
	syncEpochJournal = func(*os.File) error { return errors.New("simulated storage failure") }
	t.Cleanup(func() { syncEpochJournal = originalSync })

	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate reported ready although the epoch record's sync failed")
	}

	// The record IS in the journal: the chain verifies at epoch 2 even though
	// the gate's memory never advanced.
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after failed sync = %d err=%v, want the written record intact at 2", maxEpoch, err)
	}

	// An epoch-1 lease is below the journal's high-water mark. The gate must
	// not serve it on the strength of the memory that still says 1.
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate served a stale epoch-1 lease although the journal already recorded epoch 2")
	}

	// Storage recovers: the same epoch-2 lease must now be accepted — the
	// record is already in the journal, so nothing is appended again and the
	// state is consistent.
	syncEpochJournal = originalSync
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if !gate.Ready(context.Background()) {
		t.Fatal("gate stayed refused after storage recovered, although the journal already carries the epoch")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after recovery = %d err=%v, want the single epoch 2 record, chain intact", maxEpoch, err)
	}
	if held, epoch, _ := gate.snapshot(); !held || epoch != 2 {
		t.Fatalf("snapshot after recovery = held:%t epoch:%d, want held:true epoch:2", held, epoch)
	}
}
