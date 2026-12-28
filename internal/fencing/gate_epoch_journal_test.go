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

// releaseFIFOEnds takes both ends of the named FIFO and immediately lets them
// go. A gate call blocked in a blocking open of that path completes the moment
// the other end is taken, so a test that timed out waiting for such a call
// invokes this before it fails: the blocked goroutine then finishes — its
// result lands in the test's buffered channel — instead of leaking. Both opens
// are non-blocking, so the cleanup itself can never hang the test.
func releaseFIFOEnds(t *testing.T, path string) {
	t.Helper()
	for _, access := range []int{os.O_RDONLY, os.O_WRONLY} {
		if end, err := os.OpenFile(path, access|syscall.O_NONBLOCK, 0); err == nil {
			end.Close()
		}
	}
}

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
		releaseFIFOEnds(t, statePath)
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

// TestGateKeepsRefusingWhileSyncFailsThenAdoptsOnRecovery: while the journal's
// sync keeps failing, the gate must keep refusing across every evaluation —
// the written record may be lost, so readable is not durable — and append
// nothing. The moment the sync recovers it adopts the record it already
// wrote, without appending a second copy.
func TestGateKeepsRefusingWhileSyncFailsThenAdoptsOnRecovery(t *testing.T) {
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

	originalSync := syncEpochJournal
	syncEpochJournal = func(*os.File) error { return errors.New("simulated storage failure") }
	t.Cleanup(func() { syncEpochJournal = originalSync })

	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate reported ready although the epoch record's sync failed")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after failed sync = %d err=%v, want the written record at 2", maxEpoch, err)
	}

	// The sync keeps failing: every further evaluation must keep refusing,
	// and none of them may append a second copy of the record.
	for attempt := 2; attempt <= 4; attempt++ {
		writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
		if gate.Ready(context.Background()) {
			t.Fatalf("attempt %d: gate served epoch 2 while the journal sync still fails", attempt)
		}
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after %d refused evaluations = %d err=%v, want the single record at 2", 4, maxEpoch, err)
	}
	if contents, err := os.ReadFile(statePath); err != nil {
		t.Fatal(err)
	} else if records := bytes.Count(contents, []byte("\n")); records != 2 {
		t.Fatalf("journal holds %d records after failed syncs, want exactly two — the pending record must be proven, not re-appended", records)
	}

	// An epoch-1 lease is refused for the same reason: the gate has already
	// claimed epoch 2 and cannot fall back to serving below it unproven.
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate served an epoch-1 lease while its epoch-2 record is pending")
	}

	// Storage recovers: the sync retry succeeds, the journal's final record
	// is the pending record chained from the trusted head, and the gate
	// adopts it — appending nothing.
	syncEpochJournal = originalSync
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if !gate.Ready(context.Background()) {
		t.Fatal("gate stayed refused after storage recovered, although the journal carries the pending record")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after recovery = %d err=%v, want the single record at 2", maxEpoch, err)
	}
	if contents, err := os.ReadFile(statePath); err != nil {
		t.Fatal(err)
	} else if records := bytes.Count(contents, []byte("\n")); records != 2 {
		t.Fatalf("journal holds %d records after recovery, want exactly two", records)
	}
	if held, epoch, _ := gate.snapshot(); !held || epoch != 2 {
		t.Fatalf("snapshot after recovery = held:%t epoch:%d, want held:true epoch:2", held, epoch)
	}
}

// TestGateKeepsRefusingAfterTheUnsyncedTailIsLost: when storage loses the
// unsynced tail after a failed sync, the journal holds only the old head.
// The gate must keep refusing — it has already claimed the newer epoch, and
// a lost record is not a reason to serve the older one — and must never
// re-append a second copy of the record.
func TestGateKeepsRefusingAfterTheUnsyncedTailIsLost(t *testing.T) {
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
	// The journal as storage durably had it, before the append that is about
	// to fail its sync.
	durable, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}

	originalSync := syncEpochJournal
	syncEpochJournal = func(*os.File) error { return errors.New("simulated storage failure") }
	t.Cleanup(func() { syncEpochJournal = originalSync })

	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate reported ready although the epoch record's sync failed")
	}

	// Storage loses the unsynced tail: the journal reverts to its durable
	// content, and storage itself has recovered.
	if err := os.WriteFile(statePath, durable, 0o600); err != nil {
		t.Fatal(err)
	}
	syncEpochJournal = originalSync

	// The pending record is gone from the journal. The gate must keep
	// refusing: it cannot prove epoch 2, and it will not fall back to
	// serving epoch 1 on the strength of memory that already claimed 2.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate served epoch 2 although its record was lost from the journal")
	}
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate served a stale epoch-1 lease after losing its epoch-2 record")
	}
	// Still refusing on the next evaluation: no recovery, no rollback.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate recovered on its own after losing its pending record")
	}

	// And it never re-appended: the journal still holds only the epoch-1
	// record, and the chain still verifies.
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 1 {
		t.Fatalf("journal = %d err=%v, want the epoch-1 record alone", maxEpoch, err)
	}
	if contents, err := os.ReadFile(statePath); err != nil {
		t.Fatal(err)
	} else if records := bytes.Count(contents, []byte("\n")); records != 1 {
		t.Fatalf("journal holds %d records, want one — the lost record must be proven or given up, never duplicated", records)
	}
}

// TestGateRefusesReplacementChainNotChainedFromTrustedHead: a chain whose
// hashes all verify and whose links are all intact — but which does not chain
// from the head the gate trusted — must not replace that head. The refusal
// must hold at the same epoch as the pending record and above it; a
// self-consistent chain is continuity in name only.
func TestGateRefusesReplacementChainNotChainedFromTrustedHead(t *testing.T) {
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

	originalSync := syncEpochJournal
	syncEpochJournal = func(*os.File) error { return errors.New("simulated storage failure") }
	t.Cleanup(func() { syncEpochJournal = originalSync })

	// Put the gate in the pending state: the epoch-2 record is written, the
	// sync fails, and nothing may be served until the record is proven.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate reported ready although the epoch record's sync failed")
	}

	// Replace the journal with a self-consistent chain that starts from
	// genesis and ends at the pending epoch: it verifies on its own, but its
	// first record does not link from the head the gate trusted when it
	// appended.
	writeEpochChain(t, statePath, sealedEpoch(2, genesisHash))
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("the replacement fixture did not verify at 2: maxEpoch=%d err=%v", maxEpoch, err)
	}

	syncEpochJournal = originalSync

	// Same epoch as the pending record: the refusal must be continuity,
	// not the hash.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate adopted a self-consistent replacement chain that does not chain from the trusted head")
	}

	// And a higher epoch: a longer self-consistent chain ending above the
	// trusted head is refused the same way.
	second := sealedEpoch(2, genesisHash)
	writeEpochChain(t, statePath, second, sealedEpoch(3, second.Hash))
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 3 {
		t.Fatalf("the longer replacement fixture did not verify at 3: maxEpoch=%d err=%v", maxEpoch, err)
	}
	writeLease(t, leasePath, private, "sitea", digest, 3, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate adopted a longer replacement chain ending above the trusted head")
	}

	// The trusted head is immutable without proof: the old epoch is not
	// served either, and the snapshot still names epoch 1.
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate fell back to the old epoch while its pending record is unproven")
	}
	if held, epoch, _ := gate.snapshot(); held || epoch != 1 {
		t.Fatalf("snapshot = held:%t epoch:%d, want held:false epoch:1", held, epoch)
	}
}

// TestGateSteadyStateEvaluationPerformsNoJournalRead: in steady state the gate
// trusts the head it already verified — the full scan happens once, at open —
// so an evaluation of the epoch the gate already holds must not open the
// journal at all. The journal is one line per failover, but one full scan per
// evaluation puts it on the path of every operation and every readiness
// probe, and at ~52,560 same-site renewals a year that scan is an unbounded,
// serialized, never-compacted tax. The read is counted through the seam
// added for this test, so the count cannot be fooled by the test's own
// VerifyEpochs calls: the counter resets after setup.
func TestGateSteadyStateEvaluationPerformsNoJournalRead(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	reads := 0
	epochJournalReadHook = func() { reads++ }
	t.Cleanup(func() { epochJournalReadHook = nil })

	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	gate, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !gate.Ready(context.Background()) {
		t.Fatalf("initial gate open/ready = %v", err)
	}

	// Steady state: the gate already holds the epoch the lease names.
	reads = 0
	for i := 0; i < 3; i++ {
		writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
		if !gate.Ready(context.Background()) {
			t.Fatalf("evaluation %d: gate refused the epoch it already holds", i+1)
		}
	}
	if reads != 0 {
		t.Fatalf("steady-state evaluations read the journal %d times; the cached verified head must stand without a scan", reads)
	}
}

// TestGateRefusesFIFOAtJournalPathOnAppend: the append's own open must refuse
// a non-regular file at the journal path without blocking — and this test pins
// that refusal to the append. It proves the refused evaluation performed no
// journal read, so a gate that re-scans the journal before deciding cannot
// pass it: on such a gate the read-side refusal fires first and an
// append-open regression stays masked.
func TestGateRefusesFIFOAtJournalPathOnAppend(t *testing.T) {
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

	reads := 0
	epochJournalReadHook = func() { reads++ }
	t.Cleanup(func() { epochJournalReadHook = nil })
	reads = 0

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
		releaseFIFOEnds(t, statePath)
		t.Fatal("gate.Ready blocked on a FIFO at the journal path")
	}
	if reads != 0 {
		t.Fatalf("the refused evaluation read the journal %d times: the refusal must come from the append's own open, not from a read that masks it", reads)
	}
}
