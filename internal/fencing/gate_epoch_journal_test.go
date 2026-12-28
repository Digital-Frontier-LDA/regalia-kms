package fencing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// These tests pin the epoch journal to the rule a failed append leaves
// behind. Any failure of the append — the open, the write, a short write,
// the sync of the file, the sync of the directory — makes the journal
// UNPROVEN for the life of the process: every readiness evaluation refuses
// from then on, and the refusal survives a re-open of the gate, because it
// lives where the re-open cannot discard it. Nothing is recovered in
// process: no retry adopts the record, no fallback serves the older epoch,
// no O_CREAT recreates a lost journal. Only a process restart clears it,
// and a restart verifies the journal in full — the whole chain from
// genesis — before it serves. A non-regular file planted at the journal
// path must be refused without blocking the gate: the gate holds its lock
// for the whole evaluation, so a blocking open at the journal wedges
// readiness.

// releaseFIFOEnds wakes whatever is blocked opening the named FIFO. A
// blocking open completes the moment the other end is opened, so the ends
// are offered together — the reader first, still open while the writer is
// taken, since a writer-side open without a live reader would fail ENXIO
// and wake nothing — and only then let go. A worker blocked on either end
// then completes: on the writer side because a reader was opened, on the
// reader side because a writer was. All opens are non-blocking, so the
// release itself can never hang the test.
func releaseFIFOEnds(path string) {
	reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer reader.Close()
	if writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
		writer.Close()
	}
}

// readyWithin runs the gate's evaluation in a worker goroutine and joins it
// on every path but the last. On success the result is taken straight from
// the channel. If the evaluation does not return within the bound — a
// regression that made the open at the planted FIFO block — the worker is
// joined while the FIFO's ends are kept being offered. A one-shot release
// can miss the worker: it may not have reached the blocked open yet, and by
// the time the ends are let go it blocks behind them, with nothing left to
// wake it. So the release runs again on each bounded pass until the worker
// has returned — a pass that finds it inside its open wakes it, and a pass
// that misses it only means it has not reached the open yet — so no
// goroutine outlives the test and the test's cleanup (hook reset, tempdir
// removal) cannot race a worker still mid-evaluation. The passes are
// bounded in turn: a worker no release wakes is stuck where nothing here
// can reach it, so once the overall bound is spent the test fails instead
// of waiting forever — the one path on which the worker is not joined,
// because nothing can join it. ok is the evaluation's answer; blocked
// reports that the first bound was hit.
func readyWithin(t *testing.T, fifoPath string, evaluate func() bool) (ok, blocked bool) {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- evaluate() }()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case result := <-done:
		return result, false
	case <-timer.C:
		// The first bound was hit: the worker is blocked somewhere. Keep
		// offering the FIFO's ends until it returns, but never for longer
		// than the overall bound — a test that waits for a worker nothing
		// can wake hangs instead of failing.
		overall := time.NewTimer(10 * time.Second)
		defer overall.Stop()
		for {
			select {
			case result := <-done:
				return result, true
			case <-time.After(50 * time.Millisecond):
			case <-overall.C:
				t.Fatalf("the evaluation did not return within 10s of the first bound, with the FIFO's ends offered on every pass: the worker is stuck and cannot be joined")
				return false, true
			}
			releaseFIFOEnds(fifoPath)
		}
	}
}

// resetJournalStanding models a process restart: a new process starts with
// no memory of any journal — nothing unproven, no head trusted — and
// verifies whatever it finds from genesis. It is the only thing that clears
// the standing, and only the tests may call it: in a running process the
// restart is the one event that makes a failed append's fate certain again.
func resetJournalStanding() {
	journalStandingMu.Lock()
	journalStandings = make(map[string]*journalStanding)
	journalStandingMu.Unlock()
}

// TestGateRefusesFIFOAtJournalPathWithoutBlocking: a FIFO at the journal
// path must not make the gate block, the advance must record nothing, and
// the refusal unproves the journal for the life of the process: restoring
// the file does not recover the gate, and only a restart serves the
// advance.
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

	ok, blocked := readyWithin(t, statePath, func() bool { return gate.Ready(context.Background()) })
	if blocked {
		t.Fatal("gate.Ready blocked on a FIFO at the journal path")
	}
	if ok {
		t.Fatal("gate accepted an epoch advance it could not record in a FIFO")
	}

	// The refusal unproved the journal: with the journal restored the same
	// gate still refuses, and nothing was recorded while the FIFO stood in
	// its place.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if gate.Ready(context.Background()) {
		t.Fatal("gate recovered after a FIFO at the journal path: an append failure is unproven for the life of the process")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 1 {
		t.Fatalf("journal after FIFO refusal = %d err=%v, want epoch 1 unharmed", maxEpoch, err)
	}

	// A restart clears it: a fresh process on the restored journal verifies
	// the chain and records the advance exactly once.
	resetJournalStanding()
	fresh, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !fresh.Ready(context.Background()) {
		t.Fatalf("a fresh process refused the restored journal: %v", err)
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after restart = %d err=%v, want the epoch 2 record exactly once", maxEpoch, err)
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
// verifies on every open. The symlink must be refused promptly, the target
// left untouched, and the refusal unproves the journal for the life of the
// process: restoring the file does not recover the gate.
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
	if gate.Ready(context.Background()) {
		t.Fatal("gate accepted an epoch advance through a symlink at the journal path")
	}

	target, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(target, original) {
		t.Fatal("the journal's symlink target was written through the link")
	}

	// The refusal unproved the journal: with the journal back as a regular
	// file the same gate still refuses, and nothing was recorded.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if gate.Ready(context.Background()) {
		t.Fatal("gate recovered after a symlink at the journal path: an append failure is unproven for the life of the process")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 1 {
		t.Fatalf("journal after symlink refusal = %d err=%v, want epoch 1 unharmed", maxEpoch, err)
	}

	// A restart clears it: a fresh process verifies the restored journal and
	// records the advance exactly once.
	resetJournalStanding()
	fresh, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !fresh.Ready(context.Background()) {
		t.Fatalf("a fresh process refused the restored journal: %v", err)
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after restart = %d err=%v, want the epoch 2 record exactly once", maxEpoch, err)
	}
}

// TestStandbyReopeningTheGateAfterAFailedSyncStillRefuses: a failed sync of
// the append makes the journal unproven for the life of the process. A
// standby that re-opens the gate reads a journal that is whole — the record
// reached the file; only the proof of durability failed — but it must still
// refuse: the refusal must survive the re-open, and no restart is involved.
func TestStandbyReopeningTheGateAfterAFailedSyncStillRefuses(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	standby, err := NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !standby.Ready(context.Background()) {
		t.Fatalf("initial standby ready = %v", err)
	}

	// Fail exactly the sync: the write below lands in the journal, the sync
	// reports an error — the record is whole, its durability is not proven.
	originalSync := syncEpochJournal
	syncEpochJournal = func(*os.File) error { return errors.New("simulated storage failure") }
	t.Cleanup(func() { syncEpochJournal = originalSync })

	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if standby.Ready(context.Background()) {
		t.Fatal("the standby reported ready although the epoch record's sync failed")
	}
	// The record is in the journal and the chain verifies: the file is
	// whole, only the proof of durability failed.
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after failed sync = %d err=%v, want the record intact at 2", maxEpoch, err)
	}

	// A standby that re-opens the gate: a fresh object on the same journal.
	fresh, err := NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Ready(context.Background()) {
		t.Fatal("a standby that re-opened the gate served an epoch whose sync failed: the unproven state did not survive the re-open")
	}
	// The gate that saw the failure keeps refusing too.
	if standby.Ready(context.Background()) {
		t.Fatal("the standby that saw the failed sync stopped refusing")
	}
}

// TestGateRefusesAShortWriteAndAppendsNothingAfterTheFragment: a write that
// stops short of the end of the record leaves a torn line in the journal.
// The gate must refuse the record it cannot verify whole, and no later
// evaluation may append after the fragment: a record written on top of it
// would leave a chain whose only proof is the torn line it skips.
func TestGateRefusesAShortWriteAndAppendsNothingAfterTheFragment(t *testing.T) {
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

	// Stop the write short of the record's end: the file ends mid-line, and
	// the short count carries no error — the torn state exactly.
	originalWrite := epochJournalWrite
	epochJournalWrite = func(file *os.File, data []byte) (int, error) {
		return file.Write(data[:len(data)/2])
	}
	t.Cleanup(func() { epochJournalWrite = originalWrite })

	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("the gate reported ready although the record's write stopped short")
	}
	fragment, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err == nil {
		t.Fatalf("torn journal verified at %d: the fragment must not read back as a chain", maxEpoch)
	}

	// The next evaluation refuses, and it must not append after the
	// fragment — a new epoch would make the torn line the chain's prefix.
	writeLease(t, leasePath, private, "sitea", digest, 3, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("the gate served an epoch above a torn record")
	}
	after, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fragment, after) {
		t.Fatal("the journal changed after a refused evaluation: nothing may be appended after a fragment")
	}
}

// TestGateRefusesADeletedJournalAndNeverRecreatesIt: once the process has
// trusted a head, the journal is established. Deleting it is a loss, not a
// blank page: the gate must refuse the next advance rather than recreate the
// file, which would carry a record detached from the chain the process knew.
func TestGateRefusesADeletedJournalAndNeverRecreatesIt(t *testing.T) {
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

	// Storage loses the established journal.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("the gate served an advance it could only record by recreating the journal it had lost")
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the deleted journal was recreated: %v", err)
	}
}

// TestReopeningTheGateRefusesALostEstablishedJournal: a process that
// verified a head in the journal at its open has established it. If the
// journal disappears before the next open — no append failed; storage simply
// lost the file — the re-open must refuse rather than treat the absence as a
// first grant, which would let the next advance start a detached chain.
func TestReopeningTheGateRefusesALostEstablishedJournal(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// A journal established by a previous process: the gate verifies it at
	// open and thereby trusts its head.
	writeEpochChain(t, statePath, sealedEpoch(1, genesisHash))
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	gate, err := Open(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil || !gate.Ready(context.Background()) {
		t.Fatalf("initial gate open/ready = %v", err)
	}

	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(leasePath, statePath, "sitea", digest, public, time.Now); err == nil {
		t.Fatal("re-opening the gate accepted a missing journal the process had already trusted")
	}
}

// TestReopeningTheGateRefusesAnEstablishedJournalTruncatedToZero: a process
// that verified a head in the journal at its open has established it. A
// journal truncated to zero bytes reads back as the first grant's blank page
// — exactly as a vanished one does — and a re-open that accepted it would
// let the next advance start a chain detached from the head the process
// knew, serving a superseded epoch in the very process that had refused it.
// The re-open must refuse it the way it refuses a vanished journal.
func TestReopeningTheGateRefusesAnEstablishedJournalTruncatedToZero(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// A journal established by a previous process at epoch 2, and the
	// superseded lease a passive site finds on disk: the open verifies the
	// journal — and thereby trusts its head — and then fences the site.
	first := sealedEpoch(1, genesisHash)
	writeEpochChain(t, statePath, first, sealedEpoch(2, first.Hash))
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	if _, err := Open(leasePath, statePath, "sitea", digest, public, time.Now); !errors.Is(err, ErrFenced) {
		t.Fatalf("initial gate open = %v, want the superseded lease to fence the site", err)
	}

	// Storage empties the established journal without removing it.
	if err := os.Truncate(statePath, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(leasePath, statePath, "sitea", digest, public, time.Now); !errors.Is(err, errEpochJournalLost) {
		t.Fatalf("re-opening the gate on a journal truncated to zero = %v, want the refusal a vanished journal gets", err)
	}
}

// TestAFailedAppendRefusesTheJournalUnderAnotherSpellingOfItsPath: the
// standing a failed append leaves is keyed by the journal's cleaned absolute
// path, not by the caller's spelling of it. A dot segment cleans to the very
// path whose append failed, so the refusal must hold under it — a key by the
// raw spelling lets the second spelling re-derive everything from disk and
// refuse nothing.
func TestAFailedAppendRefusesTheJournalUnderAnotherSpellingOfItsPath(t *testing.T) {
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
		t.Fatal("the gate reported ready although the epoch record's sync failed")
	}

	// The same journal under another spelling of its path: a dot segment,
	// which cleans to the very path whose append just failed.
	dottedPath := directory + string(filepath.Separator) + "." + string(filepath.Separator) + "epochs.jsonl"
	if _, err := Open(leasePath, dottedPath, "sitea", digest, public, time.Now); !errors.Is(err, errEpochJournalUnproven) {
		t.Fatalf("a re-open under another spelling of the path = %v, want the failed append's refusal to hold for the life of the process", err)
	}
}

// TestOpenRefusesARelativeJournalPath: the standing is keyed by the journal's
// absolute path, and a relative path has no absolute path that does not
// depend on the process's working directory — which nothing in the gate
// controls. Open refuses it as a configuration error.
func TestOpenRefusesARelativeJournalPath(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath := filepath.Join(directory, "lease.json")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	t.Chdir(directory)
	if _, err := Open(leasePath, "epochs.jsonl", "sitea", digest, public, time.Now); err == nil {
		t.Fatal("Open accepted a relative journal path: its standing would key on the process's working directory")
	}
}

// TestNewStandbyRefusesARelativeJournalPath: the standby validates its
// configuration eagerly, and a relative journal path is the configuration
// error Open refuses. A constructor that accepted it would let the daemon
// start and then fail closed on every readiness check, with nothing to fix:
// Standby.acquire discards the error a failed open returns. So the refusal
// has to come from NewStandby itself.
func TestNewStandbyRefusesARelativeJournalPath(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath := filepath.Join(directory, "lease.json")
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	t.Chdir(directory)
	standby, err := NewStandby(leasePath, "epochs.jsonl", "sitea", digest, public, time.Now)
	if err == nil {
		t.Fatal("NewStandby accepted a relative journal path: its standing would key on the process's working directory")
	}
	if standby != nil || err.Error() != "invalid fencing configuration" {
		t.Fatalf("NewStandby on a relative journal path = %v, %v; want no standby and the configuration error Open gives", standby, err)
	}
}

// TestGateRefusesAJournalThatLosesItsPrefix: storage loses everything but the
// last record — the very record an earlier evaluation appended with a failed
// sync. The gate must keep refusing: a lone final line is not a chain. And a
// re-open must refuse it too — the full check from genesis does not start
// mid-chain, even for a process that holds no memory of the failed sync.
func TestGateRefusesAJournalThatLosesItsPrefix(t *testing.T) {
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

	// Fail the sync: the epoch-2 record reaches the file, its durability is
	// unproven.
	originalSync := syncEpochJournal
	syncEpochJournal = func(*os.File) error { return errors.New("simulated storage failure") }
	t.Cleanup(func() { syncEpochJournal = originalSync })
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("the gate reported ready although the epoch record's sync failed")
	}

	// Storage loses the prefix: only the appended record survives.
	journal, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(journal, []byte("\n"))
	if len(lines) != 3 || string(lines[0]) == "" || string(lines[1]) == "" || string(lines[2]) != "" {
		t.Fatalf("the fixture wrote %q, want two records and the trailing newline", journal)
	}
	lastLine := append([]byte{}, lines[1]...)
	lastLine = append(lastLine, '\n')
	if err := os.WriteFile(statePath, lastLine, 0o600); err != nil {
		t.Fatal(err)
	}

	// The next evaluation must keep refusing: the lone final line is not a
	// chain, and the record's sync never succeeded.
	syncEpochJournal = originalSync
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("the gate adopted a journal that lost its prefix: the lone final line is not a chain")
	}
	// And a re-open must refuse it too. After a restart the process holds no
	// memory of the failed sync — so the refusal must come from the journal
	// itself: the full check from genesis does not start mid-chain.
	resetJournalStanding()
	if _, err := Open(leasePath, statePath, "sitea", digest, public, time.Now); err == nil {
		t.Fatal("re-opening the gate adopted a journal that starts mid-chain")
	}
}

// TestOpenRefusesAJournalWhoseFinalLineLacksItsNewline: a journal whose
// final record lacks its terminating newline is a torn write — the record
// may be complete JSON, but the write that closed the line never landed —
// and the open's full verification must refuse it. The decoder cannot see
// the difference: it decodes a final record with or without its newline
// and reaches EOF either way, so the refusal must come from the tail, not
// the decode. No append has failed in this process: the refusal must come
// from the journal itself.
func TestOpenRefusesAJournalWhoseFinalLineLacksItsNewline(t *testing.T) {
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
	if _, _, err := VerifyEpochs(statePath); err != nil {
		t.Fatalf("the untouched journal did not verify: %v", err)
	}

	// A torn final line: the epoch-2 record is complete JSON, but the write
	// stopped before its terminating newline — the torn state a failed
	// append leaves in the file.
	whole, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	_, head, err := VerifyEpochs(statePath)
	if err != nil {
		t.Fatal(err)
	}
	tornRecord, err := json.Marshal(sealedEpoch(2, head))
	if err != nil {
		t.Fatal(err)
	}
	torn := append(append([]byte{}, whole...), tornRecord...)
	if err := os.WriteFile(statePath, torn, 0o600); err != nil {
		t.Fatal(err)
	}

	// The verification sees the torn line and refuses it.
	if maxEpoch, _, err := VerifyEpochs(statePath); err == nil {
		t.Fatalf("a journal torn at its final newline verified at %d: a final record without its line-ending is a torn write", maxEpoch)
	} else if err.Error() != "fencing journal integrity failure" {
		t.Fatalf("the torn journal was refused with %q, want the integrity failure", err)
	}

	// And the open refuses it too: the full check at open is the gate's only
	// look at the journal, so the torn line must not pass it. The lease names
	// the journal's own epoch, so that if the torn line passed the
	// verification the open would serve — not fence — it.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if _, err := Open(leasePath, statePath, "sitea", digest, public, time.Now); err == nil {
		t.Fatal("opening the gate accepted a journal torn at its final newline")
	}
}

// TestOpenRefusesANonEmptyJournalThatHoldsNoRecord: a journal file that is
// not empty and holds no record is not the first grant's blank page. Nothing
// writes one — the first grant creates the file and appends its first record
// — and the decoder reads whitespace and newlines as nothing at all, so the
// refusal has to come from outside the decode. A zero-length file is that
// blank page and still passes.
func TestOpenRefusesANonEmptyJournalThatHoldsNoRecord(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := privateTempDir(t)
	leasePath, statePath := filepath.Join(directory, "lease.json"), filepath.Join(directory, "epochs.jsonl")
	now := time.Now().UTC()
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// The control: a zero-length journal is the first grant's blank page.
	if err := os.WriteFile(statePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if maxEpoch, head, err := VerifyEpochs(statePath); err != nil || maxEpoch != 0 || head != genesisHash {
		t.Fatalf("a zero-length journal = %d %q err=%v, want the blank page at epoch 0", maxEpoch, head, err)
	}

	for _, contents := range []string{"\n", " \n\n"} {
		if err := os.WriteFile(statePath, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if maxEpoch, _, err := VerifyEpochs(statePath); err == nil {
			t.Fatalf("a journal holding %q and no record verified at %d: only a zero-length file is the first grant's blank page", contents, maxEpoch)
		} else if err.Error() != "fencing journal integrity failure" {
			t.Fatalf("a journal holding %q was refused with %q, want the integrity failure", contents, err)
		}
	}

	// And the open refuses it too. The lease names epoch 1, so an open that
	// took the record-less file for a blank page would serve — not fence —
	// the site, and would append its first record after whatever the file
	// already holds.
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	if _, err := Open(leasePath, statePath, "sitea", digest, public, time.Now); err == nil {
		t.Fatal("opening the gate accepted a journal that holds no record")
	}
}

// TestRestartServesAgainOnAWholeValidJournal: the refusal is for the life of
// the process, not the life of the journal — and not the life of the storage
// failure. The failed sync's record did reach the file, so the journal is
// whole and valid; a process that restarts verifies it in full and serves
// under it again, appending nothing, while the process that hit the failure
// keeps refusing even when storage recovers: no in-process retry adopts the
// record.
func TestRestartServesAgainOnAWholeValidJournal(t *testing.T) {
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

	// Fail the sync: the record reaches the file, its durability is unproven,
	// and the gate refuses for the life of the process.
	originalSync := syncEpochJournal
	syncEpochJournal = func(*os.File) error { return errors.New("simulated storage failure") }
	t.Cleanup(func() { syncEpochJournal = originalSync })
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("the gate reported ready although the epoch record's sync failed")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after failed sync = %d err=%v, want the record intact at 2", maxEpoch, err)
	}

	// Storage recovers while the process is still running: the record the
	// sync failed to prove is whole in the journal. The gate that hit the
	// failure must keep refusing — its refusal is for the life of the
	// process, not the life of the storage failure, and no in-process retry
	// may adopt the record.
	syncEpochJournal = originalSync
	if gate.Ready(context.Background()) {
		t.Fatal("the gate that saw the failed sync recovered in process: no retry may adopt the record, for the life of the process")
	}

	// A restart: a new process holds no memory of the failed sync. It
	// verifies the whole journal and serves under it — the record is already
	// there, so nothing is appended.
	resetJournalStanding()
	restarted, err := NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.Ready(context.Background()) {
		t.Fatal("a restarted process refused a whole, valid journal: the refusal must not outlive the process")
	}
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("journal after restart = %d err=%v, want the single record at 2, chain intact", maxEpoch, err)
	}
	if contents, err := os.ReadFile(statePath); err != nil {
		t.Fatal(err)
	} else if records := bytes.Count(contents, []byte("\n")); records != 2 {
		t.Fatalf("journal holds %d records after restart, want exactly two", records)
	}
	if held, epoch, _, _ := restarted.Snapshot(); !held || epoch != 2 {
		t.Fatalf("snapshot after restart = held:%t epoch:%d, want held:true epoch:2", held, epoch)
	}
}

// TestGateKeepsRefusingAfterTheUnsyncedTailIsLost: when storage loses the
// unsynced tail after a failed sync, the journal holds only the old head.
// The gate must keep refusing — the journal is unproven for the life of the
// process, a lost record is not a reason to serve the older one — and must
// never re-append a second copy of the record. The refusal outlives the
// record's return: storage restoring the lost record is not a recovery that
// adopts it.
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
	// The journal as the failed append left it: whole, with the record the
	// sync failed to prove.
	whole, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}

	// Storage loses the unsynced tail: the journal reverts to its durable
	// content, and storage itself has recovered.
	if err := os.WriteFile(statePath, durable, 0o600); err != nil {
		t.Fatal(err)
	}
	syncEpochJournal = originalSync

	// The record is gone from the journal and the journal is unproven. The
	// gate must keep refusing: it cannot prove epoch 2, and it will not fall
	// back to serving epoch 1 on the strength of memory that already claimed
	// 2.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate served epoch 2 although its record was lost from the journal")
	}
	writeLease(t, leasePath, private, "sitea", digest, 1, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate served a stale epoch-1 lease after losing its epoch-2 record")
	}
	// Still refusing on the next evaluation: no in-process recovery, no
	// rollback.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate recovered on its own after losing its record")
	}

	// And it never re-appended: the journal still holds only the epoch-1
	// record, and the chain still verifies.
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 1 {
		t.Fatalf("journal = %d err=%v, want the epoch-1 record alone", maxEpoch, err)
	}
	if contents, err := os.ReadFile(statePath); err != nil {
		t.Fatal(err)
	} else if records := bytes.Count(contents, []byte("\n")); records != 1 {
		t.Fatalf("journal holds %d records, want one — the lost record must never be duplicated", records)
	}

	// And the refusal outlives the record's return: storage restores the
	// journal it lost — whole, with the failed append's record — and storage
	// has long since recovered. The gate must still refuse: its refusal is
	// the failed append's, for the life of the process, and the record's
	// return is not a retry that adopts it.
	if err := os.WriteFile(statePath, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("the gate adopted its lost record when storage restored it: the failed append's refusal is for the life of the process, and no recovery may adopt the record")
	}
}

// TestGateRefusesReplacementChainNotChainedFromTrustedHead: a chain whose
// hashes all verify and whose links are all intact — but which does not chain
// from the head the gate trusted — must not replace that head. The refusal
// must hold at the same epoch as the unproven record and above it; a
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

	// Fail the sync: the epoch-2 record is written, the journal is unproven,
	// and nothing may be served for the life of the process.
	writeLease(t, leasePath, private, "sitea", digest, 2, now.Add(-time.Minute), now.Add(5*time.Minute))
	if gate.Ready(context.Background()) {
		t.Fatal("gate reported ready although the epoch record's sync failed")
	}

	// Replace the journal with a self-consistent chain that starts from
	// genesis and ends at the unproven epoch: it verifies on its own, but
	// its first record does not link from the head the gate trusted when it
	// appended.
	writeEpochChain(t, statePath, sealedEpoch(2, genesisHash))
	if maxEpoch, _, err := VerifyEpochs(statePath); err != nil || maxEpoch != 2 {
		t.Fatalf("the replacement fixture did not verify at 2: maxEpoch=%d err=%v", maxEpoch, err)
	}

	syncEpochJournal = originalSync

	// Same epoch as the unproven record: the refusal is the failed append,
	// not a hash comparison.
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
		t.Fatal("gate fell back to the old epoch while its record is unproven")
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

	ok, blocked := readyWithin(t, statePath, func() bool { return gate.Ready(context.Background()) })
	if blocked {
		t.Fatal("gate.Ready blocked on a FIFO at the journal path")
	}
	if ok {
		t.Fatal("gate accepted an epoch advance it could not record in a FIFO")
	}
	if reads != 0 {
		t.Fatalf("the refused evaluation read the journal %d times: the refusal must come from the append's own open, not from a read that masks it", reads)
	}
}
