package policy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func reservation(nonce, date string, amount, cap uint64) Reservation {
	return Reservation{
		PolicyID: "cosmos-hot-wallet", ObjectID: "production-wallet-signer",
		Principal: "spiffe://regalia/workload/tx-signer", Nonce: nonce, UTCDate: date,
		Amounts: map[string]uint64{"uatom": amount}, DailyCaps: map[string]uint64{"uatom": cap},
	}
}

// spec: cosmos-fee-policy/daily-cap-reached
func TestFileStatePersistsReplayAndQuotaAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	first := reservation("nonce_000000000001", "2026-09-03", 600, 1_000)
	if err := state.Reserve(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}

	state, err = OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if err := state.Reserve(context.Background(), first); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate error = %v", err)
	}
	if err := state.Reserve(context.Background(), reservation("nonce_000000000002", "2026-09-03", 401, 1_000)); !errors.Is(err, ErrLimit) {
		t.Fatalf("quota error = %v", err)
	}
	if err := state.Reserve(context.Background(), reservation("nonce_000000000003", "2026-09-04", 401, 1_000)); err != nil {
		t.Fatalf("new UTC day rejected: %v", err)
	}
}

func TestFileStateRejectsCorruptJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = state.Reserve(context.Background(), reservation("nonce_000000000001", "2026-09-03", 1, 10))
	_ = state.Close()
	contents, _ := os.ReadFile(path)
	contents = []byte(strings.Replace(string(contents), `"amounts":{"uatom":1}`, `"amounts":{"uatom":9}`, 1))
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileState(path); err == nil {
		t.Fatal("corrupt journal accepted")
	}
}

// spec: policy-state-journal/broken-hash-chain-is-refused-at-open
func TestFileStateRejectsBrokenHashChainAtOpen(t *testing.T) {
	first := chained(1, stateGenesisHash, "nonce_000000000001")
	// Correct sequence and self-consistent hash, but PreviousHash points at genesis rather than
	// at the first record — so only the previous-hash link is broken.
	second := chained(2, stateGenesisHash, "nonce_000000000002")
	path := forgedJournal(t, first, second)

	reopened, err := OpenFileState(path)
	if err == nil {
		_ = reopened.Close()
		t.Fatal("a journal with a broken previous-hash link opened")
	}
	if !strings.Contains(err.Error(), "policy state integrity check failed") {
		t.Fatalf("error does not report integrity failure: %v", err)
	}
}

// spec: cosmos-fee-policy/daily-cap-reached
func TestFileStateSerializesConcurrentQuotaReservations(t *testing.T) {
	state, err := OpenFileState(filepath.Join(t.TempDir(), "policy-state.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	var allowed atomic.Int32
	var unexpected atomic.Int32
	var wait sync.WaitGroup
	for index := 0; index < 20; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			err := state.Reserve(context.Background(), reservation("nonce_0000000000"+string(rune('A'+index)), "2026-09-03", 1, 10))
			if err == nil {
				allowed.Add(1)
			} else if !errors.Is(err, ErrLimit) {
				unexpected.Add(1)
			}
		}(index)
	}
	wait.Wait()
	if allowed.Load() != 10 || unexpected.Load() != 0 {
		t.Fatalf("allowed=%d unexpected=%d", allowed.Load(), unexpected.Load())
	}
}
