package audit

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type pausingReleaseSink struct {
	mu     sync.Mutex
	paused bool
	events []Event
}

func (sink *pausingReleaseSink) Send(_ context.Context, event Event) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.paused {
		return errors.New("collector paused")
	}
	sink.events = append(sink.events, event)
	return nil
}

func (sink *pausingReleaseSink) Ready(context.Context) bool {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return !sink.paused
}

func (sink *pausingReleaseSink) setPaused(paused bool) {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.paused = paused
}

func TestReusedRequestIDDoesNotCrossVouchAcrossReservationsAndRestart(t *testing.T) {
	ctx := context.Background()
	journalPath := filepath.Join(t.TempDir(), "audit.journal")
	sink := &pausingReleaseSink{}
	recorder, err := Open(journalPath, sink)
	if err != nil {
		t.Fatal(err)
	}

	const (
		reqID     = "018f0000-0000-7000-8000-0000000000aa"
		principal = "spiffe://regalia/workload/tx-signer"
		objectID  = "production-wallet-signer"
		purpose   = "release"
		operation = "sign"
	)
	key1 := strings.Repeat("1", 64)
	key2 := strings.Repeat("2", 64)
	now := time.Now().UTC()
	baseDraft := Draft{
		Timestamp:      now,
		RequestID:      reqID,
		Principal:      principal,
		Decision:       "allow",
		ObjectID:       objectID,
		Purpose:        purpose,
		Operation:      operation,
		DeviceID:       "hsm-1",
		RegistryDigest: "sha256:aa",
		PolicyDigest:   "sha256:bb",
		RBACDigest:     "sha256:cc",
	}

	auth1 := baseDraft
	auth1.Outcome = "authorized"
	auth1.Detail = json.RawMessage(`{"result_key":"` + key1 + `"}`)
	if err := recorder.Record(ctx, auth1, true); err != nil {
		t.Fatal(err)
	}

	succ1 := baseDraft
	succ1.Outcome = "success"
	succ1.Detail = json.RawMessage(`{"authorized_sequence":1}`)
	if err := recorder.Record(ctx, succ1, true); err != nil {
		t.Fatal(err)
	}

	auth2 := baseDraft
	auth2.Outcome = "authorized"
	auth2.Detail = json.RawMessage(`{"result_key":"` + key2 + `"}`)
	if err := recorder.Record(ctx, auth2, true); err != nil {
		t.Fatal(err)
	}

	// Pause shipping so reservation 2's success stays durable locally only.
	sink.setPaused(true)
	succ2 := baseDraft
	succ2.Outcome = "success"
	succ2.Detail = json.RawMessage(`{"authorized_sequence":3}`)
	if err := recorder.Record(ctx, succ2, false); err != nil {
		t.Fatal(err)
	}

	check := func(t *testing.T, r *Recorder) {
		t.Helper()
		if seq, err := r.AuthorizedSequenceForResult(ctx, key1, reqID); err != nil || seq != 1 {
			t.Fatalf("key1 authorized sequence = %d, err = %v; want 1", seq, err)
		}
		if seq, err := r.AuthorizedSequenceForResult(ctx, key2, reqID); err != nil || seq != 3 {
			t.Fatalf("key2 authorized sequence = %d, err = %v; want 3", seq, err)
		}
		if seq, err := r.AuthorizedSequenceForResult(ctx, key2, "018f0000-0000-7000-8000-0000000000bb"); err != nil || seq != 0 {
			t.Fatalf("wrong request ID authorized sequence = %d, err = %v; want 0", seq, err)
		}
		if seq, err := r.AuthorizedSequenceForResult(ctx, strings.Repeat("3", 64), reqID); err != nil || seq != 0 {
			t.Fatalf("unknown key authorized sequence = %d, err = %v; want 0", seq, err)
		}

		if ok, err := r.AuthorizationConfirmed(ctx, 3, reqID, principal, objectID, purpose, operation, key2); err != nil || !ok {
			t.Fatalf("AuthorizationConfirmed(seq=3, key2) = %t, err = %v; want true", ok, err)
		}
		if ok, err := r.AuthorizationConfirmed(ctx, 999, reqID, principal, objectID, purpose, operation, key2); err != nil || ok {
			t.Fatalf("AuthorizationConfirmed(seq=999) = %t, err = %v; want false", ok, err)
		}
		if ok, err := r.AuthorizationConfirmed(ctx, 3, reqID, principal, objectID, purpose, operation, key1); err != nil || ok {
			t.Fatalf("AuthorizationConfirmed(seq=3, key1) = %t, err = %v; want false", ok, err)
		}
		if ok, err := r.AuthorizationConfirmed(ctx, 3, "018f0000-0000-7000-8000-0000000000bb", principal, objectID, purpose, operation, key2); err != nil || ok {
			t.Fatalf("AuthorizationConfirmed(wrong requestID) = %t, err = %v; want false", ok, err)
		}
		if ok, err := r.AuthorizationConfirmed(ctx, 3, reqID, principal, "other-object", purpose, operation, key2); err != nil || ok {
			t.Fatalf("AuthorizationConfirmed(wrong objectID) = %t, err = %v; want false", ok, err)
		}

		if recorded, acked, err := r.SuccessStatusForAuthorization(ctx, 1, reqID); err != nil || !recorded || !acked {
			t.Fatalf("SuccessStatusForAuthorization(1) = (%t, %t, %v); want (true, true, nil)", recorded, acked, err)
		}
		if recorded, acked, err := r.SuccessStatusForAuthorization(ctx, 3, reqID); err != nil || !recorded || acked {
			t.Fatalf("SuccessStatusForAuthorization(3) = (%t, %t, %v); want (true, false, nil)", recorded, acked, err)
		}

		// Legacy single-request-ID helpers fail closed when the ID is reused.
		if seq, err := r.AuthorizedSequence(ctx, reqID); err != nil || seq != 0 {
			t.Fatalf("legacy AuthorizedSequence(reused) = (%d, %v); want (0, nil)", seq, err)
		}
		if _, _, err := r.SuccessStatus(ctx, reqID); err == nil {
			t.Fatal("legacy SuccessStatus(reused) returned nil error; want ambiguity error")
		}
	}

	check(t, recorder)

	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(journalPath, sink)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	check(t, reopened)
}

func TestSuccessBindingRequiresMatchingPurposeAcrossRestart(t *testing.T) {
	ctx := context.Background()
	journalPath := filepath.Join(t.TempDir(), "audit.journal")
	sink := &pausingReleaseSink{}
	recorder, err := Open(journalPath, sink)
	if err != nil {
		t.Fatal(err)
	}

	const (
		reqID     = "018f0000-0000-7000-8000-0000000000cc"
		principal = "spiffe://regalia/workload/sops-prod"
		objectID  = "production-sops"
		purpose   = "sops-data-key"
		operation = "sign"
	)
	key := strings.Repeat("a", 64)
	now := time.Now().UTC()
	baseDraft := Draft{
		Timestamp:      now,
		RequestID:      reqID,
		Principal:      principal,
		Decision:       "allow",
		ObjectID:       objectID,
		Purpose:        purpose,
		Operation:      operation,
		DeviceID:       "hsm-1",
		RegistryDigest: "sha256:aa",
		PolicyDigest:   "sha256:bb",
		RBACDigest:     "sha256:cc",
	}

	auth := baseDraft
	auth.Outcome = "authorized"
	auth.Detail = json.RawMessage(`{"result_key":"` + key + `"}`)
	if err := recorder.Record(ctx, auth, true); err != nil {
		t.Fatal(err)
	}

	wrongPurpose := baseDraft
	wrongPurpose.Purpose = "other-purpose"
	wrongPurpose.Outcome = "success"
	wrongPurpose.Detail = json.RawMessage(`{"authorized_sequence":1}`)
	if err := recorder.Record(ctx, wrongPurpose, true); err != nil {
		t.Fatal(err)
	}

	wantNoSuccess := func(t *testing.T, r *Recorder) {
		t.Helper()
		if recorded, acked, err := r.SuccessStatusForAuthorization(ctx, 1, reqID); err != nil || recorded || acked {
			t.Fatalf("SuccessStatusForAuthorization(1) with mismatched purpose = (%t, %t, %v); want (false, false, nil)", recorded, acked, err)
		}
	}

	wantNoSuccess(t, recorder)

	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(journalPath, sink)
	if err != nil {
		t.Fatal(err)
	}
	wantNoSuccess(t, reopened)

	matching := baseDraft
	matching.Outcome = "success"
	matching.Detail = json.RawMessage(`{"authorized_sequence":1}`)
	if err := reopened.Record(ctx, matching, true); err != nil {
		t.Fatal(err)
	}

	wantSuccess := func(t *testing.T, r *Recorder) {
		t.Helper()
		if recorded, acked, err := r.SuccessStatusForAuthorization(ctx, 1, reqID); err != nil || !recorded || !acked {
			t.Fatalf("SuccessStatusForAuthorization(1) with matching purpose = (%t, %t, %v); want (true, true, nil)", recorded, acked, err)
		}
	}

	wantSuccess(t, reopened)

	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	final, err := Open(journalPath, sink)
	if err != nil {
		t.Fatal(err)
	}
	defer final.Close()

	wantSuccess(t, final)
}
