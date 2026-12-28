package operations

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/fencing"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

func TestReusedRequestIDCannotBorrowEarlierAuthorizationOrSuccess(t *testing.T) {
	d := newReleaseDrill(t, "sign")
	first := d.execute(t)

	// Second reservation reuses the exact same client-supplied RequestID with a new nonce.
	req2 := d.original
	req2.Context.Nonce = "nonce_0000000000000002"
	match2 := d.match
	match2.Nonce = req2.Context.Nonce

	d.hardware.inner = losingHardware{
		fakeHardware: &fakeHardware{output: []byte("verified result second")},
		collector:    d.collector,
	}
	result, err := d.Execute(t.Context(), req2)
	wantNotAdmitted(t, result, err)

	events := d.events(t)
	if len(events) != 4 || events[0].Outcome != "authorized" || events[1].Outcome != "success" ||
		events[2].Outcome != "authorized" || events[3].Outcome != "success" ||
		events[0].RequestID != req2.RequestID || events[2].RequestID != req2.RequestID {
		t.Fatalf("unexpected events = %#v", events)
	}

	entry2, err := d.store.ReadResultStoreEntry(match2)
	if err != nil {
		t.Fatalf("missing stored entry for reservation 2: %v", err)
	}
	if bytes.Equal(entry2.Result, first.Result) {
		t.Fatal("reservation 2 stored reservation 1's result")
	}
	if entry2.OriginalRequestID != req2.RequestID || entry2.AuthorizedSequence != events[2].Sequence || !entry2.AuthorizedAcknowledged {
		t.Fatalf("reservation 2 auth evidence = (%q, %d, %t), want (%q, %d, true)",
			entry2.OriginalRequestID, entry2.AuthorizedSequence, entry2.AuthorizedAcknowledged,
			req2.RequestID, events[2].Sequence)
	}

	retry2 := req2
	retry2.RequestID = retryID
	for attempt := range 2 {
		if attempt == 1 {
			d.restart(t)
		}
		d.wantRefusal(t, retry2, http.StatusServiceUnavailable, "RESULT_NOT_YET_ACKNOWLEDGED")
	}

	d.collector.setUnreachable(false)
	deadline := time.Now().Add(10 * time.Second)
	for d.recorder.ShippingState().ShippedSequence < events[3].Sequence {
		if time.Now().After(deadline) {
			t.Fatal("reservation 2 success never shipped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	d.restart(t)

	before := len(d.events(t))
	delivered, err := d.reask(t, retry2)
	if err != nil || !bytes.Equal(delivered.Data, entry2.Result) || delivered.ContentType != entry2.ResultContentType {
		t.Fatalf("retry2 did not deliver reservation 2 bytes, err = %v", err)
	}
	after := d.events(t)
	if len(after) != before+1 || after[before].Outcome != "release" {
		t.Fatalf("expected release event, got %#v", after)
	}
	var ref releaseReference
	if err := json.Unmarshal(after[before].Detail, &ref); err != nil {
		t.Fatal(err)
	}
	if ref.OriginalRequestID != req2.RequestID || ref.AuthorizedSequence != events[2].Sequence {
		t.Fatalf("release ref = %#v, want request %q seq %d", ref, req2.RequestID, events[2].Sequence)
	}
	if ref.ResultKey != policy.ResultStoreKey(match2.ResultStoreMarker) {
		t.Fatalf("release result_key = %q, want %q", ref.ResultKey, policy.ResultStoreKey(match2.ResultStoreMarker))
	}
}

func TestReleaseRefusesUnconfirmedOrMismatchedStoredAuthorizationSequence(t *testing.T) {
	writeEntry := func(t *testing.T, d *releaseDrill, entry policy.ResultStoreEntry) {
		t.Helper()
		key := d.resultKey(t)
		raw, err := json.Marshal(struct {
			Entry policy.ResultStoreEntry `json:"entry"`
			Key   string                  `json:"key"`
		}{entry, key})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d.results, key), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("nonexistent sequence", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.execute(t)
		entry.AuthorizedSequence = 999
		writeEntry(t, d, entry)
		d.restart(t)
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	})

	t.Run("unshipped authorized sequence", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.execute(t)
		key := d.resultKey(t)
		d.collector.setUnreachable(true)
		draft := audit.Draft{
			Timestamp:      d.now,
			RequestID:      d.original.RequestID,
			Principal:      d.original.Principal,
			Decision:       "allow",
			ObjectID:       d.original.ObjectID,
			Purpose:        d.original.Context.Purpose,
			Operation:      d.original.Operation,
			DeviceID:       d.route.Binding.DeviceID,
			Outcome:        "authorized",
			RegistryDigest: d.router.Digest(),
			PolicyDigest:   d.policyDigest,
			RBACDigest:     d.authorizerDigest,
			Detail:         json.RawMessage(`{"result_key":"` + key + `"}`),
		}
		if err := d.recorder.Recorder.Record(t.Context(), draft, false); err != nil {
			t.Fatal(err)
		}
		events := d.events(t)
		unshippedSeq := events[len(events)-1].Sequence
		if d.recorder.ShippingState().ShippedSequence >= unshippedSeq {
			t.Fatalf("expected sequence %d to stay unshipped", unshippedSeq)
		}
		entry.AuthorizedSequence = unshippedSeq
		writeEntry(t, d, entry)
		d.restart(t)
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	})

	t.Run("other request authorized sequence", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.execute(t)
		key := d.resultKey(t)
		draft := audit.Draft{
			Timestamp:      d.now,
			RequestID:      otherID,
			Principal:      d.original.Principal,
			Decision:       "allow",
			ObjectID:       d.original.ObjectID,
			Purpose:        d.original.Context.Purpose,
			Operation:      d.original.Operation,
			DeviceID:       d.route.Binding.DeviceID,
			Outcome:        "authorized",
			RegistryDigest: d.router.Digest(),
			PolicyDigest:   d.policyDigest,
			RBACDigest:     d.authorizerDigest,
			Detail:         json.RawMessage(`{"result_key":"` + key + `"}`),
		}
		if err := d.recorder.Recorder.Record(t.Context(), draft, true); err != nil {
			t.Fatal(err)
		}
		events := d.events(t)
		entry.AuthorizedSequence = events[len(events)-1].Sequence
		writeEntry(t, d, entry)
		d.restart(t)
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	})
}

func TestStoreErrorRefusesInsteadOfFallingThroughToPolicy(t *testing.T) {
	t.Run("corrupt entry", func(t *testing.T) {
		d := newReleaseDrill(t, "sign")
		d.execute(t)
		key := d.resultKey(t)
		if err := os.WriteFile(filepath.Join(d.results, key), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
	})

	t.Run("absent entry with corrupt marker", func(t *testing.T) {
		d := newReleaseDrill(t, "sign")
		d.execute(t)
		key := d.resultKey(t)
		if err := os.Remove(filepath.Join(d.results, key)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d.results, key+".created"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
	})

	t.Run("bad store directory mode", func(t *testing.T) {
		d := newReleaseDrill(t, "sign")
		d.execute(t)
		if err := os.Chmod(d.results, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(d.results, 0o700) })
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
	})
}

type trackedReadStore struct {
	*releaseStore
	entry policy.ResultStoreEntry
	err   error
}

func (s *trackedReadStore) HasReservation(policy.ResultStoreMarker) (bool, error) {
	return true, nil
}

func (s *trackedReadStore) ReadResultStoreEntry(policy.ResultStoreEntry) (policy.ResultStoreEntry, error) {
	return s.entry, s.err
}

func TestCoordinatorZeroesResultBufferOnReadMismatchAndError(t *testing.T) {
	t.Run("mismatched marker", func(t *testing.T) {
		d := newReleaseDrill(t, "sign")
		tracked := []byte("sensitive-signature-bytes")
		bad := d.match
		bad.Nonce = "nonce_0000000000000099"
		bad.Result = tracked
		d.SetResultStore(&trackedReadStore{releaseStore: d.store, entry: bad})
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
		if !bytesAreZero(tracked) {
			t.Fatal("mismatched-marker read left result bytes unzeroed")
		}
	})

	t.Run("read error with bytes", func(t *testing.T) {
		d := newReleaseDrill(t, "sign")
		tracked := []byte("sensitive-signature-bytes")
		bad := d.match
		bad.Result = tracked
		d.SetResultStore(&trackedReadStore{releaseStore: d.store, entry: bad, err: errors.New("read failed")})
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")
		if !bytesAreZero(tracked) {
			t.Fatal("failing read left result bytes unzeroed")
		}
	})
}

type clockAdvancingPrepareStore struct {
	*releaseStore
	onPrepare func(policy.ResultStoreEntry)
}

func (s *clockAdvancingPrepareStore) PrepareRelease(ctx context.Context, key policy.ResultStoreMarker) (policy.ResultStoreEntry, error) {
	entry, err := s.releaseStore.PrepareRelease(ctx, key)
	if err == nil && s.onPrepare != nil {
		s.onPrepare(entry)
	}
	return entry, err
}

func TestReleaseFreshnessRechecksClockAndMaxFutureBound(t *testing.T) {
	t.Run("max_future_exceeded", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)
		d.now = d.now.Add(-2 * time.Minute)
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	})

	t.Run("expires_during_preparation", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)
		d.SetResultStore(&clockAdvancingPrepareStore{
			releaseStore: d.store,
			onPrepare: func(entry policy.ResultStoreEntry) {
				d.now = entry.ExpiresAt.Add(time.Second)
			},
		})
		result, err := d.reask(t, d.retry)
		var f *api.Failure
		if !errors.As(err, &f) || f.Status != http.StatusForbidden || f.Code != "DENIED" || f.Retryable || len(result.Data) != 0 {
			t.Fatalf("expires_during_preparation returned %d bytes, failure = %#v, want non-retryable 403 DENIED", len(result.Data), f)
		}
		if d.recorder.attempts != 0 {
			t.Fatalf("expired preparation recorded %d release attempts, want 0", d.recorder.attempts)
		}
	})

	t.Run("expires_during_release_audit", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.execute(t)
		d.recorder.after = func(outcome string) {
			if outcome == "release" {
				d.recorder.after = nil
				d.now = entry.ExpiresAt.Add(time.Second)
			}
		}
		result, err := d.reask(t, d.retry)
		var f *api.Failure
		if !errors.As(err, &f) || f.Status != http.StatusForbidden || f.Code != "DENIED" || f.Retryable || len(result.Data) != 0 {
			t.Fatalf("expires_during_release_audit returned %d bytes, failure = %#v, want non-retryable 403 DENIED", len(result.Data), f)
		}
	})
}

func TestVerifyReleaseTrailRejectsContradictoryStoreEvenWithSuccess(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *releaseDrill, string) *policy.FileState
		valid bool
	}{
		{
			name:  "created with entry",
			setup: func(_ *testing.T, d *releaseDrill, _ string) *policy.FileState { return d.store.FileState },
			valid: true,
		},
		{
			name: "created collected",
			setup: func(t *testing.T, d *releaseDrill, key string) *policy.FileState {
				if err := os.Remove(filepath.Join(d.results, key)); err != nil {
					t.Fatal(err)
				}
				return d.store.FileState
			},
			valid: true,
		},
		{
			name: "no marker and no entry",
			setup: func(t *testing.T, d *releaseDrill, key string) *policy.FileState {
				if err := os.Remove(filepath.Join(d.results, key)); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(d.results, key+".created")); err != nil {
					t.Fatal(err)
				}
				return d.store.FileState
			},
			valid: true,
		},
		{
			name: "pending alone",
			setup: func(t *testing.T, d *releaseDrill, key string) *policy.FileState {
				if err := os.Remove(filepath.Join(d.results, key)); err != nil {
					t.Fatal(err)
				}
				if err := markPending(filepath.Join(d.results, key+".created")); err != nil {
					t.Fatal(err)
				}
				return d.store.FileState
			},
			valid: false,
		},
		{
			name: "pending with entry",
			setup: func(t *testing.T, d *releaseDrill, key string) *policy.FileState {
				if err := markPending(filepath.Join(d.results, key+".created")); err != nil {
					t.Fatal(err)
				}
				return d.store.FileState
			},
			valid: false,
		},
		{
			name: "unmarked entry",
			setup: func(t *testing.T, d *releaseDrill, key string) *policy.FileState {
				if err := os.Remove(filepath.Join(d.results, key+".created")); err != nil {
					t.Fatal(err)
				}
				return d.store.FileState
			},
			valid: false,
		},
		{
			name: "corrupt marker",
			setup: func(t *testing.T, d *releaseDrill, key string) *policy.FileState {
				if err := os.WriteFile(filepath.Join(d.results, key+".created"), []byte("{corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
				return d.store.FileState
			},
			valid: false,
		},
		{
			name:  "nil state",
			setup: func(_ *testing.T, _ *releaseDrill, _ string) *policy.FileState { return nil },
			valid: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			d.execute(t)
			events := d.events(t)
			if len(events) != 2 || events[0].Outcome != "authorized" || events[1].Outcome != "success" {
				t.Fatalf("unexpected original events = %#v", events)
			}
			key := d.resultKey(t)
			ref, err := json.Marshal(releaseReference{
				OriginalRequestID:  d.original.RequestID,
				AuthorizedSequence: events[0].Sequence,
				ResultKey:          key,
				NoSuccessRecorded:  false,
			})
			if err != nil {
				t.Fatal(err)
			}
			first := events[0]
			if err := d.recorder.Recorder.Record(t.Context(), audit.Draft{
				Timestamp:      d.now,
				RequestID:      retryID,
				Decision:       "allow",
				Outcome:        "release",
				Detail:         ref,
				Principal:      first.Principal,
				ObjectID:       first.ObjectID,
				Purpose:        first.Purpose,
				Operation:      first.Operation,
				DeviceID:       first.DeviceID,
				RegistryDigest: first.RegistryDigest,
				PolicyDigest:   first.PolicyDigest,
				RBACDigest:     first.RBACDigest,
			}, true); err != nil {
				t.Fatal(err)
			}
			state := tc.setup(t, d, key)
			err = VerifyReleaseTrail(d.events(t), state)
			if (err == nil) != tc.valid {
				t.Fatalf("VerifyReleaseTrail(%s) = %v, want valid = %t", tc.name, err, tc.valid)
			}
		})
	}
}

type recordingAdmission struct {
	inner Admission
	name  string
	onAsk func(string)
}

func (a recordingAdmission) Ready(ctx context.Context) bool {
	a.onAsk(a.name)
	return a.inner.Ready(ctx)
}

func TestResponseIDIsDrawnBeforeFinalReleaseChecks(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.execute(t)

	var order []string
	postAudit := false
	record := func(label string) {
		if postAudit {
			order = append(order, label)
		}
	}

	originalDraw := drawOperationID
	t.Cleanup(func() { drawOperationID = originalDraw })
	drawOperationID = func() (string, error) {
		record("draw")
		return originalDraw()
	}

	d.recorder.after = func(outcome string) {
		if outcome == "release" {
			d.recorder.after = nil
			postAudit = true
		}
	}
	d.RequireAdmission(recordingAdmission{inner: d.gate, name: "admission", onAsk: record})
	d.SetReleaseLease(recordingAdmission{inner: d.standby, name: "standby", onAsk: record}, func(context.Context) (uint64, int64) {
		record("epochs")
		return d.fence, d.stateEpoch
	})

	result, err := d.reask(t, d.retry)
	if err != nil || !bytes.Equal(result.Data, entry.Result) || result.OperationID == "" {
		t.Fatalf("reask failed, opID = %q, err = %v", result.OperationID, err)
	}
	want := []string{"draw", "admission", "standby", "epochs"}
	if !slices.Equal(order, want) {
		t.Fatalf("post-audit order = %v, want %v", order, want)
	}
}

type capturingPrepareStore struct {
	*releaseStore
	captured [][]byte
}

func (s *capturingPrepareStore) PrepareRelease(ctx context.Context, key policy.ResultStoreMarker) (policy.ResultStoreEntry, error) {
	entry, err := s.releaseStore.PrepareRelease(ctx, key)
	if len(entry.Result) > 0 {
		s.captured = append(s.captured, entry.Result)
	}
	return entry, err
}

func TestReleaseFinalChecksHandleCancellationWithoutPoisoningGates(t *testing.T) {
	t.Run("cancelled during release audit", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.fence, d.stateEpoch = 9, 2
		d.execute(t)

		realGate, transitions := newRealAdmissionGate(t)
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		fencingDir := filepath.Join(t.TempDir(), "fencing")
		if err := os.Mkdir(fencingDir, 0o700); err != nil {
			t.Fatal(err)
		}
		leasePath := filepath.Join(fencingDir, "lease.json")
		statePath := filepath.Join(fencingDir, "epochs.jsonl")
		digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		now := time.Now().UTC()
		writeFencingLease(t, leasePath, private, "sitea", digest, 9, now.Add(-time.Minute), now.Add(5*time.Minute))
		realStandby, err := fencing.NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if !realStandby.Ready(context.Background()) {
			t.Fatal("the site lease did not become held before the retry")
		}

		var epochCalls int
		var epochSawCanceled bool
		d.RequireAdmission(realGate)
		d.SetReleaseLease(realStandby, func(epochCtx context.Context) (uint64, int64) {
			epochCalls++
			if epochCtx != nil && epochCtx.Err() != nil {
				epochSawCanceled = true
			}
			return d.fence, d.stateEpoch
		})
		captured := &capturingPrepareStore{releaseStore: d.store}
		d.SetResultStore(captured)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d.recorder.after = func(outcome string) {
			if outcome == "release" {
				d.recorder.after = nil
				cancel()
			}
		}

		result, err := d.Execute(ctx, d.retry)
		wantNotAdmitted(t, result, err)
		if len(captured.captured) != 1 || !bytesAreZero(captured.captured[0]) {
			t.Fatalf("cancelled release did not zero prepared result buffer: %d captures", len(captured.captured))
		}
		events := d.events(t)
		last := events[len(events)-1]
		if last.Decision != "deny" || last.Outcome != "request-cancelled" {
			t.Fatalf("last audit event = %#v, want deny/request-cancelled", last)
		}
		if len(*transitions) != 1 || !realGate.Check(context.Background()).Admitted || len(*transitions) != 1 {
			t.Fatalf("admission gate did not stay admitted without spurious transitions: %+v", *transitions)
		}
		held, epoch, _, ok := realStandby.Snapshot()
		if !ok || !held || epoch != 9 {
			t.Fatalf("standby snapshot = (held=%t, epoch=%d, ok=%t), want (true, 9, true)", held, epoch, ok)
		}
		if epochCalls != 1 || epochSawCanceled {
			t.Fatalf("epochCalls = %d sawCanceled = %t, want 1 pre-audit call with detached context", epochCalls, epochSawCanceled)
		}
	})

	t.Run("cancelled during admission check", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gate := &contextAwareAdmission{onCall: 2, onReady: cancel}
		standby := &scriptLeaseHolder{ready: true}
		var epochCalls int
		d.RequireAdmission(gate)
		d.SetReleaseLease(standby, func(context.Context) (uint64, int64) {
			epochCalls++
			return d.fence, d.stateEpoch
		})
		captured := &capturingPrepareStore{releaseStore: d.store}
		d.SetResultStore(captured)

		result, err := d.Execute(ctx, d.retry)
		wantNotAdmitted(t, result, err)
		if len(captured.captured) != 1 || !bytesAreZero(captured.captured[0]) {
			t.Fatalf("cancelled release did not zero prepared result buffer: %d captures", len(captured.captured))
		}
		events := d.events(t)
		last := events[len(events)-1]
		if last.Decision != "deny" || last.Outcome != "request-cancelled" {
			t.Fatalf("last audit event = %#v, want deny/request-cancelled", last)
		}
		if gate.calls != 2 || gate.sawCanceled || gate.lastCtx == nil || gate.lastCtx.Err() != nil {
			t.Fatalf("admission calls=%d sawCanceled=%t lastCtx=%v, want 2 calls with detached context", gate.calls, gate.sawCanceled, gate.lastCtx)
		}
		if standby.calls != 1 {
			t.Fatalf("standby calls = %d, want 1 pre-audit call only", standby.calls)
		}
		if epochCalls != 1 {
			t.Fatalf("epochCalls = %d, want 1 pre-audit call only", epochCalls)
		}
	})

	t.Run("cancelled during standby check", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gate := &contextAwareAdmission{}
		standby := &scriptLeaseHolder{ready: true}
		standby.onReady = func() {
			if standby.calls == 2 {
				cancel()
			}
		}
		var epochCalls int
		d.RequireAdmission(gate)
		d.SetReleaseLease(standby, func(context.Context) (uint64, int64) {
			epochCalls++
			return d.fence, d.stateEpoch
		})
		captured := &capturingPrepareStore{releaseStore: d.store}
		d.SetResultStore(captured)

		result, err := d.Execute(ctx, d.retry)
		wantNotAdmitted(t, result, err)
		if len(captured.captured) != 1 || !bytesAreZero(captured.captured[0]) {
			t.Fatalf("cancelled release did not zero prepared result buffer: %d captures", len(captured.captured))
		}
		events := d.events(t)
		last := events[len(events)-1]
		if last.Decision != "deny" || last.Outcome != "request-cancelled" {
			t.Fatalf("last audit event = %#v, want deny/request-cancelled", last)
		}
		if standby.calls != 2 || standby.sawCanceled || standby.lastCtx == nil || standby.lastCtx.Err() != nil {
			t.Fatalf("standby calls=%d sawCanceled=%t lastCtx=%v, want 2 calls with detached context", standby.calls, standby.sawCanceled, standby.lastCtx)
		}
		if epochCalls != 1 {
			t.Fatalf("epochCalls = %d, want 1 pre-audit call only", epochCalls)
		}
	})

	t.Run("cancelled during epoch read", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gate := &contextAwareAdmission{}
		standby := &scriptLeaseHolder{ready: true}
		var epochCalls int
		var epochSawCanceled bool
		var epochLastCtx context.Context
		d.RequireAdmission(gate)
		d.SetReleaseLease(standby, func(epochCtx context.Context) (uint64, int64) {
			epochCalls++
			epochLastCtx = epochCtx
			if epochCtx != nil && epochCtx.Err() != nil {
				epochSawCanceled = true
			}
			if epochCalls == 2 {
				cancel()
			}
			return d.fence, d.stateEpoch
		})
		captured := &capturingPrepareStore{releaseStore: d.store}
		d.SetResultStore(captured)

		result, err := d.Execute(ctx, d.retry)
		wantNotAdmitted(t, result, err)
		if len(captured.captured) != 1 || !bytesAreZero(captured.captured[0]) {
			t.Fatalf("cancelled release did not zero prepared result buffer: %d captures", len(captured.captured))
		}
		events := d.events(t)
		last := events[len(events)-1]
		if last.Decision != "deny" || last.Outcome != "request-cancelled" {
			t.Fatalf("last audit event = %#v, want deny/request-cancelled", last)
		}
		if epochCalls != 2 || epochSawCanceled || epochLastCtx == nil || epochLastCtx.Err() != nil {
			t.Fatalf("epoch calls=%d sawCanceled=%t lastCtx=%v, want 2 calls with detached context", epochCalls, epochSawCanceled, epochLastCtx)
		}
	})

	t.Run("detached context on live release", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.execute(t)

		ctx, cancel := context.WithCancel(context.Background())
		gate := &contextAwareAdmission{}
		standby := &scriptLeaseHolder{ready: true}
		var epochLastCtx context.Context
		d.RequireAdmission(gate)
		d.SetReleaseLease(standby, func(epochCtx context.Context) (uint64, int64) {
			epochLastCtx = epochCtx
			return d.fence, d.stateEpoch
		})

		result, err := d.Execute(ctx, d.retry)
		if err != nil || !bytes.Equal(result.Data, entry.Result) {
			t.Fatalf("live release failed: err = %v", err)
		}
		cancel()
		if gate.lastCtx == nil || gate.lastCtx.Err() != nil {
			t.Fatalf("admission received cancellable context: %v", gate.lastCtx)
		}
		if standby.lastCtx == nil || standby.lastCtx.Err() != nil {
			t.Fatalf("standby received cancellable context: %v", standby.lastCtx)
		}
		if epochLastCtx == nil || epochLastCtx.Err() != nil {
			t.Fatalf("epoch source received cancellable context: %v", epochLastCtx)
		}
	})
}

func TestVerifyReleaseTrailRequiresExplicitAuthorizationBinding(t *testing.T) {
	newTrail := func(t *testing.T) (*releaseDrill, []audit.Event, string) {
		t.Helper()
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)
		events := d.events(t)
		if len(events) != 2 || events[0].Outcome != "authorized" || events[1].Outcome != "success" {
			t.Fatalf("unexpected original events = %#v", events)
		}
		key := d.resultKey(t)
		ref, err := json.Marshal(releaseReference{
			OriginalRequestID:  d.original.RequestID,
			AuthorizedSequence: events[0].Sequence,
			ResultKey:          key,
			NoSuccessRecorded:  false,
		})
		if err != nil {
			t.Fatal(err)
		}
		first := events[0]
		if err := d.recorder.Recorder.Record(t.Context(), audit.Draft{
			Timestamp:      d.now,
			RequestID:      retryID,
			Decision:       "allow",
			Outcome:        "release",
			Detail:         ref,
			Principal:      first.Principal,
			ObjectID:       first.ObjectID,
			Purpose:        first.Purpose,
			Operation:      first.Operation,
			DeviceID:       first.DeviceID,
			RegistryDigest: first.RegistryDigest,
			PolicyDigest:   first.PolicyDigest,
			RBACDigest:     first.RBACDigest,
		}, true); err != nil {
			t.Fatal(err)
		}
		return d, d.events(t), key
	}

	removeStoreFiles := func(t *testing.T, d *releaseDrill, key string) {
		t.Helper()
		if err := os.Remove(filepath.Join(d.results, key)); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(d.results, key+".created")); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("valid explicit bindings with store absent", func(t *testing.T) {
		d, events, key := newTrail(t)
		removeStoreFiles(t, d, key)
		if err := VerifyReleaseTrail(events, d.store.FileState); err != nil {
			t.Fatalf("VerifyReleaseTrail rejected valid explicit bindings: %v", err)
		}
	})

	for _, tc := range []struct {
		name   string
		absent bool
		mutate func([]audit.Event)
	}{
		{
			name:   "missing authorized detail",
			mutate: func(events []audit.Event) { events[0].Detail = nil },
		},
		{
			name:   "undecodable authorized detail",
			mutate: func(events []audit.Event) { events[0].Detail = json.RawMessage(`{"result_key":123}`) },
		},
		{
			name:   "empty authorized result_key",
			mutate: func(events []audit.Event) { events[0].Detail = json.RawMessage(`{}`) },
		},
		{
			name:   "missing success detail when store absent",
			absent: true,
			mutate: func(events []audit.Event) { events[1].Detail = nil },
		},
		{
			name:   "undecodable success detail when store absent",
			absent: true,
			mutate: func(events []audit.Event) { events[1].Detail = json.RawMessage(`{"authorized_sequence":"bad"}`) },
		},
		{
			name:   "zero authorized_sequence in success detail when store absent",
			absent: true,
			mutate: func(events []audit.Event) { events[1].Detail = json.RawMessage(`{"authorized_sequence":0}`) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, events, key := newTrail(t)
			if tc.absent {
				removeStoreFiles(t, d, key)
			}
			tc.mutate(events)
			if err := VerifyReleaseTrail(events, d.store.FileState); err == nil {
				t.Fatalf("VerifyReleaseTrail accepted %s", tc.name)
			}
		})
	}

	t.Run("reused request ID cannot supply unbound or other reservation success when store absent", func(t *testing.T) {
		d := newReleaseDrill(t, "sign")
		d.execute(t)

		req2 := d.original
		req2.Context.Nonce = "nonce_0000000000000002"
		match2 := d.match
		match2.Nonce = req2.Context.Nonce
		if _, err := d.Execute(t.Context(), req2); err != nil {
			t.Fatalf("second execute failed: %v", err)
		}

		events := d.events(t)
		if len(events) != 4 || events[0].Outcome != "authorized" || events[1].Outcome != "success" ||
			events[2].Outcome != "authorized" || events[3].Outcome != "success" ||
			events[0].RequestID != req2.RequestID || events[2].RequestID != req2.RequestID {
			t.Fatalf("unexpected events = %#v", events)
		}
		key2 := policy.ResultStoreKey(match2.ResultStoreMarker)
		ref, err := json.Marshal(releaseReference{
			OriginalRequestID:  req2.RequestID,
			AuthorizedSequence: events[2].Sequence,
			ResultKey:          key2,
			NoSuccessRecorded:  false,
		})
		if err != nil {
			t.Fatal(err)
		}
		auth2 := events[2]
		if err := d.recorder.Recorder.Record(t.Context(), audit.Draft{
			Timestamp:      d.now,
			RequestID:      retryID,
			Decision:       "allow",
			Outcome:        "release",
			Detail:         ref,
			Principal:      auth2.Principal,
			ObjectID:       auth2.ObjectID,
			Purpose:        auth2.Purpose,
			Operation:      auth2.Operation,
			DeviceID:       auth2.DeviceID,
			RegistryDigest: auth2.RegistryDigest,
			PolicyDigest:   auth2.PolicyDigest,
			RBACDigest:     auth2.RBACDigest,
		}, true); err != nil {
			t.Fatal(err)
		}
		events = d.events(t)
		// Drop reservation 2's success binding while leaving reservation 1's bound success with the same RequestID.
		events[3].Detail = nil
		removeStoreFiles(t, d, key2)
		if err := VerifyReleaseTrail(events, d.store.FileState); err == nil {
			t.Fatal("VerifyReleaseTrail accepted unbound success for reused request ID when store is absent")
		}
	})
}

type observingAudit struct {
	inner    Auditor
	onRecord func(audit.Draft)
}

func (a *observingAudit) Record(ctx context.Context, draft audit.Draft, remote bool) error {
	if a.onRecord != nil {
		a.onRecord(draft)
	}
	return a.inner.Record(ctx, draft, remote)
}

type observingReleaseAudit struct {
	*releaseAudit
	onRecord func(audit.Draft)
}

func (a *observingReleaseAudit) Record(ctx context.Context, draft audit.Draft, remote bool) error {
	if a.onRecord != nil {
		a.onRecord(draft)
	}
	return a.releaseAudit.Record(ctx, draft, remote)
}

func TestFinalReadinessRefusalZeroesOutputBeforeRecordingAudit(t *testing.T) {
	t.Run("fresh path not-admitted", func(t *testing.T) {
		gate := &scriptedAdmission{answers: []bool{true, true, true, true, false}}
		coordinator, _, recorder, hardware, _ := admissionFixture(t, gate)
		captured := &captureHardware{inner: hardware}
		coordinator.hardware = captured
		var sawRefusal, wasZeroed bool
		coordinator.audit = &observingAudit{
			inner: recorder,
			onRecord: func(draft audit.Draft) {
				if draft.Decision == "deny" && draft.Outcome == "not-admitted" {
					sawRefusal = true
					wasZeroed = len(captured.calls) == 1 && len(captured.calls[0].output) > 0 && bytesAreZero(captured.calls[0].output)
				}
			},
		}
		result, err := coordinator.Execute(context.Background(), operationRequest())
		wantNotAdmitted(t, result, err)
		if !sawRefusal || !wasZeroed {
			t.Fatalf("sawRefusal = %t wasZeroed = %t, want output already zeroed when not-admitted is recorded", sawRefusal, wasZeroed)
		}
	})

	t.Run("fresh path request-cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gate := &scriptedAdmission{answers: []bool{true, true, true, true, true}}
		coordinator, _, _, hardware, _ := admissionFixture(t, gate)
		captured := &captureHardware{inner: hardware}
		coordinator.hardware = captured
		recorder := &onSuccessRecorder{fake: &fakeAudit{}, onSuccess: cancel}
		var sawRefusal, wasZeroed bool
		coordinator.audit = &observingAudit{
			inner: recorder,
			onRecord: func(draft audit.Draft) {
				if draft.Decision == "deny" && draft.Outcome == "request-cancelled" {
					sawRefusal = true
					wasZeroed = len(captured.calls) == 1 && len(captured.calls[0].output) > 0 && bytesAreZero(captured.calls[0].output)
				}
			},
		}
		result, err := coordinator.Execute(ctx, operationRequest())
		wantNotAdmitted(t, result, err)
		if !sawRefusal || !wasZeroed {
			t.Fatalf("sawRefusal = %t wasZeroed = %t, want output already zeroed when request-cancelled is recorded", sawRefusal, wasZeroed)
		}
	})

	t.Run("release path fenced", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)
		captured := &capturingPrepareStore{releaseStore: d.store}
		d.SetResultStore(captured)
		d.recorder.after = func(outcome string) {
			if outcome == "release" {
				d.recorder.after = nil
				d.standby.ready = false
			}
		}
		var sawRefusal, wasZeroed bool
		d.audit = &observingReleaseAudit{
			releaseAudit: d.recorder,
			onRecord: func(draft audit.Draft) {
				if draft.Decision == "deny" && draft.Outcome == "fenced" {
					sawRefusal = true
					wasZeroed = len(captured.captured) == 1 && len(captured.captured[0]) > 0 && bytesAreZero(captured.captured[0])
				}
			},
		}
		result, err := d.Execute(context.Background(), d.retry)
		wantNotAdmitted(t, result, err)
		if !sawRefusal || !wasZeroed {
			t.Fatalf("sawRefusal = %t wasZeroed = %t, want prepared result already zeroed when fenced is recorded", sawRefusal, wasZeroed)
		}
	})

	t.Run("release path request-cancelled after epoch read", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.execute(t)
		captured := &capturingPrepareStore{releaseStore: d.store}
		d.SetResultStore(captured)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var epochCalls int
		d.SetReleaseLease(d.standby, func(context.Context) (uint64, int64) {
			epochCalls++
			if epochCalls == 2 {
				cancel()
			}
			return d.fence, d.stateEpoch
		})
		var sawRefusal, wasZeroed bool
		d.audit = &observingReleaseAudit{
			releaseAudit: d.recorder,
			onRecord: func(draft audit.Draft) {
				if draft.Decision == "deny" && draft.Outcome == "request-cancelled" {
					sawRefusal = true
					wasZeroed = len(captured.captured) == 1 && len(captured.captured[0]) > 0 && bytesAreZero(captured.captured[0])
				}
			},
		}
		result, err := d.Execute(ctx, d.retry)
		wantNotAdmitted(t, result, err)
		if !sawRefusal || !wasZeroed {
			t.Fatalf("sawRefusal = %t wasZeroed = %t, want prepared result already zeroed when request-cancelled is recorded", sawRefusal, wasZeroed)
		}
	})
}

func TestStoreWriteZeroesPrivateCloneBeforeSignalingCompletion(t *testing.T) {
	d := newReleaseDrill(t, "sign")
	gate := &scriptedAdmission{answers: []bool{true, true, true, true, false}}
	d.RequireAdmission(gate)
	d.runner = admission.NewRunner(gate, directRunner{})

	var clone []byte
	originalPersist := persistVerifiedResult
	t.Cleanup(func() { persistVerifiedResult = originalPersist })
	persistVerifiedResult = func(_ context.Context, _ ResultStore, entry policy.ResultStoreEntry) error {
		clone = entry.Result
		return nil
	}

	var sawRefusal, wasZeroed bool
	d.audit = &observingReleaseAudit{
		releaseAudit: d.recorder,
		onRecord: func(draft audit.Draft) {
			if draft.Decision == "deny" && draft.Outcome == "not-admitted" {
				sawRefusal = true
				wasZeroed = len(clone) > 0 && bytesAreZero(clone)
			}
		},
	}

	result, err := d.Execute(context.Background(), d.original)
	wantNotAdmitted(t, result, err)
	if !sawRefusal || !wasZeroed {
		t.Fatalf("sawRefusal = %t wasZeroed = %t, want store-write private clone already zeroed when not-admitted is recorded", sawRefusal, wasZeroed)
	}
}

func stripMarkerState(t *testing.T, markerPath string) {
	t.Helper()
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "state")
	updated, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, updated, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyMarkerReleasesOnIdenticalRetryAndKeepsCreatedRefusalSemantics(t *testing.T) {
	t.Run("releases to identical retry and verifies trail", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.execute(t)
		stripMarkerState(t, filepath.Join(d.results, d.resultKey(t)+".created"))
		d.wantDelivery(t, entry)
		if err := VerifyReleaseTrail(d.events(t), d.store.FileState); err != nil {
			t.Fatalf("VerifyReleaseTrail failed for legacy marker: %v", err)
		}
	})

	t.Run("usual release conditions still apply to legacy marker", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.execute(t)
		key := d.resultKey(t)
		entryPath := filepath.Join(d.results, key)
		stripMarkerState(t, entryPath+".created")

		d.stateEpoch++
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
		d.stateEpoch--

		savedNow := d.now
		d.now = entry.ExpiresAt.Add(time.Second)
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
		d.now = savedNow

		if err := os.WriteFile(entryPath, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		d.wantRefusal(t, d.retry, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE")

		if err := os.Remove(entryPath); err != nil {
			t.Fatal(err)
		}
		if _, err := d.store.PrepareRelease(t.Context(), entry.ResultStoreMarker); !errors.Is(err, policy.ErrNoStoredResult) {
			t.Fatalf("PrepareRelease with legacy marker and absent entry = %v, want ErrNoStoredResult", err)
		}
		d.wantRefusal(t, d.retry, http.StatusConflict, "CONFLICT")
	})
}

func TestSetReleaseLeaseReaderRefusesUnadmittedReadAtZeroEpoch(t *testing.T) {
	t.Run("post-audit unadmitted read at zero epoch zeroes output before refusal", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.fence = 0
		d.stateEpoch = 0
		d.SetReleaseLeaseReader(nil, func(context.Context) (uint64, int64, bool) {
			return 0, 0, true
		})
		d.execute(t)

		captured := &capturingPrepareStore{releaseStore: d.store}
		d.SetResultStore(captured)
		var epochCalls int
		d.SetReleaseLeaseReader(nil, func(context.Context) (uint64, int64, bool) {
			epochCalls++
			if epochCalls == 2 {
				return 0, 0, false
			}
			return 0, 0, true
		})
		var sawRefusal, wasZeroed bool
		d.audit = &observingReleaseAudit{
			releaseAudit: d.recorder,
			onRecord: func(draft audit.Draft) {
				if draft.Decision == "deny" && draft.Outcome == "not-admitted" {
					sawRefusal = true
					wasZeroed = len(captured.captured) == 1 && len(captured.captured[0]) > 0 && bytesAreZero(captured.captured[0])
				}
			},
		}

		result, err := d.Execute(context.Background(), d.retry)
		wantNotAdmitted(t, result, err)
		if !sawRefusal || !wasZeroed {
			t.Fatalf("sawRefusal = %t wasZeroed = %t, want prepared result already zeroed when not-admitted is recorded", sawRefusal, wasZeroed)
		}
	})

	t.Run("pre-audit unadmitted read at zero epoch refuses before preparation", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.fence = 0
		d.stateEpoch = 0
		d.SetReleaseLeaseReader(nil, func(context.Context) (uint64, int64, bool) {
			return 0, 0, true
		})
		d.execute(t)

		d.SetReleaseLeaseReader(nil, func(context.Context) (uint64, int64, bool) {
			return 0, 0, false
		})
		steps, records := d.store.attempts, d.recorder.attempts
		result, err := d.Execute(context.Background(), d.retry)
		wantNotAdmitted(t, result, err)
		if d.store.attempts != steps || d.recorder.attempts != records {
			t.Fatalf("pre-audit unadmitted read reached durability or release audit: store=%d->%d audit=%d->%d", steps, d.store.attempts, records, d.recorder.attempts)
		}
	})
}
