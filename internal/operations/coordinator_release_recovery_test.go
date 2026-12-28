//go:build uyps_slice3

package operations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/executor"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/fencing"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

func markPending(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	doc["state"] = json.RawMessage(`"pending"`)
	raw, err = json.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func (d *releaseDrill) wantMarker(t *testing.T, want string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(d.results, d.resultKey(t)+".created"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.State != want {
		t.Fatalf("marker = %q, want %q, err = %v", doc.State, want, err)
	}
}

// The directory sync hook is private to policy. Use the real store's files
// to reproduce the same crash window here. Put the entry back under its
// temporary name, sync the pending row, then fail after the entry rename.
type interruptedEntryStore struct {
	*releaseStore
	dir string
}

func (s interruptedEntryStore) StoreResult(ctx context.Context, entry policy.ResultStoreEntry) error {
	if err := s.FileState.StoreResult(ctx, entry); err != nil {
		return err
	}
	files, err := os.ReadDir(s.dir)
	if err != nil || len(files) != 2 || files[1].Name() != files[0].Name()+".created" {
		return errors.New("expected a single result and marker")
	}
	path := filepath.Join(s.dir, files[0].Name())
	if err := os.Rename(path, path+".tmp"); err != nil {
		return err
	}
	if err := markPending(path + ".created"); err != nil {
		return err
	}
	for _, name := range []string{path + ".created", s.dir} {
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		err = file.Sync()
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return err
	}
	return errors.New("injected directory sync failure after entry rename")
}

// The executor observes cancellation after the verified result has been
// stored and handed off. No elapsed-time guess decides which step ran.
type cancelAfterVerification struct{}

func (cancelAfterVerification) Run(ctx context.Context, operation func(context.Context) error) error {
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	return executor.New(1, 10*time.Second).Run(run, func(ctx context.Context) error {
		if err := operation(ctx); err != nil {
			return err
		}
		cancel()
		return nil
	})
}

// Cut the collector link immediately after the authorized record is
// confirmed. Each refusal must leave a verified result and no success.
func (d *releaseDrill) withhold(t *testing.T, path string) policy.ResultStoreEntry {
	t.Helper()
	d.recorder.after = func(outcome string) {
		if outcome == "authorized" {
			d.collector.setUnreachable(true)
		}
	}
	status, code, outcome := http.StatusServiceUnavailable, "BACKEND_UNAVAILABLE", "backend-failed"
	switch path {
	case "P4":
		gate := &scriptedAdmission{answers: []bool{true, true, true, false}}
		d.RequireAdmission(gate)
		d.runner = admission.NewRunner(gate, directRunner{})
		code, outcome = "DEPENDENCY_UNAVAILABLE", "not-admitted"
	case "P12":
		lease := &scriptedAdmission{answers: []bool{true, true, false}}
		d.runner = fencing.NewRunner(lease, d.runner)
	case "P13":
		d.runner = admission.NewRunner(d.gate, cancelAfterVerification{})
		status, code = http.StatusGatewayTimeout, "CANCELED"
	case "P16":
		d.SetResultStore(interruptedEntryStore{releaseStore: d.store, dir: d.results})
		outcome = "store-write-failed"
	default:
		t.Fatalf("unknown refusal %q", path)
	}
	result, err := d.Execute(t.Context(), d.original)
	var f *api.Failure
	if !errors.As(err, &f) || f.Status != status || f.Code != code || f.Retryable != (status == http.StatusServiceUnavailable) || len(result.Data) != 0 {
		t.Fatalf("%s returned %d bytes, failure = %#v, want %d %s", path, len(result.Data), f, status, code)
	}
	events := d.events(t)
	committed := d.collector.committed()
	if len(events) != 2 || events[0].Outcome != "authorized" || events[1].Outcome != outcome ||
		events[1].RequestID != d.original.RequestID || len(committed) != 1 || committed[0].Hash != events[0].Hash {
		t.Fatalf("%s did not stop after confirmed authorization, events = %#v", path, events)
	}
	entry := d.stored(t)
	card := d.hardware.inner.(*cosmosCard)
	if !textbookVerify(t, secp256k1SPKI(card.signer.PubKey()), d.original.Data, entry.Result) ||
		entry.OriginalRequestID != d.original.RequestID || entry.AuthorizedSequence != events[0].Sequence || !entry.AuthorizedAcknowledged {
		t.Fatal("missing verified signature or evidence of the original confirmed authorization")
	}
	if path == "P16" {
		d.wantMarker(t, "pending")
	} else {
		d.wantMarker(t, "created")
	}
	d.RequireAdmission(d.gate)
	d.runner = admission.NewRunner(d.gate, directRunner{})
	d.SetResultStore(d.store)
	d.recorder.after = nil
	return entry
}

func (d *releaseDrill) recoverWithoutSuccess(t *testing.T, path string) {
	t.Helper()
	entry := d.withhold(t, path)
	d.wantSuccessStatus(t, d.original.RequestID, false, false)
	d.wantUnshippedRelease(t, true)
	d.wantMarker(t, "created")
	if !bytes.Equal(d.stored(t).Result, entry.Result) {
		t.Fatal("unacknowledged release lost the stored signature")
	}
	d.collector.setUnreachable(false)
	d.wantDelivery(t, entry)
}

// Coordinator.Execute requires a confirmed release after admission lapses.
func TestAdmissionLossAfterSigningNeedsAnAcknowledgedRelease(t *testing.T) {
	newReleaseDrill(t, "cosmos").recoverWithoutSuccess(t, "P4")
}

// Coordinator.Execute requires a confirmed release after the third lease check.
func TestFencingLossAfterSigningNeedsAnAcknowledgedRelease(t *testing.T) {
	newReleaseDrill(t, "cosmos").recoverWithoutSuccess(t, "P12")
}

// Coordinator.Execute requires a confirmed release after executor cancellation.
func TestCancellationAfterVerificationNeedsAnAcknowledgedRelease(t *testing.T) {
	newReleaseDrill(t, "cosmos").recoverWithoutSuccess(t, "P13")
}

// Coordinator.Execute requires a confirmed release after an ambiguous write.
func TestAStandingEntryAfterWriteFailureNeedsAnAcknowledgedRelease(t *testing.T) {
	newReleaseDrill(t, "cosmos").recoverWithoutSuccess(t, "P16")
}

// Coordinator.Execute must refuse a result without evidence in the entry
// even if the recorder and collector still have the original authorization.
func TestMissingOffHostAuthorizationEvidencePermanentlyBlocksRelease(t *testing.T) {
	t.Run("no success", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		entry := d.withhold(t, "P4")
		d.collector.setUnreachable(false)
		d.removeAuthorizationEvidence(t, entry)
	})
	t.Run("confirmed success", func(t *testing.T) {
		d := newReleaseDrill(t, "cosmos")
		d.removeAuthorizationEvidence(t, d.execute(t))
	})
}

func (d *releaseDrill) removeAuthorizationEvidence(t *testing.T, entry policy.ResultStoreEntry) {
	t.Helper()
	if !entry.AuthorizedAcknowledged {
		t.Fatal("original entry lacked authorization evidence before the mutation")
	}
	entry.AuthorizedAcknowledged = false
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
	d.restart(t)
	if d.stored(t).AuthorizedAcknowledged {
		t.Fatal("the entry recovered authorization evidence from outside the store")
	}
	for range 2 {
		d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
	}
}

// Coordinator.Execute must finish PrepareRelease before recording the
// release. Reopen both journals and deliver again from the promoted row.
func TestAnAmbiguousEntrySurvivesReleaseAndRestartThroughExecute(t *testing.T) {
	d := newReleaseDrill(t, "cosmos")
	entry := d.withhold(t, "P16")
	d.collector.setUnreachable(false)
	markerTemp := filepath.Join(d.results, d.resultKey(t)+".created.tmp")
	if err := os.Mkdir(markerTemp, 0o700); err != nil {
		t.Fatal(err)
	}
	result, err := d.reask(t, d.retry)
	var f *api.Failure
	if !errors.As(err, &f) || f.Status != http.StatusServiceUnavailable || !f.Retryable || len(result.Data) != 0 ||
		d.store.attempts != 1 || d.recorder.attempts != 0 {
		t.Fatalf("failed preparation must stop before audit and delivery, failure = %#v", f)
	}
	if err := os.Remove(markerTemp); err != nil {
		t.Fatal(err)
	}
	d.wantMarker(t, "pending")
	d.wantDelivery(t, entry)
	d.wantMarker(t, "created")
	d.restart(t)
	d.wantMarker(t, "created")
	if !bytes.Equal(d.stored(t).Result, entry.Result) {
		t.Fatal("released bytes changed across restart")
	}
	d.retry.RequestID = "018f0000-0000-7000-8000-000000000003"
	d.wantDelivery(t, entry)
}

// Coordinator.Execute must refuse a no-success standing entry once its fencing
// epoch, its state epoch, or both no longer equal the live ones.
func TestNoSuccessEntryCannotReleaseAfterEitherEpochChanges(t *testing.T) {
	for _, epoch := range []string{"fencing", "state", "both"} {
		t.Run(epoch, func(t *testing.T) {
			d := newReleaseDrill(t, "cosmos")
			d.withhold(t, "P4")
			d.collector.setUnreachable(false)
			switch epoch {
			case "fencing":
				d.fence++
			case "state":
				d.stateEpoch++
			case "both":
				d.fence++
				d.stateEpoch++
			}
			d.wantRefusal(t, d.retry, http.StatusForbidden, "DENIED")
		})
	}
}
