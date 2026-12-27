//go:build uyps_slice3

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Inspect the files at the sync itself, without re-entering FileState.mu.
// The proposed marker document has a top-level state alongside key and marker.
type releaseImage struct {
	marker, entry []byte
	state         string
}

type releaseDisk struct {
	*FileState
	entry   ResultStoreEntry
	path    string
	fail    func(name string, image releaseImage) bool
	synced  []releaseImage
	failed  int
	records int
}

func newReleaseDisk(t *testing.T) *releaseDisk {
	t.Helper()
	state := openState(t)
	entry := storeEntryFixture()
	entry.ExpiresAt = time.Now().UTC().Add(time.Hour)
	key := resultStoreKey(entry.ResultStoreMarker)
	d := &releaseDisk{FileState: state, entry: entry, path: filepath.Join(state.path+resultStoreSuffix, key)}
	original := syncResultStoreDirectory
	t.Cleanup(func() { syncResultStoreDirectory = original })
	syncResultStoreDirectory = func(name string, directory *os.File) error {
		image := d.image(t)
		if d.fail != nil && d.fail(name, image) {
			d.failed++
			return errors.New("injected directory sync failure")
		}
		if err := original(name, directory); err != nil {
			return err
		}
		d.synced = append(d.synced, image)
		return nil
	}
	return d
}

func (d *releaseDisk) image(t *testing.T) releaseImage {
	t.Helper()
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	image := releaseImage{marker: read(d.path + resultStoreMarkerSuffix), entry: read(d.path)}
	if image.marker != nil {
		var doc struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(image.marker, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.State != "pending" && doc.State != "created" {
			t.Fatalf("unexpected marker state %q", doc.State)
		}
		image.state = doc.State
	}
	return image
}

func (d *releaseDisk) wantRow(t *testing.T, marker string, entry bool) {
	t.Helper()
	image := d.image(t)
	if image.state != marker || (image.entry != nil) != entry {
		t.Fatalf("marker = %q, entry present = %t, want %q, %t", image.state, image.entry != nil, marker, entry)
	}
	if entry {
		got, err := d.ReadResultStoreEntry(d.entry)
		if err != nil || !bytes.Equal(got.Result, d.entry.Result) {
			t.Fatalf("entry missing or changed, err = %v", err)
		}
	}
	if marker != "" {
		if _, err := d.ReadResultStoreMarker(d.entry); err != nil {
			t.Fatal(err)
		}
	}
}

func (d *releaseDisk) store(t *testing.T) {
	t.Helper()
	if err := d.StoreResult(t.Context(), d.entry); err != nil {
		t.Fatal(err)
	}
	d.wantRow(t, "created", true)
}

func (d *releaseDisk) ambiguous(t *testing.T, marker string) {
	t.Helper()
	target := filepath.Base(d.path)
	if marker == "created" {
		target += resultStoreMarkerSuffix
	}
	d.fail = func(name string, image releaseImage) bool {
		return name == target && image.entry != nil && image.state == marker
	}
	err := d.StoreResult(t.Context(), d.entry)
	d.fail = nil
	if !errors.Is(err, errStoreFileMayStand) || d.failed != 1 {
		t.Fatalf("want ambiguous write with %q marker, err = %v, failures = %d", marker, err, d.failed)
	}
	d.wantRow(t, marker, true)
}

func (d *releaseDisk) refuse(t *testing.T, reason error) {
	t.Helper()
	before := d.records
	got, err := d.ReleaseResult(t.Context(), d.entry.ResultStoreMarker, func() error {
		d.records++
		return nil
	})
	if !errors.Is(err, reason) || len(got.Result) != 0 || d.records != before {
		t.Fatalf("release returned %d bytes, %d records, err = %v, want refusal before audit with %v", len(got.Result), d.records-before, err, reason)
	}
}

func (d *releaseDisk) failNextRelease(t *testing.T) {
	t.Helper()
	before := d.failed
	d.fail = func(string, releaseImage) bool { return true }
	d.refuse(t, ErrResultDurability)
	d.fail = nil
	if d.failed == before {
		t.Fatal("the failing directory sync was never attempted")
	}
}

// FileState.ReleaseResult takes the coordinator's error-returning audit
// callback. Check the completed syncs at that boundary, before any response.
func (d *releaseDisk) deliver(t *testing.T, states ...string) {
	t.Helper()
	before, records := len(d.synced), d.records
	got, err := d.ReleaseResult(t.Context(), d.entry.ResultStoreMarker, func() error {
		d.records++
		var seen []string
		for _, image := range d.synced[before:] {
			if image.entry == nil {
				t.Fatal("release synced a directory without the entry")
			}
			seen = append(seen, image.state)
		}
		if !slices.Equal(slices.Compact(seen), states) {
			t.Fatalf("successful directory syncs before audit saw %q, want %q", seen, states)
		}
		return nil
	})
	if err != nil || d.records != records+1 || !bytes.Equal(got.Result, d.entry.Result) || got.ResultContentType != d.entry.ResultContentType {
		t.Fatalf("want one audited delivery of the stored result, records = %d, err = %v", d.records-records, err)
	}
	d.wantRow(t, "created", true)
}

// FileState.ReleaseResult has no result for a reservation with no files.
func TestNoMarkerAndNoEntryRefuseReleaseForLackOfAResult(t *testing.T) {
	d := newReleaseDisk(t)
	d.wantRow(t, "", false)
	d.refuse(t, ErrNoStoredResult)
	d.wantRow(t, "", false)
}

// FileState.ReleaseResult cannot turn the first write into a result.
func TestAPendingMarkerAloneRefusesReleaseForLackOfAnEntry(t *testing.T) {
	d := newReleaseDisk(t)
	// Obstruct the entry's exclusive temporary create after the pending sync.
	if err := os.MkdirAll(d.path+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	err := d.StoreResult(t.Context(), d.entry)
	if err == nil || errors.Is(err, errStoreFileMayStand) {
		t.Fatalf("want a known failure before entry rename, got %v", err)
	}
	if err := os.Remove(d.path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	d.wantRow(t, "pending", false)
	d.refuse(t, ErrNoStoredResult)
	d.wantRow(t, "pending", false)
}

// FileState.ReleaseResult must first sync the ambiguous entry and then
// persist the created marker. Either failure withholds the bytes and audit.
func TestAPendingResultIsReleasedOnlyAfterDurablePromotion(t *testing.T) {
	d := newReleaseDisk(t)
	d.ambiguous(t, "pending")
	d.failNextRelease(t)
	d.wantRow(t, "pending", true)
	d.deliver(t, "pending", "created")
}

// FileState.ReleaseResult returns the created entry only after a successful
// record. A failed append leaves the result available to the next request.
func TestACreatedEntryDeliversItsBytesOnlyAfterAuditSucceeds(t *testing.T) {
	d := newReleaseDisk(t)
	d.store(t)
	unavailable := errors.New("audit append failed")
	got, err := d.ReleaseResult(t.Context(), d.entry.ResultStoreMarker, func() error {
		d.records++
		return unavailable
	})
	if !errors.Is(err, unavailable) || d.records != 1 || len(got.Result) != 0 {
		t.Fatalf("failed audit returned %d bytes, records = %d, err = %v", len(got.Result), d.records, err)
	}
	d.deliver(t, "created")
}

// FileState.ReleaseResult cannot serve the marker left by collection.
func TestACreatedMarkerWithoutItsCollectedEntryRefusesRelease(t *testing.T) {
	d := newReleaseDisk(t)
	d.store(t)
	if err := os.Remove(d.path); err != nil {
		t.Fatal(err)
	}
	d.wantRow(t, "created", false)
	d.refuse(t, ErrNoStoredResult)
	d.wantRow(t, "created", false)
}

// FileState.ReleaseResult must durably reconstruct both marker states for
// the unreachable row. Write the entry directly to simulate corruption.
func TestAnEntryWithoutAMarkerRequiresBothDurableMarkerWrites(t *testing.T) {
	d := newReleaseDisk(t)
	raw, err := json.Marshal(resultStoreDocument{Entry: d.entry, Key: filepath.Base(d.path)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	d.wantRow(t, "", true)
	// A known failure before rename keeps the same row for the retry.
	obstacle := d.path + resultStoreMarkerSuffix + ".tmp"
	if err := os.Mkdir(obstacle, 0o700); err != nil {
		t.Fatal(err)
	}
	d.refuse(t, ErrResultDurability)
	if err := os.Remove(obstacle); err != nil {
		t.Fatal(err)
	}
	d.wantRow(t, "", true)
	d.deliver(t, "pending", "created")
}

// FileState.ReleaseResult must leave a restartable result even when the
// original entry rename was never synced. Model power loss by reopening
// with only the directory image captured at the last successful sync.
func TestAReleaseAfterAnAmbiguousEntryWriteSurvivesACrash(t *testing.T) {
	d := newReleaseDisk(t)
	d.ambiguous(t, "pending")
	if len(d.synced) != 1 || d.synced[0].entry != nil || d.synced[0].state != "pending" {
		t.Fatal("the original write should have made only the pending marker durable")
	}
	d.deliver(t, "pending", "created")
	last := d.synced[len(d.synced)-1]
	path := d.FileState.path
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{d.path: last.entry, d.path + resultStoreMarkerSuffix: last.marker} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
		if contents != nil {
			if err := os.WriteFile(name, contents, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	reopened, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	d.FileState = reopened
	d.wantRow(t, "created", true)
	d.deliver(t, "created")
}

// FileState.ReleaseResult and FileState.CollectExpiredResults must sync
// even a visible created marker. Its rename can outlive a failed sync.
func TestACreatedRenameWithAFailedSyncIsResyncedBeforeEveryReleaseAndCollection(t *testing.T) {
	t.Run("release", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.ambiguous(t, "pending")
		d.fail = func(_ string, image releaseImage) bool { return image.state == "created" }
		d.refuse(t, ErrResultDurability)
		d.fail = nil
		if d.failed != 2 {
			t.Fatal("the created rename did not reach its failing directory sync")
		}
		d.wantRow(t, "created", true)
		d.failNextRelease(t)
		d.deliver(t, "created")
		d.deliver(t, "created")
	})
	t.Run("collection", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.ambiguous(t, "created")
		now := d.entry.ExpiresAt.Add(24 * time.Hour)
		d.fail = func(string, releaseImage) bool { return true }
		if err := d.CollectExpiredResults(t.Context(), now); err == nil || d.failed != 2 {
			t.Fatalf("collection must stop at the failed sync, err = %v", err)
		}
		d.wantRow(t, "created", true)
		d.fail = nil
		before := len(d.synced)
		if err := d.CollectExpiredResults(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if len(d.synced) == before || d.synced[before].state != "created" || d.synced[before].entry == nil {
			t.Fatal("the directory was not synced with both files still present before collection")
		}
		d.wantRow(t, "created", false)
	})
}
