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
	entry  ResultStoreEntry
	path   string
	fail   func(name string, image releaseImage) bool
	synced []releaseImage
	failed int
}

func releaseEntryFixture() ResultStoreEntry {
	entry := storeEntryFixture()
	entry.ExpiresAt = time.Now().UTC().Add(time.Hour)
	entry.OriginalRequestID = "018f0000-0000-7000-8000-000000000001"
	entry.AuthorizedSequence = 1
	entry.AuthorizedAcknowledged = true
	return entry
}

func newReleaseDisk(t *testing.T) *releaseDisk {
	t.Helper()
	state := openState(t)
	entry := releaseEntryFixture()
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
	got, err := d.PrepareRelease(t.Context(), d.entry.ResultStoreMarker)
	if !errors.Is(err, reason) || len(got.Result) != 0 {
		t.Fatalf("preparation returned %d bytes, err = %v, want refusal with %v", len(got.Result), err, reason)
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

// Only syncs with the entry still present can prove durability before
// collection. Allow an extra sync before the first marker is written.
func (d *releaseDisk) wantSyncs(t *testing.T, before int, states ...string) {
	t.Helper()
	var seen []string
	for _, image := range d.synced[before:] {
		if image.entry == nil {
			break
		}
		if image.state != "" || len(seen) != 0 {
			seen = append(seen, image.state)
		}
	}
	if !slices.Equal(slices.Compact(seen), states) {
		t.Fatalf("directory syncs with the entry present saw %q, want %q", seen, states)
	}
}

// PrepareRelease returns to the coordinator before it contacts the collector.
func (d *releaseDisk) prepare(t *testing.T, states ...string) {
	t.Helper()
	before := len(d.synced)
	got, err := d.PrepareRelease(t.Context(), d.entry.ResultStoreMarker)
	if err != nil || !bytes.Equal(got.Result, d.entry.Result) || got.ResultContentType != d.entry.ResultContentType {
		t.Fatalf("preparation did not return the stored result, err = %v", err)
	}
	if !d.mu.TryLock() {
		t.Fatal("preparation retained the store lock across the audit boundary")
	}
	d.mu.Unlock()
	d.wantSyncs(t, before, states...)
	d.wantRow(t, "created", true)
}

// FileState.PrepareRelease has no result for a reservation with no files.
func TestNoMarkerAndNoEntryRefuseReleaseForLackOfAResult(t *testing.T) {
	d := newReleaseDisk(t)
	d.wantRow(t, "", false)
	d.refuse(t, ErrNoStoredResult)
	d.wantRow(t, "", false)
}

func (d *releaseDisk) pendingAlone(t *testing.T) {
	t.Helper()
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
}

// FileState.PrepareRelease cannot turn the first write into a result.
func TestAPendingMarkerAloneRefusesReleaseForLackOfAnEntry(t *testing.T) {
	d := newReleaseDisk(t)
	d.pendingAlone(t)
	d.refuse(t, ErrNoStoredResult)
	d.wantRow(t, "pending", false)
}

// FileState.PrepareRelease must first sync the ambiguous entry and then
// persist the created marker. Either failure withholds the bytes and audit.
func TestAPendingResultIsReleasedOnlyAfterDurablePromotion(t *testing.T) {
	d := newReleaseDisk(t)
	d.ambiguous(t, "pending")
	d.failNextRelease(t)
	d.wantRow(t, "pending", true)
	d.prepare(t, "pending", "created")
}

// FileState.PrepareRelease must sync even an ordinary created entry.
func TestACreatedEntryIsPreparedOnlyAfterDirectorySync(t *testing.T) {
	d := newReleaseDisk(t)
	d.store(t)
	d.failNextRelease(t)
	d.prepare(t, "created")
}

// FileState.PrepareRelease cannot serve the marker left by collection.
func TestACreatedMarkerWithoutItsCollectedEntryRefusesRelease(t *testing.T) {
	d := newReleaseDisk(t)
	d.store(t)
	d.collect(t, d.entry.ExpiresAt.Add(24*time.Hour))
	d.wantRow(t, "created", false)
	d.collect(t, d.entry.ExpiresAt.Add(48*time.Hour))
	d.wantRow(t, "created", false)
	d.refuse(t, ErrNoStoredResult)
	d.wantRow(t, "created", false)
}

func (d *releaseDisk) entryAlone(t *testing.T) {
	t.Helper()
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
}

// FileState.PrepareRelease must durably reconstruct both marker states for
// the unreachable row. Write the entry directly to simulate corruption.
func TestAnEntryWithoutAMarkerRequiresBothDurableMarkerWrites(t *testing.T) {
	d := newReleaseDisk(t)
	d.entryAlone(t)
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
	d.prepare(t, "pending", "created")
}

// FileState.PrepareRelease must leave a restartable result even when the
// original entry rename was never synced. Model power loss by reopening
// with only the directory image captured at the last successful sync.
func TestAReleaseAfterAnAmbiguousEntryWriteSurvivesACrash(t *testing.T) {
	d := newReleaseDisk(t)
	d.ambiguous(t, "pending")
	if len(d.synced) != 1 || d.synced[0].entry != nil || d.synced[0].state != "pending" {
		t.Fatal("the original write should have made only the pending marker durable")
	}
	d.prepare(t, "pending", "created")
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
	d.prepare(t, "created")
}

// FileState.PrepareRelease and FileState.CollectExpiredResults must sync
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
		d.prepare(t, "created")
		d.prepare(t, "created")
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

func (d *releaseDisk) collect(t *testing.T, now time.Time) {
	t.Helper()
	if err := d.CollectExpiredResults(t.Context(), now); err != nil {
		t.Fatal(err)
	}
}

// FileState.CollectExpiredResults gives a pending leftover no grace period.
func TestAPendingMarkerAloneExpiresAtTheReservationBoundary(t *testing.T) {
	d := newReleaseDisk(t)
	d.pendingAlone(t)
	d.collect(t, d.entry.ExpiresAt.Add(-time.Nanosecond))
	d.wantRow(t, "pending", false)
	d.fail = func(string, releaseImage) bool { return true }
	if err := d.CollectExpiredResults(t.Context(), d.entry.ExpiresAt); err == nil || d.failed != 1 {
		t.Fatalf("expiry must stop at a failed pre-removal sync, err = %v", err)
	}
	d.wantRow(t, "pending", false)
	d.fail = nil
	d.collect(t, d.entry.ExpiresAt)
	d.wantRow(t, "", false)
}

// FileState.CollectExpiredResults must keep the bytes through promotion.
func TestCollectionRetriesFailedPromotionBeforeRemovingAPendingResult(t *testing.T) {
	d := newReleaseDisk(t)
	d.ambiguous(t, "pending")
	now := d.entry.ExpiresAt.Add(24 * time.Hour)
	d.fail = func(string, releaseImage) bool { return true }
	if err := d.CollectExpiredResults(t.Context(), now); err == nil || d.failed != 2 {
		t.Fatalf("collection must stop on the failed entry sync, err = %v", err)
	}
	d.fail = nil
	d.wantRow(t, "pending", true)
	// Fail the promotion itself after the entry sync has succeeded.
	obstacle := d.path + resultStoreMarkerSuffix + ".tmp"
	if err := os.Mkdir(obstacle, 0o700); err != nil {
		t.Fatal(err)
	}
	before := len(d.synced)
	if err := d.CollectExpiredResults(t.Context(), now); err == nil {
		t.Fatal("collection ignored the failed marker write")
	}
	d.wantSyncs(t, before, "pending")
	d.wantRow(t, "pending", true)
	if err := os.Remove(obstacle); err != nil {
		t.Fatal(err)
	}
	before = len(d.synced)
	d.collect(t, now)
	d.wantSyncs(t, before, "pending", "created")
	d.wantRow(t, "created", false)
}

// FileState.CollectExpiredResults repairs a missing marker before unlinking.
func TestCollectionOfAnUnmarkedEntryDurablyWritesBothMarkerStates(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.entryAlone(t)
		d.collect(t, d.entry.ExpiresAt.Add(24*time.Hour))
		d.wantSyncs(t, 0, "pending", "created")
		d.wantRow(t, "created", false)
	})
	t.Run("failed created sync", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.entryAlone(t)
		now := d.entry.ExpiresAt.Add(24 * time.Hour)
		d.fail = func(_ string, image releaseImage) bool { return image.state == "created" }
		if err := d.CollectExpiredResults(t.Context(), now); err == nil || d.failed != 1 {
			t.Fatalf("collection must stop at the created marker's failed sync, err = %v", err)
		}
		d.wantSyncs(t, 0, "pending")
		d.wantRow(t, "created", true)
		d.fail = nil
		before := len(d.synced)
		d.collect(t, now)
		d.wantSyncs(t, before, "created")
		d.wantRow(t, "created", false)
	})
}

// FileState.CollectExpiredResults leaves live entries and markers intact.
func TestCollectionLeavesALiveResultUntouched(t *testing.T) {
	d := newReleaseDisk(t)
	d.store(t)
	before := d.image(t)
	d.collect(t, d.entry.ExpiresAt.Add(-time.Nanosecond))
	after := d.image(t)
	if !bytes.Equal(before.marker, after.marker) || !bytes.Equal(before.entry, after.entry) {
		t.Fatal("collection changed a live result")
	}
	d.prepare(t, "created")
}

// FileState.CollectExpiredResults cannot remove the durable pending marker
// while StoreResult is between renames. Once the write commits, a waiting
// sweep may collect the expired bytes, but the created marker must survive.
func TestLiveExpiryCannotInterleaveWithTheResultWrite(t *testing.T) {
	state := openState(t)
	entry := releaseEntryFixture()
	key := resultStoreKey(entry.ResultStoreMarker)
	path := filepath.Join(state.path+resultStoreSuffix, key)
	pending := make(chan struct{})
	resume := make(chan struct{})
	created := make(chan struct{}, 1)
	original := syncResultStoreDirectory
	t.Cleanup(func() { syncResultStoreDirectory = original })
	syncResultStoreDirectory = func(name string, directory *os.File) error {
		if err := original(name, directory); err != nil {
			return err
		}
		raw, err := os.ReadFile(path + resultStoreMarkerSuffix)
		if err != nil {
			return err
		}
		var marker struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(raw, &marker); err != nil {
			return err
		}
		_, err = os.Stat(path)
		switch {
		case name == key+resultStoreMarkerSuffix && marker.State == "pending" && errors.Is(err, os.ErrNotExist):
			close(pending)
			select {
			case <-resume:
			case <-time.After(5 * time.Second):
				return errors.New("paused write was never resumed")
			}
			_, err = os.Stat(path + resultStoreMarkerSuffix)
			return err
		case name == key+resultStoreMarkerSuffix && marker.State == "created" && err == nil:
			select {
			case created <- struct{}{}:
			default:
			}
		}
		return nil
	}
	written := make(chan error, 1)
	go func() { written <- state.StoreResult(t.Context(), entry) }()
	select {
	case <-pending:
	case err := <-written:
		t.Fatalf("write ended before the pending sync, err = %v", err)
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("write did not reach the pending sync")
	}
	if state.mu.TryLock() {
		state.mu.Unlock()
		t.Error("writer released the store lock between steps")
	}
	started := make(chan struct{})
	collected := make(chan error, 1)
	go func() {
		close(started)
		collected <- state.CollectExpiredResults(t.Context(), entry.ExpiresAt.Add(24*time.Hour))
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Error("expiry did not start")
	}
	select {
	case err := <-collected:
		t.Errorf("expiry ran during the paused write, err = %v", err)
		collected <- err
	case <-time.After(100 * time.Millisecond):
	}
	close(resume)
	for _, done := range []chan error{written, collected} {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("write or expiry did not finish")
		}
	}
	select {
	case <-created:
	default:
		t.Fatal("write never reached a durable created marker beside the entry")
	}
	d := &releaseDisk{FileState: state, entry: entry, path: path}
	if d.image(t).state != "created" {
		t.Fatal("expiry removed the writer's marker")
	}
}

func (d *releaseDisk) reserve(t *testing.T) {
	t.Helper()
	err := d.Reserve(t.Context(), Reservation{
		PolicyID:      d.entry.PolicyID,
		ObjectID:      d.entry.ObjectID,
		Epoch:         d.entry.FencingEpoch,
		StateEpoch:    d.entry.StateEpoch,
		Principal:     d.entry.Principal,
		Nonce:         d.entry.Nonce,
		UTCDate:       d.entry.ExpiresAt.UTC().Format(utcDateLayout),
		Amounts:       map[string]uint64{"ureg": 1},
		DailyCaps:     map[string]uint64{"ureg": 100},
		Sequence:      d.entry.Sequence,
		SequenceKey:   "akashnet-2:7",
		Purpose:       d.entry.Purpose,
		Environment:   d.entry.Environment,
		PayloadSHA256: d.entry.PayloadSHA256,
		ExpiresAt:     d.entry.ExpiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (d *releaseDisk) reopen(t *testing.T) {
	t.Helper()
	path := d.FileState.path
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	d.FileState = reopened
}

// FileState.VoidPendingResult permits voiding a pending-only leftover only
// when the reservation's state epoch matches the live one. A restore from a
// copy taken between the pending marker and the entry shows the same picture
// after a signature has gone out.
func TestPendingOnlyVoidRequiresLiveStateEpoch(t *testing.T) {
	t.Run("refused after state epoch change", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		d.pendingAlone(t)
		d.reopen(t)
		for _, live := range []int64{d.entry.StateEpoch + 1, d.entry.StateEpoch - 1} {
			if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, live); !errors.Is(err, ErrResultVoidRefused) {
				t.Fatalf("void at live state epoch %d = %v, want ErrResultVoidRefused", live, err)
			}
			d.wantRow(t, "pending", false)
		}
	})
	// State epoch 0 is a real pre-restore epoch, not "unspecified": even though
	// zero is omitted when the reservation is serialized, reopening the state
	// and advancing the live state epoch to 1 at the same fencing epoch must
	// refuse the pending-only void.
	t.Run("refused after state epoch zero moves to one", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.entry.StateEpoch = 0
		d.reserve(t)
		raw, err := os.ReadFile(d.FileState.path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(`"state_epoch"`)) {
			t.Fatalf("serialized reservation at state epoch 0 should omit state_epoch: %s", raw)
		}
		d.pendingAlone(t)
		d.reopen(t)
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, 1); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("void at live state epoch 1 = %v, want ErrResultVoidRefused", err)
		}
		d.wantRow(t, "pending", false)
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, 0); err != nil {
			t.Fatalf("void at live state epoch 0 failed: %v", err)
		}
		if !d.mu.TryLock() {
			t.Fatal("void retained the store lock")
		}
		d.mu.Unlock()
		d.wantRow(t, "", false)
	})
	t.Run("permitted at live state epoch", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		d.pendingAlone(t)
		d.reopen(t)
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); err != nil {
			t.Fatalf("void at live state epoch failed: %v", err)
		}
		if !d.mu.TryLock() {
			t.Fatal("void retained the store lock")
		}
		d.mu.Unlock()
		d.wantRow(t, "", false)
	})
	t.Run("no marker and no entry", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); err != nil {
			t.Fatalf("void with no marker and no entry failed: %v", err)
		}
		d.wantRow(t, "", false)
	})
}

// FileState.VoidPendingResult never voids a standing entry or a created
// marker, whether the state epoch matches the live one or has moved.
func TestStandingEntryOrCreatedMarkerIsNeverVoided(t *testing.T) {
	for _, row := range []struct {
		name   string
		setup  func(*testing.T, *releaseDisk)
		marker string
		entry  bool
	}{
		{"pending with entry", func(t *testing.T, d *releaseDisk) { d.ambiguous(t, "pending") }, "pending", true},
		{"created with entry", func(t *testing.T, d *releaseDisk) { d.store(t) }, "created", true},
		{"created marker after collection", func(t *testing.T, d *releaseDisk) {
			d.store(t)
			d.collect(t, d.entry.ExpiresAt.Add(24*time.Hour))
		}, "created", false},
		{"unmarked entry", func(t *testing.T, d *releaseDisk) { d.entryAlone(t) }, "", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := newReleaseDisk(t)
			d.reserve(t)
			row.setup(t, d)
			d.wantRow(t, row.marker, row.entry)
			for _, live := range []int64{d.entry.StateEpoch, d.entry.StateEpoch + 1} {
				if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, live); !errors.Is(err, ErrResultVoidRefused) {
					t.Fatalf("void of %s at live state epoch %d = %v, want ErrResultVoidRefused", row.name, live, err)
				}
				d.wantRow(t, row.marker, row.entry)
			}
		})
	}
}
