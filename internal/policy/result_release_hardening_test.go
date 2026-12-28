package policy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadResultStoreEntryRefusesCorruptMarkerWhenEntryIsAbsent(t *testing.T) {
	t.Run("missing store directory is absence", func(t *testing.T) {
		state := openState(t)
		entry := releaseEntryFixture()
		if _, err := state.ReadResultStoreEntry(entry); !errors.Is(err, ErrNoStoredResult) {
			t.Fatalf("missing store dir err = %v, want ErrNoStoredResult", err)
		}
	})

	t.Run("empty store directory is absence", func(t *testing.T) {
		state := openState(t)
		entry := releaseEntryFixture()
		if err := os.Mkdir(state.path+resultStoreSuffix, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := state.ReadResultStoreEntry(entry); !errors.Is(err, ErrNoStoredResult) {
			t.Fatalf("empty store dir err = %v, want ErrNoStoredResult", err)
		}
	})

	t.Run("absent entry with valid pending or created marker is absence", func(t *testing.T) {
		for _, mode := range []string{"pending", "created"} {
			t.Run(mode, func(t *testing.T) {
				d := newReleaseDisk(t)
				if mode == "pending" {
					d.pendingAlone(t)
				} else {
					d.store(t)
					if err := os.Remove(d.path); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := d.ReadResultStoreEntry(d.entry); !errors.Is(err, ErrNoStoredResult) {
					t.Fatalf("absent entry with valid %s marker err = %v, want ErrNoStoredResult", mode, err)
				}
			})
		}
	})

	t.Run("absent entry with invalid marker is a store error", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
			mode os.FileMode
		}{
			{"corrupt json", "{not-json", 0o600},
			{"invalid state", `{"key":"` + resultStoreKey(releaseEntryFixture().ResultStoreMarker) + `","state":"unknown","marker":{}}`, 0o600},
			{"world-readable marker", "", 0o644},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d := newReleaseDisk(t)
				d.pendingAlone(t)
				markerPath := d.path + resultStoreMarkerSuffix
				if tc.body != "" {
					if err := os.WriteFile(markerPath, []byte(tc.body), tc.mode); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Chmod(markerPath, tc.mode); err != nil {
						t.Fatal(err)
					}
				}
				t.Cleanup(func() { _ = os.Chmod(markerPath, 0o600) })
				_, err := d.ReadResultStoreEntry(d.entry)
				if err == nil || errors.Is(err, ErrNoStoredResult) {
					t.Fatalf("absent entry with %s marker err = %v, want non-absence error", tc.name, err)
				}
			})
		}
	})

	t.Run("corrupt entry or bad directory mode is a store error", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.store(t)
		if err := os.WriteFile(d.path, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ReadResultStoreEntry(d.entry); err == nil || errors.Is(err, ErrNoStoredResult) {
			t.Fatalf("corrupt entry err = %v, want non-absence error", err)
		}

		d2 := newReleaseDisk(t)
		d2.store(t)
		storeDir := filepath.Dir(d2.path)
		if err := os.Chmod(storeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(storeDir, 0o700) })
		if _, err := d2.ReadResultStoreEntry(d2.entry); err == nil || errors.Is(err, ErrNoStoredResult) {
			t.Fatalf("0755 store dir err = %v, want non-absence error", err)
		}
	})
}

func TestVoidPendingResultRefusesInaccessibleOrUnlinkedStore(t *testing.T) {
	t.Run("unlinked journal without store directory", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		if err := os.Remove(d.FileState.path); err != nil {
			t.Fatal(err)
		}
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("void with unlinked journal (no store dir) = %v, want ErrResultVoidRefused", err)
		}
	})

	t.Run("unlinked journal with pending marker", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		d.pendingAlone(t)
		if err := os.Remove(d.FileState.path); err != nil {
			t.Fatal(err)
		}
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("void with unlinked journal (pending marker) = %v, want ErrResultVoidRefused", err)
		}
	})

	t.Run("store dir with group/other bits", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		d.pendingAlone(t)
		storeDir := filepath.Dir(d.path)
		if err := os.Chmod(storeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(storeDir, 0o700) })
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("void with 0755 store dir = %v, want ErrResultVoidRefused", err)
		}
	})

	t.Run("store path is a regular file", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		if err := os.WriteFile(d.FileState.path+resultStoreSuffix, []byte("not a dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("void with regular file at store path = %v, want ErrResultVoidRefused", err)
		}
	})

	t.Run("store path is a dangling symlink", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), d.FileState.path+resultStoreSuffix); err != nil {
			t.Fatal(err)
		}
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("void with dangling symlink at store path = %v, want ErrResultVoidRefused", err)
		}
	})
}
