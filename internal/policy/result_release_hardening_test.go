package policy

import (
	"encoding/base64"
	"encoding/json"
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

func TestEntryDecodeRequiresBothEpochFieldsAndAcceptsZero(t *testing.T) {
	d := newReleaseDisk(t)
	d.entry.FencingEpoch = 0
	d.entry.StateEpoch = 0
	d.store(t)

	got, err := d.ReadResultStoreEntry(d.entry)
	if err != nil || got.FencingEpoch != 0 || got.StateEpoch != 0 {
		t.Fatalf("ReadResultStoreEntry zero epochs = (%d, %d), err = %v; want (0, 0, nil)", got.FencingEpoch, got.StateEpoch, err)
	}
	prepared, err := d.PrepareRelease(t.Context(), d.entry.ResultStoreMarker)
	if err != nil || prepared.FencingEpoch != 0 || prepared.StateEpoch != 0 {
		t.Fatalf("PrepareRelease zero epochs = (%d, %d), err = %v; want (0, 0, nil)", prepared.FencingEpoch, prepared.StateEpoch, err)
	}

	raw, err := os.ReadFile(d.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(entry map[string]any)
	}{
		{"missing fencing_epoch", func(entry map[string]any) { delete(entry, "fencing_epoch") }},
		{"missing state_epoch", func(entry map[string]any) { delete(entry, "state_epoch") }},
		{"null state_epoch", func(entry map[string]any) { entry["state_epoch"] = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			entryMap, ok := doc["entry"].(map[string]any)
			if !ok {
				t.Fatalf("unexpected document shape: %s", raw)
			}
			tc.mutate(entryMap)
			mutated, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d.path, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ReadResultStoreEntry(d.entry); err == nil || errors.Is(err, ErrNoStoredResult) {
				t.Fatalf("ReadResultStoreEntry(%s) err = %v, want non-absence decode error", tc.name, err)
			}
			if _, err := d.PrepareRelease(t.Context(), d.entry.ResultStoreMarker); !errors.Is(err, ErrResultDurability) {
				t.Fatalf("PrepareRelease(%s) err = %v, want ErrResultDurability", tc.name, err)
			}
		})
	}
}

func assertDecodedZeroed(t *testing.T, decoded [][]byte) {
	t.Helper()
	if len(decoded) == 0 {
		t.Fatal("expected at least one decoded entry result buffer")
	}
	for i, buf := range decoded {
		for _, b := range buf {
			if b != 0 {
				t.Fatalf("decoded result buffer %d still contains non-zero byte %#x", i, b)
			}
		}
	}
}

func TestRefusalsZeroDecodedEntryBytes(t *testing.T) {
	var decoded [][]byte
	original := onEntryDecoded
	t.Cleanup(func() { onEntryDecoded = original })
	onEntryDecoded = func(result []byte) {
		if len(result) > 0 {
			decoded = append(decoded, result)
		}
	}

	t.Run("PrepareRelease corrupt marker", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.store(t)
		if err := os.WriteFile(d.path+resultStoreMarkerSuffix, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		decoded = nil
		if _, err := d.PrepareRelease(t.Context(), d.entry.ResultStoreMarker); !errors.Is(err, ErrResultDurability) {
			t.Fatalf("PrepareRelease err = %v, want ErrResultDurability", err)
		}
		assertDecodedZeroed(t, decoded)
	})

	t.Run("PrepareRelease promotion failure", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.store(t)
		d.fail = func(string, releaseImage) bool { return true }
		decoded = nil
		if _, err := d.PrepareRelease(t.Context(), d.entry.ResultStoreMarker); !errors.Is(err, ErrResultDurability) {
			t.Fatalf("PrepareRelease err = %v, want ErrResultDurability", err)
		}
		d.fail = nil
		assertDecodedZeroed(t, decoded)
	})

	t.Run("VoidPendingResult standing entry", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.reserve(t)
		d.store(t)
		decoded = nil
		if err := d.VoidPendingResult(t.Context(), d.entry.ResultStoreMarker, d.entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("VoidPendingResult err = %v, want ErrResultVoidRefused", err)
		}
		assertDecodedZeroed(t, decoded)
	})

	t.Run("InspectResultStoreKey standing entry", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.store(t)
		decoded = nil
		evidence, err := d.InspectResultStoreKey(resultStoreKey(d.entry.ResultStoreMarker))
		if err != nil || !evidence.HasEntry {
			t.Fatalf("InspectResultStoreKey = (%#v, %v), want HasEntry=true", evidence, err)
		}
		assertDecodedZeroed(t, decoded)
	})

	t.Run("CollectExpiredResults live entry", func(t *testing.T) {
		d := newReleaseDisk(t)
		d.store(t)
		decoded = nil
		if err := d.CollectExpiredResults(t.Context(), d.entry.ExpiresAt.Add(-1)); err != nil {
			t.Fatalf("CollectExpiredResults err = %v", err)
		}
		assertDecodedZeroed(t, decoded)
	})
}

func TestPartialDecodeErrorZeroesDecodedEntryBytes(t *testing.T) {
	var decoded [][]byte
	original := onEntryDecoded
	t.Cleanup(func() { onEntryDecoded = original })
	onEntryDecoded = func(result []byte) {
		if len(result) > 0 {
			decoded = append(decoded, result)
		}
	}

	d := newReleaseDisk(t)
	d.store(t)
	key := resultStoreKey(d.entry.ResultStoreMarker)
	encoded := base64.StdEncoding.EncodeToString([]byte("sensitive-signature-bytes"))
	partial := `{"entry":{"fencing_epoch":9,"state_epoch":3,"result":"` + encoded + `","authorized_sequence":"not-a-number"},"key":"` + key + `"}`
	if err := os.WriteFile(d.path, []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}

	decoded = nil
	if _, err := d.ReadResultStoreEntry(d.entry); err == nil || errors.Is(err, ErrNoStoredResult) {
		t.Fatalf("ReadResultStoreEntry partial decode err = %v, want non-absence error", err)
	}
	assertDecodedZeroed(t, decoded)

	decoded = nil
	if _, err := d.PrepareRelease(t.Context(), d.entry.ResultStoreMarker); !errors.Is(err, ErrResultDurability) {
		t.Fatalf("PrepareRelease partial decode err = %v, want ErrResultDurability", err)
	}
	assertDecodedZeroed(t, decoded)

	decoded = nil
	if _, err := d.InspectResultStoreKey(key); err == nil {
		t.Fatal("InspectResultStoreKey partial decode returned nil error")
	}
	assertDecodedZeroed(t, decoded)
}
