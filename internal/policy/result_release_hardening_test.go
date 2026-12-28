package policy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func writeLegacyMarker(t *testing.T, markerPath string) []byte {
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
	return updated
}

func reserveFixture(t *testing.T, state *FileState, entry ResultStoreEntry) {
	t.Helper()
	err := state.Reserve(t.Context(), Reservation{
		PolicyID:      entry.PolicyID,
		ObjectID:      entry.ObjectID,
		Epoch:         entry.FencingEpoch,
		StateEpoch:    entry.StateEpoch,
		Principal:     entry.Principal,
		Nonce:         entry.Nonce,
		UTCDate:       entry.ExpiresAt.UTC().Format(utcDateLayout),
		Amounts:       map[string]uint64{"ureg": 1},
		DailyCaps:     map[string]uint64{"ureg": 100},
		Sequence:      entry.Sequence,
		SequenceKey:   "akashnet-2:7",
		Purpose:       entry.Purpose,
		Environment:   entry.Environment,
		PayloadSHA256: entry.PayloadSHA256,
		ExpiresAt:     entry.ExpiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLegacyMarkerReadVoidAndCollectionSemantics(t *testing.T) {
	t.Run("legacy marker is read as created and never voided", func(t *testing.T) {
		state := openState(t)
		entry := releaseEntryFixture()
		reserveFixture(t, state, entry)
		if err := state.StoreResult(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
		key := resultStoreKey(entry.ResultStoreMarker)
		entryPath := filepath.Join(state.path+resultStoreSuffix, key)
		markerPath := entryPath + resultStoreMarkerSuffix
		legacyBytes := writeLegacyMarker(t, markerPath)

		if _, err := state.ReadResultStoreEntry(entry); err != nil {
			t.Fatalf("ReadResultStoreEntry with legacy marker = %v, want nil", err)
		}
		if _, err := state.ReadResultStoreMarker(entry); err != nil {
			t.Fatalf("ReadResultStoreMarker with legacy marker = %v, want nil", err)
		}
		if _, err := state.PrepareRelease(t.Context(), entry.ResultStoreMarker); err != nil {
			t.Fatalf("PrepareRelease with legacy marker = %v, want nil", err)
		}
		evidence, err := state.InspectResultStoreKey(key)
		if err != nil || !evidence.HasEntry || !evidence.HasMarker || evidence.MarkerState != resultMarkerStateCreated {
			t.Fatalf("InspectResultStoreKey with legacy marker = (%#v, %v), want HasEntry=true HasMarker=true MarkerState=created", evidence, err)
		}
		if err := state.VoidPendingResult(t.Context(), entry.ResultStoreMarker, entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("VoidPendingResult with legacy marker and entry = %v, want ErrResultVoidRefused", err)
		}

		if err := os.Remove(entryPath); err != nil {
			t.Fatal(err)
		}
		evidence, err = state.InspectResultStoreKey(key)
		if err != nil || evidence.HasEntry || !evidence.HasMarker || evidence.MarkerState != resultMarkerStateCreated {
			t.Fatalf("InspectResultStoreKey with legacy marker alone = (%#v, %v), want HasEntry=false HasMarker=true MarkerState=created", evidence, err)
		}
		if _, err := state.ReadResultStoreEntry(entry); !errors.Is(err, ErrNoStoredResult) {
			t.Fatalf("ReadResultStoreEntry with legacy marker alone = %v, want ErrNoStoredResult", err)
		}
		if _, err := state.PrepareRelease(t.Context(), entry.ResultStoreMarker); !errors.Is(err, ErrNoStoredResult) {
			t.Fatalf("PrepareRelease with legacy marker alone = %v, want ErrNoStoredResult", err)
		}
		if err := state.VoidPendingResult(t.Context(), entry.ResultStoreMarker, entry.StateEpoch); !errors.Is(err, ErrResultVoidRefused) {
			t.Fatalf("VoidPendingResult with legacy marker alone = %v, want ErrResultVoidRefused", err)
		}
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("legacy marker was removed by VoidPendingResult: %v", err)
		}

		for _, tc := range []struct {
			name  string
			value any
		}{
			{"explicit empty state", ""},
			{"explicit null state", nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var doc map[string]any
				if err := json.Unmarshal(legacyBytes, &doc); err != nil {
					t.Fatal(err)
				}
				doc["state"] = tc.value
				mutated, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(markerPath, mutated, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := state.ReadResultStoreEntry(entry); err == nil || errors.Is(err, ErrNoStoredResult) {
					t.Fatalf("ReadResultStoreEntry(%s) = %v, want non-absence error", tc.name, err)
				}
				if _, err := state.InspectResultStoreKey(key); err == nil {
					t.Fatalf("InspectResultStoreKey(%s) = nil, want error", tc.name)
				}
			})
		}
	})

	t.Run("collection of expired legacy entry proceeds and collects keys after it", func(t *testing.T) {
		state := openState(t)
		e1 := releaseEntryFixture()
		e1.Nonce = "legacy-collect-1"
		e2 := releaseEntryFixture()
		e2.Nonce = "legacy-collect-2"
		e2.ExpiresAt = e1.ExpiresAt
		k1 := resultStoreKey(e1.ResultStoreMarker)
		k2 := resultStoreKey(e2.ResultStoreMarker)
		legacyEntry, laterEntry := e1, e2
		legacyKey, laterKey := k1, k2
		if legacyKey > laterKey {
			legacyEntry, laterEntry = e2, e1
			legacyKey, laterKey = k2, k1
		}
		if err := state.StoreResult(t.Context(), legacyEntry); err != nil {
			t.Fatal(err)
		}
		if err := state.StoreResult(t.Context(), laterEntry); err != nil {
			t.Fatal(err)
		}
		storeDir := state.path + resultStoreSuffix
		legacyEntryPath := filepath.Join(storeDir, legacyKey)
		legacyMarkerPath := legacyEntryPath + resultStoreMarkerSuffix
		laterEntryPath := filepath.Join(storeDir, laterKey)
		laterMarkerPath := laterEntryPath + resultStoreMarkerSuffix
		writeLegacyMarker(t, legacyMarkerPath)

		collectAt := legacyEntry.ExpiresAt.Add(time.Second)
		if err := state.CollectExpiredResults(t.Context(), collectAt); err != nil {
			t.Fatalf("CollectExpiredResults with expired legacy entry = %v, want nil", err)
		}
		for _, p := range []string{legacyEntryPath, laterEntryPath} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expired entry %s still present after collection (err=%v)", p, err)
			}
		}
		for _, p := range []string{legacyMarkerPath, laterMarkerPath} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("marker %s missing after collection: %v", p, err)
			}
		}

		if err := state.StoreResult(t.Context(), laterEntry); err != nil {
			t.Fatal(err)
		}
		if err := state.CollectExpiredResults(t.Context(), collectAt); err != nil {
			t.Fatalf("CollectExpiredResults with collected legacy marker before expired entry = %v, want nil", err)
		}
		if _, err := os.Stat(laterEntryPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("later expired entry %s still present after second collection (err=%v)", laterEntryPath, err)
		}
		for _, p := range []string{legacyMarkerPath, laterMarkerPath} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("marker %s missing after second collection: %v", p, err)
			}
		}
	})
}
