package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func storeEntryFixture() ResultStoreEntry {
	sequence := uint64(41)
	return ResultStoreEntry{
		ResultStoreMarker: ResultStoreMarker{
			ObjectID:      "production-sops",
			Operation:     "sign",
			Principal:     "spiffe://regalia/workload/sops-prod",
			Nonce:         "nonce_0000000000000001",
			PayloadSHA256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			Sequence:      &sequence,
			Purpose:       "sops-data-key",
			Environment:   "production",
			ContentType:   "application/octet-stream",
			ExpiresAt:     time.Date(2026, 9, 5, 13, 0, 0, 0, time.UTC),
		},
		PolicyID:          "wallet",
		FencingEpoch:      9,
		StateEpoch:        42,
		Result:            []byte("the verified signature"),
		ResultContentType: "application/octet-stream",
	}
}

// A STORED RESULT IS READ BACK UNDER ITS OWN KEY, FIELD FOR FIELD: the full match key,
// both epoch facts, the reservation's expiry, and the result itself. And one field off
// finds nothing — the key is the reservation, not a prefix of it.
func TestAStoredResultIsReadBackUnderItsOwnKey(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatalf("StoreResult = %v", err)
	}
	stored, err := state.ReadResultStoreEntry(entry)
	if err != nil {
		t.Fatalf("ReadResultStoreEntry = %v", err)
	}
	if stored.ObjectID != entry.ObjectID || stored.Operation != entry.Operation || stored.Principal != entry.Principal ||
		stored.Nonce != entry.Nonce || stored.PayloadSHA256 != entry.PayloadSHA256 ||
		stored.Sequence == nil || *stored.Sequence != *entry.Sequence ||
		stored.Purpose != entry.Purpose || stored.Environment != entry.Environment || stored.ContentType != entry.ContentType ||
		!bytes.Equal(stored.SealNonce, entry.SealNonce) || !bytes.Equal(stored.SealCiphertext, entry.SealCiphertext) ||
		!bytes.Equal(stored.EnvelopeAAD, entry.EnvelopeAAD) ||
		stored.FencingEpoch != entry.FencingEpoch || stored.StateEpoch != entry.StateEpoch ||
		!stored.ExpiresAt.Equal(entry.ExpiresAt) || !bytes.Equal(stored.Result, entry.Result) ||
		stored.ResultContentType != entry.ResultContentType {
		t.Fatalf("read back %#v, want the entry it stored — every field of the key, both epochs, the expiry and the result", stored)
	}
	// A wrap's entry carries its envelope AAD, and it survives the round trip.
	wrap := storeEntryFixture()
	wrap.Operation = "wrap"
	wrap.Sequence = nil
	wrap.EnvelopeAAD = []byte("the-envelope-context")
	if err := state.StoreResult(context.Background(), wrap); err != nil {
		t.Fatal(err)
	}
	wrapStored, err := state.ReadResultStoreEntry(wrap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wrapStored.EnvelopeAAD, wrap.EnvelopeAAD) {
		t.Fatalf("read back AAD %q, want %q — the wrap's result opens only under it", wrapStored.EnvelopeAAD, wrap.EnvelopeAAD)
	}
	wrong := entry
	wrong.Nonce = "nonce_0000000000000002"
	if _, err := state.ReadResultStoreEntry(wrong); err == nil {
		t.Fatal("an entry stood under a nonce the reservation does not carry")
	}
	wrong = entry
	wrong.Sequence = nil
	if _, err := state.ReadResultStoreEntry(wrong); err == nil {
		t.Fatal("an entry stood under a key that names no sequence for a sequenced reservation")
	}
}

// A STORED RESULT OUTLIVES A CLOSE AND A REOPEN OF THE STATE: the entry is on the
// journal's disk beside the journal, and the daemon restart is a close and an open.
func TestAStoredResultSurvivesACloseAndReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-state.jsonl")
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFileState(path)
	if err != nil {
		t.Fatalf("the state did not reopen: %v", err)
	}
	defer reopened.Close()
	stored, err := reopened.ReadResultStoreEntry(entry)
	if err != nil {
		t.Fatalf("the entry did not survive the reopen: %v", err)
	}
	if !bytes.Equal(stored.Result, entry.Result) {
		t.Fatal("the stored result changed across the reopen")
	}
}

// THE STORE REFUSES, BY NAME, EVERY OPERATION IT DOES NOT HOLD — the operations whose
// result is the secret first, with their own refusal, and nothing else but the sign-side
// four. A refusal writes nothing: no file, not even the store's directory.
func TestTheStoreRefusesAnOperationItDoesNotHold(t *testing.T) {
	state := openState(t)
	for _, operation := range []string{"release-secret", "unwrap", "key-agreement", "an-operation-no-one-named"} {
		entry := storeEntryFixture()
		entry.Operation = operation
		if err := state.StoreResult(context.Background(), entry); err == nil {
			t.Fatalf("the store accepted a %q result: it holds only the sign-side operations whose result is not a secret", operation)
		}
	}
	if _, err := os.Stat(state.path + resultStoreSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused entries left the store's directory behind")
	}
	for _, operation := range []string{"sign", "certificate-sign", "wrap", "seal-envelope"} {
		if !StorableResultOperation(operation) {
			t.Fatalf("StorableResultOperation(%q) = false: the sign-side operations are the store's whole content", operation)
		}
	}
	for _, operation := range []string{"release-secret", "unwrap", "key-agreement"} {
		if StorableResultOperation(operation) {
			t.Fatalf("StorableResultOperation(%q) = true: the operations whose result is the secret are not storable", operation)
		}
	}
}

// AN EMPTY RESULT WRITES NO ENTRY AND NO MARKER: an operation that reports success and
// produces nothing leaves no deliverable result, and no fact that one was attempted.
func TestAnEmptyResultWritesNoEntry(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	entry.Result = nil
	if err := state.StoreResult(context.Background(), entry); err == nil {
		t.Fatal("the store held an entry for a result that does not exist")
	}
	if _, err := os.Stat(state.path + resultStoreSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an empty result left the store's directory behind")
	}
}

// A KNOWN FAILURE OF THE ENTRY'S WRITE LEAVES THE MARKER STANDING, WITH NO
// ENTRY: the marker committed first, and the entry's rename cannot — a
// directory stands at the entry's name, a known failure, nothing was renamed.
// The marker is not removed: a marker without an entry is a refused write's
// leftover, the fact the void's guard and the trail check read, fail-closed.
// The operation is refused and its result zeroed either way; this is only
// about what is on the journal's disk.
func TestAKnownEntryFailureLeavesTheMarkerStanding(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	key := resultStoreKey(entry.ResultStoreMarker)
	if err := os.MkdirAll(filepath.Join(state.path+resultStoreSuffix, key), 0o700); err != nil {
		t.Fatal(err)
	}
	err := state.StoreResult(context.Background(), entry)
	if err == nil || errors.Is(err, errStoreFileMayStand) {
		t.Fatalf("StoreResult = %v: the entry's rename cannot commit over a directory — a known failure", err)
	}
	// THE MARKER STANDS, BESIDE NO ENTRY: it committed before the entry's
	// write was attempted, and a failure of the entry's write does not remove
	// it — the leftover that blocks a void.
	marker, err := state.ReadResultStoreMarker(entry)
	if err != nil {
		t.Fatalf("the marker did not stand beside no entry: %v", err)
	}
	if marker.Nonce != entry.Nonce || marker.PayloadSHA256 != entry.PayloadSHA256 || !marker.ExpiresAt.Equal(entry.ExpiresAt) {
		t.Fatalf("marker = %#v, want the entry's key facts — the marker stands beside no entry", marker)
	}
	// No entry: nothing was renamed.
	if _, err := state.ReadResultStoreEntry(entry); err == nil {
		t.Fatal("a failed write left an entry to be read back")
	}
	// The store holds exactly the obstructing directory and the marker that
	// stands beside it: no torn file, no cleanup.
	names, err := os.ReadDir(state.path + resultStoreSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || !names[0].IsDir() || names[0].Name() != key || names[1].Name() != key+resultStoreMarkerSuffix {
		t.Fatalf("the store holds %v, want the directory at the entry's name and the marker beside it", names)
	}
}

// THE KEY SEPARATES EVERY PART OF THE MATCH KEY: a boundary cannot shift one part's
// bytes into another's, and a zero sequence does not stand for the absence of one.
func TestTheKeySeparatesEveryPartOfTheMatchKey(t *testing.T) {
	base := storeEntryFixture()
	a, b := base, base
	a.ObjectID, a.Operation = "a", "b"
	b.ObjectID, b.Operation = "ab", ""
	if resultStoreKey(a.ResultStoreMarker) == resultStoreKey(b.ResultStoreMarker) {
		t.Fatal("a boundary shift between the object and the operation left the key unchanged")
	}
	a, b = base, base
	a.SealNonce, a.SealCiphertext = []byte("ab"), []byte("c")
	b.SealNonce, b.SealCiphertext = []byte("a"), []byte("bc")
	if resultStoreKey(a.ResultStoreMarker) == resultStoreKey(b.ResultStoreMarker) {
		t.Fatal("a boundary shift between the seal's nonce and ciphertext left the key unchanged")
	}
	a, b = base, base
	zero := uint64(0)
	a.Sequence = &zero
	b.Sequence = nil
	if resultStoreKey(a.ResultStoreMarker) == resultStoreKey(b.ResultStoreMarker) {
		t.Fatal("a zero sequence stood for the absence of one")
	}
	a, b = base, base
	a.EnvelopeAAD = []byte("the-envelope-context")
	b.EnvelopeAAD = []byte("a-changed-context")
	if resultStoreKey(a.ResultStoreMarker) == resultStoreKey(b.ResultStoreMarker) {
		t.Fatal("a changed envelope AAD left the key unchanged: the wrap's result opens only under its own")
	}
	a, b = base, base
	a.ExpiresAt = base.ExpiresAt.Add(time.Hour)
	if resultStoreKey(a.ResultStoreMarker) == resultStoreKey(b.ResultStoreMarker) {
		t.Fatal("a changed expiry left the key unchanged: the entry's bound is part of its key")
	}
}

// A FILE THAT IS NOT ITS OWN ENTRY IS REFUSED ON THE READ: a store as corrupted as a
// journal is refused on the read, the way the journal is refused at the open.
func TestAReadBackEntryIsCheckedAgainstItsKey(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	key := resultStoreKey(entry.ResultStoreMarker)
	contents, err := os.ReadFile(filepath.Join(state.path+resultStoreSuffix, key))
	if err != nil {
		t.Fatal(err)
	}
	directory := state.path + resultStoreSuffix
	if err := os.WriteFile(filepath.Join(directory, key), []byte("not a document"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := state.ReadResultStoreEntry(entry); err == nil {
		t.Fatal("a corrupt entry read back")
	}
	other := entry
	other.Nonce = "nonce_0000000000000002"
	if err := os.WriteFile(filepath.Join(directory, resultStoreKey(other.ResultStoreMarker)), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := state.ReadResultStoreEntry(other); err == nil {
		t.Fatal("an entry read back under a key that is not its own")
	}
}

// THE WRITE RECORDS THE CREATED MARKER WITH THE ENTRY: durable, non-secret, the
// entry's key facts and nothing of the result — read back under the entry's own
// key, and its file on disk holds none of the result's bytes.
func TestTheCreatedMarkerStandsBesideTheEntry(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	marker, err := state.ReadResultStoreMarker(entry)
	if err != nil {
		t.Fatalf("the write recorded no created marker: %v", err)
	}
	if marker.ObjectID != entry.ObjectID || marker.Operation != entry.Operation || marker.Principal != entry.Principal ||
		marker.Nonce != entry.Nonce || marker.PayloadSHA256 != entry.PayloadSHA256 ||
		marker.Sequence == nil || *marker.Sequence != *entry.Sequence ||
		marker.Purpose != entry.Purpose || marker.Environment != entry.Environment || marker.ContentType != entry.ContentType ||
		!bytes.Equal(marker.SealNonce, entry.SealNonce) || !bytes.Equal(marker.SealCiphertext, entry.SealCiphertext) ||
		!bytes.Equal(marker.EnvelopeAAD, entry.EnvelopeAAD) || !marker.ExpiresAt.Equal(entry.ExpiresAt) {
		t.Fatalf("marker = %#v, want the entry's key facts — nothing more, nothing less", marker)
	}
	// NOTHING OF THE RESULT IS IN THE MARKER: its file on disk carries the key
	// facts, and the result's bytes are not among them.
	key := resultStoreKey(entry.ResultStoreMarker)
	file, err := os.ReadFile(filepath.Join(state.path+resultStoreSuffix, key+resultStoreMarkerSuffix))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, entry.Result) {
		t.Fatal("the marker's file holds the result's bytes: the marker is the key facts and nothing of the result")
	}
	// THE FIELD SET IS EXACT: the reader of a stored file ignores fields the
	// shape does not name, so a marker with a result field in it would read
	// back clean — the on-disk shape is checked against the marker's own
	// fields, no more and no less, and a serialized []byte field would stand
	// base64, not raw: the set check is the one that catches either face.
	var document struct {
		Marker map[string]json.RawMessage `json:"marker"`
	}
	if err := json.Unmarshal(file, &document); err != nil {
		t.Fatalf("the marker's file is not its own document: %v", err)
	}
	wantFields := map[string]struct{}{
		"object_id": {}, "operation": {}, "principal": {}, "nonce": {}, "payload_sha256": {},
		"sequence": {}, "purpose": {}, "environment": {}, "content_type": {}, "expires_at": {},
	}
	if len(document.Marker) != len(wantFields) {
		t.Fatalf("the marker's file holds %d fields, want the key facts' %d — nothing more, nothing less", len(document.Marker), len(wantFields))
	}
	for name := range document.Marker {
		if _, want := wantFields[name]; !want {
			t.Fatalf("the marker's file holds a field the marker does not have: %q — the key facts and nothing else", name)
		}
	}
}

// THE PARENT'S RECORD OF THE DIRECTORY THAT IS USED IS PROVEN BY THE WRITE
// THAT USES IT: the parent is synced on every write, against the directory
// the write just validated — the proof is not a fact cached from an earlier
// write, which may have belonged to a directory that has since been
// recreated or replaced. A failure is a refusal, a known failure: nothing
// written.
func TestARecreatedDirectoryWritesNothingOnAFailedParentSync(t *testing.T) {
	state := openState(t)
	// A FIRST WRITE STANDS, WITH ITS PARENT'S SYNC: the proof the cached-sync
	// build kept, and the one the recreated directory below must not borrow.
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	// THE DIRECTORY GOES: the next write recreates it.
	if err := os.RemoveAll(state.path + resultStoreSuffix); err != nil {
		t.Fatal(err)
	}
	original := syncResultStoreParent
	attempts := 0
	syncResultStoreParent = func(*os.File) error {
		attempts++
		return errors.New("the parent's record is not durable")
	}
	t.Cleanup(func() { syncResultStoreParent = original })
	// THE RECREATION OWES ITS OWN PARENT'S SYNC: the first write's proof
	// belonged to a directory that no longer stands, and the write that
	// recreates the directory is the one that must prove the parent's record
	// of it. A failure is a refusal — a known failure, nothing written.
	second := storeEntryFixture()
	second.Nonce = "nonce_0000000000000002"
	if err := state.StoreResult(context.Background(), second); err == nil {
		t.Fatal("the recreated directory stood on the first write's cached parent sync: the write that recreated it never proved the parent's record of it")
	}
	if attempts != 1 {
		t.Fatalf("the parent's sync was attempted %d times on the recreated write, want once — against the directory the write validated", attempts)
	}
	// NOTHING WAS WRITTEN: the recreated directory stands empty.
	names, err := os.ReadDir(state.path + resultStoreSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 0 {
		t.Fatalf("the refused recreation left %v in the store: a failed parent sync is a known failure, nothing written", names)
	}
	// ONCE THE SYNC STANDS, THE RECREATED WRITE STANDS.
	syncResultStoreParent = original
	if err := state.StoreResult(context.Background(), second); err != nil {
		t.Fatalf("the recreated write refused after the parent's sync stood: %v", err)
	}
	if _, err := state.ReadResultStoreEntry(second); err != nil {
		t.Fatalf("the recreated write's entry did not stand: %v", err)
	}
}

// THE VALIDATED DIRECTORY IS THE WRITTEN DIRECTORY: a swap of the store's
// path between the validation and the write — the validated directory moved
// away, another stood in its place — must not move the write. The write
// holds the validated directory's descriptor, and every file operation runs
// relative to it: the files stand in the directory the write checked, not in
// the one its name points at by the time the files are written. A write that
// re-resolved the path would land in the replacement, and the sync would
// acknowledge a directory other than the one it changed.
func TestASwappedDirectoryDoesNotStandForTheValidatedOne(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	moved := state.path + resultStoreSuffix + ".moved"
	// THE SWAP, INSIDE THE WINDOW: between the directory's validation and
	// the write's first file operation, the validated directory is moved
	// away, and another stands under its name.
	original := swapResultStoreDirectory
	swapResultStoreDirectory = func() {
		if err := os.Rename(state.path+resultStoreSuffix, moved); err != nil {
			t.Errorf("the swap could not move the validated directory: %v", err)
		}
		if err := os.Mkdir(state.path+resultStoreSuffix, 0o700); err != nil {
			t.Errorf("the swap could not stand the replacement directory: %v", err)
		}
	}
	t.Cleanup(func() { swapResultStoreDirectory = original })

	second := storeEntryFixture()
	second.Nonce = "nonce_0000000000000002"
	if err := state.StoreResult(context.Background(), second); err != nil {
		t.Fatalf("the write into the validated directory was refused after the swap: %v", err)
	}
	// THE REPLACEMENT HOLDS NOTHING: the write did not resolve the path
	// again, and nothing landed in a directory that was never validated.
	names, err := os.ReadDir(state.path + resultStoreSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 0 {
		t.Fatalf("the write landed in the directory that replaced the validated one: %v — the checked directory must be the written one", names)
	}
	// THE VALIDATED DIRECTORY HOLDS BOTH WRITES: the first, and the second's
	// entry and marker, written through the descriptor the swap left holding.
	names, err = os.ReadDir(moved)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 4 {
		t.Fatalf("the validated directory holds %v, want the two writes' entries and their markers", names)
	}
}

// THE SYNCED PARENT IS THE PARENT THAT HOLDS THE DIRECTORY THE WRITE USES: a
// swap of the journal's own parent between the directory's open and the
// parent's sync — the parent moved away, another standing under its name —
// must not move the sync. The write opens the parent once and opens the
// store's directory relative to it, and it syncs that same parent. A write
// that re-resolved the parent by name would sync the replacement, which never
// held the directory, and claim a durability it never proved.
func TestASwappedParentIsNotTheParentTheWriteSyncs(t *testing.T) {
	parentName := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(parentName, 0o700); err != nil {
		t.Fatal(err)
	}
	state, err := OpenFileState(filepath.Join(parentName, "policy-state.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	if err := state.StoreResult(context.Background(), storeEntryFixture()); err != nil {
		t.Fatal(err)
	}
	moved := parentName + ".moved"
	originalSwap := swapResultStoreDirectory
	swapResultStoreDirectory = func() {
		if err := os.Rename(parentName, moved); err != nil {
			t.Errorf("the swap could not move the parent: %v", err)
		}
		if err := os.Mkdir(parentName, 0o700); err != nil {
			t.Errorf("the swap could not stand the replacement parent: %v", err)
		}
	}
	t.Cleanup(func() { swapResultStoreDirectory = originalSwap })
	originalSync := syncResultStoreParent
	var synced os.FileInfo
	syncResultStoreParent = func(parent *os.File) error {
		info, err := parent.Stat()
		if err != nil {
			return err
		}
		synced = info
		return originalSync(parent)
	}
	t.Cleanup(func() { syncResultStoreParent = originalSync })

	second := storeEntryFixture()
	second.Nonce = "nonce_0000000000000002"
	if err := state.StoreResult(context.Background(), second); err != nil {
		t.Fatalf("the write was refused after the parent's swap: %v", err)
	}
	if synced == nil {
		t.Fatal("the write never synced a parent")
	}
	movedInfo, err := os.Stat(moved)
	if err != nil {
		t.Fatal(err)
	}
	replacementInfo, err := os.Stat(parentName)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(synced, movedInfo) || os.SameFile(synced, replacementInfo) {
		t.Fatal("the write synced the parent that replaced the journal's, which never held the store's directory: the synced parent must be the one the directory was opened in")
	}
}

// THE STORE WRITES ONLY BESIDE A JOURNAL WHOSE PATH IT CAN PIN: a path that is
// relative, not clean, or has a symlink in any part could name one file to the
// journal and another place to the store — a lexically cleaned parent, a final
// symlink to a journal on another disk. Each case is refused with a plain
// error, before anything is created.
func TestTheStoreRefusesAJournalPathItCannotPin(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"A", "B", "B/sub"} {
		if err := os.Mkdir(base+"/"+name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(base+"/B/sub/policy-state.jsonl", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+"/B/policy-state.jsonl", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base+"/B/sub", base+"/A/link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base+"/B/policy-state.jsonl", base+"/A/policy-state.jsonl"); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, path, want string
	}{
		{"relative", "A/policy-state.jsonl", "not absolute"},
		{"not clean", base + "/B/sub/../policy-state.jsonl", "not clean"},
		{"a symlink before a dot-dot", base + "/A/link/../policy-state.jsonl", "not clean"},
		{"a symlinked directory", base + "/A/link/policy-state.jsonl", "symlink"},
		{"a symlinked journal", base + "/A/policy-state.jsonl", "symlink"},
	} {
		err := checkResultStoreJournalPath(test.path)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %q was not refused as %q: %v", test.name, test.path, test.want, err)
		}
	}
	if err := checkResultStoreJournalPath(base + "/B/policy-state.jsonl"); err != nil {
		t.Fatalf("a plain absolute journal path was refused: %v", err)
	}
}

// A JOURNAL REACHED THROUGH A FINAL SYMLINK IS REFUSED AT ITS OPEN: the journal
// is opened relative to its directory without following a link, so a link at
// the journal's name never opens — the state that would hold a journal on B
// while its name and its store stand on A never starts, and no store
// directory is made on either side.
func TestASymlinkedJournalIsRefusedAtItsOpen(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"A", "B"} {
		if err := os.Mkdir(base+"/"+name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(base+"/B/policy-state.jsonl", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base+"/B/policy-state.jsonl", base+"/A/policy-state.jsonl"); err != nil {
		t.Fatal(err)
	}
	state, err := OpenFileState(base + "/A/policy-state.jsonl")
	if err == nil {
		_ = state.Close()
		t.Fatal("a journal reached through a final symlink opened")
	}
	if !strings.Contains(err.Error(), "open policy state") {
		t.Fatalf("the symlinked journal was refused as %q, want the journal's open", err)
	}
	for _, side := range []string{"A", "B"} {
		if _, err := os.Stat(base + "/" + side + "/policy-state.jsonl.results"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the refused open left a store directory under %s: %v", side, err)
		}
	}
}

// THE STORE FOLLOWS THE DIRECTORY THE JOURNAL WAS OPENED IN, NOT ITS NAME: the
// journal's directory is moved away after the open and another stands under
// its name — a plain directory holding a different journal, a symlink to one,
// or a directory holding a second link of the very same journal. The store is
// never written beside the replacement: the moved directory, the one the
// journal was opened in, holds the write and the read finds it there; a
// symlink at the name, set after the path rule ran, changes nothing; a second link is refused.
func TestTheStoreFollowsTheDirectoryTheJournalWasOpenedIn(t *testing.T) {
	for _, replacement := range []string{"directory", "symlink", "hard link"} {
		t.Run(replacement, func(t *testing.T) {
			base := t.TempDir()
			parentName := base + "/state"
			if err := os.Mkdir(parentName, 0o700); err != nil {
				t.Fatal(err)
			}
			state, err := OpenFileState(parentName + "/policy-state.jsonl")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = state.Close() })
			other := base + "/other"
			if err := os.Mkdir(other, 0o700); err != nil {
				t.Fatal(err)
			}
			if replacement == "hard link" {
				// THE SAME JOURNAL IN ANOTHER DIRECTORY: its device and inode are
				// the locked journal's own, and only its link count tells it apart.
				err = os.Link(parentName+"/policy-state.jsonl", other+"/policy-state.jsonl")
			} else {
				err = os.WriteFile(other+"/policy-state.jsonl", nil, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			original := beforeResultStoreParentOpen
			beforeResultStoreParentOpen = func() {
				if err := os.Rename(parentName, base+"/moved"); err != nil {
					t.Errorf("the change could not move the parent: %v", err)
				}
				if replacement != "symlink" {
					err = os.Rename(other, parentName)
				} else {
					err = os.Symlink(other, parentName)
				}
				if err != nil {
					t.Errorf("the change could not stand the replacement: %v", err)
				}
				beforeResultStoreParentOpen = func() {}
			}
			t.Cleanup(func() { beforeResultStoreParentOpen = original })
			entry := storeEntryFixture()
			err = state.StoreResult(context.Background(), entry)
			switch replacement {
			case "directory", "symlink":
				if err != nil {
					t.Fatalf("the write into the directory the journal was opened in was refused: %v", err)
				}
				if _, err := os.Stat(base + "/moved/policy-state.jsonl.results"); err != nil {
					t.Fatalf("the store is not beside the journal, in the directory it was opened in: %v", err)
				}
				// The read of the plain-directory case finds it; behind a symlink at the name the
				// path rule refuses the read, as it refuses any configuration it does not serve.
				if _, err := state.ReadResultStoreEntry(entry); replacement == "directory" && err != nil {
					t.Fatalf("the read did not find the entry the write made: %v", err)
				}
			case "hard link":
				if err == nil || !strings.Contains(err.Error(), "links") {
					t.Fatalf("a journal with a second link was not refused: %v", err)
				}
			}
			if _, err := os.Stat(parentName + "/policy-state.jsonl.results"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a store directory stands beside the replacement, where the journal was never opened: %v", err)
			}
			if replacement == "hard link" {
				if _, err := os.Stat(base + "/moved/policy-state.jsonl.results"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("the refused write left a store directory: %v", err)
				}
			}
		})
	}
}

// THE LOCK COMES BEFORE THE FIRST READ: a second state on a journal another
// state holds is refused for the lock, before it reads a byte — proven with a
// journal the first state's holder has made unreadable since, which a second
// state that read first would refuse for its content instead.
func TestASecondStateIsRefusedBeforeItReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	first, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	journal, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := journal.WriteString("not a journal line\n"); err != nil {
		t.Fatal(err)
	}
	journal.Close()
	second, err := OpenFileState(path)
	if err == nil {
		_ = second.Close()
		t.Fatal("a second state opened a journal another state holds")
	}
	if !strings.Contains(err.Error(), "already open by another process") {
		t.Fatalf("the second state was refused as %q: it read the journal before it asked for the lock", err)
	}
}

// THE MARKER OUTLIVES THE ENTRY'S COLLECTION: collection is later work, and it
// removes the entry's file at the reservation's expiry — the marker is a file of
// its own beside it, and it is what stands, read back under the same key, when
// the entry is gone.
func TestTheCreatedMarkerOutlivesTheEntry(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	key := resultStoreKey(entry.ResultStoreMarker)
	if err := os.Remove(filepath.Join(state.path+resultStoreSuffix, key)); err != nil {
		t.Fatal(err)
	}
	if _, err := state.ReadResultStoreEntry(entry); err == nil {
		t.Fatal("the entry read back after its file was collected")
	}
	marker, err := state.ReadResultStoreMarker(entry)
	if err != nil {
		t.Fatalf("the marker did not outlive the entry: %v", err)
	}
	if marker.Nonce != entry.Nonce || marker.PayloadSHA256 != entry.PayloadSHA256 || !marker.ExpiresAt.Equal(entry.ExpiresAt) {
		t.Fatalf("marker = %#v, want the collected entry's key facts", marker)
	}
}

// THE WRITE IS A CONDITIONAL COMMIT ON THE RESERVATION'S STATE RECORD: a store
// write against a reservation a committed void stands for is refused — no entry,
// no marker — so a late write from a sign whose timeout won cannot land beside
// the void. The fixture is the journal's own: a committed reservation, then the
// void stood for it, no release and no re-sign (the void's journal event is
// later work; StandVoided is the model it fills).
func TestAVoidedReservationRefusesTheStoreWrite(t *testing.T) {
	state := openState(t)
	// The reservation the void names: committed to the journal, the way the void
	// finds it.
	reservation := Reservation{
		PolicyID: "wallet", ObjectID: "production-sops", Principal: "spiffe://regalia/workload/sops-prod",
		Nonce: "nonce_0000000000000001", UTCDate: "2026-09-03",
		Amounts:   map[string]uint64{"ureg": 1},
		DailyCaps: map[string]uint64{"ureg": 100},
	}
	if err := state.Reserve(context.Background(), reservation); err != nil {
		t.Fatalf("the fixture reservation did not commit: %v", err)
	}
	entry := storeEntryFixture()
	// A reservation no void stands for writes, so the refusal below is the
	// conditional commit's and nothing else's.
	other := entry
	other.Nonce = "nonce_0000000000000002"
	if err := state.StoreResult(context.Background(), other); err != nil {
		t.Fatalf("a write for a reservation no void stands for was refused: %v", err)
	}
	// The void stands for the reservation the late write names.
	state.StandVoided(reservation)
	if err := state.StoreResult(context.Background(), entry); !errors.Is(err, ErrVoidStands) {
		t.Fatalf("StoreResult = %v, want the conditional commit's refusal for a voided reservation", err)
	}
	if _, err := state.ReadResultStoreEntry(entry); err == nil {
		t.Fatal("a voided reservation holds an entry the conditional commit was meant to refuse")
	}
	if _, err := state.ReadResultStoreMarker(entry); err == nil {
		t.Fatal("a voided reservation holds a created marker the conditional commit was meant to refuse")
	}
	// The control's entry still stands: the refusal is for the voided reservation
	// alone, and it wrote nothing of its own.
	if _, err := state.ReadResultStoreEntry(other); err != nil {
		t.Fatalf("the voided reservation's refusal took the other reservation's entry with it: %v", err)
	}
}

// A VOID STANDS FOR ITS OWN RESERVATION ONLY: the void's key is the journal's
// own nonceKey — policy, object, principal, nonce — the identity the void
// un-spent, and a nonce string alone is not that identity. A reservation of
// ANOTHER principal that reuses the nonce string must still write: keyed the
// way the void used to stand, on the raw nonce, this write would be refused
// for a reservation no void names. And the void's own reservation is still
// refused — the control in the other direction, the one the key change must
// not break.
func TestAVoidStandsForItsOwnReservationOnly(t *testing.T) {
	state := openState(t)
	// The reservation the void names: committed to the journal, the way the
	// void finds it.
	reservation := Reservation{
		PolicyID: "wallet", ObjectID: "production-sops", Principal: "spiffe://regalia/workload/sops-prod",
		Nonce: "nonce_0000000000000001", UTCDate: "2026-09-03",
		Amounts:   map[string]uint64{"ureg": 1},
		DailyCaps: map[string]uint64{"ureg": 100},
	}
	if err := state.Reserve(context.Background(), reservation); err != nil {
		t.Fatalf("the fixture reservation did not commit: %v", err)
	}
	state.StandVoided(reservation)
	// ANOTHER PRINCIPAL REUSES THE NONCE STRING: a different reservation, and
	// no void stands for it — its write must stand.
	other := storeEntryFixture()
	other.Principal = "spiffe://regalia/workload/other"
	if err := state.StoreResult(context.Background(), other); err != nil {
		t.Fatalf("a write for a reservation no void stands for was refused: %v", err)
	}
	if _, err := state.ReadResultStoreEntry(other); err != nil {
		t.Fatalf("the un-voided principal's entry did not stand: %v", err)
	}
	// THE VOID'S OWN RESERVATION IS STILL REFUSED: the void's key is the
	// reservation's identity, not the nonce string.
	if err := state.StoreResult(context.Background(), storeEntryFixture()); !errors.Is(err, ErrVoidStands) {
		t.Fatalf("StoreResult = %v, want the conditional commit's refusal for the voided reservation", err)
	}
}

// THE STORE REFUSES THE FILES IT DOES NOT TRUST, THE WAY THE JOURNAL DOES (the
// journal's own discipline, state.go: a directory 0700 and refused where it
// stands as a symlink or with group or other bits; a file opened, not written
// by path, 0600 at the open and refused where it stands as a symlink or with
// group or other bits): a store anyone else can write is a store anyone else
// can corrupt, and a store file anyone else can read is a result anyone else
// can read.
func TestTheStoreRefusesTheFilesItDoesNotTrust(t *testing.T) {
	t.Run("a symlink at the store's directory", func(t *testing.T) {
		state := openState(t)
		target := filepath.Dir(state.path) + resultStoreSuffix + ".target"
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, state.path+resultStoreSuffix); err != nil {
			t.Fatal(err)
		}
		if err := state.StoreResult(context.Background(), storeEntryFixture()); err == nil {
			t.Fatal("a store that stands as a symlink was written: the directory's open refuses to follow it")
		}
		// Nothing followed the link: the target stands empty.
		names, err := os.ReadDir(target)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) != 0 {
			t.Fatalf("the symlink's target holds %v: the store's write followed the link", names)
		}
	})
	t.Run("group or other bits on the store's directory", func(t *testing.T) {
		state := openState(t)
		entry := storeEntryFixture()
		if err := state.StoreResult(context.Background(), entry); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(state.path+resultStoreSuffix, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := state.StoreResult(context.Background(), entry); err == nil {
			t.Fatal("a store anyone else can write was written into: group or other bits refuse it, as on the journal file")
		}
	})
	t.Run("a symlink at the temporary's name", func(t *testing.T) {
		state := openState(t)
		entry := storeEntryFixture()
		key := resultStoreKey(entry.ResultStoreMarker)
		directory := state.path + resultStoreSuffix
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(filepath.Dir(state.path), "outside-the-store")
		if err := os.WriteFile(target, []byte("the target"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(directory, key+".tmp")); err != nil {
			t.Fatal(err)
		}
		if err := state.StoreResult(context.Background(), entry); err == nil {
			t.Fatal("a write stood at a temporary that is a symlink: the temporary's open refuses to follow it")
		}
		// The target stands as it did: a write through the link is the
		// corruption the open exists to refuse.
		contents, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if string(contents) != "the target" {
			t.Fatalf("the symlink's target changed to %q: the write followed the link", contents)
		}
	})
	t.Run("a stored file with other-readable bits", func(t *testing.T) {
		state := openState(t)
		entry := storeEntryFixture()
		if err := state.StoreResult(context.Background(), entry); err != nil {
			t.Fatal(err)
		}
		key := resultStoreKey(entry.ResultStoreMarker)
		if err := os.Chmod(filepath.Join(state.path+resultStoreSuffix, key), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := state.ReadResultStoreEntry(entry); err == nil {
			t.Fatal("a result anyone else can read read back: group or other bits refuse the read, as on the journal file")
		}
	})
}

// THE WRITE'S AMBIGUOUS OUTCOME, ON THE MARKER'S OWN WRITE: a failure after
// the rename committed is not a known failure — the marker may stand on disk,
// and it is not cleaned up. The operation the write belongs to is refused
// either way; this is only about what may be on the journal's disk. The sync
// fails on the marker's own directory — its rename has committed, its write
// failed — so the marker's file stands under its key, and the entry's own
// write is never attempted: it proceeds only once the marker is durable, and
// this one is not.
func TestAnAmbiguousMarkerFailureLeavesTheMarker(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	original := syncResultStoreDirectory
	syncResultStoreDirectory = func(string, *os.File) error { return errors.New("the disk is full") }
	t.Cleanup(func() { syncResultStoreDirectory = original })
	err := state.StoreResult(context.Background(), entry)
	if err == nil || !errors.Is(err, errStoreFileMayStand) {
		t.Fatalf("StoreResult = %v, want the ambiguous outcome: the marker's rename committed before the failure", err)
	}
	// THE MARKER MAY STAND: the rename is the commit, and an ambiguous failure
	// is not a known failure the write may clean up.
	if _, err := state.ReadResultStoreMarker(entry); err != nil {
		t.Fatalf("the committed marker was lost with the ambiguous failure: %v", err)
	}
	// No entry: its write is attempted only once the marker is durable.
	if _, err := state.ReadResultStoreEntry(entry); err == nil {
		t.Fatal("an entry stood for a write whose marker failed: the entry's write is never attempted")
	}
}

// A KNOWN FAILURE OF THE MARKER'S WRITE LEAVES NOTHING: the marker's rename
// cannot commit (a directory stands at the marker's name — a known failure,
// nothing was renamed), and the entry's own write is never attempted — it
// proceeds only once the marker is durable. The refusal records no fact the
// void's guard would see, and the re-sign is digest-bound like every other.
func TestAKnownMarkerFailureLeavesNothing(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	key := resultStoreKey(entry.ResultStoreMarker)
	if err := os.MkdirAll(filepath.Join(state.path+resultStoreSuffix, key+resultStoreMarkerSuffix), 0o700); err != nil {
		t.Fatal(err)
	}
	err := state.StoreResult(context.Background(), entry)
	if err == nil || errors.Is(err, errStoreFileMayStand) {
		t.Fatalf("StoreResult = %v: the marker's rename cannot commit over a directory — a known failure", err)
	}
	// NOTHING STANDS: the marker's rename failed, and the entry's write was
	// never attempted.
	if _, err := state.ReadResultStoreEntry(entry); err == nil {
		t.Fatal("a known marker failure left an entry to be read back: the entry's write is never attempted")
	}
	if _, err := state.ReadResultStoreMarker(entry); err == nil {
		t.Fatal("a known marker failure left a marker to be read back")
	}
	// The store holds only the obstructing directory: no torn file, no cleanup.
	names, err := os.ReadDir(state.path + resultStoreSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || !names[0].IsDir() || names[0].Name() != key+resultStoreMarkerSuffix {
		t.Fatalf("the store holds %v, want only the directory at the marker's name", names)
	}
}

// AN AMBIGUOUS FAILURE OF THE ENTRY'S WRITE LEAVES THE MARKER BESIDE THE
// ENTRY THAT MAY STAND: the marker is durable, and the entry's rename
// committed before its failure (the marker's directory sync stands, the
// entry's does not) — so both may stand on disk, and nothing is cleaned up:
// deleting a file that may stand would lose a durable record of a verified
// result. The operation is refused and its result zeroed either way; this is
// only about what may be on the journal's disk.
func TestAnAmbiguousEntryFailureLeavesTheMarkerBesideTheEntry(t *testing.T) {
	state := openState(t)
	entry := storeEntryFixture()
	original := syncResultStoreDirectory
	syncResultStoreDirectory = func(name string, file *os.File) error {
		if strings.HasSuffix(name, resultStoreMarkerSuffix) {
			return file.Sync()
		}
		return errors.New("the disk is full")
	}
	t.Cleanup(func() { syncResultStoreDirectory = original })
	err := state.StoreResult(context.Background(), entry)
	if err == nil || !errors.Is(err, errStoreFileMayStand) {
		t.Fatalf("StoreResult = %v, want the ambiguous outcome at the entry's directory sync", err)
	}
	// THE ENTRY MAY STAND: the rename is the commit, and an ambiguous failure
	// is not a known failure the write may clean up.
	if _, err := state.ReadResultStoreEntry(entry); err != nil {
		t.Fatalf("the committed entry was lost with the ambiguous failure: %v", err)
	}
	// THE MARKER STANDS WITH IT: its own write succeeded, and the entry's
	// failure removes nothing.
	if _, err := state.ReadResultStoreMarker(entry); err != nil {
		t.Fatalf("the marker was removed with the entry's ambiguous failure: %v", err)
	}
}

// THE READ IS PINNED AS THE WRITE IS: a journal that has gained a second link
// since the write stands in two directories, each of which could hold a store
// of its own, and the read refuses it rather than choose one.
func TestTheReadRefusesAJournalWithASecondLink(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"state", "other"} {
		if err := os.Mkdir(base+"/"+name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	state, err := OpenFileState(base + "/state/policy-state.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	entry := storeEntryFixture()
	if err := state.StoreResult(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	if _, err := state.ReadResultStoreEntry(entry); err != nil {
		t.Fatalf("the entry is not readable before the second link: %v", err)
	}
	if err := os.Link(base+"/state/policy-state.jsonl", base+"/other/policy-state.jsonl"); err != nil {
		t.Fatal(err)
	}
	if _, err := state.ReadResultStoreEntry(entry); err == nil || !strings.Contains(err.Error(), "links") {
		t.Fatalf("the read beside a journal with a second link was not refused: %v", err)
	}
}

// A JOURNAL CREATED HERE IS NEVER ADOPTED AFTER ANOTHER STATE WROTE IT: between
// the creation and the creator's lock, a second state opens the new journal as
// an existing one, reserves and closes. The creator must not return with the
// empty history it holds — its maps would grant the nonce the other state
// spent and its next append would repeat the sequence. It opens again through
// the locked replay, and the spent nonce is refused.
func TestACreatedJournalWrittenBeforeItsLockIsReplayed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-state.jsonl")
	spent := reservation("nonce_000000000001", "2026-09-03", 600, 1_000)
	original := afterJournalCreated
	afterJournalCreated = func() {
		afterJournalCreated = func() {}
		other, err := OpenFileState(path)
		if err != nil {
			t.Errorf("the second state could not open the new journal: %v", err)
			return
		}
		if err := other.Reserve(context.Background(), spent); err != nil {
			t.Errorf("the second state could not reserve: %v", err)
		}
		if err := other.Close(); err != nil {
			t.Errorf("the second state could not close: %v", err)
		}
	}
	t.Cleanup(func() { afterJournalCreated = original })
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	if err := state.Reserve(context.Background(), spent); !errors.Is(err, ErrReplay) {
		t.Fatalf("the creator granted a nonce another state spent before its lock: %v", err)
	}
}

// A STORE PATH THE WRITE WOULD REFUSE IS REFUSED BEFORE THE STORE IS ENABLED: a
// journal reached through a symlinked directory opens (the journal itself is
// not a link), but every store write would refuse it after its spend had
// committed. The daemon asks first, and stops its start on the answer.
func TestTheStorePathIsCheckedBeforeTheStoreIsEnabled(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"B", "B/sub"} {
		if err := os.Mkdir(base+"/"+name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(base+"/B/sub", base+"/link"); err != nil {
		t.Fatal(err)
	}
	linked, err := OpenFileState(base + "/link/policy-state.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = linked.Close() })
	if err := linked.CheckResultStorePath(); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a journal path through a symlinked directory passed the store's startup check: %v", err)
	}
	plain, err := OpenFileState(base + "/B/policy-state.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	if err := plain.CheckResultStorePath(); err != nil {
		t.Fatalf("a plain journal path failed the store's startup check: %v", err)
	}
}

// A JOURNAL WITH A SECOND HARD LINK IS REFUSED AT STARTUP, NOT AT EVERY WRITE: it
// opens, and it verifies — the link is a directory entry beside it, and the
// journal's own checks do not see it — but every store write would refuse it
// after its reservation had committed. The startup check runs the write's own
// identity-and-link check on the held journal, so the daemon stops its start
// instead of spending for results it cannot store. The write-time check stands
// all the same, and a single-link journal passes, the way it always did.
func TestTheStoreCheckRefusesAJournalWithASecondLink(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(base+"/side", 0o700); err != nil {
		t.Fatal(err)
	}
	path := base + "/policy-state.jsonl"
	state, err := OpenFileState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	if err := state.CheckResultStorePath(); err != nil {
		t.Fatalf("a single-link journal failed the store's startup check: %v", err)
	}
	// The second link: the same journal standing in another directory.
	if err := os.Link(path, base+"/side/elsewhere.jsonl"); err != nil {
		t.Fatal(err)
	}
	if err := state.CheckResultStorePath(); err == nil || !strings.Contains(err.Error(), "2 links") {
		t.Fatalf("a journal with a second hard link passed the store's startup check: %v", err)
	}
	// The write-time check stands all the same: the write refuses it, as before.
	if err := state.StoreResult(context.Background(), storeEntryFixture()); err == nil || !strings.Contains(err.Error(), "2 links") {
		t.Fatalf("the store's write accepted a two-link journal: %v", err)
	}
}
