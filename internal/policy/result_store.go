package policy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// resultStoreSuffix names the directory beside the journal that holds the stored
// results: one file per entry, on the journal's disk, written under the journal's
// lock with the high-water sidecar's durability discipline.
const resultStoreSuffix = ".results"

// resultStoreMarkerSuffix is the created marker's extension, beside the entry it
// stands for. The entry is collected once its reservation's expiry passes; the
// marker is the file that outlives the collection, so a result's existence does
// not end with its bytes.
const resultStoreMarkerSuffix = ".created"

const (
	resultMarkerStatePending = "pending"
	resultMarkerStateCreated = "created"
)

// storableResultOperations are the sign-side operations whose result is not a
// secret: the signatures of sign and certificate-sign, the ciphertext of wrap,
// and the envelope of seal-envelope, whose plaintext is elsewhere. They are the
// store's whole content.
var storableResultOperations = map[string]struct{}{
	"sign":             {},
	"certificate-sign": {},
	"wrap":             {},
	"seal-envelope":    {},
}

// secretBearingResultOperations are the operations whose result is the secret
// itself. The store refuses them by name, not by the omission of a call site:
// persisting their output would put a secret on the journal's disk, which is the
// one thing this store must not do.
var secretBearingResultOperations = map[string]struct{}{
	"release-secret": {},
	"unwrap":         {},
	"key-agreement":  {},
}

// StorableResultOperation reports whether the operation's result is one the store
// holds: a sign-side operation whose output is not a secret. It is false for the
// operations whose result is the secret (the store refuses them, above) and for
// every operation the daemon does not name here.
func StorableResultOperation(operation string) bool {
	if _, secret := secretBearingResultOperations[operation]; secret {
		return false
	}
	_, storable := storableResultOperations[operation]
	return storable
}

// ResultStoreMarker is the created marker the write records with the entry:
// durable, non-secret, the entry's key facts and nothing of the result. It is
// committed first — the entry's own write proceeds only once the marker is
// durable — and it stands under the entry's own key, beside the entry's file,
// and outlives the entry's collection: the void guard and the trail check read
// it for a reservation whose entry has been collected, and a refused write's
// leftover — a marker standing beside no entry — is read the same way, so a
// result's existence does not end with its bytes. No fact of the result is in
// it — not its bytes, not its content type, not the epochs it was stored
// under: those are the entry's, and they go with the entry.
type ResultStoreMarker struct {
	ObjectID      string `json:"object_id"`
	Operation     string `json:"operation"`
	Principal     string `json:"principal"`
	Nonce         string `json:"nonce"`
	PayloadSHA256 string `json:"payload_sha256"`
	// Sequence is nil for an operation that reserves no Cosmos sequence.
	Sequence       *uint64 `json:"sequence,omitempty"`
	Purpose        string  `json:"purpose"`
	Environment    string  `json:"environment"`
	ContentType    string  `json:"content_type"`
	SealNonce      []byte  `json:"seal_nonce,omitempty"`
	SealCiphertext []byte  `json:"seal_ciphertext,omitempty"`
	// EnvelopeAAD is the wrap's binding context, empty for every other operation:
	// the wrapped result opens only under it.
	EnvelopeAAD []byte `json:"envelope_aad,omitempty"`
	// The entry is a valid entry only while the reservation's expiry holds — see
	// the match-key note on ResultStoreEntry below.
	ExpiresAt time.Time `json:"expires_at"`
}

// ResultStoreEntry is what the store persists for one reservation: the verified,
// non-secret result, keyed by the reservation it was verified under.
//
// The match-key fields are the full key a re-asked request is matched against
// before policy is asked: a match is equality on every one of them, so nothing
// the policy would have checked is skipped by the match. For seal-envelope, whose
// request carries no Data, the seal's nonce and ciphertext are the payload — the
// same length-framed pair the approval commits to — and are bound here too. For
// wrap, the envelope AAD is bound as well: the result is wrapped under it, so a
// retry with a changed AAD can never match. The reservation's ExpiresAt is part
// of the key too, and is the entry's validity bound: an entry is a valid entry
// only while the reservation's expiry holds, and a release refused by freshness
// never outlives the request it answers. Collection of entries whose expiry has
// passed is not this slice — the bound is written into the entry and its marker,
// and nothing reads it yet.
//
// The key facts stand in the embedded marker, the one record that outlives the
// entry's collection. Beside them, only in the entry, are the policy the
// reservation committed under, the two epoch facts read immediately before
// the commit, and the result itself.
type ResultStoreEntry struct {
	ResultStoreMarker
	// PolicyID is the policy the reservation was committed under: part of the
	// journal's nonceKey — the identity a void names — and not part of the
	// marker's match key (a retry is the same policy, and the key's parts are
	// the request's facts). It stands in the entry only: the void's re-check
	// builds the nonceKey from it, so a void for one policy's reservation
	// cannot refuse another's that reuses the nonce string.
	PolicyID string `json:"policy_id"`
	// The two epoch facts read immediately before the commit: the fencing
	// epoch the reservation carries, stamped from the site's lease, and the
	// operational-state state epoch the serving lease named at that read.
	FencingEpoch uint64 `json:"fencing_epoch"`
	StateEpoch   int64  `json:"state_epoch"`
	// The verified result itself, and the content type it is served under.
	Result            []byte `json:"result"`
	ResultContentType string `json:"result_content_type"`
	// Authorization evidence carried with the stored entry.
	OriginalRequestID      string `json:"original_request_id,omitempty"`
	AuthorizedSequence     uint64 `json:"authorized_sequence,omitempty"`
	AuthorizedAcknowledged bool   `json:"authorized_acknowledged,omitempty"`
}

// resultStoreDocument is the on-disk shape: the entry beside the key it stands
// under, so a file read back is checked against the name it was read from.
type resultStoreDocument struct {
	Entry ResultStoreEntry `json:"entry"`
	Key   string           `json:"key"`
}

// resultStoreMarkerDocument is the marker's on-disk shape, checked the same way.
type resultStoreMarkerDocument struct {
	Marker ResultStoreMarker `json:"marker"`
	Key    string            `json:"key"`
	State  string            `json:"state"`
}

// resultStoreKey is the entry's name in the store, and the key an entry and its
// marker are looked up under: the hash of the full match key, every part
// length-framed so a boundary cannot shift one part's bytes into another's (the
// framing the approval already uses for the seal's nonce and ciphertext).
func resultStoreKey(facts ResultStoreMarker) string {
	var key []byte
	for _, part := range [][]byte{
		[]byte(facts.ObjectID), []byte(facts.Operation), []byte(facts.Principal),
		[]byte(facts.Nonce), []byte(facts.PayloadSHA256), []byte(facts.Purpose),
		[]byte(facts.Environment), []byte(facts.ContentType),
	} {
		key = appendKeyPart(key, part)
	}
	var sequence [9]byte
	if facts.Sequence != nil {
		sequence[0] = 1
		binary.BigEndian.PutUint64(sequence[1:], *facts.Sequence)
	}
	key = append(key, sequence[:]...)
	key = appendKeyPart(key, facts.SealNonce)
	key = appendKeyPart(key, facts.SealCiphertext)
	key = appendKeyPart(key, facts.EnvelopeAAD)
	key = appendKeyPart(key, []byte(facts.ExpiresAt.UTC().Format(time.RFC3339Nano)))
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// ResultStoreKey returns the store filename key for a result's match facts.
func ResultStoreKey(facts ResultStoreMarker) string {
	return resultStoreKey(facts)
}

func appendKeyPart(key []byte, value []byte) []byte {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	key = append(key, length[:]...)
	return append(key, value...)
}

// ErrVoidStands is the conditional commit's refusal: a committed void stands for
// the reservation the entry keys, so the write lands nowhere — no entry, no
// marker. The write and a void serialize on the state's lock, and the write
// re-checks, under it, that no void stands for the reservation: the executor's
// timeout does not end the operation's goroutine, so a sign whose timeout won
// can still finish, reach the write, and try to land a stored result beside the
// void — the double execution the void exists to prevent.
var ErrVoidStands = errors.New("a committed void stands for this reservation: the result store's write is refused")

var (
	ErrNoStoredResult    = errors.New("no stored result")
	ErrResultDurability  = errors.New("result durability step failed")
	ErrResultVoidRefused = errors.New("result void refused")

	errResultStoreDirectoryAbsent = errors.New("result store directory does not exist")
	errResultStoreFileAbsent      = errors.New("result store file does not exist")
)

// errStoreFileMayStand is the write's AMBIGUOUS outcome, on either file's
// write: the file's (the marker's or the entry's) rename committed before the
// failure, so the file may stand on disk — a durable record of a verified
// result whose operation was refused. It is not a known failure the caller may
// clean up: deleting a file that may stand would lose the fact the void's
// guard and the trail check read. The operation is refused and its result is
// zeroed either way; what the outcome says is only what may be on the disk.
var errStoreFileMayStand = errors.New("the result store file may stand: the rename committed before the failure")

// syncResultStoreDirectory is the store file's directory sync as one swappable
// function: a test replaces it to make the sync fail, restored with t.Cleanup.
// A failure here is the write's ambiguous outcome (above): the rename has
// committed by the time the directory is synced.
var syncResultStoreDirectory = func(name string, file *os.File) error {
	return unix.Fsync(int(file.Fd()))
}

// syncResultStoreParent is the store's parent directory sync as one swappable
// function: a test replaces it to make the parent's record of the store's
// directory fail, restored with t.Cleanup. It runs on every write, on the
// parent descriptor the store's directory was created and opened relative to
// — the proof is for the parent that holds the directory that is used, never
// a parent re-resolved by name, and never a fact cached from an earlier
// write — and a failure is a refusal of the write: a known failure, nothing
// written.
var syncResultStoreParent = func(parent *os.File) error {
	return unix.Fsync(int(parent.Fd()))
}

// swapResultStoreDirectory is the hook the window between the store's
// directory's validation and the write's first file operation stands on: a
// test replaces it to move the store's path away and stand another directory
// in its place, and the write must keep writing the descriptor it validated —
// never the path re-resolved. Production runs nothing in the window.
var swapResultStoreDirectory = func() {}

// onEntryDecoded observes decoded entry result slices for zeroing verification
// in tests. Production runs nothing.
var onEntryDecoded = func([]byte) {}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

// StandVoided records a committed void for a reservation in the record the
// store's write re-checks, keyed by the same nonceKey the journal's own nonces
// map uses — policy, object, principal and nonce (state.go): a void names the
// reservation it un-spent, and a nonce string alone is not that identity, so
// one principal's void must not refuse another principal's write that reuses
// the nonce. A void is a journal event in the sequence-recovery family (not
// built yet): until it is, nothing in the daemon stands a void, and this is
// the model the event's replay fills at every open — the seam the replay and
// the tests stand a void through.
func (state *FileState) StandVoided(reservation Reservation) {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.voidedReservations == nil {
		state.voidedReservations = make(map[string]struct{})
	}
	state.voidedReservations[nonceKey(reservation)] = struct{}{}
}

// StoreResult persists one verified, non-secret result beside the journal, under
// the journal's lock, with the high-water sidecar's durability discipline: a
// temporary file, an fsync of it, a rename over the file's name, and an fsync of
// the directory. The parent of the directory is synced on every write as well —
// after the child directory is validated, before the marker is written: the
// proof that the parent durably records the directory that is used is the
// write's own, not a fact cached from an earlier write. The created marker
// commits first — the entry's own write
// proceeds only once the marker is durable. It is a required durability step
// for the operation it belongs to: the caller refuses the operation when this
// does not succeed, and the refusal zeroes the result. The write's outcomes:
// a known failure of the marker's write (nothing was renamed) records nothing;
// an ambiguous one of it (the marker's rename committed before the failure)
// may leave the marker standing, with no entry attempted; a known failure of
// the entry's write (nothing was renamed) leaves the marker standing with no
// entry, and nothing is removed; an ambiguous one of it (the entry's rename
// committed before the failure, errStoreFileMayStand) may leave the marker
// beside the entry; and success leaves both standing.
//
// THE WRITE IS A CONDITIONAL COMMIT ON THE RESERVATION'S STATE RECORD. The
// journal's exclusive lock is held by the daemon for the process lifetime from
// open, which keeps an offline void out of the journal while the daemon runs;
// in-process, the write and any void serialize on the state's lock, and the
// write re-checks, under it, that no void stands for the reservation, refusing
// where one does (ErrVoidStands): no entry, no marker.
func (state *FileState) StoreResult(ctx context.Context, entry ResultStoreEntry) error {
	// THE STORE NEVER HOLDS A SECRET. The operations whose result is the secret
	// are refused by name, not by the omission of a call site: the coordinator
	// never asks for one, and a caller that did would get an error, not a file
	// on the journal's disk.
	if _, secret := secretBearingResultOperations[entry.Operation]; secret {
		return fmt.Errorf("the result store never holds a secret-bearing result: %s", entry.Operation)
	}
	if _, storable := storableResultOperations[entry.Operation]; !storable {
		return fmt.Errorf("the result store holds only sign-side results: %s", entry.Operation)
	}
	// ONLY A DELIVERED RESULT IS PERSISTED: an operation that reports success
	// and produces nothing leaves no entry and no marker, exactly as it leaves
	// no deliverable result.
	if len(entry.Result) == 0 {
		return errors.New("the result store holds no entry for an empty result")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return errors.New("policy state unavailable")
	}
	if state.failed {
		return errors.New("policy state unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// THE CONDITIONAL COMMIT, RE-CHECKED UNDER THE LOCK A VOID TAKES: no void
	// stands for the reservation — under the journal's own nonceKey, the entry's
	// policy, object, principal and nonce, the identity the void names in the
	// journal. A refusal here writes nothing below, and the caller's result is
	// zeroed with the refusal the write becomes.
	if _, voided := state.voidedReservations[nonceKey(Reservation{
		PolicyID: entry.PolicyID, ObjectID: entry.ObjectID, Principal: entry.Principal, Nonce: entry.Nonce,
	})]; voided {
		return ErrVoidStands
	}
	key := resultStoreKey(entry.ResultStoreMarker)
	encoded, err := json.Marshal(resultStoreDocument{Entry: entry, Key: key})
	if err != nil {
		return errors.New("encode result store entry")
	}
	defer zeroBytes(encoded)
	pendingEncoded, err := json.Marshal(resultStoreMarkerDocument{
		Marker: entry.ResultStoreMarker,
		Key:    key,
		State:  resultMarkerStatePending,
	})
	if err != nil {
		return errors.New("encode result store marker")
	}
	createdEncoded, err := json.Marshal(resultStoreMarkerDocument{
		Marker: entry.ResultStoreMarker,
		Key:    key,
		State:  resultMarkerStateCreated,
	})
	if err != nil {
		return errors.New("encode result store marker")
	}
	directoryFile, parentFile, err := state.openResultStoreDirectory()
	if err != nil {
		return err
	}
	defer directoryFile.Close()
	defer parentFile.Close()
	// THE WINDOW: between the directory's validation and the write's first
	// file operation, a test may stand here to move the store's path away and
	// swap another directory into its place — and the write must keep writing
	// the descriptor it validated, never the path re-resolved. Production
	// runs nothing in the window.
	swapResultStoreDirectory()
	// THE PARENT'S RECORD OF THE DIRECTORY THAT IS USED IS PROVEN ON EVERY
	// WRITE: the directory's entry stands in the parent, and a crash between
	// the mkdir and the parent's sync could lose it — the store gone while the
	// journal that stands beside it remains. The proof is for the directory
	// this write just validated: a directory that is recreated or replaced
	// owes the proof of its own write, and a proof cached from an earlier
	// write may belong to a directory that no longer stands. It is the
	// write's last step before the marker, and a failure of it is a refusal —
	// a known failure, nothing written.
	if err := syncResultStoreParent(parentFile); err != nil {
		return fmt.Errorf("sync result store parent: %w", err)
	}
	// THREE DURABLE STEPS UNDER state.mu: pending marker -> entry -> created
	// marker. A failure at step 1 records nothing (known) or only the pending
	// marker (ambiguous); a failure at step 2 leaves the pending marker (known)
	// or pending beside the entry (ambiguous); a failure at step 3 leaves the
	// entry standing beside the marker. Nothing is removed on any failure.
	if err := writeResultStoreFile(directoryFile, key+resultStoreMarkerSuffix, pendingEncoded); err != nil {
		return err
	}
	if err := writeResultStoreFile(directoryFile, key, encoded); err != nil {
		return err
	}
	if err := writeResultStoreFile(directoryFile, key+resultStoreMarkerSuffix, createdEncoded); err != nil {
		return err
	}
	return nil
}

// openResultStoreDirectory returns an open descriptor on the store's directory,
// creating it on first write with the journal's own discipline: 0700, refused
// if it stands as a symlink or with group or other bits. The parent's record
// of the directory is not proved here: it is the write's own step, run on
// every write against the directory this validated (StoreResult) — the proof
// is for the directory that is used, not a fact cached across writes, where
// the directory may have been recreated or replaced. It is the directory's
// one open for the write: the temporary's create, the removes, the rename
// and the sync all run relative to what this returned, and nothing
// re-resolves the path after the open, where a different directory could
// stand under it. The parent is opened once, and the directory is created and
// opened RELATIVE TO IT: the parent the write later syncs is the parent that
// holds the directory the write uses, whatever happens to the names around
// them in between. Both descriptors are the caller's to close.
//
// THE PARENT IS THE JOURNAL'S OWN PATH PREFIX, NOT A CLEANED ONE: the journal
// and the store's reader open the path as supplied, and the filesystem
// resolves a symlink before a "..", where a lexical clean drops both — so a
// cleaned parent could name a different directory from the one the journal
// stands in. The split keeps the prefix byte for byte.
func (state *FileState) openResultStoreDirectory() (*os.File, *os.File, error) {
	return state.openResultStoreDirectoryAt(true)
}

// beforeResultStoreParentOpen runs between the journal path's check and the
// parent's open. Production runs nothing there; a test replaces it, restored
// with t.Cleanup, to change the path in that window.
var beforeResultStoreParentOpen = func() {}

// openResultStoreDirectoryAt opens the store's parent and directory for the
// write (create: the directory is made on first write) or for the read (it is
// not), and pins both to the journal this state holds.
func (state *FileState) openResultStoreDirectoryAt(create bool) (*os.File, *os.File, error) {
	if err := checkResultStoreJournalPath(state.path); err != nil {
		return nil, nil, err
	}
	parentName, base := splitJournalPath(state.path)
	name := base + resultStoreSuffix
	beforeResultStoreParentOpen()
	// THE PARENT IS THE JOURNAL'S HELD DIRECTORY, never its name resolved again: a copy of the
	// descriptor OpenFileState opened once, so a directory moved, replaced or shown elsewhere since
	// the open does not move the store.
	parentDescriptor, err := unix.FcntlInt(state.directory.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open result store parent: %w", err)
	}
	parent := os.NewFile(uintptr(parentDescriptor), parentName)
	// THE HELD DIRECTORY STILL HOLDS THE JOURNAL THIS STATE HAS LOCKED, AS ITS ONLY LINK: its
	// entry for the journal's name, read without following a link, must be the very file this
	// state opened — same device, same inode — or the store is refused.
	if err := holdsJournal(parent, base, state.file); err != nil {
		parent.Close()
		return nil, nil, err
	}
	if create {
		if err := unix.Mkdirat(int(parent.Fd()), name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			parent.Close()
			return nil, nil, fmt.Errorf("create result store: %w", err)
		}
	}
	descriptor, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		parent.Close()
		if !create && errors.Is(err, unix.ENOENT) {
			return nil, nil, fmt.Errorf("open result store: %w", errResultStoreDirectoryAbsent)
		}
		return nil, nil, fmt.Errorf("open result store: %w", err)
	}
	directory, err := validateResultStoreDirectory(os.NewFile(uintptr(descriptor), state.path+resultStoreSuffix))
	if err != nil {
		parent.Close()
		return nil, nil, err
	}
	// THE STORE IS ON THE JOURNAL'S DISK: the directory's device must be the
	// journal file's own, so losing one disk never loses the store while the
	// spend it recovers stands (a store directory that is a mount point of
	// another filesystem is refused here).
	if err := sameDevice(directory, state.file); err != nil {
		directory.Close()
		parent.Close()
		return nil, nil, err
	}
	return directory, parent, nil
}

// holdsJournal refuses a parent whose entry for the journal's name is not the
// journal file this state holds open, and a journal with more than one link.
// ONE LINK MAKES THE IDENTITY A PLACE: the device and inode name the file, and
// a file with a single link stands in exactly one directory, so the parent
// whose entry is that file is the journal's own directory and no other. A
// second hard link — the same journal in another directory, with a store of
// its own beside it — is a case the store takes away rather than tells apart.
func holdsJournal(parent *os.File, base string, journal *os.File) error {
	var entry, held unix.Stat_t
	if err := unix.Fstatat(int(parent.Fd()), base, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("the result store's parent does not hold the policy journal: %w", err)
	}
	if err := unix.Fstat(int(journal.Fd()), &held); err != nil {
		return fmt.Errorf("stat policy journal: %w", err)
	}
	if entry.Dev != held.Dev || entry.Ino != held.Ino {
		return errors.New("the result store's parent does not hold the policy journal this state has open")
	}
	if held.Nlink != 1 {
		return fmt.Errorf("the result store refuses a policy journal with %d links: a journal stands in exactly one directory", held.Nlink)
	}
	return nil
}

// checkResultStoreJournalPath takes the path cases away instead of resolving
// them: the store writes only beside a journal whose path is absolute,
// already clean, and has no symlink in any part, as it reads when the check
// runs. The check is a refusal of the configurations the store does not
// serve, not a proof about the moment after it: what binds the store to the
// journal is the parent's identity check (holdsJournal). Anything else is
// refused with a plain error, and the write is a known failure: nothing
// written.
func checkResultStoreJournalPath(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("the result store refuses a journal path that is not absolute: %q", path)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("the result store refuses a journal path that is not clean: %q", path)
	}
	for prefix := path; prefix != "/"; prefix = filepath.Dir(prefix) {
		info, err := os.Lstat(prefix)
		if err != nil {
			return fmt.Errorf("the result store cannot check the journal path %q: %w", prefix, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("the result store refuses a journal path with a symlink in it: %q", prefix)
		}
	}
	return nil
}

// sameDevice refuses two open files on different devices.
func sameDevice(first, second *os.File) error {
	var firstStat, secondStat unix.Stat_t
	if err := unix.Fstat(int(first.Fd()), &firstStat); err != nil {
		return fmt.Errorf("stat result store: %w", err)
	}
	if err := unix.Fstat(int(second.Fd()), &secondStat); err != nil {
		return fmt.Errorf("stat policy journal: %w", err)
	}
	if firstStat.Dev != secondStat.Dev {
		return errors.New("the result store must be on the policy journal's own disk")
	}
	return nil
}

// openResultStoreDirectoryForRead returns an open, validated descriptor on the
// store's directory for the read path: it opens what the write made — no
// mkdir, no parent sync, the write's — and it is the descriptor the read's own
// file opens take: a file read through the validated directory, not through
// the path re-resolved, where a different directory could stand under it.
func (state *FileState) openResultStoreDirectoryForRead() (*os.File, error) {
	directory, parent, err := state.openResultStoreDirectoryAt(false)
	if err != nil {
		return nil, err
	}
	parent.Close()
	return directory, nil
}

// splitJournalPath splits the journal's path at its last separator without
// cleaning it: the prefix is the journal's parent as the filesystem will
// resolve it ("." for a bare name, "/" for a name at the root), and the rest is
// the journal's own name.
func splitJournalPath(path string) (string, string) {
	index := strings.LastIndexByte(path, '/')
	switch {
	case index < 0:
		return ".", path
	case index == 0:
		return "/", path[1:]
	default:
		return path[:index], path[index+1:]
	}
}

// validateResultStoreDirectory checks an open descriptor for what the store's
// directory must be — a directory, with group and other bits clear — and
// closes it on a refusal.
func validateResultStoreDirectory(file *os.File) (*os.File, error) {
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("stat result store: %w", err)
	}
	if !info.Mode().IsDir() || info.Mode().Perm()&0o077 != 0 {
		file.Close()
		return nil, errors.New("the result store must be a directory with group and other permission bits clear")
	}
	return file, nil
}

// writeResultStoreFile writes one store file durably: a temporary file in the
// store's directory, fsynced, renamed over the file's name, and the directory
// fsynced. The high-water sidecar's write order (temp, rename), made fully
// durable: a crash at any point leaves either the old file or the new one,
// never a torn file. Its failures have two faces: a known one (nothing was
// renamed) and the ambiguous one (the rename committed, the directory did not
// sync, errStoreFileMayStand), and the caller treats them by which file's write
// they are on: a failure of the marker's write stops the write before the
// entry is attempted, and a failure of the entry's write leaves the marker
// standing — on either face, nothing is removed.
//
// EVERY OPERATION RUNS RELATIVE TO THE VALIDATED DIRECTORY'S DESCRIPTOR: the
// create, the removes, the rename and the sync all take the directory's fd —
// unix.Openat, unix.Unlinkat, unix.Renameat and unix.Fsync on it — never the
// path built from its name. A swap of the directory's path after the
// validation (the directory moved, another stood in its place) cannot move
// the write: the files stand in the directory the write checked, the sync
// acknowledges the directory the write changed, and the marker and the entry
// cannot land in different directories.
func writeResultStoreFile(directory *os.File, name string, encoded []byte) error {
	temporary := name + ".tmp"
	// THE TEMPORARY IS OPENED, NOT WRITTEN BY PATH. os.WriteFile would follow a
	// symlink at the name and fill whatever it points at; O_NOFOLLOW refuses a
	// symlink there. O_EXCL refuses a name that already stands — a leftover .tmp
	// is not this write's to overwrite — and the refusal leaves whatever stands
	// untouched: cleaning up a file this write did not create is not cleanup. 0600
	// is set at the open, so the file never stands wider than its owner between
	// the create and a chmod that never comes. One descriptor carries the write,
	// the fsync and the close: no re-open by path, and no window in which another
	// file stands under the name that is being synced.
	descriptor, err := unix.Openat(int(directory.Fd()), temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("write result store file: %w", err)
	}
	remaining := encoded
	for len(remaining) > 0 {
		written, writeErr := unix.Write(descriptor, remaining)
		if writeErr != nil {
			unix.Close(descriptor)
			unix.Unlinkat(int(directory.Fd()), temporary, 0)
			return fmt.Errorf("write result store file: %w", writeErr)
		}
		remaining = remaining[written:]
	}
	if err := unix.Fsync(descriptor); err != nil {
		unix.Close(descriptor)
		unix.Unlinkat(int(directory.Fd()), temporary, 0)
		return fmt.Errorf("sync result store file: %w", err)
	}
	if err := unix.Close(descriptor); err != nil {
		unix.Unlinkat(int(directory.Fd()), temporary, 0)
		return fmt.Errorf("close result store file: %w", err)
	}
	if err := unix.Renameat(int(directory.Fd()), temporary, int(directory.Fd()), name); err != nil {
		unix.Unlinkat(int(directory.Fd()), temporary, 0)
		return fmt.Errorf("commit result store file: %w", err)
	}
	// FROM HERE THE FILE MAY STAND: the rename committed, and a failure from
	// here on is the write's ambiguous outcome, named as such so the caller
	// does not clean up a file that may be the only durable record it wrote.
	// The directory is the one already open, not re-opened by path after the
	// rename.
	if err := syncResultStoreDirectory(name, directory); err != nil {
		return fmt.Errorf("%w: sync result store directory: %v", errStoreFileMayStand, err)
	}
	return nil
}

// ReadResultStoreEntry returns the stored entry under the match key it is
// given, or an error when none stands there. It is the store's only entry
// reader: nothing reads the store to answer a request — the release of a
// stored result is later work, and it will re-check the gate, the entry's
// epochs and the full match key before anything leaves the host. It exists so
// the write's durability can be proven: what a verified result was persisted
// as is read back under the same key, after a reopen of the state the journal
// stands on.
func (state *FileState) ReadResultStoreEntry(match ResultStoreEntry) (ResultStoreEntry, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return ResultStoreEntry{}, errors.New("policy state unavailable")
	}
	if state.failed {
		return ResultStoreEntry{}, errors.New("policy state unavailable")
	}
	directory, err := state.openResultStoreDirectoryForRead()
	if errors.Is(err, errResultStoreDirectoryAbsent) {
		return ResultStoreEntry{}, fmt.Errorf("%w: no result store entry under this key", ErrNoStoredResult)
	}
	if err != nil {
		return ResultStoreEntry{}, fmt.Errorf("read result store entry: %w", err)
	}
	defer directory.Close()
	key := resultStoreKey(match.ResultStoreMarker)
	entryDoc, hasEntry, err := readEntryDocumentAt(directory, key)
	if err != nil {
		return ResultStoreEntry{}, err
	}
	if _, _, err := readMarkerDocumentAt(directory, key); err != nil {
		zeroBytes(entryDoc.Entry.Result)
		return ResultStoreEntry{}, err
	}
	if !hasEntry {
		return ResultStoreEntry{}, fmt.Errorf("%w: no result store entry under this key", ErrNoStoredResult)
	}
	return entryDoc.Entry, nil
}

// ReadResultStoreMarker returns the created marker standing under the match key
// it is given, or an error when none stands there. It is how the void guard and
// the trail check read a stored result for a reservation whose entry has been
// collected: the marker is the fact that outlives the entry's bytes. Nothing
// answers a request from it — the store is write-only until the release path,
// and the release reads the entry, not the marker.
func (state *FileState) ReadResultStoreMarker(match ResultStoreEntry) (ResultStoreMarker, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return ResultStoreMarker{}, errors.New("policy state unavailable")
	}
	if state.failed {
		return ResultStoreMarker{}, errors.New("policy state unavailable")
	}
	directory, err := state.openResultStoreDirectoryForRead()
	if errors.Is(err, errResultStoreDirectoryAbsent) {
		return ResultStoreMarker{}, fmt.Errorf("%w: no created marker under this key", ErrNoStoredResult)
	}
	if err != nil {
		return ResultStoreMarker{}, fmt.Errorf("read result store marker: %w", err)
	}
	defer directory.Close()
	key := resultStoreKey(match.ResultStoreMarker)
	markerDoc, hasMarker, err := readMarkerDocumentAt(directory, key)
	if err != nil {
		return ResultStoreMarker{}, err
	}
	if !hasMarker {
		return ResultStoreMarker{}, fmt.Errorf("%w: no created marker under this key", ErrNoStoredResult)
	}
	return markerDoc.Marker, nil
}

// readResultStoreFileAt reads one store file for what it is, relative to the
// directory's validated descriptor: O_NOFOLLOW refuses a symlink at the name,
// and only a regular file with group and other permission bits clear is read.
func readResultStoreFileAt(directory *os.File, name string) ([]byte, error) {
	descriptor, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("open result store file: %w", errResultStoreFileAbsent)
		}
		return nil, err
	}
	file := os.NewFile(uintptr(descriptor), filepath.Join(directory.Name(), name))
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("the result store file must be a regular file with group and other permission bits clear")
	}
	return io.ReadAll(file)
}

func decodeResultStoreDocument(contents []byte) (resultStoreDocument, error) {
	var envelope struct {
		Entry json.RawMessage `json:"entry"`
		Key   string          `json:"key"`
	}
	if err := json.Unmarshal(contents, &envelope); err != nil {
		return resultStoreDocument{}, errors.New("result store entry is malformed")
	}
	defer zeroBytes(envelope.Entry)
	if len(envelope.Entry) == 0 {
		return resultStoreDocument{}, errors.New("result store entry is malformed")
	}
	var epochs struct {
		FencingEpoch *uint64 `json:"fencing_epoch"`
		StateEpoch   *int64  `json:"state_epoch"`
	}
	if err := json.Unmarshal(envelope.Entry, &epochs); err != nil {
		return resultStoreDocument{}, errors.New("result store entry is malformed")
	}
	if epochs.FencingEpoch == nil || epochs.StateEpoch == nil {
		return resultStoreDocument{}, errors.New("result store entry is missing epoch fields")
	}
	var document resultStoreDocument
	if err := json.Unmarshal(contents, &document); err != nil {
		onEntryDecoded(document.Entry.Result)
		zeroBytes(document.Entry.Result)
		return resultStoreDocument{}, errors.New("result store entry is malformed")
	}
	onEntryDecoded(document.Entry.Result)
	return document, nil
}

func readEntryDocumentAt(directory *os.File, key string) (resultStoreDocument, bool, error) {
	contents, err := readResultStoreFileAt(directory, key)
	if errors.Is(err, errResultStoreFileAbsent) {
		return resultStoreDocument{}, false, nil
	}
	if err != nil {
		return resultStoreDocument{}, false, fmt.Errorf("read result store entry: %w", err)
	}
	defer zeroBytes(contents)
	document, err := decodeResultStoreDocument(contents)
	if err != nil {
		return resultStoreDocument{}, false, err
	}
	if document.Key != key || resultStoreKey(document.Entry.ResultStoreMarker) != key {
		zeroBytes(document.Entry.Result)
		return resultStoreDocument{}, false, errors.New("result store entry does not stand under its own key")
	}
	return document, true, nil
}

func readMarkerDocumentAt(directory *os.File, key string) (resultStoreMarkerDocument, bool, error) {
	contents, err := readResultStoreFileAt(directory, key+resultStoreMarkerSuffix)
	if errors.Is(err, errResultStoreFileAbsent) {
		return resultStoreMarkerDocument{}, false, nil
	}
	if err != nil {
		return resultStoreMarkerDocument{}, false, fmt.Errorf("read result store marker: %w", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(contents, &raw); err != nil || raw == nil {
		return resultStoreMarkerDocument{}, false, errors.New("result store marker is malformed")
	}
	var document resultStoreMarkerDocument
	if err := json.Unmarshal(contents, &document); err != nil {
		return resultStoreMarkerDocument{}, false, errors.New("result store marker is malformed")
	}
	if document.Key != key || resultStoreKey(document.Marker) != key {
		return resultStoreMarkerDocument{}, false, errors.New("result store marker does not stand under its own key")
	}
	hasState := false
	for field := range raw {
		if strings.EqualFold(field, "state") {
			hasState = true
			break
		}
	}
	if !hasState {
		// Legacy markers written before the two-state format carry only marker
		// and key; they represent created markers only and are never voidable.
		document.State = resultMarkerStateCreated
	}
	if document.State != resultMarkerStatePending && document.State != resultMarkerStateCreated {
		return resultStoreMarkerDocument{}, false, errors.New("result store marker has an invalid state")
	}
	return document, true, nil
}

func promoteResultEntryLocked(directory *os.File, key string, marker ResultStoreMarker, hasMarker bool, markerState string) error {
	if !hasMarker {
		pendingEncoded, err := json.Marshal(resultStoreMarkerDocument{
			Marker: marker,
			Key:    key,
			State:  resultMarkerStatePending,
		})
		if err != nil {
			return fmt.Errorf("%w: encode result store marker", ErrResultDurability)
		}
		createdEncoded, err := json.Marshal(resultStoreMarkerDocument{
			Marker: marker,
			Key:    key,
			State:  resultMarkerStateCreated,
		})
		if err != nil {
			return fmt.Errorf("%w: encode result store marker", ErrResultDurability)
		}
		if err := writeResultStoreFile(directory, key+resultStoreMarkerSuffix, pendingEncoded); err != nil {
			return fmt.Errorf("%w: %v", ErrResultDurability, err)
		}
		if err := writeResultStoreFile(directory, key+resultStoreMarkerSuffix, createdEncoded); err != nil {
			return fmt.Errorf("%w: %v", ErrResultDurability, err)
		}
		return nil
	}
	switch markerState {
	case resultMarkerStatePending:
		if err := syncResultStoreDirectory(key, directory); err != nil {
			return fmt.Errorf("%w: sync result store directory: %v", ErrResultDurability, err)
		}
		createdEncoded, err := json.Marshal(resultStoreMarkerDocument{
			Marker: marker,
			Key:    key,
			State:  resultMarkerStateCreated,
		})
		if err != nil {
			return fmt.Errorf("%w: encode result store marker", ErrResultDurability)
		}
		if err := writeResultStoreFile(directory, key+resultStoreMarkerSuffix, createdEncoded); err != nil {
			return fmt.Errorf("%w: %v", ErrResultDurability, err)
		}
		return nil
	case resultMarkerStateCreated:
		if err := syncResultStoreDirectory(key+resultStoreMarkerSuffix, directory); err != nil {
			return fmt.Errorf("%w: sync result store directory: %v", ErrResultDurability, err)
		}
		return nil
	default:
		return fmt.Errorf("%w: invalid result store marker state", ErrResultDurability)
	}
}

// CheckResultStorePath refuses, before the store is enabled, a journal the store's write
// would refuse at every write: a path that is not absolute, not clean, or with a symlink in
// any part, and a journal the held parent no longer holds as its only link — the write's own
// holdsJournal check, run here at startup. The daemon calls it at startup, so a
// configuration the store does not serve stops the start instead of letting each verified
// result eligible for storage commit its spend and then be refused. The write-time checks
// stand all the same: this proves the journal at one moment, and the write re-proves it for
// the directory it uses.
func (state *FileState) CheckResultStorePath() error {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return errors.New("policy state unavailable")
	}
	if state.failed {
		return errors.New("policy state unavailable")
	}
	if err := checkResultStoreJournalPath(state.path); err != nil {
		return err
	}
	// THE JOURNAL ITSELF, THE WAY THE WRITE PROVES IT: the held directory's entry for the
	// journal's name is the very file this state has open — same device, same inode — and
	// the journal stands with one link. A second hard link opens and verifies cleanly, and
	// every write would refuse it after its reservation had committed; the startup check
	// takes the refusal forward, where it costs a start instead of a spend.
	parentName, base := splitJournalPath(state.path)
	parentDescriptor, err := unix.FcntlInt(state.directory.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("check result store parent: %w", err)
	}
	parent := os.NewFile(uintptr(parentDescriptor), parentName)
	defer parent.Close()
	return holdsJournal(parent, base, state.file)
}

// PrepareRelease performs the locked lookup, directory sync, and marker
// promotion required before a stored result may be audited and released.
func (state *FileState) PrepareRelease(ctx context.Context, key ResultStoreMarker) (ResultStoreEntry, error) {
	if err := ctx.Err(); err != nil {
		return ResultStoreEntry{}, err
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.failed {
		return ResultStoreEntry{}, errors.New("policy state unavailable")
	}
	if err := ctx.Err(); err != nil {
		return ResultStoreEntry{}, err
	}
	directory, parent, err := state.openResultStoreDirectoryAt(false)
	if errors.Is(err, errResultStoreDirectoryAbsent) {
		return ResultStoreEntry{}, ErrNoStoredResult
	}
	if err != nil {
		return ResultStoreEntry{}, fmt.Errorf("%w: %v", ErrResultDurability, err)
	}
	defer directory.Close()
	defer parent.Close()
	name := resultStoreKey(key)
	entryDoc, hasEntry, err := readEntryDocumentAt(directory, name)
	if err != nil {
		zeroBytes(entryDoc.Entry.Result)
		return ResultStoreEntry{}, fmt.Errorf("%w: %v", ErrResultDurability, err)
	}
	markerDoc, hasMarker, err := readMarkerDocumentAt(directory, name)
	if err != nil {
		zeroBytes(entryDoc.Entry.Result)
		return ResultStoreEntry{}, fmt.Errorf("%w: %v", ErrResultDurability, err)
	}
	if !hasEntry {
		zeroBytes(entryDoc.Entry.Result)
		return ResultStoreEntry{}, ErrNoStoredResult
	}
	if err := promoteResultEntryLocked(directory, name, entryDoc.Entry.ResultStoreMarker, hasMarker, markerDoc.State); err != nil {
		zeroBytes(entryDoc.Entry.Result)
		return ResultStoreEntry{}, err
	}
	return entryDoc.Entry, nil
}

// CollectExpiredResults removes expired pending-only markers and expired entry
// bytes under the store lock. Entries are promoted to a durable created marker
// before their bytes are removed, and created markers outlive collection.
func (state *FileState) CollectExpiredResults(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.failed {
		return errors.New("policy state unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	directory, parent, err := state.openResultStoreDirectoryAt(false)
	if errors.Is(err, errResultStoreDirectoryAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer directory.Close()
	defer parent.Close()
	names, err := directory.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("list result store: %w", err)
	}
	seen := make(map[string]struct{}, len(names))
	for _, entryName := range names {
		if strings.HasSuffix(entryName, ".tmp") {
			continue
		}
		key := strings.TrimSuffix(entryName, resultStoreMarkerSuffix)
		seen[key] = struct{}{}
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		entryDoc, hasEntry, err := readEntryDocumentAt(directory, key)
		zeroBytes(entryDoc.Entry.Result)
		if err != nil {
			return err
		}
		markerDoc, hasMarker, err := readMarkerDocumentAt(directory, key)
		if err != nil {
			return err
		}
		if !hasEntry {
			if !hasMarker || markerDoc.State == resultMarkerStateCreated {
				continue
			}
			if now.Before(markerDoc.Marker.ExpiresAt) {
				continue
			}
			markerName := key + resultStoreMarkerSuffix
			if err := syncResultStoreDirectory(markerName, directory); err != nil {
				return fmt.Errorf("%w: sync result store directory: %v", ErrResultDurability, err)
			}
			if err := unix.Unlinkat(int(directory.Fd()), markerName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("remove expired pending marker: %w", err)
			}
			if err := syncResultStoreDirectory(markerName, directory); err != nil {
				return fmt.Errorf("%w: sync result store directory: %v", ErrResultDurability, err)
			}
			continue
		}
		if now.Before(entryDoc.Entry.ExpiresAt) {
			continue
		}
		if err := promoteResultEntryLocked(directory, key, entryDoc.Entry.ResultStoreMarker, hasMarker, markerDoc.State); err != nil {
			return err
		}
		if err := unix.Unlinkat(int(directory.Fd()), key, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("collect expired result entry: %w", err)
		}
		if err := syncResultStoreDirectory(key, directory); err != nil {
			return fmt.Errorf("%w: sync result store directory: %v", ErrResultDurability, err)
		}
	}
	return nil
}

// VoidPendingResult removes a pending-only marker when the reservation's
// recorded state epoch (including 0) equals liveStateEpoch. Standing entries
// and created markers are never voided.
func (state *FileState) VoidPendingResult(ctx context.Context, key ResultStoreMarker, liveStateEpoch int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.failed {
		return errors.New("policy state unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	directory, parent, err := state.openResultStoreDirectoryAt(false)
	if errors.Is(err, errResultStoreDirectoryAbsent) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResultVoidRefused, err)
	}
	defer directory.Close()
	defer parent.Close()
	name := resultStoreKey(key)
	entryDoc, hasEntry, err := readEntryDocumentAt(directory, name)
	zeroBytes(entryDoc.Entry.Result)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrResultVoidRefused, err)
	}
	markerDoc, hasMarker, err := readMarkerDocumentAt(directory, name)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrResultVoidRefused, err)
	}
	if hasEntry {
		return ErrResultVoidRefused
	}
	if !hasMarker {
		return nil
	}
	if markerDoc.State != resultMarkerStatePending {
		return ErrResultVoidRefused
	}
	record, found := state.reservationStateEpochs[reservationKeyFromMarker(key)]
	if !found || record.ambiguous || record.stateEpoch != liveStateEpoch {
		return ErrResultVoidRefused
	}
	markerName := name + resultStoreMarkerSuffix
	if err := syncResultStoreDirectory(markerName, directory); err != nil {
		return fmt.Errorf("%w: sync result store directory: %v", ErrResultDurability, err)
	}
	if err := unix.Unlinkat(int(directory.Fd()), markerName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: remove pending marker: %v", ErrResultDurability, err)
	}
	if err := syncResultStoreDirectory(markerName, directory); err != nil {
		return fmt.Errorf("%w: sync result store directory: %v", ErrResultDurability, err)
	}
	return nil
}

// ResultStoreEvidence summarizes what stands in the result store for one key:
// whether a valid entry exists, whether a valid marker exists, the marker's
// state ("pending" or "created"), and the marker's key facts.
type ResultStoreEvidence struct {
	HasEntry    bool
	HasMarker   bool
	MarkerState string
	Marker      ResultStoreMarker
}

func isValidResultStoreKey(key string) bool {
	if len(key) != 64 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// InspectResultStoreKey reads the entry and marker standing under key through
// the store's validated directory descriptor under state.mu.
func (state *FileState) InspectResultStoreKey(key string) (ResultStoreEvidence, error) {
	if !isValidResultStoreKey(key) {
		return ResultStoreEvidence{}, errors.New("invalid result store key")
	}
	if state == nil {
		return ResultStoreEvidence{}, errors.New("policy state unavailable")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.failed {
		return ResultStoreEvidence{}, errors.New("policy state unavailable")
	}
	directory, parent, err := state.openResultStoreDirectoryAt(false)
	if errors.Is(err, errResultStoreDirectoryAbsent) {
		return ResultStoreEvidence{}, nil
	}
	if err != nil {
		return ResultStoreEvidence{}, err
	}
	defer directory.Close()
	defer parent.Close()
	entryDoc, hasEntry, err := readEntryDocumentAt(directory, key)
	zeroBytes(entryDoc.Entry.Result)
	if err != nil {
		return ResultStoreEvidence{}, err
	}
	markerDoc, hasMarker, err := readMarkerDocumentAt(directory, key)
	if err != nil {
		return ResultStoreEvidence{}, err
	}
	return ResultStoreEvidence{
		HasEntry:    hasEntry,
		HasMarker:   hasMarker,
		MarkerState: markerDoc.State,
		Marker:      markerDoc.Marker,
	}, nil
}

// HasReservation reports whether a reservation matching key has been committed
// in this policy state journal.
func (state *FileState) HasReservation(key ResultStoreMarker) (bool, error) {
	if state == nil {
		return false, errors.New("policy state unavailable")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.failed {
		return false, errors.New("policy state unavailable")
	}
	_, exists := state.reservationStateEpochs[reservationKeyFromMarker(key)]
	return exists, nil
}
