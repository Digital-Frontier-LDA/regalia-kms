// Package fencing enforces externally authorized active/passive site leases.
package fencing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const maxLeaseBytes = 16 << 10

var ErrFenced = errors.New("KMS site is fenced")

type leaseDocument struct {
	Version        int    `json:"version"`
	Site           string `json:"site"`
	Epoch          uint64 `json:"epoch"`
	NotBefore      string `json:"not_before"`
	ExpiresAt      string `json:"expires_at"`
	RegistryDigest string `json:"registry_digest"`
	Signature      string `json:"signature"`
}

type signedLease struct {
	Version        int    `json:"version"`
	Site           string `json:"site"`
	Epoch          uint64 `json:"epoch"`
	NotBefore      string `json:"not_before"`
	ExpiresAt      string `json:"expires_at"`
	RegistryDigest string `json:"registry_digest"`
}

type epochRecord struct {
	Epoch        uint64 `json:"epoch"`
	PreviousHash string `json:"previous_hash"`
	Hash         string `json:"hash"`
}

type Gate struct {
	mu             sync.Mutex
	leasePath      string
	statePath      string
	journalKey     string
	publicKey      ed25519.PublicKey
	site           string
	registryDigest string
	now            func() time.Time
	maxEpoch       uint64
	lastHash       string
	lastHeld       bool
	checkedAt      time.Time
}

func Open(leasePath, statePath, site, registryDigest string, publicKey ed25519.PublicKey, now func() time.Time) (*Gate, error) {
	if leasePath == "" || statePath == "" || site == "" || registryDigest == "" || len(publicKey) != ed25519.PublicKeySize || now == nil {
		return nil, errors.New("invalid fencing configuration")
	}
	// THE STANDING IS KEPT BY THE JOURNAL'S CLEANED ABSOLUTE PATH, NOT BY THE
	// CALLER'S SPELLING OF IT: two spellings of one journal must share the
	// standing a failed append leaves behind, and a relative path has no
	// absolute path that does not depend on the process's working directory.
	key, err := journalKey(statePath)
	if err != nil {
		return nil, err
	}
	// An earlier gate for this journal failed to make an append durable.
	// The only cure is a new process, which no re-opening can summon, so the
	// journal is refused outright instead of being re-read as if nothing had
	// happened.
	if journalUnproven(key) {
		return nil, errEpochJournalUnproven
	}
	// THE JOURNAL IS VERIFIED IN FULL AT EVERY OPEN. The scan walks every record
	// from genesis: a torn line, a broken link, a read error, or an unsafe
	// file refuses the open. Nothing is repaired here — a file the process
	// cannot vouch for is not a chain the process may extend.
	epoch, hash, err := verifyEpochJournal(statePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if epoch == 0 && journalHeadTrusted(key) {
		// This process already trusted a head in this journal: it is
		// established. Finding it gone — missing, or emptied, which verifies
		// at epoch 0 exactly as a missing one does — is a loss to refuse, not
		// a first grant to create: recreating it, or writing a first record
		// on its blank page, would start a chain detached from the head the
		// process knew.
		return nil, errEpochJournalLost
	}
	gate := &Gate{leasePath: leasePath, statePath: statePath, journalKey: key, publicKey: append(ed25519.PublicKey(nil), publicKey...), site: site, registryDigest: registryDigest, now: now, maxEpoch: epoch, lastHash: hash}
	if gate.lastHash == "" {
		gate.lastHash = genesisHash
	}
	if epoch > 0 {
		markJournalHeadTrusted(key)
	}
	if !gate.refreshLocked(context.Background()) {
		return nil, ErrFenced
	}
	return gate, nil
}

func (gate *Gate) Ready(ctx context.Context) bool {
	if gate == nil {
		return false
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return gate.refreshLocked(ctx)
}

// refreshLocked evaluates the lease and records the outcome as the gate's
// observable snapshot. The state of the lease is therefore readable without
// performing the read: every operation and every readiness check already pays for
// the evaluation, and a metrics scrape must not be a third caller that moves the
// lease file or the epoch journal.
func (gate *Gate) refreshLocked(ctx context.Context) bool {
	held := gate.evaluateLocked(ctx)
	gate.lastHeld = held
	gate.checkedAt = gate.now().UTC()
	return held
}

// snapshot returns the last evaluation: whether the lease was held, the high-water
// epoch (which survives a later loss), and when the evaluation happened.
func (gate *Gate) snapshot() (held bool, epoch uint64, checked time.Time) {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return gate.lastHeld, gate.maxEpoch, gate.checkedAt
}

func (gate *Gate) evaluateLocked(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	// The journal's standing is process-wide, not gate-wide: an earlier gate
	// for this path may have failed an append, and re-opening the gate
	// re-derives everything else from disk but must not re-derive that. Once
	// unproven, the journal is refused for the life of the process; only a
	// restart clears it.
	if journalUnproven(gate.journalKey) {
		return false
	}
	lease, err := readLease(gate.leasePath)
	if err != nil || lease.Site != gate.site || lease.RegistryDigest != gate.registryDigest || lease.Epoch < gate.maxEpoch {
		return false
	}
	now := gate.now().UTC()
	notBefore, beforeErr := time.Parse(time.RFC3339Nano, lease.NotBefore)
	expiresAt, expiryErr := time.Parse(time.RFC3339Nano, lease.ExpiresAt)
	if beforeErr != nil || expiryErr != nil || now.Before(notBefore) || !now.Before(expiresAt) || !expiresAt.After(notBefore) || expiresAt.Sub(notBefore) > MaxLeaseDuration {
		return false
	}
	if !verifyLease(lease, gate.publicKey) {
		return false
	}
	if lease.Epoch > gate.maxEpoch {
		// appendEpoch marks the journal unproven for the life of the process
		// on any failure — open, write, short write, sync of the file, sync
		// of the directory — so this evaluation refuses, and every later one
		// will, until the process restarts.
		hash, err := appendEpoch(gate.statePath, gate.journalKey, gate.lastHash, lease.Epoch)
		if err != nil {
			return false
		}
		gate.maxEpoch, gate.lastHash = lease.Epoch, hash
	}
	return true
}

func readLease(path string) (leaseDocument, error) {
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return leaseDocument{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o022 != 0 {
		_ = unix.Close(descriptor)
		return leaseDocument{}, errors.New("unsafe fencing lease")
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, maxLeaseBytes+1))
	if err != nil || len(contents) > maxLeaseBytes {
		return leaseDocument{}, errors.New("invalid fencing lease")
	}
	var lease leaseDocument
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&lease) != nil {
		return leaseDocument{}, errors.New("invalid fencing lease")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return leaseDocument{}, errors.New("invalid fencing lease")
	}
	if lease.Version != 1 || lease.Epoch == 0 || lease.Signature == "" {
		return leaseDocument{}, errors.New("invalid fencing lease")
	}
	return lease, nil
}

func verifyLease(lease leaseDocument, publicKey ed25519.PublicKey) bool {
	signature, err := base64.StdEncoding.Strict().DecodeString(lease.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	payload, err := json.Marshal(signedLease{Version: lease.Version, Site: lease.Site, Epoch: lease.Epoch, NotBefore: lease.NotBefore, ExpiresAt: lease.ExpiresAt, RegistryDigest: lease.RegistryDigest})
	return err == nil && ed25519.Verify(publicKey, payload, signature)
}

// MaxLeaseDuration is the longest lease the daemon will honour, and therefore the longest
// one the issuer may sign. It is short on purpose: a site that dies holds its authority
// only until the lease lapses, and that interval is the floor on how quickly another site
// can be promoted without two of them signing at once.
//
// It is exported because SignGrant enforces the same bound. It was a literal here and
// nothing else knew about it, so the first thing the issuer did was sign an hour-long lease
// that the daemon rejected without saying why -- a tool producing documents its only
// consumer refuses. One definition, two users.
const MaxLeaseDuration = 10 * time.Minute

const genesisHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// syncEpochJournal is the sync that makes an appended epoch record durable.
// It is a variable so a test can fail exactly that call and observe the
// ambiguous append storage degradation produces: the write reached the journal
// but the sync reported an error. In production it is simply os.File.Sync.
var syncEpochJournal = func(file *os.File) error { return file.Sync() }

// epochJournalWrite is the append's write itself, as a variable so a test can
// make it stop short of the end of the record — the torn line a failed write
// leaves in the file — and prove the gate refuses what it cannot verify
// whole. In production it is simply os.File.Write.
var epochJournalWrite = func(file *os.File, data []byte) (int, error) {
	return file.Write(data)
}

// epochJournalReadHook fires each time the gate reads its epoch journal — the
// full verify at open. A test sets it to count reads and prove that an
// evaluation in steady state performs no journal read at all.
var epochJournalReadHook func()

// noteEpochJournalRead fires the hook. It exists so the call sites read as
// what they are — a journal read — without each spelling out the nil check.
func noteEpochJournalRead() {
	if epochJournalReadHook != nil {
		epochJournalReadHook()
	}
}

// journalKey maps a journal path to the spelling its standing is keyed by:
// the cleaned absolute path. Two spellings of one journal — a dot segment, a
// redundant slash — must share the standing a failed append leaves behind;
// a key by the caller's raw spelling would let the second spelling re-derive
// everything from disk and refuse nothing. A relative path is refused: its
// spelling depends on the process's working directory, which nothing in the
// gate controls.
func journalKey(statePath string) (string, error) {
	if !filepath.IsAbs(statePath) {
		return "", errors.New("invalid fencing configuration")
	}
	return filepath.Clean(statePath), nil
}

// THE JOURNAL'S STANDING IS PROCESS-WIDE, NOT GATE-WIDE.
//
// A standby re-opens its gate on every failed open — a failed open is not
// cached — and a fresh gate re-derives the chain from disk, so neither the
// gate nor the standby can be trusted to remember what an earlier gate for
// the same path proved, or failed to prove: re-opening is exactly where the
// doubt a failed append leaves behind gets lost. The standing therefore
// lives here, at package level, keyed by the journal's cleaned absolute path
// (journalKey; a relative path is refused at Open), where nothing the process
// can create or discard can reach it, and only a process restart starts with
// the table empty — the one event that makes a failed append's fate certain
// again. The key keeps distinct journals from sharing standing, and one
// journal's spellings — a dot segment, a redundant slash — from escaping it.
type journalStanding struct {
	// unproven: an append to this journal failed — the open, the write, a
	// short write, the sync of the file, or the sync of the directory. The
	// record may be durable or it may be lost with the unsynced page, and no
	// in-process read can tell which. Open refuses the journal and every
	// readiness evaluation refuses it, for the life of the process.
	unproven bool
	// headTrusted: this process verified a head in this journal at an open,
	// or extended it with a successful append. The journal is established:
	// it is created no more, and finding it missing or emptied is refused,
	// not recreated.
	headTrusted bool
}

var (
	journalStandingMu sync.Mutex
	journalStandings  = make(map[string]*journalStanding)
)

// journalStandingFor returns the standing for the path, creating it on first
// use. The caller must hold journalStandingMu.
func journalStandingFor(path string) *journalStanding {
	standing := journalStandings[path]
	if standing == nil {
		standing = &journalStanding{}
		journalStandings[path] = standing
	}
	return standing
}

// journalUnproven reports whether an append to the journal has failed in this
// process: the journal is then refused until a restart.
func journalUnproven(path string) bool {
	journalStandingMu.Lock()
	defer journalStandingMu.Unlock()
	standing := journalStandings[path]
	return standing != nil && standing.unproven
}

// journalHeadTrusted reports whether this process has ever trusted a head in
// the journal: it is then established and is never created again.
func journalHeadTrusted(path string) bool {
	journalStandingMu.Lock()
	defer journalStandingMu.Unlock()
	standing := journalStandings[path]
	return standing != nil && standing.headTrusted
}

// markJournalUnproven records an append failure: the journal is refused for
// the life of the process.
func markJournalUnproven(path string) {
	journalStandingMu.Lock()
	defer journalStandingMu.Unlock()
	journalStandingFor(path).unproven = true
}

// markJournalHeadTrusted records that the process now trusts a head in the
// journal: it is established.
func markJournalHeadTrusted(path string) {
	journalStandingMu.Lock()
	defer journalStandingMu.Unlock()
	journalStandingFor(path).headTrusted = true
}

// errEpochJournalUnproven is returned by Open when an earlier gate for the
// journal failed to make an append durable. The record may be durable or it
// may be lost with the unsynced page, and no in-process read can tell which,
// so the journal is refused for the life of the process: only a restart
// re-reads it from start to finish and decides.
var errEpochJournalUnproven = errors.New("fencing epoch journal is unproven; restart required")

// errEpochJournalLost is returned by Open when a journal this process already
// trusted a head in has disappeared or been emptied. Neither is a first
// grant: creating the journal again, or writing a first record on its blank
// page, would start a chain detached from the head the process knew.
var errEpochJournalLost = errors.New("fencing epoch journal is missing or empty; it was established in this process")

// syncJournalDirectory makes the journal's own existence durable: on a
// create, the directory entry is what names the file the record was written
// into, and a failure here is a failure of the append, not of a later read.
func syncJournalDirectory(path string) error {
	directory := filepath.Dir(path)
	// Open the directory the way the journal itself is opened: it must name
	// a directory and it must not block. This runs while the gate lock is
	// held, and the directory's path was last looked at when the journal was
	// opened — whatever stands there now must not be able to wedge the gate.
	descriptor, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(descriptor), directory)
	defer file.Close()
	return file.Sync()
}

func appendEpoch(path, key, previous string, epoch uint64) (string, error) {
	record := epochRecord{Epoch: epoch, PreviousHash: previous}
	record.Hash = epochHash(record)
	encoded, _ := json.Marshal(record)
	encoded = append(encoded, '\n')
	// Open the way readLease does: non-blocking and refusing symlinks. This
	// open runs while the gate lock is held, so a FIFO at the journal path
	// must not be able to block it, and a symlink must not be able to
	// redirect the record somewhere the gate does not verify.
	//
	// O_CREAT is the first grant's privilege: once this process has trusted a
	// head in the journal it is established, and a missing file is a loss
	// the append must refuse — creating it would start a chain detached from
	// the head the process knew.
	flags := unix.O_WRONLY | unix.O_APPEND | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if !journalHeadTrusted(key) {
		flags |= unix.O_CREAT
	}
	descriptor, err := unix.Open(path, flags, 0o600)
	if err != nil {
		markJournalUnproven(key)
		return "", fmt.Errorf("open fencing journal: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 {
		_ = unix.Close(descriptor)
		markJournalUnproven(key)
		return "", errors.New("unsafe fencing journal")
	}
	openFlags, err := unix.FcntlInt(uintptr(descriptor), unix.F_GETFL, 0)
	if err != nil {
		_ = unix.Close(descriptor)
		markJournalUnproven(key)
		return "", fmt.Errorf("fencing journal flags: %w", err)
	}
	if openFlags&unix.O_NONBLOCK != 0 {
		if _, err := unix.FcntlInt(uintptr(descriptor), unix.F_SETFL, openFlags&^unix.O_NONBLOCK); err != nil {
			_ = unix.Close(descriptor)
			markJournalUnproven(key)
			return "", fmt.Errorf("fencing journal flags: %w", err)
		}
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	written, err := epochJournalWrite(file, encoded)
	if err != nil || written != len(encoded) {
		// A short write leaves a torn line in the journal: the record is
		// neither wholly there nor wholly gone, so the journal is unproven.
		markJournalUnproven(key)
		return "", errors.New("append fencing journal")
	}
	if err := syncEpochJournal(file); err != nil {
		// The record reached the journal; its durability is unproven — it
		// may be durable or it may be lost with the unsynced page, and no
		// in-process read can tell which.
		markJournalUnproven(key)
		return "", fmt.Errorf("sync fencing journal: %w", err)
	}
	if err := syncJournalDirectory(path); err != nil {
		markJournalUnproven(key)
		return "", fmt.Errorf("sync fencing journal directory: %w", err)
	}
	markJournalHeadTrusted(key)
	return record.Hash, nil
}

func verifyEpochJournal(path string) (uint64, string, error) {
	noteEpochJournalRead()
	// The same open as the lease: non-blocking and refusing symlinks, so a
	// FIFO or link planted at the journal path refuses instead of wedging
	// the callers. The gate runs it once, at Open, while its lock is held;
	// VerifyEpochs runs it for the tooling.
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, "", err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 {
		_ = unix.Close(descriptor)
		return 0, "", errors.New("unsafe fencing journal")
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	// THE HASH CANNOT SEE A FIELD THE STRUCT DOES NOT HAVE. epochHash marshals the PARSED
	// record, so a field added to the file by anyone who can edit it is dropped at Decode and
	// never reaches the chain — the record still verifies and the extra content rides along
	// invisibly in the artifact that decides which site may sign. readLease above already
	// refuses unknown fields for the same reason; this is the matching refusal for the gate's
	// own state. (#261)
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	previous, maximum := genesisHash, uint64(0)
	for {
		var record epochRecord
		if err := decoder.Decode(&record); errors.Is(err, io.EOF) {
			break
		} else if err != nil || record.Epoch <= maximum || record.PreviousHash != previous || record.Hash != epochHash(record) {
			return 0, "", errors.New("fencing journal integrity failure")
		}
		maximum, previous = record.Epoch, record.Hash
	}
	// A record is a line, and a line ends with its newline. A final record
	// without its terminating newline is a torn write — the record may be
	// complete JSON, but the write that closed the line never landed — and
	// the decoder above cannot see the difference: it decodes the last
	// record and reaches EOF either way. The tail check is the only refusal
	// that sees it. An empty journal has no final record and no torn line:
	// it is the first grant's blank page, not a failure. A file that is not
	// empty and holds no record is not that blank page: nothing writes one —
	// the first grant creates the file and appends its first record — and the
	// decoder reads whitespace and newlines as nothing at all, so only a
	// check outside the decode can see it.
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, "", errors.New("fencing journal integrity failure")
	}
	if size > 0 {
		if maximum == 0 {
			return 0, "", errors.New("fencing journal integrity failure")
		}
		last := make([]byte, 1)
		if _, err := file.ReadAt(last, size-1); err != nil || last[0] != '\n' {
			return 0, "", errors.New("fencing journal integrity failure")
		}
	}
	return maximum, previous, nil
}

// VerifyEpochs is the exported form of the chain check Gate runs on open: it walks every epoch
// record, verifies the hash chain from genesis, and reports the highest epoch and the head
// hash. It exists for tooling that must verify a journal's integrity without holding — or
// being — a lease: the control-plane export verifies the journal before carrying it out, and
// the offline restore inspection verifies it again over the decrypted bytes (#49). Unlike
// Gate.Open, which treats a missing journal as the first grant — unless this process has
// already trusted a head in it, in which case finding it missing or empty is a loss and
// Open refuses — a missing file here is the os.ErrNotExist the caller asked about; deciding
// whether absence is legitimate belongs to the caller, because the export and the live
// gate answer that question differently.
func VerifyEpochs(path string) (uint64, string, error) {
	return verifyEpochJournal(path)
}

func epochHash(record epochRecord) string {
	record.Hash = ""
	encoded, _ := json.Marshal(record)
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:])
}
