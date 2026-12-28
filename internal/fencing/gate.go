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
	publicKey      ed25519.PublicKey
	site           string
	registryDigest string
	now            func() time.Time
	maxEpoch       uint64
	lastHash       string
	// pendingEpoch and pendingHash name the head an earlier evaluation
	// appended to the journal but could not make durable: the record was
	// written, the sync failed. While a head is pending the gate serves
	// nothing; it is adopted only when a sync retry succeeds and the
	// journal's final record proves to be exactly that head. A restart does
	// not inherit it: a new process re-reads the journal as it does today.
	pendingEpoch uint64
	pendingHash  string
	lastHeld     bool
	checkedAt    time.Time
}

func Open(leasePath, statePath, site, registryDigest string, publicKey ed25519.PublicKey, now func() time.Time) (*Gate, error) {
	if leasePath == "" || statePath == "" || site == "" || registryDigest == "" || len(publicKey) != ed25519.PublicKeySize || now == nil {
		return nil, errors.New("invalid fencing configuration")
	}
	epoch, hash, err := verifyEpochJournal(statePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	gate := &Gate{leasePath: leasePath, statePath: statePath, publicKey: append(ed25519.PublicKey(nil), publicKey...), site: site, registryDigest: registryDigest, now: now, maxEpoch: epoch, lastHash: hash}
	if gate.lastHash == "" {
		gate.lastHash = genesisHash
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
	if gate.pendingHash != "" {
		// An earlier evaluation wrote a new head to the journal but its sync
		// failed. Nothing is served while the record is pending: the record
		// may be durable or it may be lost with the unsynced page, and only
		// the retry below can tell. A failed retry keeps the pending head in
		// place — the gate neither adopts the record nor falls back to
		// serving the older epoch on the strength of memory.
		if !gate.retryPendingAppendLocked() {
			return false
		}
		gate.pendingEpoch, gate.pendingHash = 0, ""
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
		hash, err := appendEpoch(gate.statePath, gate.lastHash, lease.Epoch)
		if err != nil {
			if errors.Is(err, errAmbiguousAppend) {
				// The record reached the journal; its durability is unproven.
				// Hold it as pending so a later evaluation proves it instead
				// of re-appending a second copy, and refuse meanwhile instead
				// of serving the older head memory still carries.
				gate.pendingEpoch, gate.pendingHash = lease.Epoch, hash
			}
			return false
		}
		gate.maxEpoch, gate.lastHash = lease.Epoch, hash
	}
	return true
}

// retryPendingAppendLocked retries the sync of the pending append — the record
// that reached the journal while its sync failed — and adopts it as the trusted
// head only when the sync now succeeds and the journal's final record is exactly
// that record, chained from the head the gate trusted when it appended. The open
// is the same safe open as everywhere else (non-blocking, symlinks refused,
// regular file only), the sync covers the file and its directory, and the read
// is bounded to the final line: a steady-state evaluation never pays for a full
// scan, and a recovery read never has to.
//
// Every other outcome refuses and leaves the pending head in place: the file
// will not open, the sync still fails, the final record is gone (the unsynced
// tail was lost), or it is a different record — including a self-consistent
// replacement chain that does not chain from the trusted head. A tail below the
// trusted epoch is refused the same way: a lost record is not a reason to serve
// the older epoch.
func (gate *Gate) retryPendingAppendLocked() bool {
	noteEpochJournalRead()
	descriptor, err := unix.Open(gate.statePath, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 {
		_ = unix.Close(descriptor)
		return false
	}
	file := os.NewFile(uintptr(descriptor), gate.statePath)
	defer file.Close()
	if err := syncEpochJournal(file); err != nil {
		return false
	}
	directory, err := os.Open(filepath.Dir(gate.statePath))
	if err != nil {
		return false
	}
	syncErr := directory.Sync()
	_ = directory.Close()
	if syncErr != nil {
		return false
	}
	tail, ok := journalTailRecord(file, stat.Size)
	if !ok {
		return false
	}
	if tail.Epoch < gate.maxEpoch || tail.Epoch != gate.pendingEpoch || tail.PreviousHash != gate.lastHash || tail.Hash != gate.pendingHash || tail.Hash != epochHash(tail) {
		return false
	}
	gate.maxEpoch, gate.lastHash = tail.Epoch, tail.Hash
	return true
}

// journalTailBytes bounds the recovery read: a journal record is one small JSON
// line, so the final record of a live journal always fits in the bound. A final
// line longer than the bound cannot be verified without an unbounded read and is
// refused.
const journalTailBytes = 64 << 10

// journalTailRecord reads only the final line of an open journal and decodes it
// with the same strictness as the full scan — unknown fields refused, no second
// value allowed. It reports ok=false for an empty journal, a file that ends
// mid-record (a torn write), a final line longer than the bound, and a line that
// is not exactly one epoch record.
func journalTailRecord(file *os.File, size int64) (epochRecord, bool) {
	if size <= 0 {
		return epochRecord{}, false
	}
	bound := int64(journalTailBytes)
	if size < bound {
		bound = size
	}
	if _, err := file.Seek(-bound, io.SeekEnd); err != nil {
		return epochRecord{}, false
	}
	buffer := make([]byte, bound)
	if _, err := io.ReadFull(file, buffer); err != nil {
		return epochRecord{}, false
	}
	if buffer[len(buffer)-1] != '\n' {
		return epochRecord{}, false
	}
	start := 0
	lineStartsInWindow := false
	for i := len(buffer) - 2; i >= 0; i-- {
		if buffer[i] == '\n' {
			start = i + 1
			lineStartsInWindow = true
			break
		}
	}
	if !lineStartsInWindow && size > bound {
		return epochRecord{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(buffer[start : len(buffer)-1]))
	decoder.DisallowUnknownFields()
	var record epochRecord
	if decoder.Decode(&record) != nil {
		return epochRecord{}, false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return epochRecord{}, false
	}
	return record, true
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
// full verify at open, and the bounded recovery read of a pending append. A
// test sets it to count reads and prove that an evaluation in steady state
// performs no journal read at all.
var epochJournalReadHook func()

// noteEpochJournalRead fires the hook. It exists so the call sites read as
// what they are — a journal read — without each spelling out the nil check.
func noteEpochJournalRead() {
	if epochJournalReadHook != nil {
		epochJournalReadHook()
	}
}

// THE JOURNAL'S STANDING IS PROCESS-WIDE, NOT GATE-WIDE.
//
// A standby re-opens its gate on every failed open — a failed open is not
// cached — and a fresh gate re-derives the chain from disk, so neither the
// gate nor the standby can be trusted to remember what an earlier gate for
// the same path proved, or failed to prove: re-opening is exactly where the
// doubt a failed append leaves behind gets lost. The standing therefore
// lives here, at package level, keyed by the journal's path, where nothing
// the process can create or discard can reach it, and only a process restart
// starts with the table empty — the one event that makes a failed append's
// fate certain again. The path key keeps distinct journals from sharing
// standing.
type journalStanding struct {
	// unproven: an append to this journal failed — the open, the write, a
	// short write, the sync of the file, or the sync of the directory. The
	// record may be durable or it may be lost with the unsynced page, and no
	// in-process read can tell which. Open refuses the journal and every
	// readiness evaluation refuses it, for the life of the process.
	unproven bool
	// headTrusted: this process verified a head in this journal at an open,
	// or extended it with a successful append. The journal is established:
	// it is created no more, and its absence is refused, not recreated.
	headTrusted bool
}

var (
	journalStandingMu sync.Mutex
	journalStanding   = make(map[string]*journalStanding)
)

// journalStandingFor returns the standing for the path, creating it on first
// use. The caller must hold journalStandingMu.
func journalStandingFor(path string) *journalStanding {
	standing := journalStanding[path]
	if standing == nil {
		standing = &journalStanding{}
		journalStanding[path] = standing
	}
	return standing
}

// journalUnproven reports whether an append to the journal has failed in this
// process: the journal is then refused until a restart.
func journalUnproven(path string) bool {
	journalStandingMu.Lock()
	defer journalStandingMu.Unlock()
	standing := journalStanding[path]
	return standing != nil && standing.unproven
}

// journalHeadTrusted reports whether this process has ever trusted a head in
// the journal: it is then established and is never created again.
func journalHeadTrusted(path string) bool {
	journalStandingMu.Lock()
	defer journalStandingMu.Unlock()
	standing := journalStanding[path]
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

// errAmbiguousAppend reports that the record was written to the journal but
// its sync failed: the record may be durable, or it may be lost with the
// unsynced page. The hash of the written record is returned alongside the
// error, because the caller must be able to name the record it is waiting to
// prove.
var errAmbiguousAppend = errors.New("fencing journal record written, sync failed")

func appendEpoch(path, previous string, epoch uint64) (string, error) {
	record := epochRecord{Epoch: epoch, PreviousHash: previous}
	record.Hash = epochHash(record)
	encoded, _ := json.Marshal(record)
	encoded = append(encoded, '\n')
	// Open the way readLease does: non-blocking and refusing symlinks. This
	// open runs while the gate lock is held, so a FIFO at the journal path
	// must not be able to block it, and a symlink must not be able to
	// redirect the record somewhere the gate does not verify. O_CREAT lets
	// the first grant create the journal; O_NOFOLLOW and the fstat below
	// decide what it is.
	descriptor, err := unix.Open(path, unix.O_WRONLY|unix.O_APPEND|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CREAT, 0o600)
	if err != nil {
		return "", fmt.Errorf("open fencing journal: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 {
		_ = unix.Close(descriptor)
		return "", errors.New("unsafe fencing journal")
	}
	flags, err := unix.FcntlInt(uintptr(descriptor), unix.F_GETFL, 0)
	if err != nil {
		_ = unix.Close(descriptor)
		return "", fmt.Errorf("fencing journal flags: %w", err)
	}
	if flags&unix.O_NONBLOCK != 0 {
		if err := unix.FcntlInt(uintptr(descriptor), unix.F_SETFL, flags&^unix.O_NONBLOCK); err != nil {
			_ = unix.Close(descriptor)
			return "", fmt.Errorf("fencing journal flags: %w", err)
		}
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	if _, err := file.Write(encoded); err != nil {
		return "", errors.New("append fencing journal")
	}
	if err := syncEpochJournal(file); err != nil {
		return record.Hash, fmt.Errorf("%w: %w", errAmbiguousAppend, err)
	}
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
			return maximum, previous, nil
		} else if err != nil || record.Epoch <= maximum || record.PreviousHash != previous || record.Hash != epochHash(record) {
			return 0, "", errors.New("fencing journal integrity failure")
		}
		maximum, previous = record.Epoch, record.Hash
	}
}

// VerifyEpochs is the exported form of the chain check Gate runs on open: it walks every epoch
// record, verifies the hash chain from genesis, and reports the highest epoch and the head
// hash. It exists for tooling that must verify a journal's integrity without holding — or
// being — a lease: the control-plane export verifies the journal before carrying it out, and
// the offline restore inspection verifies it again over the decrypted bytes (#49). Unlike
// Gate.Open, which treats a missing journal as the first grant, a missing file here is the
// os.ErrNotExist the caller asked about; deciding whether absence is legitimate belongs to the
// caller, because the export and the live gate answer that question differently.
func VerifyEpochs(path string) (uint64, string, error) {
	return verifyEpochJournal(path)
}

func epochHash(record epochRecord) string {
	record.Hash = ""
	encoded, _ := json.Marshal(record)
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:])
}
