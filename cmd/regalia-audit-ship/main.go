// Command regalia-audit-ship ships one of a node's audit trails to
// the audit collector (#278): one audit event a trail line, on the stream "<site>.<trail>". The rules
// are internal/audit/trail.go's; this is the loop around them.
//
// It keeps no state of its own: every pass rebuilds the events from the file and checks them against
// the collector's committed head, beside the mark of what the head file last saw the collector
// confirm. A file that no longer holds what the collector committed (cut short, rewritten,
// removed), or a collector behind that mark, raises an alarm at the collector and the process
// exits 3, which the unit does not restart: the trail stays stopped until an operator acts, and a
// manual start repeats the same check; a collector behind the mark goes on only from the position
// the owner's signed step names (-owner-step, internal/audit/trail_recovery.go). A head file that
// is present but not one this shipper wrote stops it the same way, and is kept, not healed. A
// stop writes a prune hold beside the head file (<head>.held, trailHoldPath), and the trail's
// prune (deploy/baremetal/trails.py) removes nothing while it stands: the stop leaves the
// head file's receipts unverified against the collector's present position, and a collector
// rolled back behind them would leave the archives the host's only copy of the lines. A
// successful pass removes the hold, and the prune resumes. Any other failure (the collector
// unreachable) is retried, and the backlog metric shows it.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
)

// exitTampered is the status the unit's RestartPreventExitStatus names.
const exitTampered = 3

// streamPattern is the collector's rule for a site header (internal/audit/collector.go).
var streamPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// maxTrail bounds what one pass reads. A trail past it is an incident of its own (rotation, #278).
const maxTrail = 256 << 20

func main() {
	err := run(os.Args[1:], os.Stdout)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "regalia-audit-ship: "+err.Error())
		if errors.Is(err, audit.ErrTrailTampered) || errors.Is(err, audit.ErrTrailCollectorBehind) || errors.Is(err, errHeadFileCorrupt) || errors.Is(err, errPendingRecordCorrupt) {
			os.Exit(exitTampered)
		}
		os.Exit(1)
	}
}

type options struct {
	trail, path, collector, site, metrics, head string
	ownerStep                                   string // the owner's signed step: one recovery pass, then exit
	recoveryRequest                             string // write the statement the owner is to sign, and exit
	nodeID                                      string
	membershipChain                             string
	membershipRoot                              string
	chainOwner                                  string
	identity                                    string // this host's client certificate: SHA-256 of its DER, hex
	interval                                    time.Duration
	once                                        bool
}

func run(arguments []string, out io.Writer) error {
	if len(arguments) > 0 && arguments[0] == "handover" {
		return handover(arguments[1:], out)
	}
	if len(arguments) > 0 && arguments[0] == "check" {
		return checkCommand(arguments[1:], out)
	}
	if len(arguments) > 0 && arguments[0] == "conformance" {
		return conformanceCommand(arguments[1:], out)
	}
	flags := flag.NewFlagSet("regalia-audit-ship", flag.ContinueOnError)
	flags.SetOutput(out)
	var o options
	flags.StringVar(&o.trail, "trail", "", "the trail's name in deploy/baremetal/trails.py's registry (sync, admission, authority, ...)")
	flags.StringVar(&o.path, "path", "", "the trail file")
	flags.StringVar(&o.collector, "collector", "", "the audit collector's https origin")
	flags.StringVar(&o.site, "site", "", "this host's site; the stream is <site>.<trail>")
	tlsCert := flags.String("tls-cert", "", "PEM client certificate")
	tlsKey := flags.String("tls-key", "", "PEM client private key")
	serverCA := flags.String("server-ca", "", "PEM CA bundle the collector's certificate is verified against")
	flags.StringVar(&o.metrics, "metrics", "", "Prometheus textfile to write after every pass (optional)")
	flags.StringVar(&o.head, "head", "", "where to record the committed line and the archives wholly behind it, for trails.py prune (optional)")
	flags.StringVar(&o.ownerStep, "owner-step", "", "the owner's signed step for a collector behind the trail's own mark: checked, and one recovery pass ships from where it names (then exit)")
	flags.StringVar(&o.recoveryRequest, "trail-recovery-request", "", "write the statement the owner is to sign for a collector behind the trail's own mark, and exit: nothing is sent")
	flags.StringVar(&o.nodeID, "node-id", "", "this host's node ID, as the membership manifest spells it (for -owner-step and -trail-recovery-request)")
	flags.StringVar(&o.membershipChain, "membership-chain", "", "the signed membership chain, as chain.json (for -owner-step and -trail-recovery-request)")
	flags.StringVar(&o.membershipRoot, "membership-root", "", "the pinned root key (default "+membership.RootKeyPath+")")
	flags.StringVar(&o.chainOwner, "membership-chain-owner", "regalia-sync", "the user the chain file belongs to")
	flags.DurationVar(&o.interval, "interval", 30*time.Second, "time between passes")
	flags.BoolVar(&o.once, "once", false, "one pass, then exit")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if o.trail == "" || o.path == "" || o.collector == "" || o.site == "" || *tlsCert == "" || *tlsKey == "" || *serverCA == "" {
		return errors.New("-trail, -path, -collector, -site, -tls-cert, -tls-key and -server-ca are required")
	}
	if !streamPattern.MatchString(o.site + "." + o.trail) {
		return fmt.Errorf("the stream %q is not a site the collector accepts (%s)", o.site+"."+o.trail, streamPattern)
	}
	if o.interval < time.Second {
		return errors.New("-interval must be at least a second")
	}
	if o.recoveryRequest != "" && o.ownerStep != "" {
		return errors.New("-trail-recovery-request and -owner-step are one pass each, in opposite directions: give exactly one")
	}
	var err error
	if o.identity, err = certificateIdentity(*tlsCert); err != nil {
		return err
	}
	sink, err := buildSink(o.collector, o.site+"."+o.trail, *tlsCert, *tlsKey, *serverCA)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if o.recoveryRequest != "" {
		head, err := readHeadFile(o.head, o.trail, o.site+"."+o.trail)
		if err != nil {
			return err
		}
		// The request's position is read on a connection pinned to the certificate the
		// statement will name, the way the pass that acts on it will be.
		collectorCert, err := sink.CollectorCertificateSHA256(ctx)
		if err != nil {
			return fmt.Errorf("collector certificate: %w: %w", audit.ErrCollectorUnreachable, err)
		}
		pinned, err := sink.PinnedTo(collectorCert)
		if err != nil {
			return fmt.Errorf("pin the collector to its own certificate: %w", err)
		}
		return writeTrailRecoveryRequest(ctx, pinned, o, head, collectorCert, out)
	}
	var record audit.TrailRecord
	if o.ownerStep != "" {
		head, err := readHeadFile(o.head, o.trail, o.site+"."+o.trail)
		if err != nil {
			return err
		}
		step, collectorCert, err := checkTrailRecovery(ctx, sink, o, head)
		if err != nil {
			return err
		}
		// The statement is bound to the certificate the collector presented; every connection
		// of the pass pins to it, so a collector that swaps to another CA-trusted certificate
		// between the check and the sending cannot answer as this one.
		pinned, err := sink.PinnedTo(collectorCert)
		if err != nil {
			return fmt.Errorf("pin the collector to the step's certificate: %w", err)
		}
		sink = pinned
		record = audit.TrailRecord{Mark: head.Committed, Step: step}
		o.once = true // the step is one recovery pass, then the service ships again on its own
	}
	return loop(ctx, sink, o, out, record)
}

func loop(ctx context.Context, sink audit.TrailSink, o options, out io.Writer, record audit.TrailRecord) error {
	stream := o.site + "." + o.trail
	// This loop is the process: one running shipper. Its memory of the pending alarm it already
	// raised is kept here, across the passes, so a failed record save is retried without
	// re-raising, and cleared when the state ends or the record is re-created, so a new record is
	// reported again (handoverPending). A restart starts a new loop and a new memory.
	var reported pendingAlarmReported
	for {
		var committed, total uint64
		var boundaries []boundary
		var trail openedTrail
		hasTrail := false
		head, err := readHeadFile(o.head, o.trail, stream)
		if err == nil {
			trail, err = openSegments(o.path)
			hasTrail = err == nil
			if err == nil {
				err = handoverPending(ctx, sink, o, head, &reported)
			}
			if err == nil {
				if record.Step == nil {
					record.Mark = head.Committed // the trail's own mark, for the pass
				}
				// The owner-step pass reads the trail twice (counting, then sending):
				pass := 0
				committed, total, err = audit.ShipTrailLines(ctx, sink, stream, o.trail, trail.start, record, func(walker *audit.TrailWalker, each func(audit.Event) error) error {
					pass++
					if pass > 1 {
						boundaries = boundaries[:0] // the count pass's boundaries are the send pass's: keep one set
					}
					for _, archive := range trail.archives {
						if _, seekErr := archive.file.Seek(0, 0); seekErr != nil {
							return seekErr
						}
						if err := walker.Feed(archive.file, true, each); err != nil {
							return err
						}
						boundaries = append(boundaries, boundary{archive.name, archive.seq, walker.Last()})
					}
					if trail.current == nil {
						return nil
					}
					if _, seekErr := trail.current.Seek(0, 0); seekErr != nil {
						return seekErr
					}
					return walker.Feed(trail.current, false, each)
				})
			}
		}
		if hasTrail {
			trail.close()
		}
		if err == nil {
			if headErr := writeHead(ctx, sink, o.head, o.identity, o.site+"."+o.trail, o.trail, boundaries, committed); headErr != nil {
				fmt.Fprintf(out, "regalia-audit-ship: the head file could not be written: %v\n", headErr)
			}
			// A successful pass ends the pending state, if there was one: the head file is
			// rewritten under this certificate, and the record goes with it. It is also the pass
			// the prune hold waited for: the hold goes with the record, and a failure never
			// clears it, so the prune cannot run over a trail that is not shipping.
			if o.head != "" {
				if removeErr := os.Remove(handoverPendingRecordPath(o.head)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					fmt.Fprintf(out, "regalia-audit-ship: the hand-over pending record could not be removed: %v\n", removeErr)
				}
				if removeErr := os.Remove(trailHoldPath(o.head)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					fmt.Fprintf(out, "regalia-audit-ship: the prune hold could not be removed: %v\n", removeErr)
				}
			}
		}
		// A trail the file no longer holds, a collector behind the trail's own mark, a head file
		// that is not one this shipper wrote, and a pending record that is not, all stop the
		// service (exit 3): the unit does not restart them, and the metric says the trail is
		// stopped, whatever stopped it. Whatever stopped it, the stop writes the prune hold
		// (trailHoldPath) before the exit: with the shipper stood down, the head file's
		// receipts stand unverified against the collector's present position, and a collector
		// rolled back behind them would leave the archives the host's only copy of the lines.
		// A stop does not exit 3 until the hold is written: a hold write that fails is
		// retried on the pass's own interval, and a stop that ends first (the context, or its
		// one pass under -owner-step) exits 1, which the unit restarts, so the hold is
		// written before the next exit.
		stopped := errors.Is(err, audit.ErrTrailTampered) || errors.Is(err, audit.ErrTrailCollectorBehind) || errors.Is(err, errHeadFileCorrupt) || errors.Is(err, errPendingRecordCorrupt)
		if metricsErr := writeMetrics(o.metrics, o.trail, committed, total, stopped, err == nil); metricsErr != nil {
			fmt.Fprintf(out, "regalia-audit-ship: the metrics file could not be written: %v\n", metricsErr)
		}
		if stopped {
			if o.head != "" {
				// The exit 3 stands on the hold: it is what the prune checks, and a stop that
				// exits without it would leave the prune free to run over the stale receipts.
				// A write that fails is retried on the pass's own interval — no new pass, no
				// new alarm, the metric already says stopped — and only when the hold stands
				// does the stop return the error the unit does not restart. A stop that ends
				// first (the context, or its one pass under -owner-step) exits 1 instead: the
				// unit restarts it, the next run stops again, and the hold is written before
				// that exit.
				for {
					holdErr := trailHoldWrite(trailHoldPath(o.head), err.Error())
					if holdErr == nil {
						return err
					}
					fmt.Fprintf(out, "regalia-audit-ship: the prune hold could not be written: %v\n", holdErr)
					if o.once {
						return fmt.Errorf("%w: %s", errHoldUnwritten, err)
					}
					select {
					case <-ctx.Done():
						return fmt.Errorf("%w: %s", errHoldUnwritten, err)
					case <-time.After(o.interval):
					}
				}
			}
			return err
		}
		if err != nil {
			fmt.Fprintf(out, "regalia-audit-ship: %s: %d of %d lines committed, retrying: %v\n", stream, committed, total, err)
		}
		if o.once {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(o.interval):
		}
	}
}

// openedTrail is a trail as trails.py's segments() lays it out, open: where it continues from (the
// prune marker), its archives in order, then its current file. It holds descriptors, not bytes, so a
// trail of any size ships (#288); and a rotation or a prune while it ships cannot take lines from under
// it (a renamed or unlinked file stays readable through its descriptor).
type openedTrail struct {
	start    audit.TrailStart
	archives []openedArchive
	current  *os.File
}

type openedArchive struct {
	name string
	seq  uint64
	file *os.File
}

func (trail openedTrail) close() {
	for _, archive := range trail.archives {
		archive.file.Close()
	}
	if trail.current != nil {
		trail.current.Close()
	}
}

// boundary is where an archive ends in the stream: what prune records for it.
type boundary struct {
	name string
	seq  uint64
	at   audit.TrailStart
}

var archiveSuffix = regexp.MustCompile(`^\.([0-9]{20})$`)

// openSegments opens the whole trail. A rotation or a prune running meanwhile would hand it a set of
// files with lines missing, which would read as tampering: so it takes the directory's listing and the
// marker before and after, and opens again when they moved. A trail still moving after a few tries is
// an ordinary error, retried at the next pass.
func openSegments(path string) (openedTrail, error) {
	for attempt := 0; attempt < 5; attempt++ {
		before, err := segmentsState(path)
		if err != nil {
			return openedTrail{}, err
		}
		trail, err := openSegmentsOnce(path, before)
		after, stateErr := segmentsState(path)
		if stateErr != nil {
			trail.close()
			return openedTrail{}, stateErr
		}
		if before == after {
			return trail, err
		}
		trail.close()
	}
	return openedTrail{}, fmt.Errorf("%s kept rotating while it was opened", path)
}

// segmentsState names what a rotation or a prune changes: the files beside the trail, by name and
// inode, and the marker's bytes. Appends are not in it: they only add lines after the ones read.
func segmentsState(path string) (string, error) {
	directory, base := filepath.Split(path)
	entries, err := os.ReadDir(filepath.Clean(directory))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var state strings.Builder
	for _, entry := range entries {
		name := entry.Name()
		if name != base && !strings.HasPrefix(name, base+".") {
			continue
		}
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil {
			continue
		}
		identity := ""
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			identity = fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
		}
		fmt.Fprintf(&state, "%s %s -\n", name, identity) // no size: an append to the current file moves nothing
	}
	if marker, err := os.ReadFile(path + ".pruned"); err == nil {
		state.Write(marker)
	}
	return state.String(), nil
}

func openSegmentsOnce(path, state string) (openedTrail, error) {
	var trail openedTrail
	directory, base := filepath.Split(path)
	if marker, err := readRegular(path+".pruned", 4096); err == nil {
		decoder := json.NewDecoder(bytes.NewReader(marker))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&trail.start); err != nil || trail.start == (audit.TrailStart{}) {
			return trail, fmt.Errorf("%w: %s.pruned is not a prune marker", audit.ErrTrailTampered, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return trail, err
	}
	current, err := openRegular(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return trail, err
	}
	trail.current = current
	var currentInfo os.FileInfo
	if current != nil {
		if currentInfo, err = current.Stat(); err != nil {
			return trail, err
		}
	}
	for _, line := range strings.Split(state, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		match := archiveSuffix.FindStringSubmatch(strings.TrimPrefix(fields[0], base))
		if match == nil {
			continue
		}
		seq, _ := strconv.ParseUint(match[1], 10, 64)
		if trail.start.Sequence > 0 && seq <= trail.start.Seq {
			continue // a prune cut before it removed this: the marker covers it
		}
		file, err := openRegular(filepath.Join(directory, fields[0]))
		if err != nil {
			return trail, err
		}
		if info, err := file.Stat(); err != nil || (currentInfo != nil && os.SameFile(info, currentInfo)) {
			file.Close() // a rotation cut after its link: this is the current file
			if err != nil {
				return trail, err
			}
			continue
		}
		trail.archives = append(trail.archives, openedArchive{name: fields[0], seq: seq, file: file})
	}
	sort.Slice(trail.archives, func(i, j int) bool { return trail.archives[i].seq < trail.archives[j].seq })
	return trail, nil
}

// openRegular opens a file as trails.append does: never through a link, a regular file only.
// The open is O_NONBLOCK so a FIFO at the path cannot hold the loop: with O_RDONLY the open
// succeeds with or without a writer (only a writerless O_WRONLY open of a FIFO fails), so it is
// the type check below that refuses a FIFO, in either case. For a regular file the flag is a
// no-op, so it is left in rather than cleared (clearing would only cost a second call); regular
// reads are unchanged.
func openRegular(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return file, nil
}

// readRegular reads a file as trails.append opens it: never through a link, a regular file only.
func readRegular(path string, limit int64) ([]byte, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// readTrail reads one file as the trail; a missing one is empty (readSegments for the whole trail).
func readTrail(path string) ([]byte, error) {
	data, err := readRegular(path, maxTrail)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// receipter is a sink that can fetch the collector's signed receipts (HTTPSink).
type receipter interface {
	Receipt(context.Context, uint64) (audit.Receipt, error)
}

// writeHead records, for trails.py prune, each archive the collector holds wholly: its name, the
// time of its last line, and the collector's SIGNED RECEIPT for that line (#288). prune trusts the
// receipt, verified against the keys it pins, and its own count of positions, never this file's
// word: a compromised shipper cannot make it remove a line the collector does not hold. An archive
// whose receipt cannot be had is left out, and waits.
func writeHead(ctx context.Context, sink audit.TrailSink, path, identity, stream, trail string, boundaries []boundary, committed uint64) error {
	if path == "" {
		return nil
	}
	type entry struct {
		Name      string        `json:"name"`
		Seq       uint64        `json:"seq"`
		Timestamp int64         `json:"timestamp"`
		Receipt   audit.Receipt `json:"receipt"`
	}
	record := struct {
		Identity  string  `json:"identity"` // the certificate these receipts name: prune waits when it is not its own
		Trail     string  `json:"trail"`
		Stream    string  `json:"stream"`
		Committed uint64  `json:"committed"`
		Archives  []entry `json:"archives"`
	}{Identity: identity, Trail: trail, Stream: stream, Committed: committed, Archives: []entry{}}
	receipts, ok := sink.(receipter)
	for _, b := range boundaries {
		if !ok || b.at.Sequence == 0 || b.at.Sequence > committed {
			break
		}
		receipt, err := receipts.Receipt(ctx, b.at.Sequence)
		if err != nil {
			break
		}
		record.Archives = append(record.Archives, entry{b.name, b.seq, b.at.Timestamp, receipt})
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return replaceFile(path, encoded)
}

// writeMetrics replaces the textfile whole (write, fsync, rename), so the exporter never reads half.
func writeMetrics(path, trail string, committed, total uint64, tampered, ok bool) error {
	if path == "" {
		return nil
	}
	flag := 0
	if tampered {
		flag = 1
	}
	body := fmt.Sprintf(`# HELP regalia_audit_trail_lines Complete lines in the trail file.
# TYPE regalia_audit_trail_lines gauge
regalia_audit_trail_lines{trail=%[1]q} %[2]d
# HELP regalia_audit_trail_committed Lines the collector has committed.
# TYPE regalia_audit_trail_committed gauge
regalia_audit_trail_committed{trail=%[1]q} %[3]d
# HELP regalia_audit_trail_backlog Lines not yet committed at the collector.
# TYPE regalia_audit_trail_backlog gauge
regalia_audit_trail_backlog{trail=%[1]q} %[4]d
# HELP regalia_audit_trail_tampered 1 when the file no longer holds what the collector committed: shipping stopped.
# TYPE regalia_audit_trail_tampered gauge
regalia_audit_trail_tampered{trail=%[1]q} %[5]d
`, trail, total, committed, saturatingBacklog(total, committed), flag)
	if ok {
		body += fmt.Sprintf("# HELP regalia_audit_trail_last_success_seconds When a pass last committed everything.\n# TYPE regalia_audit_trail_last_success_seconds gauge\nregalia_audit_trail_last_success_seconds{trail=%q} %d\n", trail, time.Now().Unix())
	}
	return replaceFile(path, []byte(body))
}

// replaceFile writes path whole (write, fsync, rename, and a sync of the parent directory),
// 0644, so no reader sees half of it, and the rename's entry stands when the power fails: a
// lost entry leaves the older file standing — the head's older mark, the pending record's older
// state, and for the hold its absence, the one that lets the prune run over the receipts — so
// the sync stands with the write for every file this keeps, and a failed sync fails the write
// the way a failed rename does: the head and the record are re-written by the pass, and the
// hold's stop retries its write until it stands (errHoldUnwritten).
func replaceFile(path string, body []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(body); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Chmod(0o644); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return err
	}
	return syncFileDirectory(path)
}

// syncFileDirectory fsyncs the directory holding path, so an entry a rename just installed
// stands when the power fails: the directory's entry is the write's half that a power loss
// otherwise takes. A variable, the way trailHoldWrite is one, so a test can fail it
// deterministically: a failing sync is not a failure a test can make on its own.
var syncFileDirectory = func(path string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// errHoldUnwritten: a stop that ended before its prune hold stood — the context of a running
// shipper, or the one pass of -owner-step — is not the exit the unit does not restart: it
// exits 1, the unit restarts it, the next run stops again, and writes the hold before its own
// exit. It does not wrap the stop's error: wrapped, the stop's error value would follow it into
// the exit mapping, and the exit would be the 3 that stands the stop down without the hold.
var errHoldUnwritten = errors.New("the stop's prune hold is not yet written")

// trailHoldPath is the prune hold's place: beside the head file, in the shipper's own state
// directory. The name is one rule, one place each side: deploy/baremetal/trails.py's prune
// derives the same path (its _prune_hold is this hold's check), and removes nothing while the
// file stands.
func trailHoldPath(head string) string { return head + ".held" }

// writeTrailHold stops the trail's prune for the duration of the shipper's stop, and keeps the
// hold the way the head file and the pending record are kept (write, fsync, rename, and the
// directory's sync), so no reader — the daily prune above all — sees half of it, and its entry
// stands when the power fails. The content names the reason (the stop's error) and the time. It
// is cleared only by a successful pass, where the pending record is removed: a stop writes it,
// a failure leaves it, and a success takes it.
//
// The write stands under the lock the prune's removals stand under too — the exclusive flock on
// the head file's parent directory (deploy/baremetal/trails.py's prune takes it from its hold
// check through its last unlink and the marker install, re-checking the hold under it): a hold
// published after a prune's first check either stands when that prune re-checks, and the prune
// removes nothing, or the prune finished its removals before the hold stood — the limit the
// stop states, a rollback before the shipper's next pass.
func writeTrailHold(path, reason string) error {
	record := struct {
		Reason string `json:"reason"`
		Time   string `json:"time"`
	}{Reason: reason, Time: time.Now().UTC().Format(time.RFC3339)}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(directory.Fd()), syscall.LOCK_UN)
	return replaceFile(path, encoded)
}

// trailHoldWrite is the hold's write, a variable so a test can refuse it deterministically,
// the way handoverPendingSave refuses the record's save: a full state directory is not a
// failure a test can make on its own.
var trailHoldWrite = writeTrailHold

func saturatingBacklog(total, committed uint64) uint64 {
	if committed >= total {
		return 0
	}
	return total - committed
}

// buildSink is the daemon's audit client (cmd/regalia-kms): mutual TLS, pinned roots, no proxy.
func buildSink(collector, stream, certificatePath, keyPath, caPath string) (*audit.HTTPSink, error) {
	certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read collector trust roots: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("collector trust roots contain no usable certificate")
	}
	if err := audit.ValidateSinkURL(collector); err != nil {
		return nil, err
	}
	parsed, _ := url.Parse(collector)
	client, err := audit.NewMTLSHTTPClient(certificate, roots, parsed.Hostname())
	if err != nil {
		return nil, err
	}
	return audit.NewHTTPSink(collector, client, 10*time.Second, stream)
}

// handover is `regalia-audit-ship handover`: before this host's audit client certificate is swapped,
// the old certificate's key signs that its streams continue under the new one, and the new certificate
// presents that to the collector (#291; internal/audit/handover.go). Then swap client.crt and
// client.key, and restart the shippers: their streams, prune markers and receipts carry on.
func handover(arguments []string, out io.Writer) error {
	flags := flag.NewFlagSet("regalia-audit-ship handover", flag.ContinueOnError)
	flags.SetOutput(out)
	collector := flags.String("collector", "", "the audit collector's https origin")
	oldCert := flags.String("old-cert", "", "the certificate being retired (PEM)")
	oldKey := flags.String("old-key", "", "its private key (PEM), which signs the hand-over")
	tlsCert := flags.String("tls-cert", "", "the new client certificate (PEM), which presents it")
	tlsKey := flags.String("tls-key", "", "the new client key (PEM)")
	serverCA := flags.String("server-ca", "", "PEM CA bundle the collector's certificate is verified against")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *collector == "" || *oldCert == "" || *oldKey == "" || *tlsCert == "" || *tlsKey == "" || *serverCA == "" {
		return errors.New("handover needs -collector, -old-cert, -old-key, -tls-cert, -tls-key and -server-ca")
	}
	old, err := tls.LoadX509KeyPair(*oldCert, *oldKey)
	if err != nil {
		return fmt.Errorf("the old certificate and key: %w", err)
	}
	replacement, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
	if err != nil {
		return fmt.Errorf("the new certificate and key: %w", err)
	}
	oldSum, newSum := sha256.Sum256(old.Certificate[0]), sha256.Sum256(replacement.Certificate[0])
	preimage := audit.HandoverPreimage(hex.EncodeToString(oldSum[:]), hex.EncodeToString(newSum[:]))
	signer, ok := old.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("the old key cannot sign")
	}
	var signature []byte
	switch signer.Public().(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(preimage)
		signature, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	case ed25519.PublicKey:
		signature, err = signer.Sign(rand.Reader, preimage, crypto.Hash(0))
	default:
		return errors.New("the old key is neither ECDSA nor Ed25519: the collector verifies only those")
	}
	if err != nil {
		return err
	}
	sink, err := buildSink(*collector, "", *tlsCert, *tlsKey, *serverCA)
	if err != nil {
		return err
	}
	if err := sink.Handover(context.Background(), old.Certificate[0], signature); err != nil {
		return err
	}
	fmt.Fprintf(out, "regalia-audit-ship: the collector continues %x's streams under %x; swap client.crt/client.key and restart the shippers\n", oldSum, newSum)
	return nil
}

// errHandoverPending: this host's certificate changed, and the collector holds nothing for the new one.
var errHandoverPending = errors.New("hand-over pending: this trail shipped under another client certificate, " +
	"and the collector knows nothing for this one; run `regalia-audit-ship handover` first (#291)")

// handoverPending refuses to ship as a new certificate before the hand-over (regalia-kms-51 on #296).
// Shipping first would start the new certificate's own stream, and the collector then refuses every
// hand-over to it. The head file says under which certificate this trail last shipped and how far: if
// that is another certificate, with lines shipped, while the collector has nothing for this one, the
// hand-over has not happened. Nothing is sent; the next pass asks again. (Without a head file there is
// nothing to compare: the operator's `regalia-audit-collector handover -discard-new-streams` recovers.)
//
// A zero position is not proof the hand-over is pending: a hand-over that has reached the collector,
// with the collector's stream for the site empty (it lost everything, or an empty stream file loaded),
// reads the same, and no endpoint of the contract reports the hand-over state (AUDIT-COLLECTOR.md 4.4).
// The refusal stands for both readings, and the state raises a distinct alarm on the same path the
// collector-behind check uses, so the operator sees it in the collector's log and is not stuck on the
// shipper's error — but the alarm is not a refusal: while the state is young, re-raising it every pass
// would alarm on every normal hand-over. It goes once, after the state has been pending for an hour,
// and the hour runs from the first time this shipper saw the state, kept on disk beside the head file
// (handoverPendingRecord), so a shipper that restarts often continues the same hour, and a restart
// after the alarm raises no second one. A report that failed is raised again on later passes until it
// is recorded.
// pendingAlarmReported is one running shipper's memory of the pending record it has already
// raised the alarm for: the state's tie (the head file's certificate and mark, and this
// certificate) and the record's own first seen, so the memory is bound to the exact record on
// disk it was raised for. It is cleared when the pending state ends (the head's own certificate,
// a zero mark, or the collector holding the stream), when the state re-creates the record (the
// head or the certificate changed, or the record went away and is written again), and when the
// record is saved with the alarm recorded (the memory then exists only for a failed save), so a
// new record is reported again; only "save the record I already reported" is skipped. It lives
// for the loop, which is the process, so a report that reached the collector but whose record
// save failed is re-saved on the next pass, not re-raised. A restart is a new loop and a new memory,
// and a report whose response was lost may still reach the collector twice: collector-side
// deduplication is what makes the alarm once-only across a restart (AUDIT-COLLECTOR.md 4.4).
type pendingAlarmReported struct {
	previous  string
	mark      uint64
	identity  string
	firstSeen int64 // the record's first seen: the memory is bound to that exact record
}

func (r *pendingAlarmReported) clear() { *r = pendingAlarmReported{} }

func (r *pendingAlarmReported) is(rec handoverPendingRecord) bool {
	return r.previous == rec.Previous && r.mark == rec.Mark && r.identity == rec.Identity && r.firstSeen == rec.FirstSeen
}

func (r *pendingAlarmReported) set(rec handoverPendingRecord) {
	r.previous, r.mark, r.identity, r.firstSeen = rec.Previous, rec.Mark, rec.Identity, rec.FirstSeen
}

func handoverPending(ctx context.Context, sink audit.TrailSink, o options, head headFile, reported *pendingAlarmReported) error {
	if o.identity == "" {
		return nil
	}
	if head.Identity == "" || head.Identity == o.identity || head.Committed == 0 {
		reported.clear() // the state is not pending: the alarm memory goes with it
		return nil
	}
	position, _, err := sink.CommittedHead(ctx, o.site+"."+o.trail)
	if err != nil {
		return err
	}
	if position != 0 {
		reported.clear() // the collector holds the stream: the state is not pending
		return nil
	}
	recordPath := handoverPendingRecordPath(o.head)
	rec, err := readHandoverPendingRecord(recordPath)
	if err != nil {
		return err
	}
	now := handoverPendingNow().Unix()
	if rec.Previous != head.Identity || rec.Mark != head.Committed || rec.Identity != o.identity {
		// A new state: the head was rewritten, the certificate did, or the record went away and is
		// written again. The hour starts now, and the old record's alarm memory goes with it: a new
		// record is a new state, and is reported again.
		reported.clear()
		rec = handoverPendingRecord{Previous: head.Identity, Mark: head.Committed, Identity: o.identity, FirstSeen: now}
		if err := handoverPendingSave(recordPath, rec); err != nil {
			return fmt.Errorf("the hand-over pending record: %w", err)
		}
	}
	elapsed := now - rec.FirstSeen
	if elapsed < 0 {
		elapsed = 0 // a clock that went back does not shorten the wait
	}
	if !rec.Alarm && elapsed >= int64(pendingAlarmAfter/time.Second) {
		if !reported.is(rec) {
			// Not raised yet by this shipper for this record: raise it. A report that failed sets
			// no memory, so it is raised again on later passes. The record is written Alarm:true
			// only once the report is made, so a failed report is not recorded.
			reason := handoverPendingAlarmReason(o.trail, head.Identity, head.Committed)
			if len(reason) > 512 {
				reason = reason[:512] // a last guard for a name longer than the registry's; the text is built to need no cut
			}
			if err := sink.ReportAlarm(ctx, 0, "", reason); err != nil {
				return fmt.Errorf("%w (and the alarm could not be raised at the collector: %v)", errHandoverPending, err)
			}
			reported.set(rec)
		}
		// Whether the report went now or on an earlier pass, the record is written only after it:
		// a failed save leaves Alarm:false on disk and is retried on the next pass, without the
		// report being raised again.
		rec.Alarm = true
		if err := handoverPendingSave(recordPath, rec); err != nil {
			return fmt.Errorf("the hand-over pending record: %w", err)
		}
		reported.clear() // the record is saved with the alarm: the memory exists only for a failed save
		return fmt.Errorf("%w (alarm raised at the collector)", errHandoverPending)
	}
	return errHandoverPending
}

// handoverPendingAlarmReason is the pending state's alarm reason, built in one place so the
// alarm's 512-byte bound is tested on the text it actually builds, before any cut: for the
// longest trail name the registry holds, a full 64-hex identity, and the largest mark, the whole
// text — the state, the remedy, and the remedy's condition with its pointer — is within the
// bound. The cut in handoverPending is a last guard for a name longer than the registry's.
func handoverPendingAlarmReason(trail, identity string, mark uint64) string {
	return fmt.Sprintf("the trail %s shipped under certificate %s (head file: line %d confirmed), and the collector knows nothing for this one: the stream is empty at the collector — the hand-over is pending (run regalia-audit-ship handover), or the collector lost the stream: restore it from its backup, or set the head file to this certificate with committed 0, which works only while the trail holds line 1 (AUDIT-COLLECTOR.md 4.4)", trail, identity, mark)
}

// handoverPendingNow is the clock the pending state's hour is measured on. A variable so a test
// can move time without sleeping.
var handoverPendingNow = time.Now

// handoverPendingSave is the pending record's save. A variable so a test can refuse it
// deterministically: the save's failure used to be a directory mode, and a root runner
// ignores modes.
var handoverPendingSave = writeHandoverPendingRecord

// pendingAlarmAfter is how long the shipper waits in the pending state before its alarm goes.
const pendingAlarmAfter = time.Hour

// errPendingRecordCorrupt: the pending record is present, but is not one this shipper wrote:
// unreadable, not a regular file, larger than its bound, not its JSON, or a field that is not
// a value. The pass that finds it is refused and the shipper stops (exit 3), the way a corrupt
// head file does: the record is the shipper's own memory of the state's hour and alarm, and a
// corrupt one is not one to retry around, and not one to forget — forgetting would start the
// hour again, and delay the alarm.
var errPendingRecordCorrupt = errors.New("the hand-over pending record is corrupt: it is not one this shipper wrote")

// handoverPendingRecord is the shipper's own memory of the pending state, kept on disk beside the
// head file: the state it was written for (the head file's certificate and mark, and this
// certificate), the first time this shipper saw it, and whether its alarm went and was recorded.
// The state is the three-way tie: a record that names any other state is not this state's, and
// the hour for this one starts again.
type handoverPendingRecord struct {
	Previous  string `json:"previous"`   // the certificate the head file recorded
	Mark      uint64 `json:"mark"`       // the head file's committed line
	Identity  string `json:"identity"`   // this shipper's certificate
	FirstSeen int64  `json:"first_seen"` // unix seconds
	Alarm     bool   `json:"alarm"`      // the alarm went, and was recorded here
}

// handoverPendingRecordPath is the record's place: beside the head file, in the shipper's own
// state directory.
func handoverPendingRecordPath(head string) string { return head + ".handover-pending.json" }

// readHandoverPendingRecord is the record, or its absence (a new state, no error). A record that
// is present but unreadable, not regular, larger than its bound, not its JSON, or with a field
// that is not a value — null and an absent field both decode to nothing without an error, and
// nothing like that is one this shipper wrote — is errPendingRecordCorrupt: refused before
// anything moves, and kept, not overwritten.
func readHandoverPendingRecord(path string) (handoverPendingRecord, error) {
	raw, err := readRegular(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return handoverPendingRecord{}, nil
	}
	if err != nil {
		return handoverPendingRecord{}, fmt.Errorf("%w: %s: %v", errPendingRecordCorrupt, path, err)
	}
	var body struct {
		Previous  *string `json:"previous"`
		Mark      *uint64 `json:"mark"`
		Identity  *string `json:"identity"`
		FirstSeen *int64  `json:"first_seen"`
		Alarm     *bool   `json:"alarm"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return handoverPendingRecord{}, fmt.Errorf("%w: %s", errPendingRecordCorrupt, path)
	}
	// A second value after the record — anything but trailing whitespace — is not one this shipper
	// wrote. `More()` alone would miss a stray `]` or `}`, so the next decode must be io.EOF.
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return handoverPendingRecord{}, fmt.Errorf("%w: %s", errPendingRecordCorrupt, path)
	}
	if body.Previous == nil || body.Mark == nil || body.Identity == nil || body.FirstSeen == nil || body.Alarm == nil ||
		*body.Previous == "" || *body.Identity == "" || *body.Mark == 0 || *body.FirstSeen <= 0 {
		return handoverPendingRecord{}, fmt.Errorf("%w: %s", errPendingRecordCorrupt, path)
	}
	return handoverPendingRecord{Previous: *body.Previous, Mark: *body.Mark, Identity: *body.Identity, FirstSeen: *body.FirstSeen, Alarm: *body.Alarm}, nil
}

// writeHandoverPendingRecord keeps the record the way the head file is kept (write, fsync, rename,
// the same owner and modes), so a reader never sees half of it, and a restart reads what a
// crashed pass left behind.
func writeHandoverPendingRecord(path string, rec handoverPendingRecord) error {
	encoded, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return replaceFile(path, encoded)
}

// errHeadFileCorrupt: the head file is present, but is not one this shipper wrote: unreadable,
// not a regular file, larger than its bound, not its JSON, a committed that is not a value —
// null, or the field absent — or naming another trail or stream.
// The pass that finds it is refused and the shipper stops (exit 3), the way a tampered trail
// does: the mark is the trail's own memory of what the collector confirmed, and a corrupt one
// is not one to forget, and the pass that would have rewritten it over is the one that stops.
var errHeadFileCorrupt = errors.New("the trail's head file is corrupt: it is not one this shipper wrote")

// headFile is the shipper's own record of a trail's shipping: the client certificate it last
// shipped under, the trail and stream it is for, and the line the collector confirmed then
// (the trail's own mark, for the collector-behind check in internal/audit/trail_recovery.go).
type headFile struct {
	Identity  string `json:"identity"`
	Trail     string `json:"trail"`
	Stream    string `json:"stream"`
	Committed uint64 `json:"committed"`
}

// readHeadFile is the trail's own mark, from the head file. A missing file holds no mark (the
// collector has never confirmed a line of the trail), and the check is off: the mark is the
// shipper's own word, and whoever can write the state directory can lower or remove it
// (LIMITATIONS.md). A file that is present but unreadable, not regular, not its JSON, without
// an explicit committed — null and an absent field both decode to zero without an error, and a
// zero like that is not a mark, while an explicit zero is the head's own first state — or for
// another trail or stream is errHeadFileCorrupt: refused before anything moves, and kept,
// not overwritten. handoverPending and the trail's mark take the file from one reading.
func readHeadFile(path, trail, stream string) (headFile, error) {
	if path == "" {
		return headFile{}, nil
	}
	raw, err := readRegular(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return headFile{}, nil
	}
	if err != nil {
		return headFile{}, fmt.Errorf("%w: %s: %v", errHeadFileCorrupt, path, err)
	}
	// The pointer is the test: a committed that is null, or absent, holds no value, and the
	// plain field would decode either to zero without a word. writeHead always writes one.
	var body struct {
		Identity  string  `json:"identity"`
		Trail     string  `json:"trail"`
		Stream    string  `json:"stream"`
		Committed *uint64 `json:"committed"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Committed == nil || body.Trail != trail || body.Stream != stream {
		return headFile{}, fmt.Errorf("%w: %s", errHeadFileCorrupt, path)
	}
	return headFile{Identity: body.Identity, Trail: body.Trail, Stream: body.Stream, Committed: *body.Committed}, nil
}

// membershipManifest is the chain's last manifest, verified from the pinned root, for the owner's
// step: no gate, no boot session, and the file held to what the gate holds it to
// (admission.ReadVerifiedTip), as the daemon's collector recovery takes it. A node that no longer
// counts in the membership recovers nothing: its trails are evidence, not a stream to continue.
func membershipManifest(o options) (map[string]any, error) {
	if o.nodeID == "" {
		return nil, errors.New("-node-id is needed for the owner's step")
	}
	if o.membershipChain == "" {
		return nil, errors.New("-membership-chain is needed for the owner's step")
	}
	rootPath := o.membershipRoot
	if rootPath == "" {
		rootPath = membership.RootKeyPath
	}
	root, _, err := membership.LoadRoot(os.ReadFile, rootPath)
	if err != nil {
		return nil, fmt.Errorf("membership root: %w", err)
	}
	owner, err := chainOwner(o.chainOwner)
	if err != nil {
		return nil, err
	}
	manifest, err := admission.ReadVerifiedTip(o.membershipChain, owner, root)
	if err != nil {
		return nil, fmt.Errorf("membership chain: %w", err)
	}
	nodes, err := membership.Validate(manifest)
	if err != nil {
		return nil, fmt.Errorf("membership manifest: %w", err)
	}
	node, has := nodes[o.nodeID]
	if !has || membership.NotCounting(fmt.Sprint(node["state"])) {
		return nil, fmt.Errorf("%s does not count under membership epoch %v: it recovers nothing", o.nodeID, manifest["epoch"])
	}
	return manifest, nil
}

// chainOwner resolves the chain file's owner name to a uid. A variable so a test can resolve a
// name without the host's user database.
var chainOwner = func(name string) (uint32, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("the membership chain's owner %q is not a user on this host", name)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("the membership chain's owner %q has no numeric uid", name)
	}
	return uint32(uid), nil
}

// recoverySink is what the owner's step and its request read of the collector: its position,
// the certificate it presents, and this host's own client certificate.
type recoverySink interface {
	audit.TrailSink
	CollectorCertificateSHA256(context.Context) (string, error)
	ClientCertificateSHA256() string
}

// trailStanding is the host's own reading beside the collector: the step's fields that do not
// depend on how far the two sides reach. The previous client certificate is the one the head
// file shipped under ("unknown" when it names none): the statement binds it, so a rotation
// without a hand-over shows in what the owner signs.
func trailStanding(sink recoverySink, o options, collectorCert string, head headFile) audit.TrailStanding {
	previous := "unknown"
	if head.Identity != "" {
		previous = head.Identity
	}
	return audit.TrailStanding{
		NodeID:                   o.nodeID,
		Site:                     o.site,
		Trail:                    o.trail,
		CollectorOrigin:          strings.TrimSuffix(o.collector, "/"),
		CollectorCertSHA256:      collectorCert,
		ClientCertSHA256:         sink.ClientCertificateSHA256(),
		PreviousClientCertSHA256: previous,
	}
}

// checkTrailRecovery checks the owner's signed step against what this host reads: the manifest,
// the collector's origin and certificate, this host's client certificate, the certificate the
// trail's mark was written under, and the hour. It returns the step and the collector
// certificate it bound to, which the pass then pins to (PinnedTo): the statement named that
// certificate, and no other may answer the pass.
func checkTrailRecovery(ctx context.Context, sink recoverySink, o options, head headFile) (*audit.TrailRecovery, string, error) {
	manifest, err := membershipManifest(o)
	if err != nil {
		return nil, "", err
	}
	collectorCert, err := sink.CollectorCertificateSHA256(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("collector certificate: %w: %w", audit.ErrCollectorUnreachable, err)
	}
	raw, err := readRegular(o.ownerStep, 32<<10)
	if err != nil {
		return nil, "", fmt.Errorf("the signed step: %w", err)
	}
	step, err := audit.CheckTrailRecovery(manifest, raw, trailStanding(sink, o, collectorCert, head), time.Now())
	if err != nil {
		return nil, "", err
	}
	return step, collectorCert, nil
}

// writeTrailRecoveryRequest writes what the owner is to sign for a collector behind the trail's
// own mark: the statement's every field but the two times, which are the owner's machine's. It
// sends no event and changes neither side, and it reads the collector on a connection already
// pinned to the certificate the statement names (run). The owner signs it off the nodes
// (owner.py sign-trail-recovery), and the node checks it and re-ships from where it names
// (-owner-step).
func writeTrailRecoveryRequest(ctx context.Context, sink recoverySink, o options, head headFile, collectorCert string, out io.Writer) error {
	manifest, err := membershipManifest(o)
	if err != nil {
		return err
	}
	if head.Committed == 0 {
		return errors.New("the shipper's head file holds no mark: the collector never confirmed a line of this trail, so there is no recovery to request")
	}
	position, hash, err := sink.CommittedHead(ctx, o.site+"."+o.trail)
	if err != nil {
		return fmt.Errorf("collector position: %w: %w", audit.ErrCollectorUnreachable, err)
	}
	// The head records another certificate: the trail's client certificate turned over. A
	// hand-over that has reached the collector keeps the stream under the line's first
	// identity, and this certificate reads its position (handover.go), as handoverPending's
	// test for the pass: the collector-behind check stopped the pass before writeHead wrote
	// the head down under this one, so the head still says what the trail last shipped under,
	// and the statement binds both — the certificate the shipper presents, and the one the
	// head records. The collector holding nothing for this certificate is a hand-over that
	// has not happened: refused, as before.
	if head.Identity != "" && head.Identity != o.identity && position == 0 {
		return errors.New("the head file records this trail shipping under another client certificate than this shipper's, and the collector holds nothing for this one: hand the stream over to this one first (AUDIT-COLLECTOR.md, 4.3) before a recovery is requested")
	}
	if position >= head.Committed {
		return fmt.Errorf("the collector holds line %d and the mark records %d: it lost none it confirmed, so no statement is needed", position, head.Committed)
	}
	// A collector that stands behind the prune marker lost lines the host no longer holds: no
	// statement can cover them, and the pass will refuse them as tampering. Say so now, where
	// the owner can still act on the collector. Only an absent marker skips the check: a marker
	// that is present but readRegular refuses is refused here, as openSegmentsOnce refuses it,
	// and not an absence to paper over — the owner would otherwise sign a statement the pass
	// then cannot act on.
	marker, markerErr := readRegular(o.path+".pruned", 4096)
	if markerErr != nil {
		if !errors.Is(markerErr, os.ErrNotExist) {
			return fmt.Errorf("the prune marker: %w", markerErr)
		}
	} else {
		decoder := json.NewDecoder(bytes.NewReader(marker))
		decoder.DisallowUnknownFields()
		var start audit.TrailStart
		if err := decoder.Decode(&start); err != nil || start == (audit.TrailStart{}) {
			return fmt.Errorf("%w: %s.pruned is not a prune marker", audit.ErrTrailTampered, o.path)
		}
		if start.Sequence > 0 && position < start.Sequence {
			return fmt.Errorf("the collector holds line %d and the trail was pruned through line %d: the lost lines are gone from the host, and no statement covers them: that is an incident, not a recovery", position, start.Sequence)
		}
	}
	statement := audit.TrailRecoveryStatement(trailStanding(sink, o, collectorCert, head), manifest, head.Committed, position, hash)
	file, err := os.OpenFile(o.recoveryRequest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("the request: %w", err)
	}
	_, writeErr := file.Write(append(membership.Canonical(statement), '\n'))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("the request: %w", err)
	}
	fmt.Fprintf(out, "the trail's own mark records line %d acknowledged; the collector holds line %d\n", head.Committed, position)
	fmt.Fprintf(out, "collector certificate: %s\n", collectorCert)
	fmt.Fprintf(out, "WRITTEN: %s. Nothing was sent. The owner signs it off the nodes: owner.py sign-trail-recovery\n", o.recoveryRequest)
	return nil
}

// certificateIdentity is how the collector names this host: the SHA-256 of its client certificate's DER.
func certificateIdentity(path string) (string, error) {
	return audit.CollectorCertificateIdentity(path)
}
