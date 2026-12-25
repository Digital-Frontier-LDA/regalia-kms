package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
)

// fakeSink is a collector that holds `head` lines, or is unreachable.
type fakeSink struct {
	head        uint64
	hash        string
	unreachable bool
	alarms      []string
	sends       int
	sent        []string
}

func (sink *fakeSink) Send(_ context.Context, event audit.Event) error {
	sink.sends++
	sink.sent = append(sink.sent, event.Hash)
	return nil
}
func (sink *fakeSink) CommittedHead(context.Context, string) (uint64, string, error) {
	if sink.unreachable {
		return 0, "", audit.ErrSinkUnavailable
	}
	return sink.head, sink.hash, nil
}
func (sink *fakeSink) ReportAlarm(_ context.Context, _ uint64, _ string, reason string) error {
	sink.alarms = append(sink.alarms, reason)
	return nil
}

func TestATamperedTrailStopsTheLoopAndSaysSoInTheMetrics(t *testing.T) {
	dir := t.TempDir()
	o := options{trail: "sync", path: filepath.Join(dir, "missing.jsonl"), site: "sitea", metrics: filepath.Join(dir, "sync.prom"), interval: time.Hour}
	sink := &fakeSink{head: 4, hash: "sha256:" + strings.Repeat("ab", 32)}
	done := make(chan error, 1)
	go func() { done <- loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}) }()
	select {
	case err := <-done:
		if !errors.Is(err, audit.ErrTrailTampered) {
			t.Fatalf("the loop ended with %v, want ErrTrailTampered (exit %d)", err, exitTampered)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the loop kept going on a trail the collector holds 4 lines of and the host none")
	}
	if len(sink.alarms) != 1 || sink.sends != 0 {
		t.Fatalf("%d alarms, %d sends", len(sink.alarms), sink.sends)
	}
	metrics, err := os.ReadFile(o.metrics)
	if err != nil || !strings.Contains(string(metrics), `regalia_audit_trail_tampered{trail="sync"} 1`) {
		t.Fatalf("metrics: %s %v", metrics, err)
	}
}

func TestAnUnreachableCollectorIsRetriedNotStopped(t *testing.T) {
	dir := t.TempDir()
	o := options{trail: "sync", path: filepath.Join(dir, "missing.jsonl"), site: "sitea", metrics: filepath.Join(dir, "sync.prom"), interval: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	if err := loop(ctx, &fakeSink{unreachable: true}, o, &out, audit.TrailRecord{}); err != nil {
		t.Fatalf("the loop stopped on an unreachable collector: %v", err)
	}
	if strings.Count(out.String(), "retrying") < 2 {
		t.Fatalf("not retried: %s", out.String())
	}
	metrics, _ := os.ReadFile(o.metrics)
	if !strings.Contains(string(metrics), `regalia_audit_trail_tampered{trail="sync"} 0`) || strings.Contains(string(metrics), "last_success") {
		t.Fatalf("metrics: %s", metrics)
	}
}

func TestTheTrailIsNeverReadThroughALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrail(link); err == nil {
		t.Fatal("the trail was read through a symlink")
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrail(filepath.Join(dir, "d")); err == nil {
		t.Fatal("a directory was read as a trail")
	}
}

func TestTheStreamMustBeASiteTheCollectorAccepts(t *testing.T) {
	err := run([]string{"-trail", "sync", "-path", "p", "-collector", "https://c", "-site", "a/b", "-tls-cert", "c", "-tls-key", "k", "-server-ca", "ca"}, os.Stderr)
	if err == nil || !strings.Contains(err.Error(), "not a site the collector accepts") {
		t.Fatalf("%v", err)
	}
}

// TestAHeadFileWithANullCommittedIsCorrupt: a committed that is null decodes to zero without an
// error in a plain field, and is not a mark the shipper wrote: the file is refused and kept, the
// way every other bad head is. An explicit zero is different: it is the head's own first state,
// and a missing file holds no mark at all.
func TestAHeadFileWithANullCommittedIsCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sync.head.json")
	body := fmt.Sprintf(`{"identity":%q,"trail":"sync","stream":"sitea.sync","committed":null,"archives":[]}`, strings.Repeat("aa", 32))
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readHeadFile(path, "sync", "sitea.sync"); err == nil || !errors.Is(err, errHeadFileCorrupt) {
		t.Fatalf("a head file whose committed is null: %v, want errHeadFileCorrupt", err)
	}
	if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, []byte(body)) {
		t.Fatalf("the refused head file was touched: %q %v", raw, err)
	}
	// An explicit zero is the head's own first state, and a missing file holds no mark.
	if err := os.WriteFile(path, []byte(strings.Replace(body, ":null", ":0", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if head, err := readHeadFile(path, "sync", "sitea.sync"); err != nil || head.Committed != 0 {
		t.Fatalf("an explicit committed of zero: %v %v, want the zero mark", head, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if head, err := readHeadFile(path, "sync", "sitea.sync"); err != nil || head.Committed != 0 {
		t.Fatalf("a missing head file: %v %v, want no mark", head, err)
	}
}

// TestAHeadFileWithNoCommittedFieldIsCorrupt: a head file that names no committed at all decodes
// to zero without an error, and is not one the shipper wrote: refused, and kept.
func TestAHeadFileWithNoCommittedFieldIsCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sync.head.json")
	body := fmt.Sprintf(`{"identity":%q,"trail":"sync","stream":"sitea.sync","archives":[]}`, strings.Repeat("aa", 32))
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readHeadFile(path, "sync", "sitea.sync"); err == nil || !errors.Is(err, errHeadFileCorrupt) {
		t.Fatalf("a head file with no committed field: %v, want errHeadFileCorrupt", err)
	}
	if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, []byte(body)) {
		t.Fatalf("the refused head file was touched: %q %v", raw, err)
	}
}

// TestARotatedAndPrunedTrailShipsTheSameEvents runs the real trails.py: it writes a trail that rotates,
// and prunes it with the head file this shipper writes. At each stage the events read from the files
// are the events of the whole trail, hash for hash (#278).
func TestARotatedAndPrunedTrailShipsTheSameEvents(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		if expect := os.Getenv("REGALIA_EXPECT_PYTHON"); expect != "" && expect != "0" {
			t.Fatal("REGALIA_EXPECT_PYTHON is set, but python3 is not on PATH")
		}
		t.Skip("python3 is not installed")
	}
	_, here, _, _ := runtime.Caller(0)
	baremetal := filepath.Join(filepath.Dir(here), "..", "..", "deploy", "baremetal")
	dir := t.TempDir()
	path := filepath.Join(dir, "sync-audit.jsonl")
	trails := func(script string, args ...string) string {
		t.Helper()
		argv := append([]string{"-Es", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import trails\n" + script, baremetal}, args...)
		output, err := exec.Command(python, argv...).CombinedOutput()
		if err != nil {
			t.Fatalf("trails.py: %v: %s", err, output)
		}
		return strings.TrimSpace(string(output))
	}
	trails("trails.ROTATE_BYTES = 500\nfor i in range(30): trails.append(sys.argv[2], {'event': 'sync-pull', 'outcome': 'ALLOW', 'i': i}, now=lambda: 1790000000 + i)", path)

	// The whole trail, as one chain: the archives in order, then the current file.
	names, _ := filepath.Glob(path + ".*")
	sort.Strings(names)
	var whole []byte
	archives := 0
	for _, name := range append(names, path) {
		if name != path && !archiveSuffix.MatchString(strings.TrimPrefix(name, path)) {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		whole = append(whole, data...)
		if name != path {
			archives++
		}
	}
	events, err := audit.TrailEvents("sync", whole)
	if err != nil || len(events) != 30 || archives < 3 {
		t.Fatalf("the trail is not one chain of 30 over 3 or more archives: %d events, %d archives, %v", len(events), archives, err)
	}
	first2, _ := os.ReadFile(names[0])
	second, _ := os.ReadFile(names[1])
	committed := uint64(bytes.Count(first2, []byte("\n")) + bytes.Count(second, []byte("\n"))) // the collector holds two archives

	// A collector that holds the first two archives and signs receipts as the real one does. A pass whose
	// sends all fail writes no head file; the next one commits everything and receipts every archive.
	head := filepath.Join(dir, "sync.head.json")
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	identity := strings.Repeat("cd", 32)
	sink := &receiptSink{fakeSink: fakeSink{head: committed, hash: events[committed-1].Hash}, key: private, identity: identity,
		stream: "sitea.sync", events: events, refuseSends: true}
	o := options{trail: "sync", path: path, site: "sitea", head: head, identity: identity, interval: time.Hour, once: true}
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); err == nil {
		t.Fatal("a pass whose sends all fail reported success")
	}
	if _, err := os.Stat(head); err == nil {
		t.Fatal("a failed pass wrote a head file")
	}
	sink.refuseSends = false
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); err != nil {
		t.Fatal(err)
	}
	if want := events[committed:]; len(sink.sent) != len(want) || sink.sent[0] != want[0].Hash || sink.sent[len(want)-1] != want[len(want)-1].Hash {
		t.Fatalf("the pass sent %d events, not the %d after the collector's head", len(sink.sent), len(want))
	}
	// The real trails.py checks each receipt (Go's ReceiptPreimage, signed here) and removes every archive.
	pinned := hex.EncodeToString(public)
	if removed := trails("print(trails.prune(sys.argv[2], sys.argv[3], 'sync', 'sitea', sys.argv[4], [sys.argv[5]]))", path, head, identity, pinned); removed != strconv.Itoa(archives) {
		t.Fatalf("prune removed %s archives, not the %d the collector receipted", removed, archives)
	}
	marker, err := os.ReadFile(path + ".pruned")
	if err != nil {
		t.Fatal(err)
	}
	var start audit.TrailStart
	if err := json.Unmarshal(marker, &start); err != nil {
		t.Fatal(err)
	}
	committed = start.Sequence
	if start.EventHash != events[committed-1].Hash {
		t.Fatal("the marker's event hash is not the collector's (receipted) event at that line")
	}
	trails("print(trails.verify_trail(sys.argv[2])['chained'])", path)

	// From the marker: the same events, hash for hash, as from the first line.
	again := &fakeSink{head: committed, hash: events[committed-1].Hash}
	if err := loop(context.Background(), again, options{trail: "sync", path: path, site: "sitea", interval: time.Hour, once: true}, &bytes.Buffer{}, audit.TrailRecord{}); err != nil {
		t.Fatal(err)
	}
	if len(again.sent) != len(events)-int(committed) {
		t.Fatalf("from the marker %d events were sent, want %d", len(again.sent), len(events)-int(committed))
	}
	for i, hash := range again.sent {
		if hash != events[int(committed)+i].Hash {
			t.Fatalf("line %d rebuilt from the marker is not the line rebuilt from the start", int(committed)+i+1)
		}
	}
}

// TestATrailOfAnySizeShipsInBoundedMemory: the shipper walks a trail line by line (#288, regalia-kms-51:
// a trail larger than a fixed bound must never strand). 4 MiB of chained lines from a generator, not
// a file, pass through the walker; the heap does not grow with them (holding them would take ~24 MiB).
func TestATrailOfAnySizeShipsInBoundedMemory(t *testing.T) {
	generator := &chainedLines{left: 4 << 20}
	walker, err := audit.NewTrailWalker("sync", audit.TrailStart{})
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before, peak runtime.MemStats
	runtime.ReadMemStats(&before)
	count := 0
	err = walker.Feed(generator, false, func(audit.Event) error {
		count++
		if count%5000 == 0 {
			var now runtime.MemStats
			runtime.ReadMemStats(&now)
			if now.HeapInuse > peak.HeapInuse {
				peak = now
			}
		}
		return nil
	})
	if err != nil || count < 25000 {
		t.Fatalf("%d lines walked: %v", count, err)
	}
	if grown := int64(peak.HeapInuse) - int64(before.HeapInuse); grown > 4<<20 {
		t.Fatalf("the heap grew by %d MiB walking 4 MiB: the trail is being held", grown>>20)
	}
}

// chainedLines yields lines as trails.append writes them, chained, until left bytes have been read.
type chainedLines struct {
	left    int
	seq     int
	prev    string
	pending []byte
}

func (g *chainedLines) Read(p []byte) (int, error) {
	if len(g.pending) == 0 {
		if g.left <= 0 {
			return 0, io.EOF
		}
		g.seq++
		line := fmt.Sprintf(`{"at":%d,"event":"sync-pull","outcome":"ALLOW","peer":"node-b","prev":%q,"seq":%d}`+"\n", 1790000000+g.seq, g.prev, g.seq)
		sum := sha256.Sum256([]byte(line))
		g.prev, g.pending = hex.EncodeToString(sum[:]), []byte(line)
		g.left -= len(line)
	}
	n := copy(p, g.pending)
	g.pending = g.pending[n:]
	return n, nil
}

// receiptSink is a collector that also signs receipts, as internal/audit/collector.go does.
type receiptSink struct {
	fakeSink
	key         ed25519.PrivateKey
	identity    string
	stream      string
	events      []audit.Event
	refuseSends bool
}

func (sink *receiptSink) Send(ctx context.Context, event audit.Event) error {
	if sink.refuseSends {
		return audit.ErrSinkUnavailable
	}
	return sink.fakeSink.Send(ctx, event)
}

func (sink *receiptSink) Receipt(_ context.Context, sequence uint64) (audit.Receipt, error) {
	event := sink.events[sequence-1]
	var detail struct {
		LineSHA256 string `json:"line_sha256"`
	}
	if err := json.Unmarshal(event.Detail, &detail); err != nil {
		return audit.Receipt{}, err
	}
	chain := audit.LineChainStart
	for _, earlier := range sink.events[:sequence] {
		var d struct {
			LineSHA256 string `json:"line_sha256"`
		}
		_ = json.Unmarshal(earlier.Detail, &d)
		chain = audit.LineChain(chain, d.LineSHA256)
	}
	signature := ed25519.Sign(sink.key, audit.ReceiptPreimage(sink.identity, sink.stream, sequence, event.Hash, detail.LineSHA256, chain))
	return audit.Receipt{Sequence: sequence, EventHash: event.Hash, LineSHA256: detail.LineSHA256, LineChain: chain, Signature: hex.EncodeToString(signature)}, nil
}

func TestAPruneAheadOfTheCollectorIsTampering(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sync-audit.jsonl")
	marker := `{"seq":10,"sequence":10,"event_hash":"sha256:` + strings.Repeat("ab", 32) + `","line_sha256":"` + strings.Repeat("cd", 32) + `","timestamp":1790000000,"line_chain":"` + strings.Repeat("ef", 32) + `"}`
	if err := os.WriteFile(path+".pruned", []byte(marker), 0o644); err != nil {
		t.Fatal(err)
	}
	o := options{trail: "sync", path: path, site: "sitea", interval: time.Hour}
	sink := &fakeSink{head: 4, hash: "sha256:" + strings.Repeat("ef", 32)}
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); !errors.Is(err, audit.ErrTrailTampered) || len(sink.alarms) != 1 || !strings.Contains(sink.alarms[0], "removed before they shipped") {
		t.Fatalf("a marker past the collector's head: %v, alarms %q", err, sink.alarms)
	}
}

func TestAMarkerThatIsNotOneRaisesTheAlarm(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sync-audit.jsonl")
	if err := os.WriteFile(path+".pruned", []byte(`{"seq":10,"sequence":10,"event_hash":"not a hash","line_sha256":"","timestamp":1,"line_chain":""}`), 0o644); err != nil {
		t.Fatal(err)
	}
	sink := &fakeSink{head: 10, hash: "sha256:" + strings.Repeat("ef", 32)}
	err := loop(context.Background(), sink, options{trail: "sync", path: path, site: "sitea", interval: time.Hour}, &bytes.Buffer{}, audit.TrailRecord{})
	if !errors.Is(err, audit.ErrTrailTampered) || len(sink.alarms) != 1 || sink.sends != 0 {
		t.Fatalf("a forged marker: %v, %d alarms, %d sends", err, len(sink.alarms), sink.sends)
	}
}

// pendingStateScenario is the rotated-certificate state: the trail holds one line, the head file
// records that line shipped under certificate A, and this shipper is B, for which the collector
// knows nothing (position zero). The state is the same answer for two readings — a hand-over that
// has not happened, and one that has, with the collector's stream empty — and no endpoint of the
// contract tells them apart (AUDIT-COLLECTOR.md 4.4).
func pendingStateScenario(t *testing.T) (dir, path, head string, sink *fakeSink) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, "sync-audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"at":1,"event":"e","prev":"","seq":1}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	head = filepath.Join(dir, "sync.head.json")
	if err := os.WriteFile(head, []byte(`{"identity":"`+strings.Repeat("aa", 32)+`","trail":"sync","stream":"sitea.sync","committed":1,"archives":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, path, head, &fakeSink{}
}

// pendingRecordPath is where the shipper keeps the pending state's first seen, beside the head
// file in its own state directory, and the test's way of moving time is through that record: the
// hour runs from what is on disk, not from when the process started.
func pendingRecordPath(head string) string { return head + ".handover-pending.json" }

type pendingRecordFile struct {
	Previous  string `json:"previous"`
	Mark      uint64 `json:"mark"`
	Identity  string `json:"identity"`
	FirstSeen int64  `json:"first_seen"`
	Alarm     bool   `json:"alarm"`
}

// movePendingRecordFirstSeen sets the record's first seen to when. A missing record (on a build
// with no record at all) is written with the state's tie, so the call is uniform either way.
func movePendingRecordFirstSeen(t *testing.T, head string, when time.Time) {
	t.Helper()
	path := pendingRecordPath(head)
	var rec pendingRecordFile
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatalf("the pending record: %v: %s", err, raw)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if rec.Previous == "" {
		rec = pendingRecordFile{Previous: strings.Repeat("aa", 32), Mark: 1, Identity: strings.Repeat("bb", 32)}
	}
	rec.FirstSeen = when.Unix()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestShippingAsANewCertificateWaitsForTheHandover: #296 (regalia-kms-51). The head file says the
// trail shipped its one line under certificate A; this shipper is B, and the collector knows
// nothing for B. Shipping would start B's own stream, and the collector would then refuse every
// hand-over to B: so nothing is sent until the hand-over is made. A normal hand-over is silent —
// the state is under an hour old, no alarm is raised, and when the hand-over completes the pass
// goes on and the record is cleared.
func TestShippingAsANewCertificateWaitsForTheHandover(t *testing.T) {
	_, path, head, sink := pendingStateScenario(t)
	o := options{trail: "sync", path: path, site: "sitea", head: head, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	// pending under an hour: refused, nothing sent, and no alarm
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); !errors.Is(err, errHandoverPending) || sink.sends != 0 || len(sink.alarms) != 0 {
		t.Fatalf("before the hand-over: %v, %d sends, %d alarms", err, sink.sends, len(sink.alarms))
	}
	// the first seen is on disk beside the head file, tied to the state
	raw, err := os.ReadFile(pendingRecordPath(head))
	if err != nil {
		t.Fatalf("the first seen was not kept on disk: %v", err)
	}
	var rec pendingRecordFile
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Previous != strings.Repeat("aa", 32) || rec.Mark != 1 || rec.Identity != o.identity || rec.FirstSeen <= 0 || rec.Alarm {
		t.Fatalf("the pending record is not tied to the state: %s %v", raw, err)
	}
	// the hand-over completes: the collector answers B with the stream's head
	events, _ := audit.TrailEvents("sync", []byte(`{"at":1,"event":"e","prev":"","seq":1}`+"\n"))
	sink.head, sink.hash = 1, events[0].Hash // after the hand-over the collector answers B with A's stream
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); err != nil {
		t.Fatalf("after the hand-over: %v", err)
	}
	// no alarm at all, and the record is cleared when the state ends
	if len(sink.alarms) != 0 {
		t.Fatalf("a normal hand-over raised %d alarms, want none: %q", len(sink.alarms), sink.alarms)
	}
	if _, err := os.Stat(pendingRecordPath(head)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the pending record was not cleared when the hand-over completed: %v", err)
	}
	var written struct{ Identity string }
	if raw, _ := os.ReadFile(head); json.Unmarshal(raw, &written) != nil || written.Identity != o.identity {
		t.Fatalf("the pass under B did not write B's head file: %+v", written)
	}
	o.identity = written.Identity // the same certificate as the head file: never in the way
	if err := loop(context.Background(), &fakeSink{head: 1, hash: events[0].Hash}, o, &bytes.Buffer{}, audit.TrailRecord{}); err != nil {
		t.Fatalf("the head file's own certificate: %v", err)
	}
}

// TestTheHandOverPendingStateRaisesAnAlarm: the head file records the trail shipping under
// another certificate, and the collector holds nothing for this one. The pass refuses to ship,
// as before — a zero position is not proof the hand-over is pending: a hand-over that has
// reached the collector, with the collector's stream for the site empty, reads the same, and no
// endpoint of the contract reports the hand-over state (AUDIT-COLLECTOR.md 4.4). Under an hour
// the pass is silent; past the hour the state raises its distinct alarm once — naming the state
// and the way out, which needs no owner — and later passes raise none.
func TestTheHandOverPendingStateRaisesAnAlarm(t *testing.T) {
	_, path, head, sink := pendingStateScenario(t)
	o := options{trail: "sync", path: path, site: "sitea", head: head, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	// under an hour: refused, and silent
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); !errors.Is(err, errHandoverPending) || sink.sends != 0 || len(sink.alarms) != 0 {
		t.Fatalf("under an hour: %v, %d sends, %d alarms", err, sink.sends, len(sink.alarms))
	}
	// the shipper saw the state past the hour: the record on disk says so
	movePendingRecordFirstSeen(t, head, time.Now().Add(-time.Hour-30*time.Minute))
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if !errors.Is(err, errHandoverPending) || sink.sends != 0 || len(sink.alarms) != 1 {
		t.Fatalf("past the hour: %v, %d sends, %d alarms", err, sink.sends, len(sink.alarms))
	}
	alarm := sink.alarms[0]
	if len(alarm) > 512 {
		t.Fatalf("the alarm is %d bytes, over the 512 bound, and would be truncated: %q", len(alarm), alarm)
	}
	for _, phrase := range []string{strings.Repeat("aa", 32), "empty", "handover", "committed 0", "line 1", "AUDIT-COLLECTOR.md 4.4"} {
		if !strings.Contains(alarm, phrase) {
			t.Fatalf("the alarm does not name the state, the way out, or the remedy's conditions (%q): %q", phrase, alarm)
		}
	}
	if strings.Contains(alarm, "owner") {
		t.Fatalf("the alarm says the owner is needed: %q", alarm)
	}
	// later passes raise none
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); !errors.Is(err, errHandoverPending) || len(sink.alarms) != 1 {
		t.Fatalf("a later pass: %v, %d alarms", err, len(sink.alarms))
	}
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); !errors.Is(err, errHandoverPending) || len(sink.alarms) != 1 {
		t.Fatalf("still pending: %v, %d alarms", err, len(sink.alarms))
	}
}

// TestTheHandOverPendingAlarmReasonFitsTheBound: the reason is built in one place, and the
// bound is tested on the text it actually builds — before any cut — for the worst inputs the
// shipper accepts: the longest trail name the registry holds (deploy/baremetal/trails.py), a
// full 64-hex identity, and the largest mark.
func TestTheHandOverPendingAlarmReasonFitsTheBound(t *testing.T) {
	reason := handoverPendingAlarmReason("recovery-reconcile", strings.Repeat("c3", 32), math.MaxUint64)
	if len(reason) > 512 {
		t.Fatalf("the reason is %d bytes, over the 512 bound, and would be cut: %q", len(reason), reason)
	}
	for _, phrase := range []string{"committed 0", "line 1", "AUDIT-COLLECTOR.md 4.4"} {
		if !strings.Contains(reason, phrase) {
			t.Fatalf("the reason does not hold %q: %q", phrase, reason)
		}
	}
}

// TestARestartDoesNotResetThePendingHour: the first seen is on disk, so a shipper that restarts
// often continues the same hour instead of starting one, and a restart after the alarm raises no
// second one.
func TestARestartDoesNotResetThePendingHour(t *testing.T) {
	_, path, head, sink := pendingStateScenario(t)
	o := options{trail: "sync", path: path, site: "sitea", head: head, identity: strings.Repeat("bb", 32), interval: time.Hour, once: true}
	pass := func() {
		t.Helper()
		err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{})
		if !errors.Is(err, errHandoverPending) || sink.sends != 0 {
			t.Fatalf("the pass: %v, %d sends", err, sink.sends)
		}
	}
	pass() // the first process sees the state
	if len(sink.alarms) != 0 {
		t.Fatalf("the first pass raised %d alarms, want 0", len(sink.alarms))
	}
	// fifty minutes in, the shipper restarted: the hour continues from the record on disk
	movePendingRecordFirstSeen(t, head, time.Now().Add(-50*time.Minute))
	pass()
	if len(sink.alarms) != 0 {
		t.Fatalf("under the hour, the restart raised %d alarms, want 0", len(sink.alarms))
	}
	raw, err := os.ReadFile(pendingRecordPath(head))
	if err != nil {
		t.Fatalf("the record is gone after the restart: %v", err)
	}
	var rec pendingRecordFile
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Alarm {
		t.Fatalf("the restart touched the record's alarm: %s %v", raw, err)
	}
	if rec.FirstSeen > time.Now().Unix()-49*60 {
		t.Fatalf("the restart reset the first seen: %d", rec.FirstSeen)
	}
	// past the hour, the alarm goes, once
	movePendingRecordFirstSeen(t, head, time.Now().Add(-70*time.Minute))
	pass()
	if len(sink.alarms) != 1 {
		t.Fatalf("past the hour: %d alarms, want 1", len(sink.alarms))
	}
	// and a restart after the alarm raises no second one
	pass()
	if len(sink.alarms) != 1 {
		t.Fatalf("a restart after the alarm raised %d alarms, want 1", len(sink.alarms))
	}
}

// TestACorruptPendingRecordFailsClosed: a pending record that is not one this shipper wrote is
// refused before anything is sent or alarmed, and the shipper stops (exit 3), the way a corrupt
// head file does: the record is the shipper's own memory of the state's hour and alarm, and a
// corrupt one is not one to retry around, and not one to forget — forgetting would start the
// hour again, and delay the alarm forever.
func TestACorruptPendingRecordFailsClosed(t *testing.T) {
	dir, path, head, sink := pendingStateScenario(t)
	corrupt := `{"previous": "aa`
	if err := os.WriteFile(pendingRecordPath(head), []byte(corrupt), 0o644); err != nil {
		t.Fatal(err)
	}
	o := options{trail: "sync", path: path, site: "sitea", head: head, identity: strings.Repeat("bb", 32), metrics: filepath.Join(dir, "sync.prom"), interval: time.Hour, once: true}
	err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{})
	if err == nil || errors.Is(err, errHandoverPending) || sink.sends != 0 || len(sink.alarms) != 0 {
		t.Fatalf("a corrupt record: %v, %d sends, %d alarms", err, sink.sends, len(sink.alarms))
	}
	metrics, merr := os.ReadFile(o.metrics)
	if merr != nil || !strings.Contains(string(metrics), `regalia_audit_trail_tampered{trail="sync"} 1`) {
		t.Fatalf("the shipper did not stop: %s %v", metrics, merr)
	}
	if raw, rerr := os.ReadFile(pendingRecordPath(head)); rerr != nil || string(raw) != corrupt {
		t.Fatalf("the corrupt record was touched: %q %v", raw, rerr)
	}
}
