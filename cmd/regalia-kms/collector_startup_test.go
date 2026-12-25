package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/config"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// WHETHER THE DAEMON STARTS WHEN THE AUDIT COLLECTOR IS MISSING, UNREACHABLE, OR BACK (regalia-kms-k14e).
//
// run() reaches its audit startup only with a cryptographic token attached, so these tests call
// startAudit, which is that startup, on the daemon's own settings: the real sink over mutual TLS,
// against this repository's collector. What an operation meets in the same cases is pinned in
// internal/operations/collector_outage_test.go. A collector that lost events is in
// collector_recovery_test.go.

// startupDigests stand for the configured documents' digests.
var startupDigests = audit.RecordDigests{Registry: "sha256:aa", Policy: "sha256:bb", RBAC: "sha256:cc"}

// interceptor sees every request before the collector does; it returns true when it answered the request itself.
type interceptor func(http.ResponseWriter, *http.Request) bool

// startupSite is one host's settings and state, and a collector it can reach unless down is set.
type startupSite struct {
	dir string
	ca  authority
	// The collector that answers now, and its state directory: replaceCollector puts another behind the same address.
	collector    atomic.Pointer[audit.Collector]
	collectorDir string
	// The certificate the collector presents on a new connection.
	presents     atomic.Pointer[tls.Certificate]
	intercept    atomic.Pointer[interceptor]
	down         atomic.Bool
	collectorURL string
	statePath    string
	settings     config.Config // names no collector until configureCollector
}

func newStartupSite(t *testing.T) *startupSite {
	t.Helper()
	dir := t.TempDir()
	// The membership chain is read only from a directory nobody else can write, and CI's umask is 002.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ca := newAuthority(t, "collector-startup-ca")
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := writePair(t, dir, "daemon", ca.issue(t, "sitea-daemon", "spiffe://regalia/node/sitea", false))
	site := &startupSite{dir: dir, ca: ca, statePath: filepath.Join(dir, "policy-state.journal")}
	site.settings = config.Config{AuditJournalPath: filepath.Join(dir, "audit.jsonl"), Site: "sitea",
		TLSCertificatePath: certPath, TLSPrivateKeyPath: keyPath, TLSClientCAPath: caPath}

	site.openCollector(t)
	site.presentNewCertificate(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if site.down.Load() {
			panic(http.ErrAbortHandler) // the connection drops with no answer
		}
		if before := site.intercept.Load(); before != nil && (*before)(writer, request) {
			return
		}
		site.collector.Load().Handler().ServeHTTP(writer, request)
	}))
	clients := x509.NewCertPool()
	clients.AddCert(ca.cert)
	presented := func() *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
			Certificates: []tls.Certificate{*site.presents.Load()}}
	}
	server.TLS = presented()
	server.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return presented(), nil }
	server.StartTLS()
	t.Cleanup(server.Close)
	site.collectorURL = server.URL
	return site
}

// openCollector puts a new, empty collector behind the site's address.
func (site *startupSite) openCollector(t *testing.T) {
	t.Helper()
	site.collectorDir = filepath.Join(t.TempDir(), "collector")
	collector, err := audit.OpenCollector(site.collectorDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = collector.Close() })
	site.collector.Store(collector)
}

func (site *startupSite) presentNewCertificate(t *testing.T) {
	t.Helper()
	certificate := site.ca.issue(t, "collector", "", true)
	site.presents.Store(&certificate)
}

func (site *startupSite) configureCollector() {
	site.settings.AuditSinkURL = site.collectorURL
}

// start is run()'s audit startup, with the policy journal open as run() holds it.
func (site *startupSite) start(t *testing.T) (*audit.Recorder, error) {
	t.Helper()
	state, err := policy.OpenFileState(site.statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	recorder, _, err := startAudit(t.Context(), site.settings, state, startupDigests)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = recorder.Close() })
	return recorder, nil
}

// events is the journal, verified.
func (site *startupSite) events(t *testing.T) []audit.Event {
	t.Helper()
	events, err := audit.VerifyIntegrity(site.settings.AuditJournalPath)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// copyHeld is the collector's stream file: one line per event, the same bytes as the journal's. It is empty when the
// collector has no stream.
func (site *startupSite) copyHeld(t *testing.T) []byte {
	t.Helper()
	streams, err := filepath.Glob(filepath.Join(site.collectorDir, "streams", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(streams) == 0 {
		return nil
	}
	if len(streams) > 1 {
		t.Fatalf("the collector holds %d streams, want at most one: %v", len(streams), streams)
	}
	held, err := os.ReadFile(streams[0])
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// waitUntilShipped waits until the collector has acknowledged through sequence.
func waitUntilShipped(t *testing.T, recorder *audit.Recorder, sequence uint64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for recorder.ShippingState().ShippedSequence < sequence {
		if time.Now().After(deadline) {
			t.Fatalf("event %d never shipped: %+v", sequence, recorder.ShippingState())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (site *startupSite) mustStart(t *testing.T) *audit.Recorder {
	t.Helper()
	recorder, err := site.start(t)
	if err != nil {
		t.Fatalf("the daemon refused to start: %v", err)
	}
	return recorder
}

// recordAuthorized writes the record every allowed operation needs acknowledged before the token is used.
func recordAuthorized(t *testing.T, recorder *audit.Recorder, number int) error {
	t.Helper()
	return recorder.Record(t.Context(), audit.Draft{
		Timestamp: time.Now().UTC(), RequestID: fmt.Sprintf("11111111-1111-4111-8111-%012d", number),
		Principal: "spiffe://regalia/workload/release", Decision: "allow", ObjectID: "release-signing-key",
		Purpose: "release-artifact", Operation: "sign", DeviceID: "hsm-sitea", Outcome: "authorized",
		RegistryDigest: "sha256:aa", PolicyDigest: "sha256:bb", RBACDigest: "sha256:cc",
	}, true)
}

// NO COLLECTOR CONFIGURED: the daemon starts. It is not ready, and the record an operation needs
// acknowledged fails, so it is running and serves nothing.
func TestWithNoCollectorConfiguredTheDaemonStartsButIsNotReady(t *testing.T) {
	recorder := newStartupSite(t).mustStart(t)
	if recorder.Ready(t.Context()) {
		t.Fatal("the audit trail reads as ready with no collector configured")
	}
	if err := recordAuthorized(t, recorder, 1); !errors.Is(err, audit.ErrSinkUnavailable) {
		t.Fatalf("an authorized record with no collector = %v, want audit.ErrSinkUnavailable", err)
	}
}

// CONFIGURED BUT UNREACHABLE: the daemon does not start, on a fresh host or on one with history, and
// leaves no journal behind on the fresh one. REACHABLE AGAIN: the same settings start, and what was
// queued when the last process stopped is shipped.
func TestTheDaemonStartsOnlyWhileItsConfiguredCollectorAnswers(t *testing.T) {
	site := newStartupSite(t)
	site.configureCollector()

	site.down.Store(true)
	if _, err := site.start(t); !errors.Is(err, audit.ErrCollectorUnreachable) {
		t.Fatalf("a first start with the collector unreachable = %v, want audit.ErrCollectorUnreachable", err)
	}
	if _, err := os.Stat(site.settings.AuditJournalPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat of the journal after a refused first start = %v, want fs.ErrNotExist", err)
	}

	site.down.Store(false)
	recorder := site.mustStart(t)
	if err := recordAuthorized(t, recorder, 1); err != nil {
		t.Fatalf("an authorized record with the collector answering: %v", err)
	}

	site.down.Store(true)
	if err := recordAuthorized(t, recorder, 2); !errors.Is(err, audit.ErrSinkUnavailable) {
		t.Fatalf("an authorized record with the collector unreachable = %v, want audit.ErrSinkUnavailable", err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := site.start(t); !errors.Is(err, audit.ErrCollectorUnreachable) {
		t.Fatalf("a restart with the collector unreachable = %v, want audit.ErrCollectorUnreachable", err)
	}

	// The collector is one event behind and lost nothing it confirmed: the daemon starts, records that, and
	// sends the queued event and the record (regalia-kms-l7kx).
	site.down.Store(false)
	recorder = site.mustStart(t)
	waitUntilShipped(t, recorder, 3)
	events := site.events(t)
	if len(events) != 3 || events[2].Operation != "collector-behind" {
		t.Fatalf("the journal holds %d events after the restart, want the 2 authorized ones and one collector-behind record", len(events))
	}
	journal, err := os.ReadFile(site.settings.AuditJournalPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(site.copyHeld(t), journal) {
		t.Fatal("the collector's copy is not the journal")
	}
}

// A JOURNAL WITH EVENTS AND A COLLECTOR THAT HOLDS NONE OF THEM IS REFUSED AT START, even though the
// collector answers: the daemon cannot tell it from a collector that lost its memory. Two ordinary
// histories lead there, and neither is an outage any more, so waiting does not clear them.
func TestAJournalTheCollectorNeverHeldAnyOfIsRefusedAtStart(t *testing.T) {
	refused := func(t *testing.T, site *startupSite) {
		t.Helper()
		_, err := site.start(t)
		if err == nil || !strings.Contains(err.Error(), "collector holds nothing for this stream") {
			t.Fatalf("start = %v, want the refusal of a journal the collector holds nothing of", err)
		}
		if errors.Is(err, audit.ErrCollectorUnreachable) {
			t.Fatalf("a collector that answered is reported as unreachable: %v", err)
		}
	}
	t.Run("a collector configured after the daemon ran without one", func(t *testing.T) {
		site := newStartupSite(t)
		recorder := site.mustStart(t)
		if err := recordAuthorized(t, recorder, 1); !errors.Is(err, audit.ErrSinkUnavailable) {
			t.Fatalf("Record = %v, want audit.ErrSinkUnavailable", err)
		}
		if err := recorder.Close(); err != nil {
			t.Fatal(err)
		}
		site.configureCollector()
		refused(t, site)
	})
	t.Run("a restart after an outage that began before the first acknowledgement", func(t *testing.T) {
		site := newStartupSite(t)
		site.configureCollector()
		recorder := site.mustStart(t)
		site.down.Store(true)
		if err := recordAuthorized(t, recorder, 1); !errors.Is(err, audit.ErrSinkUnavailable) {
			t.Fatalf("Record = %v, want audit.ErrSinkUnavailable", err)
		}
		if err := recorder.Close(); err != nil {
			t.Fatal(err)
		}
		site.down.Store(false)
		refused(t, site)
	})
}
