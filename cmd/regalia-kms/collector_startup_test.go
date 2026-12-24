package main

import (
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
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/operations"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// WHETHER THE DAEMON STARTS WHEN THE AUDIT COLLECTOR IS MISSING, UNREACHABLE, OR BACK (regalia-kms-k14e).
//
// run() reaches its audit startup only with a cryptographic token attached, so these tests call the
// same four steps, in run()'s order, on the daemon's own settings: the real sink over mutual TLS,
// against this repository's collector. What an operation meets in the same cases is pinned in
// internal/operations/collector_outage_test.go.

// startupSite is one host's settings and state, and a collector it can reach unless down is set.
type startupSite struct {
	down         atomic.Bool
	collectorURL string
	statePath    string
	settings     config.Config // names no collector until configureCollector
}

func newStartupSite(t *testing.T) *startupSite {
	t.Helper()
	dir := t.TempDir()
	ca := newAuthority(t, "collector-startup-ca")
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := writePair(t, dir, "daemon", ca.issue(t, "sitea-daemon", "spiffe://regalia/node/sitea", false))
	site := &startupSite{statePath: filepath.Join(dir, "policy-state.journal")}
	site.settings = config.Config{AuditJournalPath: filepath.Join(dir, "audit.jsonl"), Site: "sitea",
		TLSCertificatePath: certPath, TLSPrivateKeyPath: keyPath, TLSClientCAPath: caPath}

	collector, err := audit.OpenCollector(filepath.Join(dir, "collector"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = collector.Close() })
	handler := collector.Handler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if site.down.Load() {
			panic(http.ErrAbortHandler) // the connection drops with no answer
		}
		handler.ServeHTTP(writer, request)
	}))
	clients := x509.NewCertPool()
	clients.AddCert(ca.cert)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
		Certificates: []tls.Certificate{ca.issue(t, "collector", "", true)}}
	server.StartTLS()
	t.Cleanup(server.Close)
	site.collectorURL = server.URL
	return site
}

func (site *startupSite) configureCollector() {
	site.settings.AuditSinkURL = site.collectorURL
}

// start is run()'s audit startup: build the sink, reconcile the audit journal, reconcile the policy
// journal, open the recorder.
func (site *startupSite) start(t *testing.T) (*audit.Recorder, error) {
	t.Helper()
	state, err := policy.OpenFileState(site.statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	sink, err := auditSinkFor(site.settings)
	if err != nil {
		t.Fatalf("auditSinkFor: %v: the settings are complete, so this is not the case under test", err)
	}
	if err := audit.ReconcileContinuity(t.Context(), site.settings.AuditJournalPath, sink, site.settings.Site); err != nil {
		return nil, err
	}
	if err := operations.ReconcilePolicyState(t.Context(), state, site.settings.AuditJournalPath, sink, site.settings.Site); err != nil {
		return nil, err
	}
	recorder, err := openAudit(site.settings, sink)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = recorder.Close() })
	return recorder, nil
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

	site.down.Store(false)
	recorder = site.mustStart(t)
	deadline := time.Now().Add(10 * time.Second)
	for recorder.ShippingState().ShippedSequence != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the event queued before the restart never shipped: %+v", recorder.ShippingState())
		}
		time.Sleep(5 * time.Millisecond)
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
