package main

// THE LOOP AROUND THE TRAIL'S OWNER STEP: the head file's mark is the trail's own, a collector
// behind it is refused with an alarm, and the owner's step is what goes on.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
)

// trailLines writes n chained lines the way trails.append does.
func trailLines(t *testing.T, n int) []byte {
	t.Helper()
	sha256Hex := func(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
	prev := ""
	var lines []byte
	for i := 1; i <= n; i++ {
		line := fmt.Sprintf(`{"at":%d,"event":"sync-pull","outcome":"ALLOW","peer":"node-b","prev":"%s","seq":%d}`+"\n", 1790000000+i, prev, i)
		lines = append(lines, line...)
		prev = sha256Hex([]byte(line))
	}
	return lines
}

// recoveryCollector is a fakeSink that also answers the owner-step's readings of the collector.
type recoveryCollector struct {
	*fakeSink
	collectorCert string
}

func (sink *recoveryCollector) CollectorCertificateSHA256(context.Context) (string, error) {
	return sink.collectorCert, nil
}
func (sink *recoveryCollector) ClientCertificateSHA256() string { return strings.Repeat("cd", 32) }

// verifiedChain is a one-manifest chain file, the membership vector's genesis with this test's
// owner key, beside its root key, as the node publishes it.
func verifiedChain(t *testing.T, dir string) (string, string, ed25519.PrivateKey) {
	t.Helper()
	if err := os.Chmod(dir, 0o755); err != nil { // CI's umask 002 makes it group-writable
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "membership-v5.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	first := document.(map[string]any)["cases"].([]any)[0].(map[string]any)
	if first["current"] != nil || first["accepted"] == nil {
		t.Fatal("the membership vector does not begin with an accepted genesis")
	}
	manifestRaw := first["envelope"].(map[string]any)["manifest"]
	loaded, err := membership.Load(bytes.ReplaceAll(membership.Canonical(manifestRaw), []byte(`"public":`), []byte(`"key":`)), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	manifest := loaded.(map[string]any)
	_, owner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest["owner_keys"].([]any)[0] = map[string]any{"alg": "ed25519", "key": hex.EncodeToString(owner.Public().(ed25519.PublicKey))}
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	message := append([]byte("regalia-membership/v1\x00"), membership.Canonical(manifest)...)
	chain := []any{map[string]any{"manifest": manifest, "signature": map[string]any{
		"signer": "root", "key": hex.EncodeToString(rootPub), "sig": hex.EncodeToString(ed25519.Sign(rootPriv, message)),
	}}}
	chainPath := filepath.Join(dir, "chain.json")
	if err := os.WriteFile(chainPath, membership.Canonical(chain), 0o644); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(dir, "root-key.json")
	if err := os.WriteFile(rootPath, membership.Canonical(hex.EncodeToString(rootPub)), 0o644); err != nil {
		t.Fatal(err)
	}
	return chainPath, rootPath, owner
}

// behindTrailHost is a host with a five-line trail, a head file that records all five confirmed,
// and a collector that holds two of them.
func behindTrailHost(t *testing.T) (options, *recoveryCollector, []audit.Event, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sync.jsonl")
	five := trailLines(t, 5)
	if err := os.WriteFile(path, five, 0o644); err != nil {
		t.Fatal(err)
	}
	events, err := audit.TrailEvents("sync", five)
	if err != nil {
		t.Fatal(err)
	}
	identity := strings.Repeat("aa", 32)
	head := filepath.Join(dir, "sync.head.json")
	if err := os.WriteFile(head, []byte(fmt.Sprintf(`{"identity":%q,"trail":"sync","stream":"sitea.sync","committed":5,"archives":[]}`, identity)), 0o644); err != nil {
		t.Fatal(err)
	}
	o := options{trail: "sync", path: path, site: "sitea", collector: "https://collector:8443", head: head, identity: identity,
		interval: time.Hour, once: true}
	sink := &recoveryCollector{fakeSink: &fakeSink{head: 2, hash: events[1].Hash}, collectorCert: strings.Repeat("ab", 32)}
	return o, sink, events, head
}

func TestTheLoopRefusesACollectorBehindTheTrailsOwnMark(t *testing.T) {
	o, sink, _, _ := behindTrailHost(t)
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if !errors.Is(err, audit.ErrTrailCollectorBehind) || sink.sends != 0 || len(sink.alarms) != 1 {
		t.Fatalf("a collector behind the trail's own mark: %v, %d sends, %d alarms", err, sink.sends, len(sink.alarms))
	}
	if !strings.Contains(sink.alarms[0], "lost lines it confirmed") {
		t.Fatalf("the alarm: %q", sink.alarms[0])
	}
}

// TestTheServiceModeLoopStopsOnACollectorBehindTheTrailsOwnMark: the unit runs the loop without
// -once. A collector behind the mark is a stop, not a retry: the loop returns the refusal (the
// exit-3 path), and the metric says the trail is stopped.
func TestTheServiceModeLoopStopsOnACollectorBehindTheTrailsOwnMark(t *testing.T) {
	o, sink, _, _ := behindTrailHost(t)
	o.once = false
	o.metrics = filepath.Join(filepath.Dir(o.head), "sync.prom")
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- loop(ctx, sink, o, &out, audit.TrailRecord{}) }()
	select {
	case err := <-done:
		if !errors.Is(err, audit.ErrTrailCollectorBehind) {
			t.Fatalf("the service-mode loop ended with %v, want ErrTrailCollectorBehind (exit %d)", err, exitTampered)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the service-mode loop kept retrying a collector behind the trail's own mark")
	}
	if sink.sends != 0 || len(sink.alarms) != 1 {
		t.Fatalf("%d sends, %d alarms: the refusal is one alarm, not a flood", sink.sends, len(sink.alarms))
	}
	metrics, err := os.ReadFile(o.metrics)
	if err != nil || !strings.Contains(string(metrics), `regalia_audit_trail_tampered{trail="sync"} 1`) {
		t.Fatalf("the metric does not say the trail is stopped: %s %v", metrics, err)
	}
}

// TestACorruptHeadFileStopsTheLoopAndKeepsItsBytes: a head file that is present but not one
// writeHead wrote is not a mark to forget: the pass is refused before a line moves, the shipper
// stops (exit 3), and the file is kept, not overwritten. A missing head file is different: it
// holds no mark, and the pass is the ordinary one.
func TestACorruptHeadFileStopsTheLoopAndKeepsItsBytes(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	corrupt := []byte(`{"committed": 5`) // cut short: not the JSON writeHead writes
	if err := os.WriteFile(head, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := loop(context.Background(), sink, o, &out, audit.TrailRecord{})
	if err == nil || !errors.Is(err, errHeadFileCorrupt) {
		t.Fatalf("a corrupt head file: %v", err)
	}
	if sink.sends != 0 || len(sink.alarms) != 0 {
		t.Fatalf("%d sends, %d alarms: nothing moves before the refusal", sink.sends, len(sink.alarms))
	}
	if raw, readErr := os.ReadFile(head); readErr != nil || !bytes.Equal(raw, corrupt) {
		t.Fatalf("the corrupt head file was touched: %q %v", raw, readErr)
	}
}

// TestAHeadFileForAnotherTrailIsRefused: the head file is for this trail and stream; one that
// names another is not this mark, whatever number it holds.
func TestAHeadFileForAnotherTrailIsRefused(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	if err := os.WriteFile(head, []byte(fmt.Sprintf(`{"identity":%q,"trail":"admission","stream":"sitea.admission","committed":5,"archives":[]}`, o.identity)), 0o644); err != nil {
		t.Fatal(err)
	}
	err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{})
	if err == nil || !errors.Is(err, errHeadFileCorrupt) {
		t.Fatalf("a head file for another trail: %v", err)
	}
	if sink.sends != 0 {
		t.Fatalf("%d sends: nothing moves before the refusal", sink.sends)
	}
}

// TestAMissingHeadFileHoldsNoMark: no head file is the trail's first state, not corruption: the
// collector-behind check is off, and the pass ships what the collector lacks.
func TestAMissingHeadFileHoldsNoMark(t *testing.T) {
	o, sink, _, head := behindTrailHost(t)
	if err := os.Remove(head); err != nil {
		t.Fatal(err)
	}
	if err := loop(context.Background(), sink, o, &bytes.Buffer{}, audit.TrailRecord{}); err != nil {
		t.Fatalf("a missing head file: %v", err)
	}
	if sink.sends != 3 {
		t.Fatalf("%d sends, want the 3 the collector lacks", sink.sends)
	}
}

// TestTheRecoveryFlagsAreOneAtATime: a request and a step are opposite directions of the same
// procedure; both at once is a misfire, refused by name before anything is read.
func TestTheRecoveryFlagsAreOneAtATime(t *testing.T) {
	err := run([]string{"-trail", "sync", "-path", "p", "-collector", "https://c", "-site", "a",
		"-tls-cert", "c", "-tls-key", "k", "-server-ca", "ca",
		"-owner-step", "s", "-trail-recovery-request", "r"}, os.Stderr)
	if err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("both recovery flags: %v", err)
	}
}

func TestTheLoopGoesOnFromTheOwnersStep(t *testing.T) {
	o, sink, events, _ := behindTrailHost(t)
	chainPath, rootPath, owner := verifiedChain(t, t.TempDir())
	o.nodeID, o.membershipChain, o.membershipRoot = "a", chainPath, rootPath
	previous := chainOwner
	chainOwner = func(string) (uint32, error) { return uint32(os.Getuid()), nil }
	defer func() { chainOwner = previous }()
	manifest, err := membershipManifest(o)
	if err != nil {
		t.Fatal(err)
	}
	const layout = "2006-01-02T15:04:05Z"
	now := time.Now().UTC()
	head := headFile{Identity: o.identity, Trail: o.trail, Stream: o.site + "." + o.trail, Committed: 5}
	statement := audit.TrailRecoveryStatement(trailStanding(sink, o, sink.collectorCert, head), manifest, 5, 2, events[1].Hash)
	statement["issued_at"] = now.Format(layout)
	statement["expires_at"] = now.Add(time.Hour).Format(layout)
	step, err := audit.CheckTrailRecovery(manifest, signedStep(t, statement, owner), trailStanding(sink, o, sink.collectorCert, head), time.Now())
	if err != nil {
		t.Fatalf("the owner's step is refused: %v", err)
	}
	var out bytes.Buffer
	err = loop(context.Background(), sink, o, &out, audit.TrailRecord{Mark: 5, Step: step})
	if err != nil || sink.sends != 3 {
		t.Fatalf("the recovery pass from the named position: %d sends, %v", sink.sends, err)
	}
	if got, want := sink.sent[0], events[2].Hash; got != want {
		t.Fatalf("the pass sent %s first, want %s: nothing before the named position moves", got, want)
	}
}

// signedStep is the owner's card over the statement, as the owner's tool writes it.
func signedStep(t *testing.T, statement map[string]any, owner ed25519.PrivateKey) []byte {
	t.Helper()
	message := append([]byte("regalia-trail-recovery/v1\x00"), membership.Canonical(statement)...)
	signed, err := json.Marshal(map[string]any{"recovery": statement, "signature": map[string]any{
		"party": "owner", "key": hex.EncodeToString(owner.Public().(ed25519.PublicKey)), "sig": hex.EncodeToString(ed25519.Sign(owner, message)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestTheTrailRecoveryRequestNamesTheMarkAndThePosition(t *testing.T) {
	o, sink, events, _ := behindTrailHost(t)
	chainPath, rootPath, _ := verifiedChain(t, t.TempDir())
	o.nodeID, o.membershipChain, o.membershipRoot = "a", chainPath, rootPath
	previous := chainOwner
	chainOwner = func(string) (uint32, error) { return uint32(os.Getuid()), nil }
	defer func() { chainOwner = previous }()
	head := headFile{Identity: o.identity, Trail: o.trail, Stream: o.site + "." + o.trail, Committed: 5}
	outPath := filepath.Join(t.TempDir(), "request.json")
	o.recoveryRequest = outPath
	var out bytes.Buffer
	if err := writeTrailRecoveryRequest(context.Background(), sink, o, head, sink.collectorCert, &out); err != nil {
		t.Fatalf("the request: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	statement := document.(map[string]any)
	if statement["acknowledged_sequence"] != json.Number("5") || statement["collector_sequence"] != json.Number("2") ||
		statement["collector_hash"] != events[1].Hash || statement["trail"] != "sync" || statement["site"] != "sitea" ||
		statement["previous_client_cert_sha256"] != o.identity {
		t.Fatalf("the request: %s", raw)
	}
	if _, hasTimes := statement["issued_at"]; hasTimes {
		t.Fatalf("the request holds the owner's times: %s", raw)
	}
	if sink.sends != 0 {
		t.Fatalf("the request sent %d events", sink.sends)
	}
	// A collector that is not behind the mark asks for nothing.
	sink.head, sink.hash = 5, events[4].Hash
	out.Reset()
	if err := writeTrailRecoveryRequest(context.Background(), sink, o, head, sink.collectorCert, &out); err == nil || !strings.Contains(err.Error(), "no statement is needed") {
		t.Fatalf("a level collector asked for a statement: %v", err)
	}
}

// TestTheRecoveryRequestGoesOnAfterACompletedHandOver: the hand-over has reached the collector —
// it holds the stream for this certificate, at a position it answers — but no pass has written
// the head file under this certificate since: the collector-behind check stopped the pass first,
// and the head still records the certificate the trail last shipped under. The request goes on,
// and the statement binds both certificates: the one the shipper presents, and the one the head
// records. A hand-over that has not reached the collector (it holds nothing for this certificate)
// is still refused: the stream is handed over first.
func TestTheRecoveryRequestGoesOnAfterACompletedHandOver(t *testing.T) {
	o, sink, events, _ := behindTrailHost(t)
	chainPath, rootPath, _ := verifiedChain(t, t.TempDir())
	o.nodeID, o.membershipChain, o.membershipRoot = "a", chainPath, rootPath
	previous := chainOwner
	chainOwner = func(string) (uint32, error) { return uint32(os.Getuid()), nil }
	defer func() { chainOwner = previous }()
	previousCert := strings.Repeat("ee", 32)
	head := headFile{Identity: previousCert, Trail: o.trail, Stream: o.site + "." + o.trail, Committed: 5}
	outPath := filepath.Join(t.TempDir(), "request.json")
	o.recoveryRequest = outPath
	// The hand-over has reached the collector: behindTrailHost's collector holds the stream for
	// this certificate at line 2, behind the head's line 5.
	var out bytes.Buffer
	if err := writeTrailRecoveryRequest(context.Background(), sink, o, head, sink.collectorCert, &out); err != nil {
		t.Fatalf("the request after a completed hand-over: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	statement := document.(map[string]any)
	if statement["previous_client_cert_sha256"] != previousCert || statement["client_cert_sha256"] != sink.ClientCertificateSHA256() ||
		statement["acknowledged_sequence"] != json.Number("5") || statement["collector_sequence"] != json.Number("2") ||
		statement["collector_hash"] != events[1].Hash {
		t.Fatalf("the request does not bind both certificates, the mark and the position: %s", raw)
	}
	// A hand-over that has not reached the collector holds nothing for this certificate: refused.
	behind := &recoveryCollector{fakeSink: &fakeSink{}, collectorCert: sink.collectorCert}
	if err := writeTrailRecoveryRequest(context.Background(), behind, o, head, sink.collectorCert, &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "hand the stream over") {
		t.Fatalf("a pending hand-over requested a statement: %v", err)
	}
}

// TestTheRecoveryRequestRefusesAUnreadablePruneMarker: a prune marker that is present but
// readRegular refuses — not a regular file, unreadable, or past its 4 KiB bound — is not an
// absent marker: the request is refused with the read error, before the owner's statement is
// written. The shipping pass refuses the same marker as tampering when it opens the trail, so
// an unreadable one must not produce a statement the owner would sign for a recovery the pass
// cannot make.
func TestTheRecoveryRequestRefusesAUnreadablePruneMarker(t *testing.T) {
	o, sink, _, _ := behindTrailHost(t)
	chainPath, rootPath, _ := verifiedChain(t, t.TempDir())
	o.nodeID, o.membershipChain, o.membershipRoot = "a", chainPath, rootPath
	previous := chainOwner
	chainOwner = func(string) (uint32, error) { return uint32(os.Getuid()), nil }
	defer func() { chainOwner = previous }()
	// Past the 4096 the request reads: readRegular refuses it, and the refusal must stand.
	if err := os.WriteFile(o.path+".pruned", bytes.Repeat([]byte("x"), 4096+1), 0o644); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "request.json")
	o.recoveryRequest = outPath
	head := headFile{Identity: o.identity, Trail: o.trail, Stream: o.site + "." + o.trail, Committed: 5}
	var out bytes.Buffer
	err := writeTrailRecoveryRequest(context.Background(), sink, o, head, sink.collectorCert, &out)
	if err == nil || !strings.Contains(err.Error(), "prune marker") {
		t.Fatalf("an oversized prune marker: %v, want the read error before the request", err)
	}
	if _, statErr := os.Stat(outPath); statErr == nil {
		t.Fatalf("the request was written beside an unreadable prune marker: %s", out.String())
	}
	if sink.sends != 0 {
		t.Fatalf("the request sent %d events", sink.sends)
	}
}

// pinningTestTLS is a mutual-TLS pair of the collector's: one CA, two server certificates it
// signs (A and B), and a client certificate. The test serves A and, after the swap, B.
func pinningTestTLS(t *testing.T) (authority *x509.CertPool, certificateA, certificateB tls.Certificate, client tls.Certificate, clientCert *x509.Certificate) {
	t.Helper()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pinning-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	authority = x509.NewCertPool()
	authority.AddCert(caCertificate)
	issue := func(commonName string, usage x509.ExtKeyUsage, serverNames bool) (tls.Certificate, *x509.Certificate) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: commonName},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		if serverNames {
			template.DNSNames = []string{"localhost"}
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCertificate, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{certificate.Raw}, PrivateKey: private}, certificate
	}
	certificateA, _ = issue("pinning-test-collector-a", x509.ExtKeyUsageServerAuth, true)
	certificateB, _ = issue("pinning-test-collector-b", x509.ExtKeyUsageServerAuth, true)
	client, clientCert = issue("pinning-test-client", x509.ExtKeyUsageClientAuth, false)
	return authority, certificateA, certificateB, client, clientCert
}

// TestTheOwnerStepPinsTheCollectorCertificate: the step names the certificate the collector
// presented at the check, and the pass pins to it. A collector that swaps to another
// certificate of the same CA after the check cannot answer the pass: the connection refuses,
// and not one line moves.
func TestTheOwnerStepPinsTheCollectorCertificate(t *testing.T) {
	authority, certificateA, certificateB, clientCertificate, clientCert := pinningTestTLS(t)
	collector, err := audit.OpenCollector(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = collector.Close() })
	// The collector's certificate is chosen per connection, A until the swap and B after it.
	// A raw listener, and not an httptest server: for a client that connects to an address,
	// httptest 1.26 never consults GetCertificate (it serves its own certificate when the
	// config holds none, and the first of the config's when it holds some).
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Close = true
		w.Header().Set("Connection", "close")
		collector.Handler().ServeHTTP(w, r)
	})
	var mu sync.Mutex
	current := &certificateA
	swap := func() {
		mu.Lock()
		defer mu.Unlock()
		current = &certificateB
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  authority,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			return current, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: handler}
	go httpServer.Serve(listener) // the listener's close ends it
	t.Cleanup(func() { httpServer.Close() })
	url := "https://" + listener.Addr().String()

	ctx := context.Background()
	httpClient, err := audit.NewMTLSHTTPClient(tls.Certificate{Certificate: [][]byte{clientCert.Raw}, PrivateKey: clientCertificate.PrivateKey}, authority, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := audit.NewHTTPSink(url, httpClient, 5*time.Second, "sitea.sync")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	five := trailLines(t, 5)
	path := filepath.Join(dir, "sync.jsonl")
	if err := os.WriteFile(path, five, 0o644); err != nil {
		t.Fatal(err)
	}
	events, err := audit.TrailEvents("sync", five)
	if err != nil {
		t.Fatal(err)
	}
	// The collector confirms the first two lines, under certificate A.
	for _, event := range events[:2] {
		if err := sink.Send(ctx, event); err != nil {
			t.Fatalf("the pre-send: %v", err)
		}
	}
	identitySum := sha256.Sum256(clientCert.Raw)
	identity := hex.EncodeToString(identitySum[:])
	head := headFile{Identity: identity, Trail: "sync", Stream: "sitea.sync", Committed: 5}
	headPath := filepath.Join(dir, "sync.head.json")
	raw, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	o := options{trail: "sync", path: path, site: "sitea", collector: url, head: headPath, identity: identity,
		interval: time.Hour, once: true, nodeID: "a"}
	chainPath, rootPath, owner := verifiedChain(t, t.TempDir())
	o.membershipChain, o.membershipRoot = chainPath, rootPath
	previous := chainOwner
	chainOwner = func(string) (uint32, error) { return uint32(os.Getuid()), nil }
	defer func() { chainOwner = previous }()
	manifest, err := membershipManifest(o)
	if err != nil {
		t.Fatal(err)
	}
	// The owner's step, under the certificate the collector presents now (A).
	collectorCert, err := sink.CollectorCertificateSHA256(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const layout = "2006-01-02T15:04:05Z"
	now := time.Now().UTC()
	statement := audit.TrailRecoveryStatement(trailStanding(sink, o, collectorCert, head), manifest, 5, 2, events[1].Hash)
	statement["issued_at"] = now.Format(layout)
	statement["expires_at"] = now.Add(time.Hour).Format(layout)
	stepFile := filepath.Join(dir, "step.json")
	if err := os.WriteFile(stepFile, signedStep(t, statement, owner), 0o644); err != nil {
		t.Fatal(err)
	}
	o.ownerStep = stepFile
	step, boundCert, err := checkTrailRecovery(ctx, sink, o, head)
	if err != nil {
		t.Fatalf("the owner's step is refused: %v", err)
	}
	if boundCert != collectorCert {
		t.Fatalf("the check bound to %s, not the certificate it presented, %s", boundCert, collectorCert)
	}
	pinned, err := sink.PinnedTo(boundCert)
	if err != nil {
		t.Fatal(err)
	}

	// The collector replaces itself with certificate B, of the same CA.
	swap()
	var out bytes.Buffer
	err = loop(ctx, pinned, o, &out, audit.TrailRecord{Mark: 5, Step: step})
	if err == nil {
		t.Fatal("the pass went on after the collector swapped its certificate")
	}
	if !errors.Is(err, audit.ErrSinkUnavailable) {
		t.Fatalf("the pinned connection: %v", err)
	}
	// The collector holds the same two lines: the pass moved nothing.
	fresh, err := audit.NewHTTPSink(url, httpClient, 5*time.Second, "sitea.sync")
	if err != nil {
		t.Fatal(err)
	}
	position, _, err := fresh.CommittedHead(ctx, "sitea.sync")
	if err != nil || position != 2 {
		t.Fatalf("after the refusal the collector holds %d (want 2): %v", position, err)
	}
}
