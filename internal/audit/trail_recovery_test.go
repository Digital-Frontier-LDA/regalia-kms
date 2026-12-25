package audit

// THE TRAIL'S OWNER STEP. A collector that stands behind the trail's own mark goes on only from
// the position the owner's signed step names; the step's checks refuse what no recovery may
// start from. The membership manifest is the recorded vector's genesis, with this test's owner
// key, as the journal's recovery tests use it.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

const trailTimeLayout = "2006-01-02T15:04:05Z"

// trailRecoveryManifest is the tip of a one-manifest chain, with this test's owner key.
func trailRecoveryManifest(t *testing.T) (map[string]any, ed25519.PrivateKey) {
	t.Helper()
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
	return manifest, owner
}

// trailRecoverySigned is the owner's card over the statement: the node's domain, then the
// statement's canonical bytes, under the key the manifest names.
func trailRecoverySigned(t *testing.T, statement map[string]any, signer ed25519.PrivateKey, party string) []byte {
	t.Helper()
	message := append([]byte(trailRecoveryDomain), membership.Canonical(statement)...)
	signed := map[string]any{"recovery": statement, "signature": map[string]any{
		"party": party, "key": hex.EncodeToString(signer.Public().(ed25519.PublicKey)), "sig": hex.EncodeToString(ed25519.Sign(signer, message)),
	}}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// trailCollector is a collector of its own, beside a counting sink for it and the server's URL.
func trailCollector(t *testing.T, serverTLS *tls.Config, authority *x509.CertPool, clientCertificate *x509.Certificate, clientKey ed25519.PrivateKey, stream string) (*countingSink, http.Handler, string, string) {
	t.Helper()
	stateDir := t.TempDir()
	collector, err := OpenCollector(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { collector.Close() })
	server := httptest.NewUnstartedServer(collector.Handler())
	server.TLS = serverTLS
	server.StartTLS()
	t.Cleanup(server.Close)
	client, err := NewMTLSHTTPClient(tls.Certificate{Certificate: [][]byte{clientCertificate.Raw}, PrivateKey: clientKey}, authority, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	httpSink, err := NewHTTPSink(server.URL, client, 5*time.Second, stream)
	if err != nil {
		t.Fatal(err)
	}
	return &countingSink{HTTPSink: httpSink}, collector.Handler(), stateDir, server.URL
}

// trailStanding is the host's own reading for the named collector.
func trailStanding(t *testing.T, sink *countingSink, ctx context.Context, url, nodeID, site, trail string) TrailStanding {
	t.Helper()
	collectorCert, err := sink.CollectorCertificateSHA256(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return TrailStanding{
		NodeID:                   nodeID,
		Site:                     site,
		Trail:                    trail,
		CollectorOrigin:          strings.TrimSuffix(url, "/"),
		CollectorCertSHA256:      collectorCert,
		ClientCertSHA256:         sink.ClientCertificateSHA256(),
		PreviousClientCertSHA256: strings.Repeat("ee", 32),
	}
}

// trailRecoveryStatement is the host's request with the owner's times, for the collector at the
// named position of the five-line trail.
func trailRecoveryStatement(t *testing.T, manifest map[string]any, standing TrailStanding, position uint64, hash string) map[string]any {
	t.Helper()
	statement := TrailRecoveryStatement(standing, manifest, 5, position, hash)
	now := time.Now().UTC()
	statement["issued_at"] = now.Format(trailTimeLayout)
	statement["expires_at"] = now.Add(time.Hour).Format(trailTimeLayout)
	return statement
}

// TestShipTrailGoesOnFromThePositionTheOwnerStepNames: a collector behind the trail's own mark,
// with the owner's step naming the position it stands at, is re-shipped from there: every line
// after it, in order, nothing before, and the collector ends at the trail's head. An empty
// collector is the same step, with 0 and no hash.
func TestShipTrailGoesOnFromThePositionTheOwnerStepNames(t *testing.T) {
	authority, clientCertificate, clientKey, serverTLS := collectorTestTLS(t)
	ctx := context.Background()
	rolledBack, rolledBackHandler, _, rolledBackURL := trailCollector(t, serverTLS, authority, clientCertificate, clientKey, "sitea.sync")

	five := trailLines(nil, 5, "sync-pull")
	events, err := TrailEvents("sync", five)
	if err != nil {
		t.Fatal(err)
	}
	// The trail's own mark is five: a collector confirmed every line of it, and this one holds
	// only the first (a rollback, or an old copy).
	if committed, _, err := ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{}, five[:bytes.IndexByte(five, '\n')+1]); err != nil || committed != 1 {
		t.Fatalf("the replaced collector takes the trail's first line: %d, %v", committed, err)
	}

	manifest, owner := trailRecoveryManifest(t)
	standing := trailStanding(t, rolledBack, ctx, rolledBackURL, "a", "sitea", "sync")
	step, err := CheckTrailRecovery(manifest, trailRecoverySigned(t, trailRecoveryStatement(t, manifest, standing, 1, events[0].Hash), owner, "owner"), standing, time.Now())
	if err != nil {
		t.Fatalf("the owner's step is refused: %v", err)
	}
	rolledBack.sends = 0
	committed, total, err := ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{Mark: 5, Step: step}, five)
	if err != nil || committed != 5 || total != 5 || rolledBack.sends != 4 {
		t.Fatalf("the re-ship from the named position: %d of %d, %d sends, %v", committed, total, rolledBack.sends, err)
	}
	if head, hash := getCollectorPosition(t, rolledBackHandler, clientCertificate, "sitea.sync"); head != 5 || hash != events[4].Hash {
		t.Fatalf("the re-ship left the collector at %d %s, not the trail's head", head, hash)
	}

	// The same step, for an empty collector: it names 0 and no hash, and the whole trail is sent.
	empty, emptyHandler, _, emptyURL := trailCollector(t, serverTLS, authority, clientCertificate, clientKey, "sitea.sync")
	emptyStanding := trailStanding(t, empty, ctx, emptyURL, "a", "sitea", "sync")
	step, err = CheckTrailRecovery(manifest, trailRecoverySigned(t, trailRecoveryStatement(t, manifest, emptyStanding, 0, ""), owner, "owner"), emptyStanding, time.Now())
	if err != nil {
		t.Fatalf("the owner's step for an empty collector is refused: %v", err)
	}
	empty.sends = 0
	committed, _, err = ShipTrail(ctx, empty, "sitea.sync", "sync", TrailRecord{Mark: 5, Step: step}, five)
	if err != nil || committed != 5 || empty.sends != 5 {
		t.Fatalf("the empty collector is re-shipped whole: %d, %d sends, %v", committed, empty.sends, err)
	}
	if head, _ := getCollectorPosition(t, emptyHandler, clientCertificate, "sitea.sync"); head != 5 {
		t.Fatalf("the empty collector was left at %d", head)
	}
}

// TestCheckTrailRecoveryRefusesASignatureAnyoneButTheOwners: the step's signature is one of the
// manifest's owner keys', and the only counting party. A node's signature verifies under its own
// signing key, so the party is checked, and not only the key: a real counting node's valid
// signature is refused by the owner rule, not by the key's absence.
func TestCheckTrailRecoveryRefusesASignatureAnyoneButTheOwners(t *testing.T) {
	manifest, owner := trailRecoveryManifest(t)
	standing := TrailStanding{NodeID: "a", Site: "sitea", Trail: "sync", CollectorOrigin: "https://collector:8443",
		CollectorCertSHA256: strings.Repeat("ab", 32), ClientCertSHA256: strings.Repeat("cd", 32),
		PreviousClientCertSHA256: strings.Repeat("ee", 32)}
	now := time.Now()
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The manifest's first node, with this test's P-256 key: a real counting node, signable here.
	// The statement is made after this: its manifest_digest covers the key it names.
	nodeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := manifest["nodes"].([]any)[0].(map[string]any)["node_id"].(string)
	if nodeID != standing.NodeID {
		t.Fatalf("the vector's first node is %s, not the standing's %s", nodeID, standing.NodeID)
	}
	manifest["nodes"].([]any)[0].(map[string]any)["signing_key"] = map[string]any{"alg": "ecdsa-p256", "key": p256KeyHex(t, nodeKey)}
	statement := trailRecoveryStatement(t, manifest, standing, 1, "sha256:"+strings.Repeat("01", 32))
	// A signed statement the statement no longer matches: the bytes are whole, the signature is not.
	signed := trailRecoverySigned(t, statement, owner, "owner")
	document, err := membership.Load(signed, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	document.(map[string]any)["recovery"].(map[string]any)["collector_sequence"] = json.Number("2")
	tampered, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	nodeSignature := trailRecoveryNodeSigned(t, statement, nodeKey, nodeID)
	for label, raw := range map[string][]byte{
		"signed by another key":           trailRecoverySigned(t, statement, other, "owner"),
		"signed by a counting node's key": nodeSignature,
		"a signature over other bytes":    tampered,
	} {
		if _, err := CheckTrailRecovery(manifest, raw, standing, now); err == nil {
			t.Errorf("%s: the step was accepted", label)
		}
	}
	if _, err := CheckTrailRecovery(manifest, signed, standing, now); err != nil {
		t.Fatalf("the owner's own signature is refused: %v", err)
	}
}

// TestShipTrailRefusesAStepThatNamesTheWrongPosition: the owner's step names where the collector
// stands; one that does not stand there is refused with an alarm, and nothing is sent. So is a
// step signed under another mark, or whose hour has passed.
func TestShipTrailRefusesAStepThatNamesTheWrongPosition(t *testing.T) {
	authority, clientCertificate, clientKey, serverTLS := collectorTestTLS(t)
	ctx := context.Background()
	rolledBack, _, rolledBackDir, rolledBackURL := trailCollector(t, serverTLS, authority, clientCertificate, clientKey, "sitea.sync")
	five := trailLines(nil, 5, "sync-pull")
	events, _ := TrailEvents("sync", five)
	if _, _, err := ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{}, five[:bytes.IndexByte(five, '\n')+1]); err != nil {
		t.Fatal(err)
	}
	manifest, owner := trailRecoveryManifest(t)
	standing := trailStanding(t, rolledBack, ctx, rolledBackURL, "a", "sitea", "sync")

	// The step names line 2; the collector holds line 1.
	step, err := CheckTrailRecovery(manifest, trailRecoverySigned(t, trailRecoveryStatement(t, manifest, standing, 2, events[1].Hash), owner, "owner"), standing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rolledBack.sends = 0
	alarmsBefore := len(collectorAlarmReasons(t, rolledBackDir))
	_, _, err = ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{Mark: 5, Step: step}, five)
	if !errors.Is(err, ErrTrailCollectorBehind) || rolledBack.sends != 0 {
		t.Fatalf("a step that names the wrong position sent %d lines: %v", rolledBack.sends, err)
	}
	reasons := collectorAlarmReasons(t, rolledBackDir)
	if len(reasons) != alarmsBefore+1 {
		t.Fatalf("the refusal raised no alarm at the collector: %q", reasons[alarmsBefore:])
	}

	// A step signed under another mark is refused plain: make a new request.
	step, err = CheckTrailRecovery(manifest, trailRecoverySigned(t, trailRecoveryStatement(t, manifest, standing, 1, events[0].Hash), owner, "owner"), standing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	step.Acknowledged = 3
	alarmsBefore = len(collectorAlarmReasons(t, rolledBackDir))
	_, _, err = ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{Mark: 5, Step: step}, five)
	if !errors.Is(err, ErrTrailCollectorBehind) || len(collectorAlarmReasons(t, rolledBackDir)) != alarmsBefore {
		t.Fatalf("a step signed under another mark: %v, %d alarms", err, len(collectorAlarmReasons(t, rolledBackDir))-alarmsBefore)
	}

	// A step whose hour has passed is refused plain: make a new request.
	step, err = CheckTrailRecovery(manifest, trailRecoverySigned(t, trailRecoveryStatement(t, manifest, standing, 1, events[0].Hash), owner, "owner"), standing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	step.Expires = time.Now().Add(-time.Second).Unix()
	alarmsBefore = len(collectorAlarmReasons(t, rolledBackDir))
	_, _, err = ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{Mark: 5, Step: step}, five)
	if !errors.Is(err, ErrTrailCollectorBehind) || len(collectorAlarmReasons(t, rolledBackDir)) != alarmsBefore {
		t.Fatalf("an expired step: %v, %d alarms", err, len(collectorAlarmReasons(t, rolledBackDir))-alarmsBefore)
	}
}

// TestCheckTrailRecoveryRefusesAStepThatNamesAnotherTrail: the step's standing is the host's own
// reading; one signed for another trail, or another site, is for another recovery.
func TestCheckTrailRecoveryRefusesAStepThatNamesAnotherTrail(t *testing.T) {
	manifest, owner := trailRecoveryManifest(t)
	standing := TrailStanding{NodeID: "a", Site: "sitea", Trail: "sync", CollectorOrigin: "https://collector:8443",
		CollectorCertSHA256: strings.Repeat("ab", 32), ClientCertSHA256: strings.Repeat("cd", 32),
		PreviousClientCertSHA256: strings.Repeat("ee", 32)}
	statement := trailRecoveryStatement(t, manifest, standing, 1, "sha256:"+strings.Repeat("01", 32))
	signed := trailRecoverySigned(t, statement, owner, "owner")
	now := time.Now()

	for label, here := range map[string]TrailStanding{
		"another trail": {NodeID: "a", Site: "sitea", Trail: "admission", CollectorOrigin: standing.CollectorOrigin,
			CollectorCertSHA256: standing.CollectorCertSHA256, ClientCertSHA256: standing.ClientCertSHA256,
			PreviousClientCertSHA256: standing.PreviousClientCertSHA256},
		"another site": {NodeID: "a", Site: "siteb", Trail: "sync", CollectorOrigin: standing.CollectorOrigin,
			CollectorCertSHA256: standing.CollectorCertSHA256, ClientCertSHA256: standing.ClientCertSHA256,
			PreviousClientCertSHA256: standing.PreviousClientCertSHA256},
	} {
		if _, err := CheckTrailRecovery(manifest, signed, here, now); err == nil {
			t.Errorf("%s: the step was accepted", label)
		}
	}
}

// TestShipTrailShipsNormallyAtAndAheadOfItsOwnMark: a collector that holds what the mark records,
// or more, lost nothing it confirmed: the pass is the ordinary one, with no step.
func TestShipTrailShipsNormallyAtAndAheadOfItsOwnMark(t *testing.T) {
	authority, clientCertificate, clientKey, serverTLS := collectorTestTLS(t)
	ctx := context.Background()
	sink, handler, _, _ := trailCollector(t, serverTLS, authority, clientCertificate, clientKey, "sitea.sync")
	five := trailLines(nil, 5, "sync-pull")
	if committed, _, err := ShipTrail(ctx, sink, "sitea.sync", "sync", TrailRecord{}, five); err != nil || committed != 5 {
		t.Fatalf("first pass: %d, %v", committed, err)
	}

	// Level: the collector holds every line the mark records.
	sink.sends = 0
	committed, total, err := ShipTrail(ctx, sink, "sitea.sync", "sync", TrailRecord{Mark: 5}, five)
	if err != nil || committed != 5 || total != 5 || sink.sends != 0 {
		t.Fatalf("a level collector: %d of %d, %d sends, %v", committed, total, sink.sends, err)
	}

	// Ahead: the collector holds more than the mark records (a head file that did not move).
	seven := trailLines(five, 2, "sync-pull")
	if committed, _, err := ShipTrail(ctx, sink, "sitea.sync", "sync", TrailRecord{Mark: 5}, seven); err != nil || committed != 7 {
		t.Fatalf("the two new lines: %d, %v", committed, err)
	}
	sink.sends = 0
	if committed, _, err := ShipTrail(ctx, sink, "sitea.sync", "sync", TrailRecord{Mark: 5}, seven); err != nil || committed != 7 || sink.sends != 0 {
		t.Fatalf("a collector ahead of its mark: %d, %d sends, %v", committed, sink.sends, err)
	}
	if head, _ := getCollectorPosition(t, handler, clientCertificate, "sitea.sync"); head != 7 {
		t.Fatalf("the collector was left at %d", head)
	}
}

// p256KeyHex is a P-256 public key as the manifest's signing_key holds it: 0x04, X, Y.
func p256KeyHex(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	return hex.EncodeToString(elliptic.Marshal(key.Curve, key.X, key.Y))
}

// p256LowSign is a P-256 signature over message: r || s over its SHA-256, low-S, as membership counts.
func p256LowSign(t *testing.T, key *ecdsa.PrivateKey, message []byte) string {
	t.Helper()
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	order := key.Curve.Params().N
	if s.Cmp(new(big.Int).Rsh(order, 1)) > 0 {
		s = new(big.Int).Sub(order, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return hex.EncodeToString(sig)
}

// trailRecoveryNodeSigned is the node's own card over the statement, as its counting signature would run.
func trailRecoveryNodeSigned(t *testing.T, statement map[string]any, nodeKey *ecdsa.PrivateKey, nodeID string) []byte {
	t.Helper()
	message := append([]byte(trailRecoveryDomain), membership.Canonical(statement)...)
	keyHex := p256KeyHex(t, nodeKey)
	signed, err := json.Marshal(map[string]any{"recovery": statement, "signature": map[string]any{
		"party": nodeID, "key": keyHex, "sig": p256LowSign(t, nodeKey, message),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// TestShipTrailRefusesATrailShorterThanTheMark: the mark records line 5 as confirmed, and the
// file holds 3 complete lines. Lines 4 and 5 are gone from the host, and no step covers host
// loss: the pass refuses with an alarm before a line moves, instead of writing the mark down.
func TestShipTrailRefusesATrailShorterThanTheMark(t *testing.T) {
	authority, clientCertificate, clientKey, serverTLS := collectorTestTLS(t)
	ctx := context.Background()
	rolledBack, rolledBackHandler, rolledBackDir, rolledBackURL := trailCollector(t, serverTLS, authority, clientCertificate, clientKey, "sitea.sync")
	five := trailLines(nil, 5, "sync-pull")
	events, err := TrailEvents("sync", five)
	if err != nil {
		t.Fatal(err)
	}
	// The collector confirms two lines...
	end := 0
	for i := 0; i < 2; i++ {
		end = bytes.IndexByte(five[end:], '\n') + 1 + end
	}
	if _, _, err := ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{}, five[:end]); err != nil {
		t.Fatal(err)
	}
	manifest, owner := trailRecoveryManifest(t)
	standing := trailStanding(t, rolledBack, ctx, rolledBackURL, "a", "sitea", "sync")
	step, err := CheckTrailRecovery(manifest, trailRecoverySigned(t, trailRecoveryStatement(t, manifest, standing, 2, events[1].Hash), owner, "owner"), standing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// ...and the file holds only three of the five lines the mark names as confirmed.
	three := 0
	for i := 0; i < 3; i++ {
		three = bytes.IndexByte(five[three:], '\n') + 1 + three
	}
	rolledBack.sends = 0
	alarmsBefore := len(collectorAlarmReasons(t, rolledBackDir))
	committed, total, err := ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{Mark: 5, Step: step}, five[:three])
	if !errors.Is(err, ErrTrailTampered) {
		t.Fatalf("a trail shorter than its mark: %v (committed %d of %d)", err, committed, total)
	}
	if committed != 2 || total != 3 {
		t.Fatalf("the pass reported %d of %d, want the collector's 2 of the file's 3", committed, total)
	}
	if rolledBack.sends != 0 {
		t.Fatalf("%d sends: the refusal is before a line moves", rolledBack.sends)
	}
	reasons := collectorAlarmReasons(t, rolledBackDir)
	if len(reasons) != alarmsBefore+1 || !strings.Contains(reasons[alarmsBefore], "own mark") {
		t.Fatalf("the refusal's alarm at the collector: %q", reasons[alarmsBefore:])
	}
	if head, _ := getCollectorPosition(t, rolledBackHandler, clientCertificate, "sitea.sync"); head != 2 {
		t.Fatalf("the collector moved to %d: the pass moved it", head)
	}
}

// TestShipTrailRefusesAStepThatNamesAnotherStream: the check holds the step to the host's
// reading; the ship holds it to the stream it is about to serve. A step for another trail is
// refused at the ship, before a line moves.
func TestShipTrailRefusesAStepThatNamesAnotherStream(t *testing.T) {
	authority, clientCertificate, clientKey, serverTLS := collectorTestTLS(t)
	ctx := context.Background()
	rolledBack, _, _, rolledBackURL := trailCollector(t, serverTLS, authority, clientCertificate, clientKey, "sitea.sync")
	five := trailLines(nil, 5, "sync-pull")
	events, _ := TrailEvents("sync", five)
	end := 0
	for i := 0; i < 2; i++ {
		end = bytes.IndexByte(five[end:], '\n') + 1 + end
	}
	if _, _, err := ShipTrail(ctx, rolledBack, "sitea.sync", "sync", TrailRecord{}, five[:end]); err != nil {
		t.Fatal(err)
	}
	manifest, owner := trailRecoveryManifest(t)
	standing := trailStanding(t, rolledBack, ctx, rolledBackURL, "a", "sitea", "sync")
	step, err := CheckTrailRecovery(manifest, trailRecoverySigned(t, trailRecoveryStatement(t, manifest, standing, 2, events[1].Hash), owner, "owner"), standing, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rolledBack.sends = 0
	_, _, err = ShipTrail(ctx, rolledBack, "sitea.other", "other", TrailRecord{Mark: 5, Step: step}, five)
	if !errors.Is(err, ErrTrailCollectorBehind) || !strings.Contains(err.Error(), "the step names the stream sitea.sync, not sitea.other") {
		t.Fatalf("a step for another stream: %v", err)
	}
	if rolledBack.sends != 0 {
		t.Fatalf("%d sends: the refusal is before a line moves", rolledBack.sends)
	}
}

// TestCheckTrailRecoveryRefusesWhatTheStatementMustHold: the statement's fields, its numbers,
// its times and its hour, its standing against every field the host reads, its size.
func TestCheckTrailRecoveryRefusesWhatTheStatementMustHold(t *testing.T) {
	manifest, owner := trailRecoveryManifest(t)
	standing := TrailStanding{NodeID: "a", Site: "sitea", Trail: "sync", CollectorOrigin: "https://collector:8443",
		CollectorCertSHA256: strings.Repeat("ab", 32), ClientCertSHA256: strings.Repeat("cd", 32),
		PreviousClientCertSHA256: strings.Repeat("ee", 32)}
	base := trailRecoveryStatement(t, manifest, standing, 1, "sha256:"+strings.Repeat("01", 32))
	now := time.Now()
	if _, err := CheckTrailRecovery(manifest, trailRecoverySigned(t, base, owner, "owner"), standing, now); err != nil {
		t.Fatalf("the good step is refused: %v", err)
	}
	sign := func(mutate func(map[string]any)) []byte {
		statement := map[string]any{}
		for name, value := range base {
			statement[name] = value
		}
		mutate(statement)
		return trailRecoverySigned(t, statement, owner, "owner")
	}
	here := func(move func(*TrailStanding)) TrailStanding { other := standing; move(&other); return other }
	for _, refusal := range []struct {
		name     string
		raw      []byte
		here     TrailStanding
		manifest map[string]any
	}{
		{"issued in the future", sign(func(s map[string]any) {
			s["issued_at"] = now.Add(10 * time.Minute).Format(trailTimeLayout)
			s["expires_at"] = now.Add(10*time.Minute + time.Hour).Format(trailTimeLayout)
		}), standing, manifest},
		{"that lives too long", sign(func(s map[string]any) {
			s["issued_at"] = now.Format(trailTimeLayout)
			s["expires_at"] = now.Add(time.Hour + time.Second).Format(trailTimeLayout)
		}), standing, manifest},
		{"that has already expired", sign(func(s map[string]any) {
			s["issued_at"] = now.Add(-time.Hour).Format(trailTimeLayout)
			s["expires_at"] = now.Add(-time.Second).Format(trailTimeLayout)
		}), standing, manifest},
		{"that does not live at all", sign(func(s map[string]any) {
			s["issued_at"] = now.Add(-time.Second).Format(trailTimeLayout)
			s["expires_at"] = now.Format(trailTimeLayout)
		}), standing, manifest},
		{"a time out of its one form", sign(func(s map[string]any) { s["issued_at"] = "2026-10-05T12:00:00" }), standing, manifest},
		{"an acknowledged as a string", sign(func(s map[string]any) { s["acknowledged_sequence"] = "5" }), standing, manifest},
		{"a collector sequence in a float", bytes.Replace(trailRecoverySigned(t, base, owner, "owner"),
			[]byte(`"collector_sequence":1,`), []byte(`"collector_sequence":2.5,`), 1), standing, manifest},
		{"a field the schema does not know", sign(func(s map[string]any) { s["extra"] = "x" }), standing, manifest},
		{"no client certificate", sign(func(s map[string]any) { delete(s, "client_cert_sha256") }), standing, manifest},
		{"a previous certificate of another form", sign(func(s map[string]any) {
			s["previous_client_cert_sha256"] = strings.ToUpper("ee" + strings.Repeat("ee", 31))
		}), standing, manifest},
		{"a zero previous certificate", sign(func(s map[string]any) { s["previous_client_cert_sha256"] = "" }), standing, manifest},
		{"an origin the host does not read", trailRecoverySigned(t, base, owner, "owner"), here(func(o *TrailStanding) { o.CollectorOrigin = "https://another:8443" }), manifest},
		{"a collector certificate the host does not read", trailRecoverySigned(t, base, owner, "owner"), here(func(o *TrailStanding) { o.CollectorCertSHA256 = strings.Repeat("ba", 32) }), manifest},
		{"the mark written under another certificate", trailRecoverySigned(t, base, owner, "owner"), here(func(o *TrailStanding) { o.PreviousClientCertSHA256 = "unknown" }), manifest},
		{"another node", trailRecoverySigned(t, base, owner, "owner"), here(func(o *TrailStanding) { o.NodeID = "b" }), manifest},
		{"another trail", trailRecoverySigned(t, base, owner, "owner"), here(func(o *TrailStanding) { o.Trail = "admission" }), manifest},
	} {
		if _, err := CheckTrailRecovery(refusal.manifest, refusal.raw, refusal.here, now); err == nil {
			t.Errorf("%s: the step was accepted", refusal.name)
		}
	}
	moved := map[string]any{}
	for name, value := range manifest {
		moved[name] = value
	}
	moved["epoch"] = json.Number("2")
	if _, err := CheckTrailRecovery(moved, trailRecoverySigned(t, base, owner, "owner"), standing, now); err == nil {
		t.Error("a step under another manifest was accepted")
	}
	// A step larger than its bound is refused before it is even read as a document.
	big := append(trailRecoverySigned(t, base, owner, "owner"), make([]byte, 40960)...)
	if _, err := CheckTrailRecovery(manifest, big, standing, now); err == nil {
		t.Error("a step larger than its bound was accepted")
	}
	// A document with a duplicate field is not one the owner's tool writes.
	canonicalStatement := membership.Canonical(base)
	duplicate := append(append([]byte(`{"recovery":`), canonicalStatement...), []byte(`,"signature":{"party":"owner","key":"00","sig":"00"},"recovery":{}}`)...)
	if _, err := CheckTrailRecovery(manifest, duplicate, standing, now); err == nil {
		t.Error("a document with a duplicate field was accepted")
	}
}

// TestTheStatementBytesAreTheOwnersTools: tests/vectors/trail-recovery-v1.json is what
// deploy/baremetal/trailrecovery.py signs; this package checks the same bytes.
func TestTheStatementBytesAreTheOwnersTools(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "trail-recovery-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, membership.MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	cases := document.(map[string]any)["cases"].([]any)
	if len(cases) < 4 {
		t.Fatalf("the vector holds %d cases", len(cases))
	}
	for _, value := range cases {
		row := value.(map[string]any)
		statement, ok := row["statement"].(map[string]any)
		if !ok {
			t.Fatalf("%v: the statement is not an object", row["name"])
		}
		for _, field := range trailRecoveryFields {
			if _, has := statement[field]; !has {
				t.Fatalf("%v: the statement has no %s", row["name"], field)
			}
		}
		if len(statement) != len(trailRecoveryFields) {
			t.Fatalf("%v: the statement holds %d fields; the schema knows %d", row["name"], len(statement), len(trailRecoveryFields))
		}
		got := hex.EncodeToString(append([]byte(trailRecoveryDomain), membership.Canonical(statement)...))
		if got != row["message"] {
			t.Errorf("%v: the signed bytes are\n%s, not\n%s", row["name"], got, row["message"])
		}
	}
}
