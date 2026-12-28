package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/config"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/fencing"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/operations"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/opstate"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
)

type passthroughRunner struct{ ran bool }

func (runner *passthroughRunner) Run(ctx context.Context, operation func(context.Context) error) error {
	runner.ran = true
	return operation(ctx)
}

func writeSiteLease(t *testing.T, path string, private ed25519.PrivateKey, site, digest string, epoch uint64, before, expiry time.Time) {
	t.Helper()
	payload := map[string]any{
		"version": 1, "site": site, "epoch": epoch,
		"not_before": before.UTC().Format(time.RFC3339Nano), "expires_at": expiry.UTC().Format(time.RFC3339Nano),
		"registry_digest": digest,
	}
	// The signature covers the field order the gate reconstructs, so build the signed form the same way.
	signed, _ := json.Marshal(struct {
		Version        int    `json:"version"`
		Site           string `json:"site"`
		Epoch          uint64 `json:"epoch"`
		NotBefore      string `json:"not_before"`
		ExpiresAt      string `json:"expires_at"`
		RegistryDigest string `json:"registry_digest"`
	}{1, site, epoch, payload["not_before"].(string), payload["expires_at"].(string), digest})
	payload["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(private, signed))
	contents, _ := json.Marshal(payload)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

// THE DAEMON MUST ACTUALLY TAKE THE LEASE.
//
// internal/fencing was complete and well tested and had NO non-test importer: nothing in the daemon
// ever opened a gate, so ADR-0001 §8 — never two simultaneous signers — was enforced by nothing at
// runtime. Two hosts pointed at the same key would both have signed, and every test in the fencing
// package would still have been green. This test fails if that wiring is ever removed again.
func TestFenceRunnerRefusesWorkUntilTheSiteHoldsTheLease(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := t.TempDir()
	leasePath := filepath.Join(directory, "lease.json")
	statePath := filepath.Join(directory, "epochs.jsonl")
	keyPath := filepath.Join(directory, "fencing.pub")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	settings := config.Config{
		Site: "sitea", FencingLeasePath: leasePath, FencingStatePath: statePath, FencingPublicKeyPath: keyPath,
	}

	base := &passthroughRunner{}
	runner, probe, err := fenceRunner(settings, digest, base)
	if err != nil {
		t.Fatalf("the daemon refused to start on a passive site: %v", err)
	}
	if probe == nil {
		t.Fatal("fencing was configured but contributed no readiness probe: a passive site would report itself ready")
	}
	if probe.Ready(context.Background()) {
		t.Fatal("a site with no lease reported ready")
	}
	if err := runner.Run(context.Background(), func(context.Context) error { return nil }); !errors.Is(err, fencing.ErrFenced) {
		t.Fatalf("a site with no lease ran an operation (err=%v): the runner is not fenced", err)
	}
	if base.ran {
		t.Fatal("the unfenced runner was reached on a site holding no lease")
	}

	// Grant the lease. The same runner must now work, with no restart.
	writeSiteLease(t, leasePath, private, "sitea", digest, 1, time.Now().Add(-time.Minute), time.Now().Add(5*time.Minute))
	if !probe.Ready(context.Background()) {
		t.Fatal("a granted lease did not make the site ready")
	}
	if err := runner.Run(context.Background(), func(context.Context) error { return nil }); err != nil {
		t.Fatalf("an active site was refused: %v", err)
	}
	if !base.ran {
		t.Fatal("the operation never reached the real runner")
	}
}

// An unfenced deployment must keep working, and must not gain a readiness dependency it cannot
// satisfy — otherwise adding the fence would make every single-site install permanently unready.
func TestUnfencedConfigurationIsUnchanged(t *testing.T) {
	base := &passthroughRunner{}
	runner, probe, err := fenceRunner(config.Config{Site: "sitea"}, "sha256:aa", base)
	if err != nil {
		t.Fatal(err)
	}
	if probe != nil {
		t.Fatal("an unfenced deployment gained a readiness probe it can never satisfy")
	}
	if err := runner.Run(context.Background(), func(context.Context) error { return nil }); err != nil || !base.ran {
		t.Fatalf("an unfenced deployment stopped running operations: err=%v ran=%v", err, base.ran)
	}
}

// A key that cannot be read is a mistake someone can fix; a site that silently never becomes ready
// looks identical to a correctly passive one. Fail at startup instead.
func TestFencingRefusesAnUnusableKeyAtStartup(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "fencing.pub")
	settings := config.Config{
		Site: "sitea", FencingLeasePath: filepath.Join(directory, "l.json"),
		FencingStatePath: filepath.Join(directory, "e.jsonl"), FencingPublicKeyPath: keyPath,
	}
	for name, contents := range map[string]string{
		"not base64":   "!!!!not base64!!!!",
		"wrong length": base64.StdEncoding.EncodeToString([]byte("too short")),
	} {
		if err := os.WriteFile(keyPath, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := fenceRunner(settings, "sha256:aa", &passthroughRunner{}); err == nil {
			t.Fatalf("%s fencing key was accepted: the site would sit unready with nothing to fix", name)
		}
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fenceRunner(settings, "sha256:aa", &passthroughRunner{}); err == nil {
		t.Fatal("a missing fencing key was accepted")
	}
}

// THE EPOCH THE SPEND JOURNAL STAMPS (#428). Three observable states of the source the
// daemon binds into the policy engine, each of which must fail or spend correctly:
// a held lease names its epoch; a lease not held stamps 0 (which the journal refuses
// once fenced history exists — fail closed); the source is read per reservation so a
// promotion mid-run changes what the next reservation stamps.
func TestEpochSourceNamesTheHeldLeaseAndZeroOtherwise(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := t.TempDir()
	leasePath := filepath.Join(directory, "lease.json")
	statePath := filepath.Join(directory, "epochs.jsonl")
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	standby, err := fencing.NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	// No lease on disk: the source must stamp 0 — the unheld state the journal refuses
	// against fenced history, not an epoch that would spend.
	if epoch := epochSourceFor(standby)(); epoch != 0 {
		t.Fatalf("without a lease the epoch source stamped %d, want 0 — the spend journal must see the unheld state", epoch)
	}

	// The lease is granted at epoch 9. Snapshot reads the gate's LAST acquire, and in the
	// daemon the admission check is what re-acquires before Evaluate stamps — so the test
	// forces the same refresh (Ready) before sampling, which is the production ordering.
	writeSiteLease(t, leasePath, private, "sitea", digest, 9, time.Now().Add(-time.Minute), time.Now().Add(5*time.Minute))
	if !standby.Ready(context.Background()) {
		t.Fatal("the granted lease did not make the standby ready")
	}
	source := epochSourceFor(standby)
	if epoch := source(); epoch != 9 {
		t.Fatalf("with the lease held at epoch 9 the source stamped %d", epoch)
	}

	// Promotion mid-run: the lease file is replaced with a higher epoch, and the SAME
	// source (already bound into the engine) must stamp the new one on its next call —
	// a construction-time capture would keep stamping 9 onto the epoch-10 leader.
	writeSiteLease(t, leasePath, private, "sitea", digest, 10, time.Now().Add(-time.Minute), time.Now().Add(5*time.Minute))
	if !standby.Ready(context.Background()) {
		t.Fatal("the promoted lease did not keep the standby ready")
	}
	if epoch := source(); epoch != 10 {
		t.Fatalf("after promotion the source still stamped %d, want 10 — the epoch must be read per reservation", epoch)
	}
}

func TestReleaseLeaseWiringBindsStandbyAndEpochSources(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var callers []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if ok && sel.Sel.Name == "SetReleaseLeaseReader" {
					callers = append(callers, function.Name.Name)
				}
				return true
			})
		}
	}
	if len(callers) != 1 || callers[0] != "newCoordinator" {
		t.Fatalf("SetReleaseLeaseReader callers = %v, want [newCoordinator]", callers)
	}

	if got := stateEpochReaderFor(nil); got != nil {
		t.Fatal("stateEpochReaderFor(nil) returned a non-nil reader")
	}
	if got := stateEpochSourceFor(nil); got != nil {
		t.Fatal("stateEpochSourceFor(nil) returned a non-nil source")
	}

	public, private, _ := ed25519.GenerateKey(rand.Reader)
	directory := t.TempDir()
	leasePath := filepath.Join(directory, "lease.json")
	statePath := filepath.Join(directory, "epochs.jsonl")
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	standby, err := fencing.NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stateEpoch := int64(7)
	stateAdmitted := true
	releaseStandby, releaseEpochs := releaseLeaseFor(standby, func(context.Context) (int64, bool) {
		return stateEpoch, stateAdmitted
	})
	if releaseStandby == nil {
		t.Fatal("fenced releaseLeaseFor returned a nil standby gate")
	}
	if releaseStandby.Ready(ctx) {
		t.Fatal("release standby reported ready without a lease")
	}
	if fence, state, ok := releaseEpochs(ctx); ok {
		t.Fatalf("without lease releaseEpochs = (%d, %d, %t), want ok=false", fence, state, ok)
	}

	writeSiteLease(t, leasePath, private, "sitea", digest, 9, time.Now().Add(-time.Minute), time.Now().Add(5*time.Minute))
	if !releaseStandby.Ready(ctx) {
		t.Fatal("granted lease did not make release standby ready")
	}
	if fence, state, ok := releaseEpochs(ctx); !ok || fence != 9 || state != 7 {
		t.Fatalf("at epoch 9 releaseEpochs = (%d, %d, %t), want (9, 7, true)", fence, state, ok)
	}

	stateEpoch, stateAdmitted = 0, false
	if fence, state, ok := releaseEpochs(ctx); ok {
		t.Fatalf("with unadmitted state releaseEpochs = (%d, %d, %t), want ok=false", fence, state, ok)
	}

	writeSiteLease(t, leasePath, private, "sitea", digest, 10, time.Now().Add(-time.Minute), time.Now().Add(5*time.Minute))
	stateEpoch, stateAdmitted = 8, true
	if !releaseStandby.Ready(ctx) {
		t.Fatal("promoted lease did not keep release standby ready")
	}
	if fence, state, ok := releaseEpochs(ctx); !ok || fence != 10 || state != 8 {
		t.Fatalf("after promotion releaseEpochs = (%d, %d, %t), want (10, 8, true)", fence, state, ok)
	}

	unfencedStandby, unfencedEpochs := releaseLeaseFor(nil, func(context.Context) (int64, bool) {
		return stateEpoch, stateAdmitted
	})
	if unfencedStandby != nil {
		t.Fatalf("unfenced releaseLeaseFor returned non-nil standby %#v", unfencedStandby)
	}
	stateEpoch, stateAdmitted = 0, true
	if fence, state, ok := unfencedEpochs(ctx); !ok || fence != 0 || state != 0 {
		t.Fatalf("unfenced admitted zero-epoch releaseEpochs = (%d, %d, %t), want (0, 0, true)", fence, state, ok)
	}
	stateEpoch, stateAdmitted = 8, true
	if fence, state, ok := unfencedEpochs(ctx); !ok || fence != 0 || state != 8 {
		t.Fatalf("unfenced releaseEpochs = (%d, %d, %t), want (0, 8, true)", fence, state, ok)
	}
	stateEpoch, stateAdmitted = 0, false
	if fence, state, ok := unfencedEpochs(ctx); ok {
		t.Fatalf("unfenced unadmitted releaseEpochs = (%d, %d, %t), want ok=false", fence, state, ok)
	}

	nilStandby, nilEpochs := releaseLeaseFor(nil, nil)
	if nilStandby != nil {
		t.Fatalf("nil-sources releaseLeaseFor returned non-nil standby %#v", nilStandby)
	}
	if fence, state, ok := nilEpochs(ctx); !ok || fence != 0 || state != 0 {
		t.Fatalf("nil-sources releaseEpochs = (%d, %d, %t), want (0, 0, true)", fence, state, ok)
	}
}

// THE COORDINATOR'S FINAL READINESS CHECK ASKS THE SAME LEASE THE RUNNER ASKS. fenceServing passes
// the standby into the serving path, and newCoordinator gives it to the coordinator: a site that
// holds the lease through the operation and no longer holds it when the success record is
// acknowledged does not get its output handed back, and the trail says fenced. The step not taken
// leaves the check with no lease to ask, and the same daemon serves — what an unfenced deployment
// does.
func TestFenceServingHandsTheStandbyToTheFinalReadinessCheck(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for name, fenced := range map[string]bool{"fenced": true, "unfenced": false} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			leasePath := filepath.Join(directory, "lease.json")
			statePath := filepath.Join(directory, "epochs.jsonl")
			standby, err := fencing.NewStandby(leasePath, statePath, "sitea", digest, public, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			if standby.Ready(context.Background()) {
				t.Fatal("the site started holding a lease")
			}
			writeSiteLease(t, leasePath, private, "sitea", digest, 1, time.Now().Add(-time.Minute), time.Now().Add(5*time.Minute))
			if !standby.Ready(context.Background()) {
				t.Fatal("the granted lease did not make the site hold it")
			}
			serving := servingPath{runner: &passthroughRunner{}}
			// run always hands the path to fenceServing, with a nil standby when fencing is not
			// configured: the nil must stay a nil interface, never a nil pointer in one.
			if fenced {
				serving = fenceServing(serving, standby)
			} else {
				serving = fenceServing(serving, nil)
				if serving.fencing != nil {
					t.Fatal("an unfenced serving path gained a lease holder: every operation would be refused fenced")
				}
			}
			auditLog, token := &keptAudit{}, &oneToken{}
			token.during = func() {
				if err := os.Remove(leasePath); err != nil {
					t.Errorf("the lease could not be taken away: %v", err)
				}
			}
			coordinator, err := newCoordinator(serving, allowAll{}, oneRoute{}, &countedPolicy{}, auditLog, token, "sha256:policy", nil, true)
			if err != nil {
				t.Fatal(err)
			}
			result, err := coordinator.Execute(context.Background(), api.Request{
				RequestID: "018f0000-0000-7000-8000-000000000001",
				Principal: "spiffe://regalia/workload/sops-prod", ObjectID: "production-sops", Operation: "unwrap",
				Context: api.OperationContext{Environment: "production", Purpose: "sops-data-key", ExpiresAt: time.Now().Add(time.Minute), Nonce: "018f0000000070008000000000000001"},
				Format:  "regalia-envelope-v2", Data: []byte("wrapped"),
			})
			if !fenced {
				if err != nil || string(result.Data) != "data-key" {
					t.Fatalf("an unfenced serving path = %#v, %v: no lease to ask, so the output is handed back", result, err)
				}
				return
			}
			var failure *api.Failure
			if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
				t.Fatalf("Execute = %v, want a retryable 503 DEPENDENCY_UNAVAILABLE", err)
			}
			if result.Data != nil {
				t.Fatal("a site that no longer holds its lease got its output handed back")
			}
			if token.used != 1 {
				t.Fatalf("the token was used %d times, want 1: the refusal is after the operation, not before it", token.used)
			}
			if len(auditLog.outcomes) != 3 || auditLog.outcomes[0] != "authorized" || auditLog.outcomes[1] != "success" || auditLog.outcomes[2] != "fenced" {
				t.Fatalf("audited %v, want authorized, success, then fenced", auditLog.outcomes)
			}
		})
	}
}

// WHERE THE WIRING LIVES, AS WITH THE OTHER NAMED WIRING STEPS: fenceServing is the one run uses
// to give the serving path the standby, and RequireFencing the one newCoordinator uses to give
// the coordinator the lease. A wiring step nothing can call is a wiring step nothing notices
// missing.
func TestFenceServingIsWiredWhereRunServes(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range parsed.Decls {
			in := "a declaration in " + name
			if function, ok := declaration.(*ast.FuncDecl); ok {
				in = function.Name.Name
			}
			saw := func(what string) {
				if found[what] == nil {
					found[what] = map[string]bool{}
				}
				found[what][in] = true
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok {
					if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "fenceServing" {
						saw("fenceServing")
					}
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "RequireFencing" {
						saw("RequireFencing")
					}
				}
				if assign, ok := node.(*ast.AssignStmt); ok && assign.Tok == token.ASSIGN && len(assign.Lhs) == 1 && len(assign.Rhs) == 1 {
					if lhs, ok := assign.Lhs[0].(*ast.Ident); ok && lhs.Name == "serving" {
						if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
							if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "fenceServing" {
								saw("serving = fenceServing")
							}
						}
					}
				}
				return true
			})
		}
	}
	for what, want := range map[string]string{"fenceServing": "run", "serving = fenceServing": "run", "RequireFencing": "newCoordinator"} {
		var in []string
		for function := range found[what] {
			in = append(in, function)
		}
		sort.Strings(in)
		if got := strings.Join(in, ", "); got != want {
			t.Errorf("%s is used in %q, want only in %q", what, got, want)
		}
	}
}

type acceptingAuditSink struct{}

func (acceptingAuditSink) Send(context.Context, audit.Event) error { return nil }
func (acceptingAuditSink) Ready(context.Context) bool              { return true }

// TestNewCoordinatorWiresReleaseLeaseThroughServingPath exercises the daemon's
// release-lease wiring end to end through fenceRunner, gateOnState, fenceServing,
// and newCoordinator with no test-side call to SetReleaseLease.
func TestNewCoordinatorWiresReleaseLeaseThroughServingPath(t *testing.T) {
	baseDir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(baseDir); err == nil {
		baseDir = resolved
	}
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fencingDir := filepath.Join(baseDir, "fencing")
	admissionDir := filepath.Join(baseDir, "admission")
	stateDir := filepath.Join(baseDir, "state")
	for _, spec := range []struct {
		path string
		mode os.FileMode
	}{
		{fencingDir, 0o700},
		{admissionDir, 0o755},
		{stateDir, 0o700},
	} {
		if err := os.Mkdir(spec.path, spec.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(spec.path, spec.mode); err != nil {
			t.Fatal(err)
		}
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leasePath := filepath.Join(fencingDir, "lease.json")
	fencingStatePath := filepath.Join(fencingDir, "epochs.jsonl")
	keyPath := filepath.Join(fencingDir, "fencing.pub")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	now := time.Now().UTC()
	writeSiteLease(t, leasePath, private, "sitea", digest, 9, now.Add(-time.Minute), now.Add(5*time.Minute))

	settings := config.Config{
		Site:                 "sitea",
		FencingLeasePath:     leasePath,
		FencingStatePath:     fencingStatePath,
		FencingPublicKeyPath: keyPath,
	}
	ctx := context.Background()
	fencedRunner, standby, err := fenceRunner(settings, digest, &passthroughRunner{})
	if err != nil {
		t.Fatalf("fenceRunner: %v", err)
	}
	if standby == nil || !standby.Ready(ctx) {
		t.Fatal("fenced standby did not become ready at epoch 9")
	}

	sessionPath := filepath.Join(admissionDir, "boot-session")
	admissionPath := filepath.Join(admissionDir, "admission.json")
	if err := os.WriteFile(sessionPath, []byte(strings.Repeat("5e", 32)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessionPath, 0o644); err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getuid())
	admissionGate, err := admission.Open(admission.Options{
		Path:            admissionPath,
		NodeID:          "a",
		SessionPath:     sessionPath,
		OwnerUID:        me,
		SessionOwnerUID: me,
	})
	if err != nil {
		t.Fatalf("admission.Open: %v", err)
	}
	sessionKey, err := opstate.NewSessionKey(gateTestBoot, 1)
	if err != nil {
		t.Fatal(err)
	}
	nowBoot, err := opstate.KernelBoottime()
	if err != nil {
		t.Fatal(err)
	}
	admNow, err := admission.Boottime()
	if err != nil {
		t.Fatal(err)
	}
	bootID, err := admission.KernelBootID()
	if err != nil {
		t.Fatal(err)
	}
	admissionDoc, err := json.Marshal(map[string]any{
		"schema":                  admission.Schema,
		"node_id":                 "a",
		"session_id":              strings.Repeat("5e", 32),
		"boot_id":                 bootID,
		"epoch":                   1,
		"manifest_digest":         strings.Repeat("d1", 32),
		"hsm_serials":             "DENK0404144",
		"lease_issued_at":         "2026-10-06T12:21:00Z",
		"requested_boottime_ms":   admNow,
		"cluster_id":              "62ff5b5c1a2e3d4f",
		"state_epoch":             3,
		"state_revision":          4800,
		"session_key":             sessionKey.Hex(),
		"serve_until_boottime_ms": admNow + 25_000,
		"mode":                    "lease",
		"reason":                  "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(admissionPath, admissionDoc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(admissionPath, 0o644); err != nil {
		t.Fatal(err)
	}
	state := &fixedState{opstate.Snapshot{
		ClusterID:   gateTestCluster,
		Revision:    4800,
		ConfirmedAt: nowBoot,
		Live:        true,
		StateEpoch:  3,
	}}

	policyState, err := policy.OpenFileState(filepath.Join(stateDir, "policy.journal"))
	if err != nil {
		t.Fatalf("OpenFileState: %v", err)
	}
	t.Cleanup(func() { _ = policyState.Close() })
	rule := policy.Policy{
		ID:              "sops",
		ObjectID:        "production-sops",
		Purpose:         "sops-data-key",
		Environment:     "production",
		Operation:       "sign",
		Algorithm:       "rsa2048",
		ContentTypes:    []string{"application/octet-stream"},
		MaxPayloadBytes: 10000,
		MaxFuture:       time.Minute,
	}
	policyEngine, err := policy.New([]policy.Policy{rule}, policyState, time.Now)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	policyEngine.SetEpochSource(epochSourceFor(standby))
	policyEngine.SetStateEpochSource(stateEpochSourceFor(admissionGate))

	recorder, err := audit.Open(filepath.Join(stateDir, "audit.journal"), acceptingAuditSink{})
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = recorder.Close() })

	stateLog := &bytes.Buffer{}
	serving, err := gateOnState(admissionGate, state, sessionKey, admission.NewRunner(admissionGate, fencedRunner), slog.New(slog.NewTextHandler(stateLog, nil)))
	if err != nil {
		t.Fatalf("gateOnState: %v", err)
	}
	serving = fenceServing(serving, standby)
	if status := admissionGate.Check(ctx); !status.Admitted {
		t.Fatalf("admissionGate not admitted: %+v", status)
	}
	if !serving.admission.Ready(ctx) {
		t.Fatalf("serving admission not ready: %s", stateLog.String())
	}

	token := &oneToken{}
	coordinator, err := newCoordinator(serving, allowAll{}, oneRoute{}, policyEngine, recorder, token, "sha256:policy", nil, true)
	if err != nil {
		t.Fatalf("newCoordinator: %v", err)
	}
	coordinator.SetPolicyHead(policyState.Head)
	coordinator.SetResultStore(policyState)

	original := api.Request{
		RequestID:   "018f0000-0000-7000-8000-000000000001",
		Principal:   "spiffe://regalia/workload/sops-prod",
		ObjectID:    "production-sops",
		Operation:   "sign",
		ContentType: "application/octet-stream",
		Context: api.OperationContext{
			Environment: "production",
			Purpose:     "sops-data-key",
			ExpiresAt:   time.Now().UTC().Add(30 * time.Second),
			Nonce:       "018f0000000070008000000000000001",
		},
		Data: []byte("payload-to-sign"),
	}
	first, err := coordinator.Execute(ctx, original)
	if err != nil || string(first.Data) != "data-key" || token.used != 1 {
		t.Fatalf("initial Execute = %#v, %v (%#v) (token.used=%d, stateLog=%s), want data-key and 1 token use", first, err, err, token.used, stateLog.String())
	}

	retry := original
	retry.RequestID = "018f0000-0000-7000-8000-000000000002"
	released, err := coordinator.Execute(ctx, retry)
	if err != nil || string(released.Data) != "data-key" || token.used != 1 {
		t.Fatalf("release at held epoch 9 = %#v, %v (token.used=%d), want data-key and 1 token use", released, err, token.used)
	}

	now = time.Now().UTC()
	writeSiteLease(t, leasePath, private, "sitea", digest, 10, now.Add(-time.Minute), now.Add(5*time.Minute))
	retry.RequestID = "018f0000-0000-7000-8000-000000000003"
	moved, err := coordinator.Execute(ctx, retry)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "DENIED" || failure.Status != http.StatusForbidden || failure.Retryable {
		t.Fatalf("release after lease moved to epoch 10 = %#v, %v, want non-retryable 403 DENIED", moved, err)
	}
	if moved.Data != nil || token.used != 1 {
		t.Fatalf("release after epoch move returned data=%q token.used=%d, want nil and 1", moved.Data, token.used)
	}

	if err := os.Remove(leasePath); err != nil {
		t.Fatal(err)
	}
	retry.RequestID = "018f0000-0000-7000-8000-000000000004"
	removed, err := coordinator.Execute(ctx, retry)
	failure = nil
	if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		t.Fatalf("release after lease removal = %#v, %v, want retryable 503 DEPENDENCY_UNAVAILABLE", removed, err)
	}
	if removed.Data != nil || token.used != 1 {
		t.Fatalf("release after lease removal returned data=%q token.used=%d, want nil and 1", removed.Data, token.used)
	}
}

type afterReadyAdmission struct {
	servingAdmission
	calls      int
	afterReady func(call int, ready bool)
}

func (a *afterReadyAdmission) Ready(ctx context.Context) bool {
	a.calls++
	ready := a.servingAdmission.Ready(ctx)
	if a.afterReady != nil {
		a.afterReady(a.calls, ready)
	}
	return ready
}

func (a *afterReadyAdmission) ReadyQuiet(ctx context.Context) bool {
	a.calls++
	ready := a.servingAdmission.ReadyQuiet(ctx)
	if a.afterReady != nil {
		a.afterReady(a.calls, ready)
	}
	return ready
}

type observingAuditRecorder struct {
	*audit.Recorder
	onRecord func(audit.Draft)
}

func (a *observingAuditRecorder) Record(ctx context.Context, draft audit.Draft, remote bool) error {
	if a.onRecord != nil {
		a.onRecord(draft)
	}
	return a.Recorder.Record(ctx, draft, remote)
}

type capturingResultStore struct {
	*policy.FileState
	stored   []policy.ResultStoreEntry
	prepared [][]byte
}

func (s *capturingResultStore) StoreResult(ctx context.Context, entry policy.ResultStoreEntry) error {
	if err := s.FileState.StoreResult(ctx, entry); err != nil {
		return err
	}
	s.stored = append(s.stored, entry)
	return nil
}

func (s *capturingResultStore) PrepareRelease(ctx context.Context, key policy.ResultStoreMarker) (policy.ResultStoreEntry, error) {
	entry, err := s.FileState.PrepareRelease(ctx, key)
	if err == nil {
		s.prepared = append(s.prepared, entry.Result)
	}
	return entry, err
}

func allBytesZero(buf []byte) bool {
	for _, b := range buf {
		if b != 0 {
			return false
		}
	}
	return true
}

type capturingToken struct {
	used    int
	outputs [][]byte
}

func (h *capturingToken) Execute(context.Context, registry.Route, string, string, string, []byte, []byte) ([]byte, string, error) {
	h.used++
	out := []byte("data-key")
	h.outputs = append(h.outputs, out)
	return out, "application/octet-stream", nil
}

type afterRouteRouter struct {
	oneRoute
	afterRoute func()
}

func (r *afterRouteRouter) Route(ctx context.Context, objectID, purpose, environment string) (registry.Route, error) {
	route, err := r.oneRoute.Route(ctx, objectID, purpose, environment)
	if err == nil && r.afterRoute != nil {
		r.afterRoute()
	}
	return route, err
}

type zeroEpochAdmissionFixture struct {
	admissionPath string
	admissionDoc  []byte
	admissionGate *admission.Gate
	admWrapper    *afterReadyAdmission
	auditWrapper  *observingAuditRecorder
	capturedStore *capturingResultStore
	coordinator   *operations.Coordinator
	stateLog      *bytes.Buffer
}

func newZeroEpochAdmissionFixture(t *testing.T, router operations.Router, token operations.Hardware) *zeroEpochAdmissionFixture {
	t.Helper()
	baseDir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(baseDir); err == nil {
		baseDir = resolved
	}
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	admissionDir := filepath.Join(baseDir, "admission")
	stateDir := filepath.Join(baseDir, "state")
	for _, spec := range []struct {
		path string
		mode os.FileMode
	}{
		{admissionDir, 0o755},
		{stateDir, 0o700},
	} {
		if err := os.Mkdir(spec.path, spec.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(spec.path, spec.mode); err != nil {
			t.Fatal(err)
		}
	}

	sessionPath := filepath.Join(admissionDir, "boot-session")
	admissionPath := filepath.Join(admissionDir, "admission.json")
	if err := os.WriteFile(sessionPath, []byte(strings.Repeat("5e", 32)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessionPath, 0o644); err != nil {
		t.Fatal(err)
	}
	admNow, err := admission.Boottime()
	if err != nil {
		t.Fatal(err)
	}
	bootID, err := admission.KernelBootID()
	if err != nil {
		t.Fatal(err)
	}
	admissionDoc, err := json.Marshal(map[string]any{
		"schema":                  admission.Schema,
		"node_id":                 "a",
		"session_id":              strings.Repeat("5e", 32),
		"boot_id":                 bootID,
		"epoch":                   1,
		"manifest_digest":         strings.Repeat("d1", 32),
		"hsm_serials":             "DENK0404144",
		"lease_issued_at":         "2026-10-06T12:21:00Z",
		"requested_boottime_ms":   admNow,
		"cluster_id":              "62ff5b5c1a2e3d4f",
		"state_epoch":             0,
		"state_revision":          4800,
		"session_key":             strings.Repeat("ab", 32),
		"serve_until_boottime_ms": admNow + 25_000,
		"mode":                    "lease",
		"reason":                  "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(admissionPath, admissionDoc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(admissionPath, 0o644); err != nil {
		t.Fatal(err)
	}

	f := &zeroEpochAdmissionFixture{
		admissionPath: admissionPath,
		admissionDoc:  admissionDoc,
		stateLog:      &bytes.Buffer{},
	}
	me := uint32(os.Getuid())
	admissionGate, err := admission.Open(admission.Options{
		Path:            admissionPath,
		NodeID:          "a",
		SessionPath:     sessionPath,
		OwnerUID:        me,
		SessionOwnerUID: me,
		OnTransition: func(status admission.Status) {
			reportAdmission(context.Background(), "a", status, f.coordinator)
		},
	})
	if err != nil {
		t.Fatalf("admission.Open: %v", err)
	}
	f.admissionGate = admissionGate

	policyState, err := policy.OpenFileState(filepath.Join(stateDir, "policy.journal"))
	if err != nil {
		t.Fatalf("OpenFileState: %v", err)
	}
	t.Cleanup(func() { _ = policyState.Close() })
	rule := policy.Policy{
		ID:              "sops",
		ObjectID:        "production-sops",
		Purpose:         "sops-data-key",
		Environment:     "production",
		Operation:       "sign",
		Algorithm:       "rsa2048",
		ContentTypes:    []string{"application/octet-stream"},
		MaxPayloadBytes: 10000,
		MaxFuture:       time.Minute,
	}
	policyEngine, err := policy.New([]policy.Policy{rule}, policyState, time.Now)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	policyEngine.SetStateEpochSource(stateEpochSourceFor(admissionGate))

	recorder, err := audit.Open(filepath.Join(stateDir, "audit.journal"), acceptingAuditSink{})
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = recorder.Close() })

	ctx := context.Background()
	serving, err := gateOnState(admissionGate, nil, nil, admission.NewRunner(admissionGate, &passthroughRunner{}), slog.New(slog.NewTextHandler(f.stateLog, nil)))
	if err != nil {
		t.Fatalf("gateOnState: %v", err)
	}
	if status := admissionGate.Check(ctx); !status.Admitted {
		t.Fatalf("admissionGate not admitted: %+v", status)
	}
	if !serving.admission.Ready(ctx) {
		t.Fatalf("serving admission not ready: %s", f.stateLog.String())
	}

	admWrapper := &afterReadyAdmission{servingAdmission: serving.admission}
	serving.admission = admWrapper
	auditWrapper := &observingAuditRecorder{Recorder: recorder}
	capturedStore := &capturingResultStore{FileState: policyState}
	coordinator, err := newCoordinator(serving, allowAll{}, router, policyEngine, auditWrapper, token, "sha256:policy", nil, true)
	if err != nil {
		t.Fatalf("newCoordinator: %v", err)
	}
	coordinator.SetPolicyHead(policyState.Head)
	coordinator.SetResultStore(capturedStore)

	f.admWrapper = admWrapper
	f.auditWrapper = auditWrapper
	f.capturedStore = capturedStore
	f.coordinator = coordinator
	return f
}

func (f *zeroEpochAdmissionFixture) removeAdmission(t *testing.T) {
	t.Helper()
	if err := os.Remove(f.admissionPath); err != nil {
		t.Fatal(err)
	}
}

func (f *zeroEpochAdmissionFixture) restoreAdmission(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(f.admissionPath, f.admissionDoc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.admissionPath, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *zeroEpochAdmissionFixture) signRequest(reqID, nonce string) api.Request {
	return api.Request{
		RequestID:   reqID,
		Principal:   "spiffe://regalia/workload/sops-prod",
		ObjectID:    "production-sops",
		Operation:   "sign",
		ContentType: "application/octet-stream",
		Context: api.OperationContext{
			Environment: "production",
			Purpose:     "sops-data-key",
			ExpiresAt:   time.Now().UTC().Add(30 * time.Second),
			Nonce:       nonce,
		},
		Data: []byte("payload-to-sign"),
	}
}

func TestReleaseRefusedWhenAdmissionLostBeforeFinalEpochReadAtZeroEpoch(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		dropBeforeFinalAdmCall bool
	}{
		{name: "drop before final epoch read"},
		{name: "drop before final admission check", dropBeforeFinalAdmCall: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			token := &oneToken{}
			f := newZeroEpochAdmissionFixture(t, oneRoute{}, token)

			original := f.signRequest("018f0000-0000-7000-8000-000000000001", "018f0000000070008000000000000001")
			first, err := f.coordinator.Execute(ctx, original)
			if err != nil || string(first.Data) != "data-key" || token.used != 1 {
				t.Fatalf("initial Execute = %#v, %v (token.used=%d, stateLog=%s), want data-key and 1 token use", first, err, token.used, f.stateLog.String())
			}
			if len(f.capturedStore.stored) != 1 || f.capturedStore.stored[0].FencingEpoch != 0 || f.capturedStore.stored[0].StateEpoch != 0 {
				t.Fatalf("stored entries = %#v, want one entry with epochs (0, 0)", f.capturedStore.stored)
			}

			f.admWrapper.calls = 0
			watchingRetry1 := true
			dropOnRelease := tc.dropBeforeFinalAdmCall
			if !tc.dropBeforeFinalAdmCall {
				f.admWrapper.afterReady = func(call int, ready bool) {
					if call == 2 && ready {
						_ = os.Remove(f.admissionPath)
					}
				}
			}
			var afterRelease, sawSignRefusal, lossBeforeSignRefusal, lossTransitionZeroed bool
			var lossTransitions, recoveryTransitions int
			var nonZeroRecords []string
			f.auditWrapper.onRecord = func(draft audit.Draft) {
				if draft.Operation == "runtime-admission" {
					if draft.Decision == "deny" && draft.Outcome == "not-admitted" {
						lossTransitions++
					} else if draft.Decision == "allow" && draft.Outcome == "admitted" {
						recoveryTransitions++
					}
				}
				if draft.Outcome == "release" {
					if watchingRetry1 {
						afterRelease = true
					}
					if dropOnRelease {
						dropOnRelease = false
						f.removeAdmission(t)
					}
					return
				}
				if !afterRelease {
					return
				}
				zeroed := len(f.capturedStore.prepared) == 1 && len(f.capturedStore.prepared[0]) > 0 && allBytesZero(f.capturedStore.prepared[0])
				if !zeroed {
					nonZeroRecords = append(nonZeroRecords, draft.Operation+":"+draft.Decision+":"+draft.Outcome)
				}
				if draft.Operation == "runtime-admission" && draft.Decision == "deny" && draft.Outcome == "not-admitted" {
					lossTransitionZeroed = zeroed
				}
				if draft.Operation == "sign" && draft.Decision == "deny" && draft.Outcome == "not-admitted" {
					sawSignRefusal = true
					lossBeforeSignRefusal = lossTransitions == 1
				}
			}

			retry := original
			retry.RequestID = "018f0000-0000-7000-8000-000000000002"
			released, err := f.coordinator.Execute(ctx, retry)
			if f.admWrapper.calls != 3 {
				t.Fatalf("admission Ready calls = %d, want 3", f.admWrapper.calls)
			}
			var failure *api.Failure
			if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
				t.Fatalf("release after admission loss = %#v, %v, want retryable 503 DEPENDENCY_UNAVAILABLE", released, err)
			}
			if len(released.Data) != 0 {
				t.Fatalf("release after admission loss returned %d bytes, want 0", len(released.Data))
			}
			if token.used != 1 {
				t.Fatalf("token.used = %d, want 1", token.used)
			}
			if len(nonZeroRecords) != 0 {
				t.Fatalf("audit records observed live prepared output: %v", nonZeroRecords)
			}
			if lossTransitions != 1 || !lossTransitionZeroed || !sawSignRefusal || !lossBeforeSignRefusal {
				t.Fatalf("lossTransitions=%d lossTransitionZeroed=%t sawSignRefusal=%t lossBeforeSignRefusal=%t, want loss audited once after zeroing and before sign refusal",
					lossTransitions, lossTransitionZeroed, sawSignRefusal, lossBeforeSignRefusal)
			}

			// Recover admission before any subsequent Check so a transition that was
			// deferred without being recorded would be lost completely.
			f.admWrapper.afterReady = nil
			watchingRetry1 = false
			afterRelease = false
			f.restoreAdmission(t)

			retry2 := original
			retry2.RequestID = "018f0000-0000-7000-8000-000000000003"
			recovered, err := f.coordinator.Execute(ctx, retry2)
			if err != nil || string(recovered.Data) != "data-key" || token.used != 1 {
				t.Fatalf("recovery release = %#v, %v (token.used=%d), want data-key and 1 token use", recovered, err, token.used)
			}
			if lossTransitions != 1 || recoveryTransitions != 1 {
				t.Fatalf("after recovery release: lossTransitions=%d recoveryTransitions=%d, want (1, 1)", lossTransitions, recoveryTransitions)
			}
			if status := f.admissionGate.Check(ctx); !status.Admitted || lossTransitions != 1 || recoveryTransitions != 1 {
				t.Fatalf("post-recovery Check admitted=%t lossTransitions=%d recoveryTransitions=%d, want (true, 1, 1)", status.Admitted, lossTransitions, recoveryTransitions)
			}
		})
	}
}

func TestFreshSignAuditsAdmissionLossAfterZeroingEvenIfAdmissionRecovers(t *testing.T) {
	ctx := context.Background()
	token := &capturingToken{}
	f := newZeroEpochAdmissionFixture(t, oneRoute{}, token)

	watchingFirst := true
	dropOnSuccess := true
	var afterSuccess, sawSignRefusal, lossBeforeSignRefusal, lossTransitionZeroed bool
	var lossTransitions, recoveryTransitions int
	var nonZeroRecords []string
	f.auditWrapper.onRecord = func(draft audit.Draft) {
		if draft.Operation == "runtime-admission" {
			if draft.Decision == "deny" && draft.Outcome == "not-admitted" {
				lossTransitions++
			} else if draft.Decision == "allow" && draft.Outcome == "admitted" {
				recoveryTransitions++
			}
		}
		if draft.Outcome == "success" {
			if watchingFirst {
				afterSuccess = true
			}
			if dropOnSuccess {
				dropOnSuccess = false
				f.removeAdmission(t)
			}
			return
		}
		if !afterSuccess {
			return
		}
		zeroed := len(token.outputs) == 1 && len(token.outputs[0]) > 0 && allBytesZero(token.outputs[0])
		if !zeroed {
			nonZeroRecords = append(nonZeroRecords, draft.Operation+":"+draft.Decision+":"+draft.Outcome)
		}
		if draft.Operation == "runtime-admission" && draft.Decision == "deny" && draft.Outcome == "not-admitted" {
			lossTransitionZeroed = zeroed
		}
		if draft.Operation == "sign" && draft.Decision == "deny" && draft.Outcome == "not-admitted" {
			sawSignRefusal = true
			lossBeforeSignRefusal = lossTransitions == 1
		}
	}

	req1 := f.signRequest("018f0000-0000-7000-8000-000000000011", "018f0000000070008000000000000011")
	res1, err := f.coordinator.Execute(ctx, req1)
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		t.Fatalf("fresh sign after admission loss = %#v, %v, want retryable 503 DEPENDENCY_UNAVAILABLE", res1, err)
	}
	if len(res1.Data) != 0 || token.used != 1 {
		t.Fatalf("fresh sign after admission loss returned %d bytes token.used=%d, want 0 and 1", len(res1.Data), token.used)
	}
	if len(nonZeroRecords) != 0 {
		t.Fatalf("audit records observed live fresh-sign output: %v", nonZeroRecords)
	}
	if lossTransitions != 1 || !lossTransitionZeroed || !sawSignRefusal || !lossBeforeSignRefusal {
		t.Fatalf("lossTransitions=%d lossTransitionZeroed=%t sawSignRefusal=%t lossBeforeSignRefusal=%t, want loss audited once after zeroing and before sign refusal",
			lossTransitions, lossTransitionZeroed, sawSignRefusal, lossBeforeSignRefusal)
	}

	watchingFirst = false
	afterSuccess = false
	f.restoreAdmission(t)

	req2 := f.signRequest("018f0000-0000-7000-8000-000000000012", "018f0000000070008000000000000012")
	res2, err := f.coordinator.Execute(ctx, req2)
	if err != nil || string(res2.Data) != "data-key" || token.used != 2 {
		t.Fatalf("second fresh sign = %#v, %v (token.used=%d), want data-key and 2 token uses", res2, err, token.used)
	}
	if lossTransitions != 1 || recoveryTransitions != 1 {
		t.Fatalf("after recovery sign: lossTransitions=%d recoveryTransitions=%d, want (1, 1)", lossTransitions, recoveryTransitions)
	}
}

func TestReservationAndFreshStartAuditAdmissionTransitions(t *testing.T) {
	t.Run("policy reservation audits transition", func(t *testing.T) {
		ctx := context.Background()
		router := &afterRouteRouter{}
		token := &oneToken{}
		f := newZeroEpochAdmissionFixture(t, router, token)
		router.afterRoute = func() {
			_ = os.Remove(f.admissionPath)
		}

		var lossTransitions, recoveryTransitions, lossBeforeAuthorized int
		var sawAuthorized bool
		f.auditWrapper.onRecord = func(draft audit.Draft) {
			if draft.Operation == "runtime-admission" {
				if draft.Decision == "deny" && draft.Outcome == "not-admitted" {
					lossTransitions++
				} else if draft.Decision == "allow" && draft.Outcome == "admitted" {
					recoveryTransitions++
				}
			}
			if draft.Outcome == "authorized" {
				lossBeforeAuthorized = lossTransitions
				sawAuthorized = true
				f.restoreAdmission(t)
			}
		}

		req1 := f.signRequest("018f0000-0000-7000-8000-000000000021", "018f0000000070008000000000000021")
		res, err := f.coordinator.Execute(ctx, req1)
		if err != nil || string(res.Data) != "data-key" || token.used != 1 {
			t.Fatalf("Execute = %#v, %v (token.used=%d), want data-key and 1 token use", res, err, token.used)
		}
		if !sawAuthorized || lossBeforeAuthorized != 1 || lossTransitions != 1 || recoveryTransitions != 1 {
			t.Fatalf("sawAuthorized=%t lossBeforeAuthorized=%d lossTransitions=%d recoveryTransitions=%d, want reservation transition audited before authorized and recovered once",
				sawAuthorized, lossBeforeAuthorized, lossTransitions, recoveryTransitions)
		}
	})

	t.Run("fresh-start path audits transition", func(t *testing.T) {
		ctx := context.Background()
		token := &oneToken{}
		f := newZeroEpochAdmissionFixture(t, oneRoute{}, token)

		var lossTransitions, recoveryTransitions int
		var sawSignRefusal, lossBeforeSignRefusal bool
		f.auditWrapper.onRecord = func(draft audit.Draft) {
			if draft.Operation == "runtime-admission" {
				if draft.Decision == "deny" && draft.Outcome == "not-admitted" {
					lossTransitions++
				} else if draft.Decision == "allow" && draft.Outcome == "admitted" {
					recoveryTransitions++
				}
			}
			if draft.Operation == "sign" && draft.Decision == "deny" && draft.Outcome == "not-admitted" {
				sawSignRefusal = true
				lossBeforeSignRefusal = lossTransitions == 1
			}
		}

		f.removeAdmission(t)
		req1 := f.signRequest("018f0000-0000-7000-8000-000000000031", "018f0000000070008000000000000031")
		res1, err := f.coordinator.Execute(ctx, req1)
		var failure *api.Failure
		if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
			t.Fatalf("Execute without admission = %#v, %v, want retryable 503 DEPENDENCY_UNAVAILABLE", res1, err)
		}
		if len(res1.Data) != 0 || token.used != 0 {
			t.Fatalf("Execute without admission returned %d bytes token.used=%d, want 0 and 0", len(res1.Data), token.used)
		}
		if lossTransitions != 1 || !sawSignRefusal || !lossBeforeSignRefusal {
			t.Fatalf("lossTransitions=%d sawSignRefusal=%t lossBeforeSignRefusal=%t, want transition audited once before sign refusal",
				lossTransitions, sawSignRefusal, lossBeforeSignRefusal)
		}

		f.restoreAdmission(t)
		req2 := f.signRequest("018f0000-0000-7000-8000-000000000032", "018f0000000070008000000000000032")
		res2, err := f.coordinator.Execute(ctx, req2)
		if err != nil || string(res2.Data) != "data-key" || token.used != 1 {
			t.Fatalf("Execute after recovery = %#v, %v (token.used=%d), want data-key and 1 token use", res2, err, token.used)
		}
		if lossTransitions != 1 || recoveryTransitions != 1 {
			t.Fatalf("after recovery: lossTransitions=%d recoveryTransitions=%d, want (1, 1)", lossTransitions, recoveryTransitions)
		}
	})
}
