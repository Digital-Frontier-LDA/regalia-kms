package main

import (
	"bytes"
	"context"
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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/operations"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/opstate"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/server"
)

// THE DAEMON JUDGES ITS OPERATIONAL STATE AND SERVES ONLY ON THE STATE ITS LEASE NAMES (regalia-kms-gpg8). opstate.Judge
// and opstate.StateGate were built and tested with no caller here: a restored host got no lease, and a lease of another
// history was served on. These hold the wiring, judgedCache, gateOnState and newCoordinator, that watchOperationalState
// and run use.

const gateTestBoot = "0123abcd-0000-4000-8000-0123456789ab"

// vectorSpelling undoes the vector's spelling: every "public" is "key" again and every "session_public" "session_key".
func vectorSpelling(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			switch k {
			case "public":
				k = "key"
			case "session_public":
				k = "session_key"
			}
			out[k] = vectorSpelling(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = vectorSpelling(x)
		}
		return out
	}
	return value
}

func stateVector(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "opstate-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	return vectorSpelling(document).(map[string]any)
}

// restoredEntry is the vector's accepted single-node restore: the state-epoch value as stored, at state epoch 3, the
// chain it is judged by, and the store (cluster, mod_revision) it was written in.
func restoredEntry(t *testing.T) (value []byte, chain []map[string]any, cluster uint64, revision int64) {
	t.Helper()
	const name = "a single-node restore over a snapshot that holds no state epoch"
	for _, item := range stateVector(t)["state_epoch_checks"].([]any) {
		c := item.(map[string]any)
		if c["name"] != name {
			continue
		}
		for _, manifest := range c["chain"].([]any) {
			chain = append(chain, manifest.(map[string]any))
		}
		store := c["store"].([]any)
		cluster, err := strconv.ParseUint(store[0].(string), 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		revision, err := strconv.ParseInt(store[1].(json.Number).String(), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return membership.Canonical(c["value"]), chain, cluster, revision
	}
	t.Fatalf("the vector has no case %q", name)
	return nil, nil, 0, 0
}

// heldStore is a store that does not change: List answers from it, and its watch stays open and quiet.
type heldStore struct {
	values   map[string]opstate.Stored
	cluster  uint64
	revision int64
}

func (s heldStore) List(context.Context, string) (map[string]opstate.Stored, uint64, int64, error) {
	return s.values, s.cluster, s.revision, nil
}
func (s heldStore) Watch(context.Context, string, int64) <-chan opstate.Update {
	return make(chan opstate.Update)
}
func (s heldStore) RequestProgress(context.Context) error { return nil }

// watchStore runs the daemon's cache (judgedCache) over `store` until the test ends, publishing in the directory returned.
func watchStore(t *testing.T, store heldStore, chain func() ([]map[string]any, error)) (*opstate.Cache, string) {
	t.Helper()
	directory := t.TempDir()
	publisher, err := opstate.NewPublisher(directory, gateTestBoot, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := judgedCache(store, publisher, chain, func(bool, string) {})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cache.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for !cache.Snapshot().Live {
		if time.Now().After(deadline) {
			t.Fatalf("the store was never read: %s", cache.Reason())
		}
		time.Sleep(time.Millisecond)
	}
	return cache, directory
}

// THE RESTORE LEG: a store restored under the owner's statement holds a raised state epoch, and applied.json reports it,
// or the host asks for no lease ever again.
func TestARestoredHostPublishesItsRaisedStateEpoch(t *testing.T) {
	value, chain, cluster, revision := restoredEntry(t)
	store := heldStore{values: map[string]opstate.Stored{opstate.StateEpochKey: {Value: value, ModRevision: revision}}, cluster: cluster, revision: revision}
	cache, directory := watchStore(t, store, func() ([]map[string]any, error) { return chain, nil })
	var raw []byte
	deadline := time.Now().Add(5 * time.Second)
	for {
		var applied struct {
			StateEpoch int64 `json:"state_epoch"`
			Revision   int64 `json:"revision"`
		}
		var err error
		if raw, err = os.ReadFile(filepath.Join(directory, opstate.AppliedFile)); err == nil && json.Unmarshal(raw, &applied) == nil &&
			applied.StateEpoch == 3 && applied.Revision == revision {
			return
		}
		if time.Now().After(deadline) {
			_, _, refusal := cache.Entry(opstate.StateEpochKey)
			t.Fatalf("applied.json never reported state epoch 3: %q (the cache holds epoch %d, %v)", raw, cache.Snapshot().StateEpoch, refusal)
		}
		time.Sleep(time.Millisecond)
	}
}

// An entry a node signed needs the sessions resolver, which the daemon does not have yet: it is refused, and the watch
// goes on. A resolver left nil would be a panic that anything able to write to etcd could cause.
func TestANodeSignedEntryIsRefusedAndTheWatchGoesOn(t *testing.T) {
	for _, item := range stateVector(t)["cases"].([]any) {
		c := item.(map[string]any)
		value, _ := c["value"].(map[string]any)
		entry, _ := value["entry"].(map[string]any)
		if c["accept"] != true || entry["kind"] != "spend" {
			continue
		}
		key := c["key"].(string)
		store := heldStore{values: map[string]opstate.Stored{key: {Value: membership.Canonical(c["value"]), ModRevision: 5}}, cluster: 0xc1, revision: 5}
		cache, _ := watchStore(t, store, func() ([]map[string]any, error) { return nil, errors.New("no chain") })
		if _, held, err := cache.Entry(key); !held || err == nil || !strings.Contains(err.Error(), "no verified session entry names that key") {
			t.Fatalf("a node-signed entry: held %v, %v; want it refused for its session", held, err)
		}
		return
	}
	t.Fatal("the vector has no accepted spend")
}

// fixedState is what the daemon's cache would say.
type fixedState struct{ snapshot opstate.Snapshot }

func (s *fixedState) Snapshot() opstate.Snapshot { return s.snapshot }

type allowAll struct{}

func (allowAll) Allowed(string, string, string, string) bool { return true }
func (allowAll) Digest() string                              { return "sha256:rbac" }

type oneRoute struct{}

func (oneRoute) route() registry.Route {
	return registry.Route{ObjectID: "production-sops", Purpose: "sops-data-key", Environment: "production",
		Algorithm: "rsa2048", PolicyID: "sops", Binding: registry.Binding{DeviceID: "hsm-sitea"}}
}
func (r oneRoute) Route(context.Context, string, string, string) (registry.Route, error) {
	return r.route(), nil
}
func (r oneRoute) RouteForSeal(context.Context, string, string) (registry.Route, error) {
	return r.route(), nil
}
func (r oneRoute) RouteForUnwrap(context.Context, string, string, string) (registry.Route, error) {
	return r.route(), nil
}
func (oneRoute) Digest() string { return "sha256:registry" }

// countedPolicy allows everything, after `during` when it is set, and counts what it was asked: each time, the real one
// spends a nonce and a quota.
type countedPolicy struct {
	asked  int
	during func()
}

func (p *countedPolicy) Evaluate(context.Context, policy.Request) policy.Decision {
	p.asked++
	if p.during != nil {
		p.during()
	}
	return policy.Decision{Allowed: true, Code: policy.CodeAllowed, PolicyID: "sops", Rule: "allow"}
}
func (*countedPolicy) ReservesCosmosSequence(string, string, string) bool { return false }

type keptAudit struct{ outcomes []string }

func (a *keptAudit) Record(_ context.Context, draft audit.Draft, _ bool) error {
	a.outcomes = append(a.outcomes, draft.Outcome)
	return nil
}

// oneToken answers every operation, after `during` when it is set.
type oneToken struct {
	used   int
	during func()
}

func (h *oneToken) Execute(context.Context, registry.Route, string, string, string, []byte, []byte) ([]byte, string, error) {
	h.used++
	if h.during != nil {
		h.during()
	}
	return []byte("data-key"), "application/octet-stream", nil
}

const gateTestCluster = 0x62ff5b5c1a2e3d4f

// gatedDaemon is the daemon's serving path, built by the functions run builds it with (gateOnState, newCoordinator), over
// a real admission gate and its file.
type gatedDaemon struct {
	t           *testing.T
	directory   string
	key         *opstate.SessionKey
	state       *fixedState
	serving     servingAdmission
	coordinator *operations.Coordinator
	policy      *countedPolicy
	audit       *keptAudit
	token       *oneToken
	log         *bytes.Buffer
}

func newGatedDaemon(t *testing.T, directives string) *gatedDaemon {
	t.Helper()
	d := &gatedDaemon{t: t, directory: t.TempDir(), policy: &countedPolicy{}, audit: &keptAudit{}, token: &oneToken{}, log: &bytes.Buffer{}}
	if err := os.Chmod(d.directory, 0o755); err != nil {
		t.Fatal(err)
	}
	d.write("boot-session", []byte(strings.Repeat("5e", 32)+"\n"))
	me := uint32(os.Getuid())
	gate, err := admission.Open(admission.Options{Path: filepath.Join(d.directory, "admission.json"), NodeID: "a",
		SessionPath: filepath.Join(d.directory, "boot-session"), OwnerUID: me, SessionOwnerUID: me, DirectivesPath: directives, DirectivesOwnerUID: me})
	if err != nil {
		t.Fatal(err)
	}
	if d.key, err = opstate.NewSessionKey(gateTestBoot, 1); err != nil {
		t.Fatal(err)
	}
	now, err := opstate.KernelBoottime()
	if err != nil {
		t.Fatal(err)
	}
	d.state = &fixedState{opstate.Snapshot{ClusterID: gateTestCluster, Revision: 4800, ConfirmedAt: now, Live: true, StateEpoch: 3}}
	serving, err := gateOnState(gate, d.state, d.key, admission.NewRunner(gate, &passthroughRunner{}), slog.New(slog.NewTextHandler(d.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	d.serving = serving.admission
	if d.coordinator, err = newCoordinator(serving, allowAll{}, oneRoute{}, d.policy, d.audit, d.token, "sha256:policy", nil, true); err != nil {
		t.Fatal(err)
	}
	d.lease(nil)
	return d
}

func (d *gatedDaemon) write(name string, contents []byte) {
	d.t.Helper()
	path := filepath.Join(d.directory, name)
	if err := os.WriteFile(path, contents, 0o644); err != nil {
		d.t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		d.t.Fatal(err)
	}
}

// lease writes the admission file of a lease granted at the state the cache holds, with `change` made to it.
func (d *gatedDaemon) lease(change map[string]any) {
	d.t.Helper()
	now, err := admission.Boottime()
	if err != nil {
		d.t.Fatal(err)
	}
	boot, err := admission.KernelBootID()
	if err != nil {
		d.t.Fatal(err)
	}
	document := map[string]any{
		"schema": admission.Schema, "node_id": "a", "session_id": strings.Repeat("5e", 32), "boot_id": boot, "epoch": 1,
		"manifest_digest": strings.Repeat("d1", 32), "hsm_serials": "DENK0404144", "lease_issued_at": "2026-10-06T12:21:00Z",
		"requested_boottime_ms": now, "cluster_id": "62ff5b5c1a2e3d4f", "state_epoch": 3, "state_revision": 4800,
		"session_key": d.key.Hex(), "serve_until_boottime_ms": now + 25_000, "mode": "lease", "reason": "",
	}
	for k, v := range change {
		document[k] = v
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		d.t.Fatal(err)
	}
	d.write("admission.json", encoded)
}

func (d *gatedDaemon) execute() (api.Result, error) {
	return d.coordinator.Execute(context.Background(), api.Request{
		RequestID: "018f0000-0000-7000-8000-000000000001",
		Principal: "spiffe://regalia/workload/sops-prod", ObjectID: "production-sops", Operation: "unwrap",
		Context: api.OperationContext{Environment: "production", Purpose: "sops-data-key", ExpiresAt: time.Now().Add(time.Minute), Nonce: "018f0000000070008000000000000001"},
		Format:  "regalia-envelope-v2", Data: []byte("wrapped"),
	})
}

// ready is the daemon's readiness with every other dependency healthy.
func (d *gatedDaemon) ready() bool {
	healthy := readyProbe(true)
	return readinessOf(server.NewRequired(server.Dependencies{Policy: healthy, Registry: healthy, Audit: healthy, Token: healthy, Admission: d.serving}))
}

func (d *gatedDaemon) wantRefused(result api.Result, err error) {
	d.t.Helper()
	var failure *api.Failure
	if !errors.As(err, &failure) || failure.Code != "DEPENDENCY_UNAVAILABLE" || failure.Status != http.StatusServiceUnavailable || !failure.Retryable {
		d.t.Fatalf("Execute = %v, want a retryable 503 DEPENDENCY_UNAVAILABLE", err)
	}
	if result.Data != nil {
		d.t.Fatal("a refused operation returned data")
	}
	if len(d.audit.outcomes) == 0 || d.audit.outcomes[len(d.audit.outcomes)-1] != "not-admitted" {
		d.t.Fatalf("audited %q, want not-admitted last", d.audit.outcomes)
	}
}

func TestALeaseThatMatchesTheStateServes(t *testing.T) {
	d := newGatedDaemon(t, "")
	if !d.ready() {
		t.Fatalf("not ready on the state its lease names: %s", d.log)
	}
	result, err := d.execute()
	if err != nil || string(result.Data) != "data-key" || d.token.used != 1 || d.policy.asked != 1 {
		t.Fatalf("Execute = %q, %v; token used %d times, policy asked %d times (%s)", result.Data, err, d.token.used, d.policy.asked, d.log)
	}
}

// A lease and a state that do not match: refused before any policy state is spent, not ready, and the log says why.
func TestALeaseOfAnotherStateIsRefusedBeforePolicyIsAsked(t *testing.T) {
	for _, c := range []struct {
		name  string
		lease map[string]any
		state func(*opstate.Snapshot)
		want  string
	}{
		{"a lease of the history before the restore", map[string]any{"state_epoch": 0}, nil,
			"the lease names state epoch 0, this server holds 3: the lease is stale, state epoch 3 is expected"},
		{"a store behind its lease's history", map[string]any{"state_epoch": 5}, nil,
			"the lease names state epoch 5, this server holds 3: this server's state is stale, state epoch 5 is expected"},
		{"an entry that is refused", nil, func(s *opstate.Snapshot) {
			s.StateEpoch, s.StateEpochRefusal = -1, "the store holds state epoch 4; 2 is not above it"
		}, "the store holds state epoch 4; 2 is not above it"},
		{"another instance's session key", map[string]any{"session_key": strings.Repeat("e7", 32)}, nil, "another instance of this daemon"},
		{"another cluster", map[string]any{"cluster_id": strings.Repeat("c1", 8)}, nil, "names etcd cluster c1c1c1c1c1c1c1c1"},
		{"a revision not applied yet", map[string]any{"state_revision": 4801}, nil, "at revision 4800, behind the lease's 4801"},
		{"a stalled watch", nil, func(s *opstate.Snapshot) { s.ConfirmedAt -= time.Minute }, "the watch has stalled"},
		{"no watch", nil, func(s *opstate.Snapshot) { s.Live = false }, "not being watched"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newGatedDaemon(t, "")
			d.lease(c.lease)
			if c.state != nil {
				c.state(&d.state.snapshot)
			}
			result, err := d.execute()
			d.wantRefused(result, err)
			if d.policy.asked != 0 || d.token.used != 0 {
				t.Fatalf("policy asked %d times and the token used %d times for a state that is not the lease's", d.policy.asked, d.token.used)
			}
			if d.ready() {
				t.Fatal("reported ready: a load balancer would keep sending it work")
			}
			if !strings.Contains(d.log.String(), c.want) {
				t.Fatalf("the log does not say %q: %s", c.want, d.log)
			}
		})
	}
}

// The state can move while the token works: what it made is not handed back, and the trail does not blame the token.
func TestAStateEpochThatRisesMidOperationYieldsNoOutput(t *testing.T) {
	d := newGatedDaemon(t, "")
	d.token.during = func() { d.state.snapshot.StateEpoch = 4 }
	result, err := d.execute()
	d.wantRefused(result, err)
	if d.token.used != 1 {
		t.Fatalf("the token was used %d times: the state moved before the operation, not during it", d.token.used)
	}
}

// THE DAEMON'S COORDINATOR STANDS ON THE STATE GATE IN BOTH PLACES: the admission it asks before policy, and the runner
// that asks again before the token. Each case is one only that place can refuse in time, so either one given the plain
// admission gate again fails here.
func TestTheDaemonsCoordinatorIsGatedOnTheStateInBothPlaces(t *testing.T) {
	t.Run("the admission", func(t *testing.T) {
		d := newGatedDaemon(t, "")
		d.state.snapshot.StateEpoch = 4
		result, err := d.execute()
		d.wantRefused(result, err)
		if d.policy.asked != 0 {
			t.Fatalf("policy was asked %d times: only the runner refused, after a nonce and a quota were spent", d.policy.asked)
		}
	})
	t.Run("the runner", func(t *testing.T) {
		d := newGatedDaemon(t, "")
		d.policy.during = func() { d.state.snapshot.StateEpoch = 4 }
		result, err := d.execute()
		d.wantRefused(result, err)
		if d.policy.asked != 1 || d.token.used != 0 {
			t.Fatalf("policy asked %d times and the token used %d times: want the state to move after policy, and the token not used", d.policy.asked, d.token.used)
		}
	})
}

// AND RUN SERVES WITH THAT COORDINATOR. run needs a token to get that far, so its source is read: it builds its
// coordinator with newCoordinator, and nothing else in the daemon builds one, gives one an admission, or makes the
// servingPath it stands on — and the result store and the state-epoch source the engine stamps from stand in run
// alone, so the wiring this file gates cannot move somewhere the gate does not reach.
func TestTheDaemonBuildsItsCoordinatorInOnePlace(t *testing.T) {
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
				switch n := node.(type) {
				case *ast.CallExpr:
					switch called := n.Fun.(type) {
					case *ast.Ident:
						if called.Name == "newCoordinator" {
							saw("newCoordinator")
						}
					case *ast.SelectorExpr:
						if of, ok := called.X.(*ast.Ident); ok && of.Name == "operations" && called.Sel.Name == "New" {
							saw("operations.New")
						}
						if called.Sel.Name == "RequireAdmission" {
							saw("RequireAdmission")
						}
						if called.Sel.Name == "SetResultStore" {
							saw("SetResultStore")
						}
						if called.Sel.Name == "SetStateEpochSource" {
							saw("SetStateEpochSource")
						}
					}
				case *ast.CompositeLit:
					if of, ok := n.Type.(*ast.Ident); ok && of.Name == "servingPath" {
						saw("servingPath")
					}
				}
				return true
			})
		}
	}
	for what, want := range map[string]string{"newCoordinator": "run", "operations.New": "newCoordinator",
		"RequireAdmission": "newCoordinator", "servingPath": "gateOnState", "SetResultStore": "run",
		"SetStateEpochSource": "run"} {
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

// THE SURVIVOR'S DIRECTIVES SURVIVE THE STATE GATE (owner item 212): the coordinator finds RefusesObject by a type
// assertion, so an admission that lost it would serve a key the owner disabled, with nothing said.
func TestTheStateGateKeepsTheSurvivorsDirectives(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "regalia-survivor")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	directives := filepath.Join(directory, "survivor-directives.jsonl")
	line := `{"directive":{"issued_at":"2026-10-30T12:00:00Z","object_id":"kek-a","quarantine_digest":"` + strings.Repeat("ab", 32) +
		`","quarantine_epoch":7,"reason":"seen","schema":"regalia.survivor-directive/v1","state":"disabled"},"signature":{}}` + "\n"
	if err := os.WriteFile(directives, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	d := newGatedDaemon(t, directives)
	d.lease(map[string]any{"mode": "recovery"})
	var asked any = d.serving
	objects, ok := asked.(operations.ObjectAdmission)
	if !ok {
		t.Fatal("the admission the coordinator is given cannot refuse a key by name")
	}
	if got := objects.RefusesObject(context.Background(), "kek-a"); got != admission.RefusedDisabled {
		t.Fatalf("the disabled key: %q", got)
	}
	if got := objects.RefusesObject(context.Background(), "kek-b"); got != "" {
		t.Fatalf("a key no directive names: %q", got)
	}
}

// Without the operational state nothing is joined: the runner and the gate are the ones given, and with no gate either
// the admission is nil itself, never a nil gate in an interface that is not.
func TestWithoutTheOperationalStateNothingIsJoined(t *testing.T) {
	base := &passthroughRunner{}
	gate, err := admission.Open(admission.Options{Path: "/run/regalia/admission.json", NodeID: "a", SessionPath: "/run/regalia/boot-session"})
	if err != nil {
		t.Fatal(err)
	}
	if serving, err := gateOnState(gate, nil, nil, base, slog.Default()); err != nil || serving.runner != operations.Runner(base) || serving.admission != servingAdmission(gate) {
		t.Fatalf("with no operational state: %v, %v", serving, err)
	}
	if serving, err := gateOnState(nil, nil, nil, base, slog.Default()); err != nil || serving.runner != operations.Runner(base) || serving.admission != nil {
		t.Fatalf("with no admission: %v, %v", serving, err)
	}
	key, err := opstate.NewSessionKey(gateTestBoot, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gateOnState(nil, &fixedState{}, key, base, slog.Default()); err == nil {
		t.Fatal("an operational state with no admission to join was taken")
	}
}
