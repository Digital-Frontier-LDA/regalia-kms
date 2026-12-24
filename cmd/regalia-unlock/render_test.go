package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/bootcfg"
	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

// vectorNV is a TPM's NV indices as tests/vectors/highwater-v1.json records them (FakeTpm's rules).
type vectorNV struct {
	nv     map[uint32]map[string]any
	broken bool
}

func (f vectorNV) Defined() (map[uint32]bool, error) {
	if f.broken {
		return nil, errors.New("the TPM said no")
	}
	out := map[uint32]bool{}
	for i := range f.nv {
		out[i] = true
	}
	return out, nil
}

func (f vectorNV) Public(index uint32) (uint32, int, []byte, error) {
	e, ok := f.nv[index]
	if f.broken || !ok {
		return 0, 0, nil, errors.New("the TPM said no")
	}
	a, _ := e["attributes"].(json.Number).Int64()
	s, _ := e["size"].(json.Number).Int64()
	var policy []byte
	if text, ok := e["policy"].(string); ok {
		policy, _ = hex.DecodeString(text)
	}
	return uint32(a), int(s), policy, nil
}

func (f vectorNV) Read(index uint32, size int) ([]byte, error) {
	e, ok := f.nv[index]
	s, _ := e["size"].(json.Number).Int64()
	if f.broken || !ok || e["data"] == nil || size > int(s) {
		return nil, errors.New("the TPM said no")
	}
	data, _ := hex.DecodeString(e["data"].(string))
	return data[:size], nil
}

type renderFixture struct {
	vector       map[string]any
	root         string
	files        map[string][]byte // what readFile returns, by path; the chain is under "ESP/" and readable only while mounted
	mounted      string
	mounts       int
	writes       map[string][]byte // what is in the output directory, temporary names included
	failOn       int               // the write that fails (1-based); 0: none
	nWrites      int
	unmountFails bool
	removed      []string
	tpm          vectorNV
	tpmFail      bool
	slept        time.Duration
	spent        time.Duration // what requests of the TPM took (tpmretry_test.go)
	devices      map[string]bool
}

func loadVector(t *testing.T) map[string]any {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "highwater-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return document.(map[string]any)
}

const testUUID = "6f1a2b3c-4d5e-4f60-8a7b-9c0d1e2f3a4b"

func efivar(uuid string) []byte {
	out := []byte{7, 0, 0, 0}
	for _, u := range utf16.Encode([]rune(uuid + "\x00")) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// vectorManifest undoes the composition of a manifest in the vector's chains: every "public" field is "key" again, as
// the Python signed it (make-highwater-v1.py, composed; the v4 chain's typed keys).
func vectorManifest(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			if k == "public" {
				k = "key"
			}
			out[k] = vectorManifest(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = vectorManifest(x)
		}
		return out
	}
	return value
}

// chainBytes is the first n envelopes of one of the vector's chains, as the update path writes them.
func chainBytes(v map[string]any, name string, n int) []byte {
	var envelopes []any
	for _, e := range v["chains"].(map[string]any)[name].([]any)[:n] {
		e := e.(map[string]any)
		envelopes = append(envelopes, map[string]any{"manifest": vectorManifest(e["manifest"]),
			"signature": map[string]any{"signer": "root", "key": v["root_public"], "sig": e["sig"]}})
	}
	return membership.Canonical(envelopes)
}

// siteFor is regalia.site for node n1 of the vector's chains, its peers n2 and n3.
func siteFor(node string) []byte {
	peers := []any{map[string]any{"node_id": "n2", "underlay": "198.51.100.7", "address": "10.89.0.2"},
		map[string]any{"node_id": "n3", "underlay": "198.51.100.9", "address": "10.89.0.3"}}
	return membership.Canonical(map[string]any{"schema": bootcfg.SiteSchema, "host_ipv4": "192.0.2.10", "device": testRootDevice,
		"boot_mesh": map[string]any{"node_id": node, "interface": "wg-unlock", "listen_port": 51820, "address": "10.89.0.1", "unlock_port": 7443,
			"nic_mac": "52:54:00:ab:cd:02", "prefix": 32, "gateway": nil, "peers": peers}})
}

func tpmCase(t *testing.T, v map[string]any, name string) vectorNV {
	for _, value := range v["cases"].([]any) {
		c := value.(map[string]any)
		if c["name"] == name {
			state := c["tpm"].(map[string]any)
			f := vectorNV{nv: map[uint32]map[string]any{}, broken: state["broken"].(bool)}
			for text, e := range state["nv"].(map[string]any) {
				n, _ := strconv.ParseUint(text, 0, 32)
				f.nv[uint32(n)] = e.(map[string]any)
			}
			return f
		}
	}
	t.Fatalf("no TPM case %q in the vector", name)
	return vectorNV{}
}

func newFixture(t *testing.T) *renderFixture {
	v := loadVector(t)
	f := &renderFixture{vector: v, writes: map[string][]byte{}, devices: map[string]bool{"/dev/disk/by-partuuid/" + testUUID: true}}
	f.files = map[string][]byte{
		loaderDevicePartUUID:  efivar(strings.ToUpper(testUUID)), // the firmware writes it in upper case
		"/root-key.json":      membership.Canonical(v["root_public"]),
		"/creds/regalia.site": siteFor("n1"),
		"ESP/" + chainOnESP:   chainBytes(v, "main", 3),
	}
	f.tpm = tpmCase(t, v, "anchored at 3, the chain at 3")
	return f
}

func (f *renderFixture) env() renderEnv {
	return renderEnv{
		readFile: func(path string) ([]byte, error) {
			if f.mounted != "" && strings.HasPrefix(path, f.mounted+"/") {
				path = "ESP/" + strings.TrimPrefix(path, f.mounted+"/")
			} else if strings.HasPrefix(path, "ESP/") {
				return nil, errors.New("not mounted")
			}
			if body, ok := f.files[path]; ok {
				return body, nil
			}
			return nil, os.ErrNotExist
		},
		exists: func(path string) bool { return f.devices[path] },
		mount: func(device, dir string) error {
			if !f.devices[device] || f.files["mount-fails"] != nil {
				return errors.New("no such device")
			}
			f.mounted, f.mounts = dir, f.mounts+1
			return nil
		},
		unmount: func(dir string) error {
			f.mounted, f.mounts = "", f.mounts-1
			if f.unmountFails {
				return errors.New("device busy")
			}
			return nil
		},
		mkdtemp: func() (string, error) { return "/run/esp-test", nil },
		nv: func() (membership.NV, func(), error) {
			if f.tpmFail {
				return nil, nil, errors.New("no TPM")
			}
			return f.tpm, func() {}, nil
		},
		sleep: func(d time.Duration) { f.slept += d },
		now:   func() time.Time { return time.Unix(0, 0).Add(f.slept + f.spent) },
		write: func(path string, data []byte) error {
			f.nWrites++
			if _, exists := f.writes[path]; exists {
				return os.ErrExist
			}
			if f.nWrites == f.failOn {
				f.writes[path] = data[:len(data)/2] // a write cut half-way
				return errors.New("no space left on device")
			}
			f.writes[path] = data
			return nil
		},
		rename: func(from, to string) error {
			data, ok := f.writes[from]
			if !ok {
				return os.ErrNotExist
			}
			delete(f.writes, from)
			f.writes[to] = data
			return nil
		},
		remove: func(path string) error { f.removed = append(f.removed, path); delete(f.writes, path); return nil },
		creds:  "/creds", rootKey: "/root-key.json", pcrKey: "/pcr.pem",
	}
}

// An anchor written under a policy (#242 B2a) renders only when that policy is PolicyAuthorize of the booting
// image's own PCR-signing key (.pcrpkey): the key is read through the same reader as everything else, and
// a key that is missing or another image's refuses, writing nothing.
func TestAPolicyWrittenAnchorIsReadWithTheImagesOwnKey(t *testing.T) {
	keys := map[string][]byte{}
	for _, n := range []string{"1", "2"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "pcr-keys", "system-"+n+".pub.pem"))
		if err != nil {
			t.Fatal(err)
		}
		keys[n] = raw
	}
	_, policy, err := membership.PCRKeyPolicy(keys["1"])
	if err != nil {
		t.Fatal(err)
	}
	fixture := func(key []byte) *renderFixture {
		f := newFixture(t)
		f.tpm = tpmCase(t, f.vector, "a policy-written anchor, this node's policy")
		for _, entry := range f.tpm.nv {
			if entry["policy"] != nil {
				entry["policy"] = hex.EncodeToString(policy) // written under image key 1's policy
			}
		}
		if key != nil {
			f.files["/pcr.pem"] = key
		}
		return f
	}
	f := fixture(keys["1"])
	if _, err := render("/run/regalia-boot", f.env()); err != nil || len(f.writes) == 0 {
		t.Errorf("the image's own key: %v, %d files", err, len(f.writes))
	}
	f = fixture(keys["2"])
	_, err = render("/run/regalia-boot", f.env())
	if err == nil || !strings.Contains(err.Error(), "is written by policy "+hex.EncodeToString(policy)+", not ") || len(f.writes) != 0 {
		t.Errorf("another image's key: %v, %d files", err, len(f.writes))
	}
	f = fixture(nil)
	_, err = render("/run/regalia-boot", f.env())
	var refused *membership.Refused
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "the image's PCR public key /pcr.pem cannot be read") || len(f.writes) != 0 {
		t.Errorf("no key: %#v, %d files", err, len(f.writes))
	}
}

func TestRenderWritesWhatBootcfgRendersFromTheAnchoredChain(t *testing.T) {
	f := newFixture(t)
	summary, err := render("/run/regalia-boot", f.env())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "n1 under manifest epoch 3 (TPM high-water 3)") {
		t.Errorf("summary: %s", summary)
	}
	site, _ := bootcfg.ReadSite(siteFor("n1"))
	var envelopes []any
	document, _ := membership.Load(chainBytes(f.vector, "main", 3), maxChainBytes)
	envelopes = document.([]any)
	manifests, _ := membership.ReadChain(envelopes, f.vector["root_public"])
	want, err := bootcfg.Render(manifests[2], site)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.writes) != 4 {
		t.Fatalf("%d files written", len(f.writes))
	}
	for name, body := range want {
		if string(f.writes["/run/regalia-boot/"+name]) != string(body) {
			t.Errorf("%s is not bootcfg's", name)
		}
	}
	if f.mounts != 0 || f.mounted != "" {
		t.Errorf("the ESP was left mounted")
	}
	// the crash window (counter one ahead of the record) renders the chain at the counter's epoch
	f = newFixture(t)
	f.tpm = tpmCase(t, f.vector, "the crash window: counter at 4, record at 3, the chain at 4")
	f.files["ESP/"+chainOnESP] = chainBytes(f.vector, "main", 4)
	if _, err := render("/run/regalia-boot", f.env()); err != nil {
		t.Errorf("the crash window: %v", err)
	}
}

// The generated Python fixture supplies a root-signed single-node chain and the exact
// four expected credentials. The initrd verifies it against a policy-written anchor.
func bootCredentialVector(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "bootcreds-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := membership.Load(raw, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return document.(map[string]any)
}

func singleRenderFixture(t *testing.T) (*renderFixture, map[string]any) {
	t.Helper()
	v := bootCredentialVector(t)
	chain := vectorManifest(v["single_chain"]).([]any)
	f := newFixture(t)
	f.files["/root-key.json"] = membership.Canonical(v["single_root_public"])
	f.files["/creds/regalia.site"] = []byte(v["sites"].(map[string]any)["a, single-node"].(string))
	f.files["ESP/"+chainOnESP] = membership.Canonical(chain)
	key, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "pcr-keys", "system-1.pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	f.files["/pcr.pem"] = key
	_, policy, err := membership.PCRKeyPolicy(key)
	if err != nil {
		t.Fatal(err)
	}
	f.tpm = tpmCase(t, f.vector, "a policy-written anchor, this node's policy")
	for _, entry := range f.tpm.nv {
		if entry["policy"] != nil {
			entry["policy"] = hex.EncodeToString(policy)
		}
	}
	base, _ := hex.DecodeString(f.tpm.nv[membership.HighWaterIndex+1]["data"].(string))
	f.tpm.nv[membership.HighWaterIndex]["data"] = hex.EncodeToString(binary.BigEndian.AppendUint64(nil, binary.BigEndian.Uint64(base)+2))
	for i, envelope := range chain {
		manifest := envelope.(map[string]any)["manifest"].(map[string]any)
		digest, _ := hex.DecodeString(membership.Digest(manifest))
		f.tpm.nv[membership.HighWaterIndex+4+uint32(i)]["data"] = hex.EncodeToString(membership.SlotBytes(uint64(i+1), digest))
	}
	return f, v
}

func TestSingleNodeAnchoredRenderUnlocksOnlyWithCurrentOwner(t *testing.T) {
	f, v := singleRenderFixture(t)
	if _, err := render("/run/regalia-boot", f.env()); err != nil {
		t.Fatal(err)
	}
	want := v["single_chain_files"].(map[string]any)
	if len(f.writes) != len(want) || f.mounts != 0 {
		t.Fatalf("rendered %d files, left %d mounts", len(f.writes), f.mounts)
	}
	for name, body := range want {
		if string(f.writes["/run/regalia-boot/"+name]) != body.(string) {
			t.Errorf("%s differs from Python's bytes", name)
		}
	}
	assertRenderedOwnerExchange(t, f.writes["/run/regalia-boot/regalia.unlock-config"])
}

// This part of the path needs no NV or PCR-key fixture: verify the generated signed
// chain, render its tip, then use the resulting bytes in the real client exchange.
func TestSingleNodeVerifiedRenderUnlocksOnlyWithCurrentOwner(t *testing.T) {
	v := bootCredentialVector(t)
	manifests, err := membership.ReadChain(vectorManifest(v["single_chain"]).([]any), v["single_root_public"])
	if err != nil {
		t.Fatal(err)
	}
	site, err := bootcfg.ReadSite([]byte(v["sites"].(map[string]any)["a, single-node"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	files, err := bootcfg.Render(manifests[len(manifests)-1], site)
	if err != nil {
		t.Fatal(err)
	}
	assertRenderedOwnerExchange(t, files["regalia.unlock-config"])
}

func assertRenderedOwnerExchange(t *testing.T, raw []byte) {
	t.Helper()
	config, err := loadText(t, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if config.Schema != bootSingleSchema || len(config.Peers) != 1 || config.Peers[0].NodeID != ownerPeer {
		t.Fatal("the rendered configuration does not name exactly the owner")
	}
	peer := newFakePeer(t, ownerPeer)
	_, current := ownerKeyPair(t, 20) // the fixture's fixed rotated owner
	boot, err := newSession(config.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := boot.ask(config.Peers[0], 1, ownerSend(t, peer, current, nil), noQuote)
	if err != nil || string(got) != string(peer.contribution) || !boot.consumed {
		t.Fatalf("rendered current owner did not unlock: %v", err)
	}
	_, old := ownerKeyPair(t, 10)
	boot, err = newSession(config.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.ask(config.Peers[0], 1, ownerSend(t, peer, old, nil), noQuote); err == nil ||
		!strings.Contains(err.Error(), "not signed by one of the owner_keys") || boot.consumed {
		t.Fatalf("the previous owner was not refused by the rendered key pin: %v", err)
	}
}

func TestSingleNodeRenderRefusalsWriteNothing(t *testing.T) {
	for name, change := range map[string]func(*renderFixture, map[string]any){
		"rollback": func(f *renderFixture, v map[string]any) {
			chain := vectorManifest(v["single_chain"]).([]any)
			f.files["ESP/"+chainOnESP] = membership.Canonical(chain[:1])
		},
		"tampered chain": func(f *renderFixture, v map[string]any) {
			chain := vectorManifest(v["single_chain"]).([]any)
			chain[1].(map[string]any)["manifest"].(map[string]any)["owner_wg_pub"] = strings.Repeat("0c", 32)
			f.files["ESP/"+chainOnESP] = membership.Canonical(chain)
		},
		"wrong profile": func(f *renderFixture, v map[string]any) {
			f.files["/creds/regalia.site"] = []byte(v["sites"].(map[string]any)["a"].(string))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, v := singleRenderFixture(t)
			change(f, v)
			if _, err := render("/run/regalia-boot", f.env()); err == nil || f.nWrites != 0 || len(f.writes) != 0 || f.mounts != 0 {
				t.Fatalf("refusal: %v, write attempts %d, files %d, mounts %d", err, f.nWrites, len(f.writes), f.mounts)
			}
		})
	}
}

// 1ym: a present credential passes the unit's presence condition. Its contents and read errors
// must still be hard refusals, before the ESP or TPM is touched and before any output is published.
func TestPresentSiteCredentialFailsClosed(t *testing.T) {
	for _, name := range []string{"empty", "invalid", "tampered", "unreadable"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			env := f.env()
			switch name {
			case "empty":
				f.files["/creds/regalia.site"] = nil
			case "invalid":
				f.files["/creds/regalia.site"] = []byte("{")
			case "tampered":
				f.files["/creds/regalia.site"] = append(f.files["/creds/regalia.site"], ' ')
			case "unreadable":
				read := env.readFile
				env.readFile = func(path string) ([]byte, error) {
					if path == "/creds/regalia.site" {
						return nil, os.ErrPermission
					}
					return read(path)
				}
			}
			env.mount = func(string, string) error {
				t.Fatal("a bad site must be refused before mounting the ESP")
				return nil
			}
			env.nv = func() (membership.NV, func(), error) {
				t.Fatal("a bad site must be refused before opening the TPM")
				return nil, nil, nil
			}
			if _, err := render("/run/regalia-boot", env); err == nil {
				t.Fatal("present bad site was accepted instead of failing closed")
			}
			if f.mounts != 0 || f.mounted != "" || f.nWrites != 0 || len(f.writes) != 0 {
				t.Fatal("bad site touched the ESP or published output")
			}
		})
	}
}

// Every way the render can fail ends it with a reason, writes nothing, and leaves nothing mounted.
func TestEveryFailureWritesNothingAndSaysWhy(t *testing.T) {
	cases := map[string]struct {
		change func(*renderFixture)
		reason string
	}{
		"a stale chain, validly signed": {func(f *renderFixture) {
			f.tpm = tpmCase(t, f.vector, "anchored at 5, the chain at 3: a restored disk")
		}, "ROLLBACK"},
		"a forked chain":             {func(f *renderFixture) { f.files["ESP/"+chainOnESP] = chainBytes(f.vector, "fork at 3", 3) }, "CONFLICT"},
		"no chain on the ESP":        {func(f *renderFixture) { delete(f.files, "ESP/"+chainOnESP) }, "the ESP holds no membership chain"},
		"a chain that is not JSON":   {func(f *renderFixture) { f.files["ESP/"+chainOnESP] = []byte("{") }, "not valid JSON"},
		"a chain that is not a list": {func(f *renderFixture) { f.files["ESP/"+chainOnESP] = []byte("{}") }, "not a list"},
		"a chain signed by another root": {func(f *renderFixture) {
			f.files["/root-key.json"] = []byte(`"` + strings.Repeat("ab", 32) + `"`)
		}, "not the pinned root"},
		"an oversized chain": {func(f *renderFixture) { f.files["ESP/"+chainOnESP] = make([]byte, maxChainBytes+1) }, "over"},
		"no root-key.json":   {func(f *renderFixture) { delete(f.files, "/root-key.json") }, "cannot be read"},
		"a root-key.json that is not canonical": {func(f *renderFixture) {
			f.files["/root-key.json"] = append(f.files["/root-key.json"], '\n')
		}, "canonical"},
		"no site document": {func(f *renderFixture) { delete(f.files, "/creds/regalia.site") }, "site document"},
		"a site document that is not canonical": {func(f *renderFixture) {
			f.files["/creds/regalia.site"] = append(f.files["/creds/regalia.site"], ' ')
		}, "canonical"},
		"a site for a node the manifest does not name": {func(f *renderFixture) { f.files["/creds/regalia.site"] = siteFor("n9") }, "not in the manifest"},
		"no LoaderDevicePartUUID":                      {func(f *renderFixture) { delete(f.files, loaderDevicePartUUID) }, "LoaderDevicePartUUID"},
		"a LoaderDevicePartUUID that is no UUID": {func(f *renderFixture) {
			f.files[loaderDevicePartUUID] = efivar("../../sda")
		}, "not a partition UUID"},
		"an ESP device that never appears": {func(f *renderFixture) { f.devices = map[string]bool{} }, "did not appear"},
		"an ESP that does not mount":       {func(f *renderFixture) { f.files["mount-fails"] = []byte{1} }, "cannot be mounted read-only"},
		"a TPM that does not open":         {func(f *renderFixture) { f.tpmFail = true }, "the TPM does not answer"},
		"an anchor that is gone":           {func(f *renderFixture) { f.tpm = tpmCase(t, f.vector, "the counter is gone") }, "not defined"},
		"a TPM that does not answer":       {func(f *renderFixture) { f.tpm = tpmCase(t, f.vector, "a TPM that does not answer") }, "does not answer"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c.change(f)
			_, err := render("/run/regalia-boot", f.env())
			if err == nil || !strings.Contains(err.Error(), c.reason) {
				t.Errorf("%v, not a refusal naming %q", err, c.reason)
			}
			if len(f.writes) != 0 {
				t.Errorf("%d files written", len(f.writes))
			}
			if f.mounts != 0 || f.mounted != "" {
				t.Errorf("the ESP was left mounted")
			}
		})
	}
	f := newFixture(t)
	f.devices = map[string]bool{}
	render("/run/regalia-boot", f.env())
	if f.slept < espWait {
		t.Errorf("gave up on the ESP after %s, not %s", f.slept, espWait)
	}
}

// runRender's one line, on the console, for a refusal; and its usage.
func TestRenderSaysOneLineAndRefusesBadArguments(t *testing.T) {
	var out, diag strings.Builder
	if err := runRender([]string{"-render"}, &out, &diag); err == nil {
		t.Error("no directory accepted")
	}
	if err := runRender([]string{"-render", "a", "b"}, &out, &diag); err == nil {
		t.Error("a stray argument accepted")
	}
	f := newFixture(t)
	delete(f.files, "ESP/"+chainOnESP)
	_, err := render("/x", f.env())
	line := fmt.Sprintf("regalia-unlock: the boot configuration cannot be rendered: %v; nothing is asked of a peer, and the console asks for the recovery key\n", err)
	if strings.Count(line, "\n") != 1 {
		t.Errorf("not one line: %q", line)
	}
}

// A write that fails at any of the four leaves the directory as it was: nothing under the real names, and no
// temporary left behind (d9's read of #299).
func TestAWriteThatFailsLeavesNoPartialSet(t *testing.T) {
	for n := 1; n <= 4; n++ {
		f := newFixture(t)
		f.failOn = n
		_, err := render("/run/regalia-boot", f.env())
		if err == nil || !strings.Contains(err.Error(), "no space left on device") {
			t.Errorf("write %d failing: %v", n, err)
		}
		if len(f.writes) != 0 {
			t.Errorf("write %d failing left %v", n, f.writes)
		}
	}
}

// The ESP's mount point is removed on every path, and an unmount that fails is reported without hiding why
// the read failed.
func TestTheMountIsUndoneAndAFailedUnmountIsReported(t *testing.T) {
	for name, change := range map[string]func(*renderFixture){
		"success":       func(*renderFixture) {},
		"no chain":      func(f *renderFixture) { delete(f.files, "ESP/"+chainOnESP) },
		"no mount":      func(f *renderFixture) { f.files["mount-fails"] = []byte{1} },
		"a stale chain": func(f *renderFixture) { f.tpm = tpmCase(t, f.vector, "anchored at 5, the chain at 3: a restored disk") },
		"unmount fails": func(f *renderFixture) { f.unmountFails = true },
	} {
		f := newFixture(t)
		change(f)
		render("/run/regalia-boot", f.env())
		removed := false
		for _, path := range f.removed {
			removed = removed || path == "/run/esp-test"
		}
		if !removed {
			t.Errorf("%s: the mount point was not removed", name)
		}
	}
	f := newFixture(t)
	f.unmountFails = true
	if _, err := render("/run/regalia-boot", f.env()); err == nil || !strings.Contains(err.Error(), "cannot be unmounted: device busy") || len(f.writes) != 0 {
		t.Errorf("a failed unmount: %v, %d files", err, len(f.writes))
	}
	f = newFixture(t)
	f.unmountFails = true
	delete(f.files, "ESP/"+chainOnESP)
	_, err := render("/run/regalia-boot", f.env())
	if err == nil || !strings.Contains(err.Error(), "holds no membership chain") || !strings.Contains(err.Error(), "cannot be unmounted") {
		t.Errorf("a failed read and a failed unmount: %v", err)
	}
}

func TestESPMountFlagsAndPrivateMountpoint(t *testing.T) {
	const want = syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC
	if espMountFlags != want {
		t.Fatal("ESP mount must be ro,nosuid,nodev,noexec")
	}
	t.Setenv("TMPDIR", t.TempDir())
	env := realRenderEnv("unused")
	previous := ""
	for range 2 {
		dir, err := env.mkdtemp()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(dir) })
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || dir == previous {
			t.Fatalf("ESP mountpoint must be a fresh private directory: %v, %v", info, err)
		}
		previous = dir
	}
}

func TestESPUnmountsAfterInspectPanic(t *testing.T) {
	f := newFixture(t)
	const sentinel = "synthetic inspect panic"
	inspected := false
	func() {
		defer func() {
			if recovered := recover(); recovered != sentinel {
				t.Fatalf("inspect panic must propagate after cleanup: %v", recovered)
			}
		}()
		_ = withESP(f.env(), "/dev/disk/by-partuuid/"+testUUID, func(dir string) error {
			if f.mounts != 1 || f.mounted != dir {
				t.Fatal("inspect must run inside the ESP mount")
			}
			inspected = true
			panic(sentinel)
		})
	}()
	if !inspected {
		t.Fatal("inspect did not run")
	}
	if f.mounts != 0 || f.mounted != "" {
		t.Fatal("ESP remained mounted after inspect panic")
	}
	if len(f.removed) != 1 || f.removed[0] != "/run/esp-test" {
		t.Fatal("private ESP mountpoint was not removed after inspect panic")
	}
}

// A chain more than advance()'s bound above the high-water is an anomaly: refused, nothing written. Too long
// a chain for the vector, so it is signed here with the vector's test root (private key bytes 0..31).
func TestAChainTooFarAboveTheAnchorIsRefused(t *testing.T) {
	f := newFixture(t)
	f.tpm = tpmCase(t, f.vector, "defined only (epoch 0, a zero digest), the chain at 1")
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	template := f.vector["chains"].(map[string]any)["main"].([]any)[0].(map[string]any)["manifest"].(map[string]any)
	var envelopes []any
	prev := ""
	for epoch := 1; epoch <= 1001; epoch++ {
		manifest := map[string]any{}
		for k, v := range template {
			manifest[k] = v
		}
		manifest["epoch"], manifest["prev_digest"] = json.Number(strconv.Itoa(epoch)), prev
		sig := ed25519.Sign(key, append([]byte("regalia-membership/v1\x00"), membership.Canonical(manifest)...))
		envelopes = append(envelopes, map[string]any{"manifest": manifest,
			"signature": map[string]any{"signer": "root", "key": f.vector["root_public"], "sig": hex.EncodeToString(sig)}})
		prev = membership.Digest(manifest)
	}
	f.files["ESP/"+chainOnESP] = membership.Canonical(envelopes)
	_, err := render("/run/regalia-boot", f.env())
	if err == nil || !strings.Contains(err.Error(), "epoch jump 1001 exceeds the bound 1000") || len(f.writes) != 0 {
		t.Errorf("%v, %d files", err, len(f.writes))
	}
}

// A render killed in an earlier start (the timeout, the OOM killer) leaves temporaries in the preserved
// directory: the next start removes them and renders, rather than failing once per leftover (d9's read).
func TestTemporariesOfAKilledStartDoNotBlockTheNext(t *testing.T) {
	f := newFixture(t)
	f.writes["/run/regalia-boot/.regalia.boot-nft.render-new"] = []byte("half")
	f.writes["/run/regalia-boot/.regalia.unlock-config.render-new"] = []byte("half")
	if _, err := render("/run/regalia-boot", f.env()); err != nil {
		t.Fatalf("leftovers block the render: %v", err)
	}
	if len(f.writes) != 4 {
		t.Errorf("after the render: %v", f.writes)
	}
}
