package membership

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The format's name, written out: a constant renamed or mistyped in the package fails here.
const v6Text = "regalia.membership/v6"

func v6Cases(t *testing.T) []any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "vectors", "membership-v6.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := load(raw, 64<<20, true)
	if err != nil {
		t.Fatal(err)
	}
	return restoreTyped(document).(map[string]any)["cases"].([]any)
}

// v6Genesis is the first manifest the vector accepts with that many designed nodes: a valid v6 epoch 1.
func v6Genesis(t *testing.T, nodes json.Number) map[string]any {
	t.Helper()
	for _, value := range v6Cases(t) {
		c := value.(map[string]any)
		manifest := c["envelope"].(map[string]any)["manifest"].(map[string]any)
		if _, accepted := c["accepted"]; accepted && c["current"] == nil && manifest["schema"] == v6Text &&
			manifest["topology"].(map[string]any)["nodes"] == nodes {
			return manifest
		}
	}
	t.Fatalf("the v6 vector accepts no genesis of %s nodes", nodes)
	return nil
}

// tests/vectors/membership-v6.json holds every accept() call the Python v6 tests make (regalia-kms-8uuc), replayed by
// them too: root_volume's form, its UUID and its digest on one node only, a value only the root sets and a tombstone
// keeps, and the root's move from v5. Go decides each one the same way: the same manifest accepted (by digest), or
// refused for the same reason.
func TestEveryV6DecisionIsTheSame(t *testing.T) {
	cases := v6Cases(t)
	accepted, refused, quorum, single := 0, 0, 0, 0
	for _, value := range cases {
		c := value.(map[string]any)
		current, _ := c["current"].(map[string]any)
		envelope := c["envelope"].(map[string]any)
		if _, has := envelope["signatures"]; has {
			quorum++
		}
		if topology, ok := envelope["manifest"].(map[string]any)["topology"].(map[string]any); ok && topology["profile"] == singleNode {
			single++
		}
		got, err := Accept(current, envelope, c["root_public"])
		if want, ok := c["accepted"].(string); ok {
			accepted++
			if err != nil || Digest(got) != want {
				t.Errorf("%s: Python accepted %s, Go: %v", c["name"], want[:12], err)
			}
			continue
		}
		refused++
		if err == nil {
			t.Errorf("%s: Python refused (%s), Go accepted", c["name"], c["refused"])
		} else if _, ok := err.(*Refused); !ok {
			t.Errorf("%s: Go failed without a refusal: %v", c["name"], err)
		} else if !sameReason(c["refused"], err) {
			t.Errorf("%s: refused for another reason:\nPython: %s\nGo:     %v", c["name"], c["refused"], err)
		}
	}
	if len(cases) < 125 || accepted < 29 || refused < 96 || quorum < 23 || single < 53 {
		t.Fatalf("%d cases (%d accepted, %d refused, %d quorum-signed, %d single-node): the file is not the one this test was written for",
			len(cases), accepted, refused, quorum, single)
	}
	t.Logf("%d accepted and %d refused (%d quorum-signed, %d single-node), as the Python decided", accepted, refused, quorum, single)
}

// sameReason leaves out a parenthesised hint at the end, and here the hint is what says which field a tombstone gained or
// lost: these refusals are held to the Python's word for word.
func TestATombstoneRefusalNamesRootVolume(t *testing.T) {
	const hint = " (root_volume is neither added nor dropped)"
	held := 0
	for _, value := range v6Cases(t) {
		c := value.(map[string]any)
		want, _ := c["refused"].(string)
		if !strings.HasPrefix(want, "tombstone: ") || !strings.Contains(want, "its fields cannot change") {
			continue
		}
		held++
		current, _ := c["current"].(map[string]any)
		_, err := Accept(current, c["envelope"], c["root_public"])
		if err == nil || err.Error() != want || !strings.HasSuffix(want, hint) {
			t.Errorf("%s:\nPython: %s\nGo:     %v", c["name"], want, err)
		}
	}
	if held < 9 {
		t.Fatalf("%d refusals of a tombstone's fields: the file is not the one this test was written for", held)
	}
}

// A single-node v6 manifest read as multi-node would pass every guard that refuses one node (regalia-kms-8uuc): the
// profile, the designed size and the floor are the topology's, under v6 as under v5.
func TestAV6ManifestHasTheProfileItsTopologySays(t *testing.T) {
	for _, schema := range []string{SchemaV5, v6Text} {
		for _, c := range []struct {
			nodes       json.Number
			profile     string
			size, floor int64
		}{{json1, singleNode, 1, 1}, {json3, multiNode, 3, 2}} {
			manifest := replaced(v6Genesis(t, c.nodes), "schema", schema)
			profile, err := Profile(manifest)
			if err != nil || profile != c.profile {
				t.Errorf("%s, %s nodes: Profile = %q, %v, not %q", schema, c.nodes, profile, err, c.profile)
			}
			if size, floor := designedNodes(manifest).Int64(), nodeFloor(manifest).Int64(); size != c.size || floor != c.floor {
				t.Errorf("%s, %s nodes: designed %d with a floor of %d, not %d and %d", schema, c.nodes, size, floor, c.size, c.floor)
			}
		}
		if !quorumSchema(schema) {
			t.Errorf("%s is not signed by the nodes and the owner", schema)
		}
	}
	for _, topology := range []any{nil, "single-node", map[string]any{"profile": "two-node"}} {
		if profile, err := Profile(map[string]any{"schema": v6Text, "topology": topology}); err == nil {
			t.Errorf("a v6 topology of %v read as %s", topology, profile)
		}
	}
}

// A damaged root_volume is refused and never panics: each of its fields, and of its digest and segment, removed or
// replaced by a value of another type or out of its range. None of these values is right in any of the places.
func TestADamagedRootVolumeIsRefusedNeverAPanic(t *testing.T) {
	manifest := v6Genesis(t, json1)
	if _, err := Validate(manifest); err != nil {
		t.Fatalf("the unchanged manifest is refused: %v", err)
	}
	node := manifest["nodes"].([]any)[0].(map[string]any)
	volume := node["root_volume"].(map[string]any)
	odd := []any{missing{}, nil, true, "x", "", []any{}, map[string]any{}, json1, json3, json.Number("-1"), json.Number("512.0")}
	tried := 0
	attempt := func(label string, damaged any, value any) {
		tried++
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("%s as %v: panicked: %v", label, value, r)
			}
		}()
		_, err := Validate(replaced(manifest, "nodes", []any{replaced(node, "root_volume", damaged)}))
		if _, refused := err.(*Refused); !refused {
			t.Errorf("%s as %v: Validate gave %v, want a *Refused", label, value, err)
		}
	}
	for _, value := range odd {
		attempt("root_volume", value, value)
		for _, key := range sortedKeys(volume) {
			attempt("root_volume."+key, replaced(volume, key, value), value)
		}
		for _, part := range []string{"digest", "segment"} {
			object := volume[part].(map[string]any)
			for _, key := range sortedKeys(object) {
				attempt("root_volume."+part+"."+key, replaced(volume, part, replaced(object, key, value)), value)
			}
		}
	}
	if tried != len(odd)*(1+4+5+6) {
		t.Fatalf("%d damaged volumes tried", tried)
	}
}
