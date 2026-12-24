package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestNextBootOfAnEnrolmentCutShort holds the generator and the pre-genesis check to
// tests/vectors/enrol-boot-v1.json: for each state an enrolment can leave on the ESP and in the TPM, what the
// next boot does. tests/test_baremetal_enrol_commit_order.py judges every step of the enrolment by the same file.
func TestNextBootOfAnEnrolmentCutShort(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "enrol-boot-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name  string   `json:"name"`
			ESP   []string `json:"esp"`
			Empty []string `json:"empty"`
			NV    []string `json:"nv"`
			Boot  string   `json:"boot"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Cases) == 0 {
		t.Fatal("no cases")
	}
	put := func(t *testing.T, path string, content []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			useTestMarker(t)
			f := newConditionFixture(t)
			for _, name := range c.ESP {
				path := filepath.Join(f.esp, name)
				if strings.HasSuffix(name, "/") {
					if err := os.MkdirAll(path, 0o700); err != nil {
						t.Fatal(err)
					}
					continue
				}
				content := []byte("x")
				if name == espCredentials+"/regalia.site.cred" {
					content = testGeneratorSite(testRootDevice)
				}
				if slices.Contains(c.Empty, name) {
					content = nil
				}
				put(t, path, content)
				// systemd-stub hands the initrd the *.cred files of this one directory, never a dot file
				base := filepath.Base(name)
				if filepath.Dir(name) == espCredentials && !strings.HasPrefix(base, ".") && strings.HasSuffix(base, ".cred") {
					put(t, filepath.Join(f.stub, base), content)
				}
			}
			for _, index := range c.NV {
				n, err := strconv.ParseUint(index, 0, 32)
				if err != nil {
					t.Fatal(err)
				}
				f.nv.defined[uint32(n)] = true
			}
			if got := nextBoot(t, f); got != c.Boot {
				t.Fatalf("the next boot is %q, want %q", got, c.Boot)
			}
		})
	}
}

// nextBoot runs the generator on the fixture's stub credentials and, for the label fallback, the two checks
// that gate it, in the units' order.
func nextBoot(t *testing.T, f *conditionFixture) string {
	t.Helper()
	early := t.TempDir()
	if err := generateCryptsetup(early, newTestGeneratorEnv(t, f.stub, io.Discard)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(early, cryptsetupRootUnitName))
	if err != nil {
		t.Fatal(err)
	}
	unit := string(raw)
	switch {
	case strings.Contains(unit, "-cryptsetup-refuse"):
		return "refused-by-generator"
	case strings.Contains(unit, "-cryptsetup-attach '"+testRootDevice+"'"):
		// the prompt must need nothing but the site document: not the render, the chain or the anchor
		if strings.Contains(unit, "-pregenesis-check") || strings.Contains(unit, "regalia-boot-render.service") {
			t.Fatalf("the enrolled attach waits for the render or the pre-genesis check:\n%s", unit)
		}
		return "recovery-key"
	case strings.Contains(unit, "-cryptsetup-attach '"+testLabelDevice+"'"):
		callRenderCheck(t, f.env, io.Discard)
		if run([]string{"-pregenesis-check"}, io.Discard) != 0 {
			return "refused-before-prompt"
		}
		return "pre-genesis"
	}
	t.Fatalf("a unit that neither refuses nor attaches:\n%s", unit)
	return ""
}
