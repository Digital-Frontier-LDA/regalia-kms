package admission

import (
	"os"
	"strings"
	"testing"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

// ReadVerifiedTip is the chain's last manifest for a command that runs with no gate and no boot session
// (regalia-kms-l7kx): verified from the pinned root, and read only from a file nobody else can write.
func TestReadVerifiedTipGivesTheVerifiedChainsLastManifest(t *testing.T) {
	genesis, next, root := twoEpochs(t)
	w := newWorld(t)
	uid := uint32(os.Getuid())
	w.write("chain.json", membership.Canonical([]any{genesis, next}), 0o644)
	tip, err := ReadVerifiedTip(w.path("chain.json"), uid, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, digest := tipOf(t, []any{genesis, next}, root); membership.Digest(tip) != digest {
		t.Fatalf("the tip is epoch %v, not the chain's last manifest", tip["epoch"])
	}
	refused := func(name, path string, root any, want string) {
		t.Helper()
		if _, err := ReadVerifiedTip(path, uid, root); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", name, err, want)
		}
	}
	refused("another root", w.path("chain.json"), strings.Repeat("ab", 32), "")
	refused("no file", w.path("absent.json"), root, "cannot be opened")
	w.write("open.json", membership.Canonical([]any{genesis, next}), 0o666)
	refused("a file others can write", w.path("open.json"), root, "only its owner or root can write")
	w.write("short.json", membership.Canonical([]any{next}), 0o644)
	refused("a chain without its beginning", w.path("short.json"), root, "")
	w.write("object.json", []byte(`{}`), 0o644)
	refused("not a list", w.path("object.json"), root, "it is not a list of envelopes")
}
