package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHeaderArea = 16 * 1024 * 1024 // where a root volume's data segment starts, written out: not the code's own constant

// rootMetadata is the JSON of an enrolled root volume as the installer's cryptsetup writes it: the argon2id keyslot,
// the recovery key's and one peer path's pbkdf2 keyslots, one digest over all three, and the two kinds of token. It is
// the ONE shared vector in that exact shape, checked in at tests/vectors/rootheader-v1.json and read by the Python
// plant-builder tests too. What is shared is this metadata: each side builds its own header bytes from it, and the two
// are not compared.
func rootMetadata(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "rootheader-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var metadata map[string]any
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	return metadata
}

func at(object map[string]any, path ...string) map[string]any {
	for _, name := range path {
		object = object[name].(map[string]any)
	}
	return object
}

func rootImage(metadata map[string]any) []byte {
	raw, _ := json.Marshal(metadata)
	return rootImageRaw(raw, raw)
}

func rootImageRaw(primary, secondary []byte) []byte {
	return append(luksCopy("LUKS\xba\xbe", 0, 5, primary), luksCopy("SKUL\xba\xbe", luksMinHeader, 6, secondary)...)
}

// rootGuardImage is the shared vector's header as the on-disk bytes checkRootHeader reads them: the two 16 KiB copies
// (the primary at 0, the secondary at luksMinHeader) with the metadata compact - how cryptsetup and e2e/lib/luks2edit.py
// build it - on a disk that ends where the data segment would start.
func rootGuardImage(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(rootMetadata(t))
	if err != nil {
		t.Fatal(err)
	}
	image := rootImageRaw(raw, raw)
	if len(image) != 2*luksMinHeader {
		t.Fatalf("the header is %d bytes, not two %d-byte copies", len(image), luksMinHeader)
	}
	return image
}

// TestTheSharedVectorPassesTheGuardAndAEditedOneIsRefused runs the shape guard (rootheader.go, the one the
// attach unit runs before any cryptsetup attach) on the ONE shared vector, as the e2e's (b) plant meets it: the
// unedited header - the installer's shape - is accepted, and the same header with the data segment's cipher edited
// to the kernel's pass-through (e2e/lib/luks2edit.py's edit, mirrored by editCipher) is refused, naming the cipher
// field. checkRootHeader reads the two 16 KiB copies directly, so the image need not be padded to the data offset.
func TestTheSharedVectorPassesTheGuardAndAEditedOneIsRefused(t *testing.T) {
	if err := checkRootHeader(rootGuardImage(t)); err != nil {
		t.Fatalf("the shared vector's header was refused by the guard: %v", err)
	}
	edited, old := editCipher(t, append([]byte{}, rootGuardImage(t)...), "null")
	if old != rootCipher {
		t.Fatalf("the vector's cipher was %q, not %s", old, rootCipher)
	}
	err := checkRootHeader(edited)
	if err == nil {
		t.Fatal("the null-cipher edit was accepted by the guard")
	}
	if !strings.Contains(err.Error(), "root volume unlock refused: LUKS2 header shape: segment cipher is not "+rootCipher) {
		t.Fatalf("the refusal %q does not name the cipher field", err)
	}
}

// writeRootDisk writes a disk that ends where its data segment would start.
func writeRootDisk(t *testing.T, path string, image []byte) {
	t.Helper()
	if err := os.WriteFile(path, image, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, testHeaderArea); err != nil {
		t.Fatal(err)
	}
}

// pinnedRootDisk pins a disk that holds image, with a mapping whose slave is that disk.
func pinnedRootDisk(t *testing.T, image []byte) (string, pinEnv) {
	t.Helper()
	root := t.TempDir()
	disk := filepath.Join(root, "root.img")
	writeRootDisk(t, disk, rootImage(rootMetadata(t)))
	info, err := os.Stat(disk)
	if err != nil {
		t.Fatal(err)
	}
	rdev, err := devMajorMinor(info, false)
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	env := realPinEnv(filepath.Join(root, "regalia-root-device"), &out, &diag)
	env.requireBlock = false
	env.sysfsRoot = filepath.Join(root, "sys")
	devDir := filepath.Join(env.sysfsRoot, "dev", "block", rdev)
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "diskseq"), []byte("5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env.evalSymlinks = func(path string) (string, error) {
		switch path {
		case testRootDevice:
			return disk, nil
		case "/dev/mapper/root":
			return "/dev/dm-0", nil
		}
		return "", errors.New("unexpected evalSymlinks: " + path)
	}
	pin, err := pinRootDevice(testRootDevice, env)
	if err != nil {
		t.Fatal(err)
	}
	// Replace header bytes in place (keeping the same inode/rdev) so negative shape-guard tests reach attachPinnedRootDevice.
	writeRootDisk(t, disk, image)
	slave := filepath.Join(env.sysfsRoot, "block", "dm-0", "slaves", "root")
	if err := os.MkdirAll(slave, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slave, "dev"), []byte(pin.Rdev+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slave, "diskseq"), []byte("5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return disk, env
}

func TestARootHeaderOfTheExpectedShapeIsAttachedFromTheCheckedCopy(t *testing.T) {
	fresh := rootMetadata(t) // as the installer leaves it: one keyslot, no token
	fresh["tokens"] = map[string]any{}
	delete(at(fresh, "keyslots"), "1")
	delete(at(fresh, "keyslots"), "2")
	at(fresh, "digests", "0")["keyslots"] = []string{"0"}
	torn := func(position int) []byte {
		image := rootImage(rootMetadata(t))
		image[position] ^= 1
		return image
	}
	for name, image := range map[string][]byte{
		"enrolled":              rootImage(rootMetadata(t)),
		"freshly formatted":     rootImage(fresh),
		"the first copy torn":   torn(luksBinaryHeader + 10),
		"the second copy torn":  torn(luksMinHeader + luksBinaryHeader + 10),
		"the first copy erased": append(make([]byte, luksMinHeader), rootImage(rootMetadata(t))[luksMinHeader:]...),
	} {
		t.Run(name, func(t *testing.T) {
			disk, env := pinnedRootDisk(t, image)
			want, err := os.ReadFile(disk)
			if err != nil {
				t.Fatal(err)
			}
			attached, copied := 0, ""
			env.runCmd = func(args ...string) error {
				attached++
				if len(args) != 5 || args[0] != "attach" || args[2] != disk {
					t.Fatalf("unexpected cryptsetup call: %v", args)
				}
				// The disk answers differently from here on: cryptsetup must be reading the copy.
				swapped := rootMetadata(t)
				at(swapped, "segments", "0")["encryption"] = "cipher_null-ecb"
				writeRootDisk(t, disk, rootImage(swapped))
				for _, option := range strings.Split(args[4], ",") {
					if path, found := strings.CutPrefix(option, "header="); found {
						copied = path
					}
				}
				if copied == "" {
					t.Fatalf("cryptsetup reads the header from the disk again: options %q", args[4])
				}
				info, err := os.Stat(copied)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Errorf("the header copy has mode %o", info.Mode().Perm())
				}
				if got, err := os.ReadFile(copied); err != nil || !bytes.Equal(got, want) {
					t.Errorf("the header copy is not the header that was checked (%v)", err)
				}
				return nil
			}
			if err := attachPinnedRootDevice(testRootDevice, env); err != nil {
				t.Fatal(err)
			}
			if attached != 1 {
				t.Fatalf("cryptsetup was called %d times", attached)
			}
			if _, err := os.Lstat(copied); !os.IsNotExist(err) {
				t.Errorf("the header copy was left behind (%v)", err)
			}
		})
	}
}

func TestARootHeaderOfAnotherShapeIsRefusedBeforeAttach(t *testing.T) {
	edited := func(change func(metadata map[string]any)) []byte {
		metadata := rootMetadata(t)
		change(metadata)
		return rootImage(metadata)
	}
	segment := func(field string, value any) []byte {
		return edited(func(m map[string]any) { at(m, "segments", "0")[field] = value })
	}
	good, _ := json.Marshal(rootMetadata(t))
	null := bytes.Replace(good, []byte(`"encryption":"aes-xts-plain64","iv_tweak"`), []byte(`"encryption":"cipher_null-ecb","iv_tweak"`), 1)
	doubled := func(key string) []byte { // the C parser takes the last of two equal keys
		raw := bytes.Replace(good, []byte(`"iv_tweak":"0"`), []byte(`"iv_tweak":"0",`+key+`:"cipher_null-ecb"`), 1)
		return rootImageRaw(raw, raw)
	}
	if bytes.Equal(null, good) || bytes.Equal(doubled(`"encryption"`), rootImageRaw(good, good)) {
		t.Fatal("the test did not edit the header")
	}
	bothTorn := rootImage(rootMetadata(t))
	bothTorn[luksBinaryHeader+10] ^= 1
	bothTorn[luksMinHeader+luksBinaryHeader+10] ^= 1
	otherChecksum := rootImageRaw(good, null)
	copy(otherChecksum[luksMinHeader+72:], "sha512")
	versionOne := rootImage(rootMetadata(t))
	versionOne[7] = 1

	for _, c := range []struct {
		name  string
		image []byte
		want  string
	}{
		{"null cipher", segment("encryption", "cipher_null-ecb"), "segment cipher"},
		{"other cipher", segment("encryption", "aes-cbc-essiv:sha256"), "segment cipher"},
		{"other key size", edited(func(m map[string]any) { at(m, "keyslots", "1")["key_size"] = 32 }), "keyslot key size"},
		{"other sector size", segment("sector_size", 4096), "segment sector size"},
		{"other offset", segment("offset", "33554432"), "segment data offset"},
		{"other IV tweak", segment("iv_tweak", "8"), "segment size or IV tweak"},
		{"segment flags", segment("flags", []string{"backup-final"}), "segment has an unexpected field"},
		{"two digests", edited(func(m map[string]any) { at(m, "digests")["1"] = at(m, "digests", "0") }), "digests"},
		{"a keyslot outside the digest", edited(func(m map[string]any) { at(m, "digests", "0")["keyslots"] = []string{"0", "1"} }), "digest does not cover"},
		{"unknown token type", edited(func(m map[string]any) { at(m, "tokens", "0")["type"] = "other" }), "token type"},
		{"TPM-only token", edited(func(m map[string]any) { at(m, "tokens", "0")["type"] = "systemd-tpm2" }), "token type"},
		{"reencrypt keyslot", edited(func(m map[string]any) { at(m, "keyslots", "2")["type"] = "reencrypt" }), "keyslot type"},
		{"null keyslot cipher", edited(func(m map[string]any) { at(m, "keyslots", "2", "area")["encryption"] = "cipher_null-ecb" }), "keyslot area"},
		{"requirements flag", edited(func(m map[string]any) {
			at(m, "config")["requirements"] = map[string]any{"mandatory": []string{"online-reencrypt-v2"}}
		}), "requirements"},
		{"config flags", edited(func(m map[string]any) { at(m, "config")["flags"] = []string{"allow-discards"} }), "config has an unexpected field"},
		{"hw-opal segment", segment("type", "hw-opal"), "segment type"},
		{"hw-opal-crypt segment", segment("type", "hw-opal-crypt"), "segment type"},
		{"integrity segment", segment("integrity", map[string]any{"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"}), "segment has integrity"},
		{"two segments", edited(func(m map[string]any) { at(m, "segments")["1"] = at(m, "segments", "0") }), "segments"},
		{"duplicate key", doubled(`"encryption"`), "strict JSON"},
		{"key with a NUL", doubled(`"encryption\u0000"`), "segment has an unexpected field"},
		{"corrupted checksum", bothTorn, "checksum"},
		{"only the newer copy edited", rootImageRaw(good, null), "segment cipher"},
		{"only the older copy edited", rootImageRaw(null, good), "segment cipher"},
		{"a copy with another checksum algorithm", otherChecksum, "checksum is not SHA-256"},
		{"a version 1 header", versionOne, "not version 2"},
		{"no header", make([]byte, 2*luksMinHeader), "checksum"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, env := pinnedRootDisk(t, c.image)
			env.runCmd = func(args ...string) error {
				t.Errorf("cryptsetup was called for a header that must be refused: %v", args)
				return nil
			}
			err := attachPinnedRootDevice(testRootDevice, env)
			if err == nil {
				t.Fatal("the header was accepted")
			}
			if !strings.Contains(err.Error(), "root volume unlock refused: LUKS2 header shape: ") || !strings.Contains(err.Error(), c.want) {
				t.Errorf("the refusal %q does not name %q", err, c.want)
			}
			if strings.Contains(err.Error(), "cipher_null") || strings.Contains(err.Error(), "\n") {
				t.Errorf("the refusal quotes the header: %q", err)
			}
		})
	}
}

func TestARootDiskShorterThanItsHeaderAreaIsRefusedBeforeAttach(t *testing.T) {
	disk, env := pinnedRootDisk(t, rootImage(rootMetadata(t)))
	if err := os.Truncate(disk, testHeaderArea-1); err != nil {
		t.Fatal(err)
	}
	env.runCmd = func(args ...string) error {
		t.Errorf("cryptsetup was called: %v", args)
		return nil
	}
	if err := attachPinnedRootDevice(testRootDevice, env); err == nil || !strings.Contains(err.Error(), "header area") {
		t.Fatalf("a short disk was not refused by name: %v", err)
	}
}
