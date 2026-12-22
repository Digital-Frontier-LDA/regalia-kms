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

// rootMetadata is the JSON of an enrolled root volume as cryptsetup writes it: the installer's argon2id keyslot, the
// recovery key's and one peer path's pbkdf2 keyslots, one digest over all three, and the two kinds of token.
func rootMetadata(t *testing.T) map[string]any {
	t.Helper()
	keyslot := func(offset, kdf string) string {
		return `{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},
			"area":{"type":"raw","offset":"` + offset + `","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":` + kdf + `}`
	}
	const pbkdf2 = `{"type":"pbkdf2","hash":"sha512","iterations":1000,"salt":"AAAA"}`
	var metadata map[string]any
	if err := json.Unmarshal([]byte(`{
		"keyslots":{
			"0":`+keyslot("32768", `{"type":"argon2id","time":4,"memory":1048576,"cpus":4,"salt":"AAAA"}`)+`,
			"1":`+keyslot("290816", pbkdf2)+`,
			"2":`+keyslot("548864", pbkdf2)+`},
		"tokens":{"0":{"type":"systemd-recovery","keyslots":["1"],"regalia_generation":1}},
		"segments":{"0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":512}},
		"digests":{"0":{"type":"pbkdf2","keyslots":["0","1","2"],"segments":["0"],"hash":"sha256","iterations":100000,"salt":"AAAA","digest":"AAAA"}},
		"config":{"json_size":"12288","keyslots_size":"16744448"}}`), &metadata); err != nil {
		t.Fatal(err)
	}
	at(metadata, "tokens")["1"] = token("birch", "2", 3)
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
	writeRootDisk(t, disk, image)
	var out, diag bytes.Buffer
	env := realPinEnv(filepath.Join(root, "regalia-root-device"), &out, &diag)
	env.requireBlock = false
	env.sysfsRoot = filepath.Join(root, "sys")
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
	slave := filepath.Join(env.sysfsRoot, "block", "dm-0", "slaves", "root")
	if err := os.MkdirAll(slave, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slave, "dev"), []byte(pin.Rdev+"\n"), 0o644); err != nil {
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
