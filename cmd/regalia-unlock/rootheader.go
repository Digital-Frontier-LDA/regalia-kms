package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

// The one shape of the root volume's LUKS2 header. deploy/baremetal/image/install-host.sh (step 5) creates the
// volume and names the cipher, key size, sector size and offset; rootformat_test.go holds its flags to these. They are
// constants here because the header's checksum has no key: whoever can write the disk can state any cipher in it, the
// null cipher included, and dm-crypt would map their plaintext.
const (
	rootCipher     = "aes-xts-plain64"
	rootKeyBytes   = json.Number("64") // XTS: two AES-256 keys
	rootSectorSize = json.Number("512")
	rootDataOffset = 16 * 1024 * 1024 // both header copies and the keyslots area; the data segment starts here
	rootDataStart  = "16777216"       // rootDataOffset as the header writes it
	recoveryToken  = "systemd-recovery"

	rootJSONSize     = "12288"    // the rest of a 16 KiB copy after its binary header
	rootKeyslotsSize = "16744448" // from the end of the second copy to rootDataOffset
)

// rootKDFFields is what LUKS2 requires of each kind of key derivation. Which one a keyslot uses is not checked: the
// installer's is argon2id, and unlock.py and recovery-key.sh add pbkdf2 ones.
var rootKDFFields = map[string][]string{
	"pbkdf2":   {"type", "salt", "hash", "iterations"},
	"argon2i":  {"type", "salt", "time", "memory", "cpus"},
	"argon2id": {"type", "salt", "time", "memory", "cpus"},
}

func refuseHeader(why string) error {
	return errors.New("root volume unlock refused: LUKS2 header shape: " + why)
}

// readRootHeader reads the whole header area once and checks it. What it returns is what was checked: the caller
// keeps these bytes for cryptsetup and the unlock client, so a disk that answers a second read differently gains nothing.
func readRootHeader(device io.ReaderAt) ([]byte, error) {
	header := make([]byte, rootDataOffset)
	if _, err := io.ReadFull(io.NewSectionReader(device, 0, rootDataOffset), header); err != nil {
		return nil, refuseHeader("the header area cannot be read in full")
	}
	if err := checkRootHeader(header); err != nil {
		return nil, err
	}
	return header, nil
}

// checkRootHeader checks EVERY valid copy, so it does not matter which one cryptsetup chooses. One copy may be torn
// (power lost during a keyslot write): cryptsetup passes over it for the same reason. A copy this parser refuses for
// any other reason, such as another checksum algorithm, could still be one that cryptsetup accepts: that refuses. So
// does a second copy anywhere else: header is the whole area up to the data segment, and holds every place to look.
func checkRootHeader(header []byte) error {
	valid := 0
	for _, place := range []struct {
		offset int64
		magic  string
	}{{0, "LUKS\xba\xbe"}, {luksMinHeader, "SKUL\xba\xbe"}} {
		found, err := readLUKSHeader(bytes.NewReader(header), place.offset, place.magic)
		if errors.Is(err, errLUKSMagic) || errors.Is(err, errLUKSChecksum) {
			continue
		}
		if err != nil {
			return refuseHeader(err.Error())
		}
		if found.size != luksMinHeader { // another size puts the second copy where this did not look
			return refuseHeader("header size is not 16 KiB")
		}
		if found.sequence == 0 { // cryptsetup takes no such copy, and would go on to look for another
			return refuseHeader("sequence number is 0")
		}
		if err := checkRootMetadata(found.json); err != nil {
			return err
		}
		valid++
	}
	// When cryptsetup accepts neither copy above, it looks for a second copy wherever a larger header would put one. The
	// image creates none, so what is there, even a broken one, was put there for cryptsetup to find.
	for offset := int64(2 * luksMinHeader); offset <= luksMaxHeader; offset *= 2 {
		if _, err := readLUKSHeader(bytes.NewReader(header), offset, "SKUL\xba\xbe"); !errors.Is(err, errLUKSMagic) {
			return refuseHeader(fmt.Sprintf("there is another header copy at %d KiB", offset/1024))
		}
	}
	if valid == 0 {
		return refuseHeader("no header copy has a valid checksum")
	}
	return nil
}

// hasRootLabel reports whether any copy of a LUKS2 header on the device states the root volume's label, looking wherever a
// copy can start, as luksMetadata does. The checksum is not checked: a disk that claims the label is one too many.
func hasRootLabel(device io.ReaderAt) (bool, error) {
	places := []int64{0}
	for size := int64(luksMinHeader); size <= luksMaxHeader; size *= 2 {
		places = append(places, size)
	}
	start := make([]byte, 72) // up to the end of the label: magic, version, size, sequence number, and 48 bytes of label
	for _, offset := range places {
		if _, err := device.ReadAt(start, offset); errors.Is(err, io.EOF) {
			return false, nil // the device ends before this place, and so before the later ones
		} else if err != nil {
			return false, err
		}
		magic := string(start[:6])
		label, _, _ := bytes.Cut(start[24:72], []byte{0})
		if (magic == "LUKS\xba\xbe" || magic == "SKUL\xba\xbe") && string(label) == rootLabel {
			return true, nil
		}
	}
	return false, nil
}

// checkRootMetadata names the first thing that differs, never the value found. Fields the image does not create are
// refused, not ignored, and so is the lack of one that cryptsetup requires: it would refuse the copy and look for another. The JSON is read strictly: with a duplicate key, or one that differs only in case or after a
// NUL, this program and cryptsetup's C parser could read two different headers.
func checkRootMetadata(metadata []byte) error {
	value, err := membership.Load(metadata, luksMinHeader)
	root := object(value)
	if err != nil || root == nil {
		return refuseHeader("metadata is not one strict JSON object") // the parser's own error quotes the header
	}
	if err := checkFields("metadata", root, []string{"keyslots", "tokens", "segments", "digests", "config"}); err != nil {
		return err
	}

	config := object(root["config"])
	if _, found := config["requirements"]; found { // an unfinished re-encryption is one
		return refuseHeader("config has requirements flags")
	}
	if err := checkFields("config", config, []string{"json_size", "keyslots_size"}); err != nil {
		return err
	}
	if config["json_size"] != rootJSONSize {
		return refuseHeader("config json_size is not " + rootJSONSize)
	}
	if config["keyslots_size"] != rootKeyslotsSize {
		return refuseHeader("config keyslots_size is not " + rootKeyslotsSize)
	}

	segments := object(root["segments"])
	segment := object(segments["0"])
	if len(segments) != 1 || segment == nil {
		return refuseHeader("segments are not exactly one, number 0")
	}
	if segment["type"] != "crypt" { // hw-opal and hw-opal-crypt leave the encryption to the disk
		return refuseHeader("segment type is not crypt")
	}
	if _, found := segment["integrity"]; found {
		return refuseHeader("segment has integrity")
	}
	if segment["encryption"] != rootCipher {
		return refuseHeader("segment cipher is not " + rootCipher)
	}
	if segment["sector_size"] != rootSectorSize {
		return refuseHeader("segment sector size is not 512")
	}
	if segment["offset"] != rootDataStart {
		return refuseHeader("segment data offset is not " + rootDataStart)
	}
	if segment["size"] != "dynamic" || segment["iv_tweak"] != "0" {
		return refuseHeader("segment size or IV tweak is not the default")
	}
	if err := checkFields("segment", segment, []string{"type", "offset", "size", "iv_tweak", "encryption", "sector_size"}); err != nil {
		return err
	}

	keyslots := object(root["keyslots"])
	if len(keyslots) == 0 {
		return refuseHeader("there is no keyslot")
	}
	for _, value := range keyslots {
		keyslot := object(value)
		area := object(keyslot["area"])
		switch {
		case keyslot["type"] != "luks2":
			return refuseHeader("keyslot type is not luks2")
		case keyslot["key_size"] != rootKeyBytes:
			return refuseHeader("keyslot key size is not 64 bytes")
		case area["type"] != "raw" || area["encryption"] != rootCipher || area["key_size"] != rootKeyBytes:
			return refuseHeader("keyslot area is not raw " + rootCipher + " with a 64-byte key")
		}
		if err := checkFields("keyslot", keyslot, []string{"type", "key_size", "af", "area", "kdf"}, "priority"); err != nil {
			return err
		}
		if err := checkFields("keyslot area", area, []string{"type", "offset", "size", "encryption", "key_size"}); err != nil {
			return err
		}
		if err := checkFields("keyslot af", object(keyslot["af"]), []string{"type", "stripes", "hash"}); err != nil {
			return err
		}
		kdf := object(keyslot["kdf"])
		kind, _ := kdf["type"].(string)
		fields, known := rootKDFFields[kind]
		if !known {
			return refuseHeader("keyslot kdf type is not one that LUKS2 has")
		}
		if err := checkFields("keyslot kdf", kdf, fields); err != nil {
			return err
		}
	}

	// A second digest would let another volume key, and the keyslots that hold it, stand beside the real one.
	digests := object(root["digests"])
	if len(digests) != 1 {
		return refuseHeader("digests are not exactly one")
	}
	for _, value := range digests {
		digest := object(value)
		covered, _ := digest["segments"].([]any)
		switch {
		case digest["type"] != "pbkdf2":
			return refuseHeader("digest type is not pbkdf2")
		case len(covered) != 1 || covered[0] != "0" || !namesEvery(digest["keyslots"], keyslots):
			return refuseHeader("digest does not cover the segment and every keyslot")
		}
		if err := checkFields("digest", digest, []string{"type", "keyslots", "segments", "hash", "iterations", "salt", "digest"}); err != nil {
			return err
		}
	}

	// recovery-key.sh and unlock.py write these two types; unlock.py (judge_tokens) refuses a systemd-tpm2 token too.
	tokens := object(root["tokens"])
	if tokens == nil {
		return refuseHeader("tokens are not an object")
	}
	for _, value := range tokens {
		token := object(value)
		if kind := token["type"]; kind != tokenType && kind != recoveryToken {
			return refuseHeader("token type is not " + tokenType + " or " + recoveryToken)
		}
		if token["keyslots"] == nil { // a token's other fields are its writer's, not cryptsetup's
			return refuseHeader("token lacks a mandatory field")
		}
	}
	return nil
}

// object is value as a JSON object, or nil: a field read from nil is absent, and an absent field is refused.
func object(value any) map[string]any {
	fields, _ := value.(map[string]any)
	return fields
}

// checkFields requires every mandatory field, null being none, and refuses any other but the optional ones.
func checkFields(what string, fields map[string]any, mandatory []string, optional ...string) error {
	for _, name := range mandatory {
		if fields[name] == nil {
			return refuseHeader(what + " lacks a mandatory field")
		}
	}
	for name := range fields {
		if !slices.Contains(mandatory, name) && !slices.Contains(optional, name) {
			return refuseHeader(what + " has an unexpected field")
		}
	}
	return nil
}

// namesEvery reports whether list holds the key of every keyslot once, and nothing else.
func namesEvery(list any, keyslots map[string]any) bool {
	names, _ := list.([]any)
	seen := map[string]bool{}
	for _, value := range names {
		name, _ := value.(string)
		if _, found := keyslots[name]; !found || seen[name] {
			return false
		}
		seen[name] = true
	}
	return len(seen) == len(keyslots)
}

// keepRootHeader puts the checked header where cryptsetup and the unlock client read it, for root alone: it holds the
// keyslots, which an offline guess at a passphrase starts from. The directory is its own unit's (generator.go), which
// removes it with what it holds before switch-root: without that unit nothing is kept, and nothing is attached.
func keepRootHeader(header []byte, env pinEnv) error {
	dir := filepath.Dir(env.headerPath)
	info, err := env.lstat(dir)
	if err != nil {
		return fmt.Errorf("cannot keep the checked LUKS2 header: %w", err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || st.Uid != uint32(env.euid()) {
		return errors.New("cannot keep the checked LUKS2 header: " + dir + " is not a directory of root's alone")
	}
	return writeRootHeader(env.headerPath, header)
}

// writeRootHeader writes a checked header for root alone. One left by an attempt that was killed is replaced, never
// reused.
func writeRootHeader(path string, header []byte) error {
	failed := errors.New("cannot write the checked LUKS2 header to " + path)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return failed
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return failed
	}
	_, err = f.Write(header)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		os.Remove(path)
		return failed
	}
	return nil
}

// readKeptRootHeader returns the kept copy, and refuses one that is not, byte for byte, what the pin says was read from
// the disk and checked.
func readKeptRootHeader(pin *rootDevicePin, env pinEnv) ([]byte, error) {
	info, err := env.lstat(env.headerPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errRootHeaderCopy, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || st.Uid != uint32(env.euid()) || info.Size() != rootDataOffset {
		return nil, fmt.Errorf("%w: %s is not root's own file of the expected size", errRootHeaderCopy, env.headerPath)
	}
	header, err := env.readFile(env.headerPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errRootHeaderCopy, err)
	}
	if headerSHA256(header) != pin.HeaderSHA256 {
		return nil, fmt.Errorf("%w: its SHA-256 is not the pinned one", errRootHeaderCopy)
	}
	uuid, err := readLUKS2HeaderUUID(bytes.NewReader(header))
	if err != nil {
		return nil, err
	}
	if uuid != pin.LUKSUUID {
		return nil, fmt.Errorf("%w: the header copy's UUID is %s, want %s", errRootLUKSUUIDMismatch, uuid, pin.LUKSUUID)
	}
	return header, nil
}

func headerSHA256(header []byte) string {
	sum := sha256.Sum256(header)
	return hex.EncodeToString(sum[:])
}
