package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"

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
)

func refuseHeader(why string) error {
	return errors.New("root volume unlock refused: LUKS2 header shape: " + why)
}

// readRootHeader reads the whole header area once and checks it. What it returns is what was checked: the caller
// gives cryptsetup these bytes, not the disk again, so a disk that answers a second read differently gains nothing.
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
// any other reason, such as another checksum algorithm, could still be one that cryptsetup accepts: that refuses.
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
		if err := checkRootMetadata(found.json); err != nil {
			return err
		}
		valid++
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
// refused, not ignored. The JSON is read strictly: with a duplicate key, or one that differs only in case or after a
// NUL, this program and cryptsetup's C parser could read two different headers.
func checkRootMetadata(metadata []byte) error {
	value, err := membership.Load(metadata, luksMinHeader)
	root := object(value)
	if err != nil || root == nil {
		return refuseHeader("metadata is not one strict JSON object") // the parser's own error quotes the header
	}
	if !onlyFields(root, "keyslots", "tokens", "segments", "digests", "config") {
		return refuseHeader("metadata has an unexpected field")
	}

	config := object(root["config"])
	if _, found := config["requirements"]; found { // an unfinished re-encryption is one
		return refuseHeader("config has requirements flags")
	}
	if !onlyFields(config, "json_size", "keyslots_size") {
		return refuseHeader("config has an unexpected field")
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
	if !onlyFields(segment, "type", "offset", "size", "iv_tweak", "encryption", "sector_size") {
		return refuseHeader("segment has an unexpected field")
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
		case !onlyFields(keyslot, "type", "key_size", "priority", "af", "area", "kdf"),
			!onlyFields(area, "type", "offset", "size", "encryption", "key_size"):
			return refuseHeader("keyslot has an unexpected field")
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
		case !onlyFields(digest, "type", "keyslots", "segments", "hash", "iterations", "salt", "digest"):
			return refuseHeader("digest has an unexpected field")
		}
	}

	// recovery-key.sh and unlock.py write these two types; unlock.py (judge_tokens) refuses a systemd-tpm2 token too.
	for _, value := range object(root["tokens"]) {
		if kind := object(value)["type"]; kind != tokenType && kind != recoveryToken {
			return refuseHeader("token type is not " + tokenType + " or " + recoveryToken)
		}
	}
	return nil
}

// object is value as a JSON object, or nil: a field read from nil is absent, and an absent field is refused.
func object(value any) map[string]any {
	fields, _ := value.(map[string]any)
	return fields
}

func onlyFields(fields map[string]any, allowed ...string) bool {
	known := 0
	for _, name := range allowed {
		if _, found := fields[name]; found {
			known++
		}
	}
	return known == len(fields)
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

// writeRootHeader puts the checked header where cryptsetup reads it, for root alone: it holds the keyslots, which an
// offline guess at a passphrase starts from. One left by an attempt that was killed is replaced, never reused.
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
