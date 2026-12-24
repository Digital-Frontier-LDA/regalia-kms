package membership

import (
	"encoding/base64"
	"encoding/json"
	"math/big"
	"regexp"
)

// Schema v6 (regalia-kms-8uuc), as membership.py has it ("Schema v6" in its docstring): v5's fields and, on every node
// that is not a tombstone, root_volume: which LUKS2 volume is the node's root, by its UUID, its header's digest of the
// volume key and its data segment's parameters. Only the root sets or changes it, a tombstone keeps it, and its UUID and
// its digest are each on one node only. Nothing here compares it with a disk.
//
// What that does not cover: a node retired before v6, or by the manifest that moves the chain to v6, has no root_volume,
// so nothing refuses its disk under a new node ID. And the rule sees this header's volume, not its data: whoever holds
// the volume key can write another header for the same data, with a new salt and a new UUID, and that is another volume
// to the rule. In both cases only the root can sign the new entry.

const (
	SchemaV6            = "regalia.membership/v6"
	rootVolumeSchema    = "regalia.root-volume/v1"
	digestIterationsMin = 1000      // LUKS2's least
	digestIterationsMax = 1<<31 - 1 // the most a C int holds
)

// constant is a field with one permitted value, compared as canonical JSON: 512 is neither "512" nor true.
type constant struct {
	key  string
	want any
}

var (
	v6NodeKeys        = append(append([]string(nil), v4NodeKeys...), "root_volume") // v6's manifest fields are v5's
	rootVolumeKeys    = []string{"schema", "uuid", "digest", "segment"}
	volumeUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	rootDigestKeys    = []string{"type", "hash", "iterations", "salt", "digest"}
	rootDigest        = []constant{{"type", "pbkdf2"}, {"hash", "sha256"}}
	rootSegmentKeys   = []string{"type", "encryption", "offset", "size", "iv_tweak", "sector_size"}

	// the one data segment of deploy/baremetal/image/install-host.sh's root volume; rootheader.go opens no other
	rootSegment = []constant{{"type", "crypt"}, {"encryption", "aes-xts-plain64"}, {"offset", "16777216"}, {"size", "dynamic"},
		{"iv_tweak", "0"}, {"sector_size", json.Number("512")}}
)

// topologySchema is membership.TOPOLOGY_SCHEMAS: the manifest names its topology.
func topologySchema(schema any) bool { return schema == SchemaV5 || schema == SchemaV6 }

// identity is one value no other node may have, and the name a refusal gives it.
type identity struct{ name, value string }

// identityValuesOf is membership.identity_values: a field itself, a typed key's hex (signing_key), and root_volume as TWO,
// its UUID and its volume key digest: compared as one object, a volume that shares only one of them would pass as another.
func identityValuesOf(node map[string]any) []identity {
	var values []identity
	for _, key := range identityKeysOf(node) {
		switch key {
		case "root_volume":
			volume := node[key].(map[string]any)
			values = append(values, identity{"root_volume.uuid", volume["uuid"].(string)},
				identity{"root_volume.digest", volume["digest"].(map[string]any)["digest"].(string)})
		case "signing_key":
			values = append(values, identity{key, node[key].(map[string]any)["key"].(string)})
		default:
			values = append(values, identity{key, node[key].(string)})
		}
	}
	return values
}

// validRootVolume is membership._root_volume: exact fields, exact types, and the one shape the initrd opens.
func validRootVolume(value any, label string) error {
	volume, err := exact(value, rootVolumeKeys, label)
	if err != nil {
		return err
	}
	if volume["schema"] != rootVolumeSchema {
		return refuse("%s.schema must be %s", label, rootVolumeSchema)
	}
	if uuid, ok := volume["uuid"].(string); !ok || !volumeUUIDPattern.MatchString(uuid) {
		return refuse("%s.uuid must be a UUID in lowercase", label)
	}
	digest, err := exact(volume["digest"], rootDigestKeys, label+".digest")
	if err != nil {
		return err
	}
	if err := constants(digest, rootDigest, label+".digest"); err != nil {
		return err
	}
	iterations, isInt := integer(digest["iterations"])
	if !isInt || iterations.Cmp(big.NewInt(digestIterationsMin)) < 0 || iterations.Cmp(big.NewInt(digestIterationsMax)) > 0 {
		return refuse("%s.digest.iterations must be an integer from %d to %d", label, digestIterationsMin, digestIterationsMax)
	}
	for _, key := range []string{"salt", "digest"} {
		if err := base64Of32(digest[key], label+".digest."+key); err != nil {
			return err
		}
	}
	segment, err := exact(volume["segment"], rootSegmentKeys, label+".segment")
	if err != nil {
		return err
	}
	return constants(segment, rootSegment, label+".segment")
}

func constants(object map[string]any, expected []constant, label string) error {
	for _, c := range expected {
		if !equal(object[c.key], c.want) {
			return refuse("%s.%s must be %s", label, c.key, Canonical(c.want))
		}
	}
	return nil
}

// base64Of32 is membership._base64_32: 32 bytes in base64, in its ONE spelling. The decoder skips line breaks and the last
// digit's two spare bits, so one digest could be written in several ways, each unlike the others to the uniqueness rule.
func base64Of32(value any, label string) error {
	text, ok := value.(string)
	raw, err := base64.StdEncoding.DecodeString(text)
	if !ok || err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != text {
		return refuse("%s must be the base64 of 32 bytes", label)
	}
	return nil
}
