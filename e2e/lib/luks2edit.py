"""A rootless editor for the LUKS2 on-disk header, the format cmd/regalia-unlock/disk.go parses:
a 4096-byte big-endian binary header plus a JSON area, written twice (the primary copy at 0, the
secondary at the per-copy size). Each copy carries an unkeyed SHA-256 checksum over its binary
header and JSON area, so one who copies a real header can edit it and recompute the checksum to
keep it valid (the regalia-kms-8uuc plant). This is the plant builder's only byte-level edit: it
changes the data segment's cipher in BOTH copies and recomputes both checksums. Everything else -
the binary header (its UUID, size and sequence), the keyslots, the peer tokens - is unchanged.
Rootless: pure bytes, no root, no cryptsetup.

The metadata is the exact shape the baremetal installer writes (cryptsetup 2.7, --type luks2
--cipher aes-xts-plain64 --key-size 512 --sector-size 512 --offset 32768 --pbkdf argon2id --label
regalia-root): the segment's cipher lives in its "encryption" field and its offset and size are
decimal strings. The one vector in that shape is checked in at tests/vectors/rootheader-v1.json,
shared with the Go tests.

Two facts about the on-disk format that keep this robust:
  - The checksum, as disk.go's readLUKSHeader computes it, is over the 4096-byte binary header
    with bytes [448:512] zeroed and the FULL JSON area (the metadata plus its NUL padding to the
    per-copy size): the area is only trimmed at its first NUL for the JSON to return, AFTER the
    checksum is taken. build_copy computes its checksum with this very function, so a built copy
    passes copy_valid by construction.
  - The JSON is re-serialized compactly (separators (",", ":")) and the new checksum is taken over
    the new FULL area: the new JSON followed by NULs to the per-copy size. Only the JSON and the
    checksum field of each copy change."""
import hashlib
import json

BINARY_HEADER = 4096
MIN_HEADER = 16384
MAX_HEADER = 4 * 1024 * 1024
PRIMARY_MAGIC = b"LUKS\xba\xbe"
SECONDARY_MAGIC = b"SKUL\xba\xbe"


def header_size(header):
    """The per-copy header size the primary copy states (its [8:16] field). The secondary copy is
    at this offset; the data follows both copies."""
    return int.from_bytes(header[8:16], "big")


def _copy_checksum(binary, area):
    """The copy's unkeyed SHA-256: over the 4096-byte binary header (bytes [448:512] zeroed) and
    the FULL area bytes (metadata plus NUL padding), as disk.go takes it before it trims the area
    at its first NUL. `area` must be the whole per-copy-size-minus-4096 area."""
    hashed = bytearray(binary)
    hashed[448:512] = b"\x00" * 64
    return hashlib.sha256(bytes(hashed) + bytes(area)).digest()


def copy_valid(header, offset, size, magic):
    """Whether the copy at offset passes disk.go's readLUKSHeader checks, restated here: the magic, version 2, a
    power-of-two size within bounds, the self-location (it says it is where it was found), the
    sha256 checksum algorithm, and the checksum over the binary header and the full JSON area."""
    if offset + size > len(header) or size < MIN_HEADER or size > MAX_HEADER or size & (size - 1) != 0:
        return False
    binary = header[offset:offset + BINARY_HEADER]
    if len(binary) < BINARY_HEADER:
        return False
    area = header[offset + BINARY_HEADER:offset + size]
    if len(area) < size - BINARY_HEADER:
        return False
    return (binary[:6] == magic
            and int.from_bytes(binary[6:8], "big") == 2
            and int.from_bytes(binary[8:16], "big") == size
            and int.from_bytes(binary[256:264], "big") == offset
            and bytes(binary[72:104]).rstrip(b"\x00") == b"sha256"
            and _copy_checksum(binary, area) == binary[448:480])


def header_valid(header):
    """Whether both copies, the primary at 0 and the secondary at the per-copy size, pass copy_valid."""
    size = header_size(header)
    return (copy_valid(header, 0, size, PRIMARY_MAGIC)
            and len(header) >= 2 * size
            and copy_valid(header, size, size, SECONDARY_MAGIC))


def primary_json(header):
    """The primary copy's JSON metadata, decoded (its area trimmed at its first NUL)."""
    area = header[BINARY_HEADER:header_size(header)]
    end = area.find(b"\x00")
    if end >= 0:
        area = area[:end]
    return json.loads(area)


def build_copy(magic, offset, sequence, metadata):
    """One 16 KiB copy of the on-disk shape for the metadata the installer writes: the magic,
    version 2, the stated per-copy size, the sequence, the self-location, the sha256 algorithm
    name, and the checksum computed by copy_valid's own formula. The JSON is compact and the
    checksum is taken over the full area (JSON + NUL padding)."""
    js = json.dumps(metadata, separators=(",", ":")).encode()
    if len(js) > MIN_HEADER - BINARY_HEADER:
        raise ValueError("the JSON no longer fits the %d-byte area" % (MIN_HEADER - BINARY_HEADER))
    area = bytearray(MIN_HEADER - BINARY_HEADER)
    area[:len(js)] = js
    binary = bytearray(BINARY_HEADER)
    binary[:6] = magic
    binary[6:8] = (2).to_bytes(2, "big")
    binary[8:16] = MIN_HEADER.to_bytes(8, "big")
    binary[16:24] = sequence.to_bytes(8, "big")
    binary[256:264] = offset.to_bytes(8, "big")
    binary[72:104] = b"sha256".ljust(32, b"\x00")  # the whole 32-byte field: a shorter bytes would shrink the bytearray
    binary[448:480] = _copy_checksum(bytes(binary), bytes(area))
    return bytes(binary) + bytes(area)


def build_header(metadata):
    """A two-copy header (the primary at 0, the secondary at the per-copy size) for the metadata
    the installer writes, each copy checksummed the way disk.go reads it."""
    return (build_copy(PRIMARY_MAGIC, 0, 5, metadata)
            + build_copy(SECONDARY_MAGIC, MIN_HEADER, 6, metadata))


def _crypt_segments(meta):
    """The data segments (type "crypt") of the metadata: in this shape they are segments.<n>."""
    return [s for s in meta.get("segments", {}).values() if isinstance(s, dict) and s.get("type") == "crypt"]


def segment_cipher(meta):
    """The data segment's cipher: its "encryption" field, as cryptsetup writes it."""
    segments = _crypt_segments(meta)
    if len(segments) != 1:
        raise ValueError("the metadata must have exactly one data segment (found %d)" % len(segments))
    return segments[0].get("encryption")


def _set_segment_cipher(meta, new_cipher):
    """Set the data segment's cipher to `new_cipher` in place; returns the old value."""
    segments = _crypt_segments(meta)
    if len(segments) != 1:
        raise ValueError("the metadata must have exactly one data segment (found %d)" % len(segments))
    old = segments[0].get("encryption")
    if old is None:
        raise ValueError("the data segment has no encryption field to edit")
    segments[0]["encryption"] = new_cipher
    return old


def _cipher_offset_size(meta):
    """(cipher, offset, size) of the one data segment, offset and size decoded from their
    decimal-string fields."""
    segments = _crypt_segments(meta)
    if len(segments) != 1:
        raise ValueError("the metadata must have exactly one data segment (found %d)" % len(segments))
    return segments[0].get("encryption"), segments[0]["offset"], segments[0]["size"]


def segment_offset(meta):
    """The data segment's data offset, as an int: the field is a decimal string in this shape."""
    return int(_cipher_offset_size(meta)[1])


def segment_size(meta):
    """The data segment's size, as an int: the field is a decimal string in this shape."""
    return int(_cipher_offset_size(meta)[2])


def _edit_copy(copy, new_cipher):
    """Change the data segment's cipher in one copy and recompute its checksum. Returns (the new
    copy bytes, the cipher it replaced). Only the JSON area and the checksum field change; the
    rest of the copy (the binary header's UUID, size, sequence) is as given."""
    binary = bytearray(copy[:BINARY_HEADER])
    area = copy[BINARY_HEADER:MIN_HEADER]
    end = area.find(b"\x00")
    meta = json.loads(bytes(area[:end if end >= 0 else len(area)]))
    old = _set_segment_cipher(meta, new_cipher)
    js = json.dumps(meta, separators=(",", ":")).encode()
    if len(js) > MIN_HEADER - BINARY_HEADER:
        raise ValueError("the edited JSON no longer fits the %d-byte area" % (MIN_HEADER - BINARY_HEADER))
    # the new checksum is over the binary header (bytes [448:512] zeroed) and the new FULL area:
    # the new JSON followed by NULs to the per-copy size.
    new_area = bytearray(MIN_HEADER - BINARY_HEADER)
    new_area[:len(js)] = js
    binary[448:480] = _copy_checksum(bytes(binary), bytes(new_area))
    return bytes(binary) + bytes(new_area), old


def edit_segment_cipher(header, new_cipher):
    """Change the data segment's cipher in BOTH header copies and recompute both checksums, so the
    result still passes header_valid, with ONLY the cipher field - and the two checksums it
    forces - changed. `header` must hold both copies ([0, 2*size)), of 16 KiB each: any other
    stated size is refused. Returns (new_header, the cipher it replaced)."""
    if not header_valid(header):
        raise ValueError("the header is not a valid LUKS2 header: nothing to edit")
    size = header_size(header)
    if size != MIN_HEADER:
        # the edit works on 16 KiB copies (the guard's required size, cmd/regalia-unlock/rootheader.go): a header
        # that states another size would be corrupted (the edited copy is shorter than the slice it replaces, so the
        # second copy would move)
        raise ValueError("the header's per-copy size is %d, not the 16 KiB the editor handles" % size)
    out = bytearray(header)
    old = None
    for offset in (0, size):
        edited, replaced = _edit_copy(bytes(header[offset:offset + size]), new_cipher)
        if replaced == new_cipher:
            raise ValueError("the segment cipher is already " + new_cipher)
        if old is None:
            old = replaced
        elif old != replaced:
            raise ValueError("the two header copies disagreed on the segment's cipher (%r vs %r)" % (old, replaced))
        out[offset:offset + size] = edited
    return bytes(out), old
