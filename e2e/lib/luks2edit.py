"""A rootless editor for the LUKS2 on-disk header, the format cmd/regalia-unlock/disk.go parses:
a 4096-byte big-endian binary header plus a JSON area, written twice (the primary copy at 0, the
secondary at the header size). Each copy carries an UNKEYED SHA-256 checksum over its binary
header and JSON area, so one who copies a real header can edit it and recompute the checksum to
keep it valid (the regalia-kms-8uuc plant). This is the plant builder's only byte-level edit: it
changes the data segment's cipher in BOTH copies and recomputes both checksums. Everything else
- the binary header (its UUID, size and sequence), the keyslots, the peer tokens - is unchanged.
Rootless: pure bytes, no root, no cryptsetup.

Two facts about the on-disk format that keep this robust:
  - The checksum, as disk.go's readLUKSHeader computes it (lines 101-110), is over the 4096-byte
    binary header with its checksum field (and the padding to 512) zeroed, and the FULL JSON area
    (the metadata plus its NUL padding to the header size): the area is only trimmed at its first
    NUL for the JSON to return, AFTER the checksum is taken.
  - The JSON's exact layout (whether it is wrapped in a top-level "luks2" key, where the cipher
    sits within the segment, the offset's field name) is not assumed: the data segment is found as
    the entry whose type is "crypt", and its cipher and offset are read from where they are."""
import hashlib
import json
import struct

BINARY_HEADER = 4096
MIN_HEADER = 16384
MAX_HEADER = 4 * 1024 * 1024
PRIMARY_MAGIC = b"LUKS\xba\xbe"
SECONDARY_MAGIC = b"SKUL\xba\xbe"


def header_size(header):
    """The per-copy header size the primary copy states (its [8:16] field). The secondary copy is
    at this offset; the data follows both copies."""
    return struct.unpack(">Q", header[8:16])[0]


def _copy_checksum(binary, area):
    """The copy's unkeyed SHA-256: over the 4096-byte binary header (checksum field and padding
    to 512 zeroed) and the FULL area bytes (metadata plus NUL padding), as disk.go takes it before
    it trims the area at its first NUL. `area` must be the whole size-4096 area."""
    hashed = bytearray(binary)
    hashed[448:512] = b"\x00" * 64
    return hashlib.sha256(bytes(hashed) + bytes(area)).digest()


def copy_valid(header, offset, size, magic):
    """Whether the copy at offset passes disk.go's readLUKSHeader checks: the magic, version 2, a
    power-of-two size within bounds, the self-location (it says it is where it was found), the
    sha256 checksum algorithm, and the checksum over the binary header and the full JSON area."""
    if offset + size > len(header) or size < MIN_HEADER or size > MAX_HEADER or size & (size - 1) != 0:
        return False
    binary = header[offset:offset + BINARY_HEADER]
    if len(binary) < BINARY_HEADER:
        return False
    version = struct.unpack(">H", binary[6:8])[0]
    self_location = struct.unpack(">Q", binary[256:264])[0]
    area = header[offset + BINARY_HEADER:offset + size]
    if len(area) < size - BINARY_HEADER:
        return False
    return (binary[:6] == magic and version == 2
            and self_location == offset
            and bytes(binary[72:104]).rstrip(b"\x00") == b"sha256"
            and _copy_checksum(binary, area) == binary[448:480])


def header_valid(header):
    """Whether the header is a valid LUKS2 header as disk.go would read it: the primary copy is
    valid, and the secondary copy (at the per-copy size) is valid too."""
    size = header_size(header)
    return (copy_valid(header, 0, size, PRIMARY_MAGIC)
            and len(header) >= 2 * size
            and copy_valid(header, size, size, SECONDARY_MAGIC))


def primary_json(header):
    """The primary copy's JSON metadata, decoded (its [4096, size) area trimmed at its first NUL)."""
    area = header[BINARY_HEADER:header_size(header)]
    end = area.find(b"\x00")
    if end >= 0:
        area = area[:end]
    return json.loads(area)


def _data_segments(meta, found):
    """Recursively collect the data segments: every dict whose "type" is "crypt" (a LUKS2 volume
    has one; an integrity segment is a different type and is left alone). Works whether the
    metadata is wrapped in a top-level "luks2" key or not."""
    if isinstance(meta, dict):
        if meta.get("type") == "crypt":
            found.append(meta)
        for value in meta.values():
            _data_segments(value, found)
    elif isinstance(meta, list):
        for value in meta:
            _data_segments(value, found)
    return found


def data_segments(meta):
    """The data segments (type "crypt") of the decoded metadata, wherever they sit."""
    found = []
    _data_segments(meta, found)
    return found


def _segment_cipher(segment):
    """The cipher value of a data segment: under its "crypto" object, or directly on the segment."""
    crypto = segment.get("crypto")
    if isinstance(crypto, dict) and "cipher" in crypto:
        return crypto["cipher"]
    if "cipher" in segment:
        return segment["cipher"]
    return None


def _set_segment_cipher(segment, new_cipher):
    """Set a data segment's cipher to `new_cipher` in place; returns the old value (or None)."""
    crypto = segment.get("crypto")
    if isinstance(crypto, dict) and "cipher" in crypto:
        old = crypto["cipher"]
        crypto["cipher"] = new_cipher
        return old
    if "cipher" in segment:
        old = segment["cipher"]
        segment["cipher"] = new_cipher
        return old
    return None


def segment_offset(meta):
    """The first data segment's data offset (its "offset" field, or "data_offset"), or None."""
    for segment in data_segments(meta):
        for name in ("offset", "data_offset"):
            if isinstance(segment.get(name), int):
                return segment[name]
    return None


def _edit_copy(header, offset, size, new_cipher):
    """Change the data segment's cipher in the copy at offset and recompute its checksum. Returns
    (the new header bytes, the cipher it replaced). Only the JSON area (the cipher field, and the
    re-serialization's whitespace) and the checksum field change; the rest of the copy is as given."""
    binary = bytearray(header[offset:offset + BINARY_HEADER])
    end = header[offset + BINARY_HEADER:offset + size].find(b"\x00")
    js = header[offset + BINARY_HEADER:offset + (BINARY_HEADER + end if end >= 0 else size)]
    meta = json.loads(js)
    segments = data_segments(meta)
    if len(segments) != 1:
        raise ValueError("the header must have exactly one data segment (found %d)" % len(segments))
    old = _set_segment_cipher(segments[0], new_cipher)
    if old is None:
        raise ValueError("the data segment has no cipher field to edit")
    new_js = json.dumps(meta, separators=(",", ":")).encode()
    if len(new_js) > size - BINARY_HEADER:
        raise ValueError("the edited JSON no longer fits the header's JSON area")
    # the new checksum is over the binary header (checksum field zeroed) and the new FULL area:
    # the new JSON followed by NULs to the header size.
    new_area = new_js + b"\x00" * (size - BINARY_HEADER - len(new_js))
    binary[448:480] = _copy_checksum(bytes(binary), new_area)
    out = bytearray(header)
    out[offset:offset + BINARY_HEADER] = binary
    out[offset + BINARY_HEADER:offset + size] = new_area
    return bytes(out), old


def edit_segment_cipher(header, new_cipher):
    """Change the data segment's cipher in BOTH header copies and recompute both checksums, so the
    result is still a valid LUKS2 header (disk.go's parser and cryptsetup accept it) with ONLY the
    cipher field - and the two checksums it forces - changed. `header` must hold both copies
    ([0, 2*size)). Returns (new_header, the cipher(s) it replaced)."""
    if not header_valid(header):
        raise ValueError("the header is not a valid LUKS2 header: nothing to edit")
    size = header_size(header)
    out, old = _edit_copy(header, 0, size, new_cipher)
    out, old2 = _edit_copy(out, size, size, new_cipher)
    if old != old2:
        raise ValueError("the two header copies disagreed on the segment's cipher (%r vs %r)" % (old, old2))
    return out, old
