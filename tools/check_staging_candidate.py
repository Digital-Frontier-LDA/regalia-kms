"""Check the flat TEST artifact before upload, without printing file contents."""
import base64
import binascii
import bz2
import gzip
import hashlib
import lzma
import mmap
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from deploy.baremetal import uki
from tools.staging_manifest import ROLES

# The daemon itself contains the words PRIVATE KEY. Require a PEM header and key-shaped
# data, not just the words. PRIVATE_PEM is the old line-break rule, unchanged: a line
# break after the header (real or JSON-escaped), optional "Key: value" lines, an optional
# blank line, then a base64 run of 2+ characters ending at a line break or end of data.
# A compiled program may instead store a key as concatenated C strings with no line break
# at all, so NOBREAK_CANDIDATE looks for the header followed (by at most 64 spaces, one
# line break or NUL, and at most 64 more spaces) by a base64 run of 16+ characters; a
# candidate is a hit only when key_shaped says the run's decoded bytes start like
# private-key data (a plausible DER key start, the v1 private-key container magic, or an
# OpenPGP secret-key packet under a PGP header). The check tests the shape of a few
# decoded bytes, not a parser: it flags the common private-key encodings and, rarely,
# non-key bytes that happen to start that way; a flag refuses the artifact, it never lets
# a key pass. The header's prefix words and the whitespace runs are bounded, so long runs
# of header-like text cannot slow the scan.
EOL = rb"(?:\r?\n|(?:\\r)?\\n)"
PRIVATE_PEM = re.compile(
    rb"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----[ \t]*" + EOL
    + rb"(?:[A-Za-z-]+:[^\r\n\\]*" + EOL + rb")*(?:" + EOL + rb")?"
    + rb"[ \t]*[A-Za-z0-9+/]{2,}={0,2}[ \t]*(?:" + EOL + rb"|$)"
)
# The no-line-break candidate: the header, at most 64 spaces, one line break or NUL,
# at most 64 more spaces, then a captured base64 run of 16+ characters at a run
# boundary. The header's prefix words are bounded (20 characters, at most 4 of them), so
# a run of header-like text cannot make the match slow. A candidate is a hit only when
# key_shaped says the run's decoded bytes start like private-key data.
NOBREAK_CANDIDATE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9-]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----[ \t]{0,64}"
    + rb"(?:" + EOL + rb"|\x00)?"
    + rb"[ \t]{0,64}([A-Za-z0-9+/]{16,})(?![A-Za-z0-9+/])"
)
# The v1 private-key container body starts with this magic.
KEY_CONTAINER_MAGIC = b"openssh-key-v1\x00"


def _der_key_start(b):
    # A plausible private-key DER start: a SEQUENCE long enough to hold a key
    # (a short-form length 0x20-0x7f, or a long form whose value fits its form:
    # 0x81 needs >= 0x80, 0x82 needs >= 0x100, 0x83 needs >= 0x10000), whose
    # first element is the INTEGER version 0 or 1, or a SEQUENCE that holds an
    # OID right inside (encrypted PKCS8: 30 len 30 len 06).
    if len(b) < 2 or b[0] != 0x30:
        return False
    length = b[1]
    if 0x20 <= length < 0x80:
        offset = 2
    elif length == 0x81:
        if len(b) < 3 or b[2] < 0x80:
            return False
        offset = 3
    elif length == 0x82:
        if len(b) < 4 or b[2] == 0:
            return False
        offset = 4
    elif length == 0x83:
        if len(b) < 5 or b[2] == 0:
            return False
        offset = 5
    else:
        return False
    if len(b) <= offset:
        return False
    if b[offset] == 0x02:
        # The INTEGER version, as RSA, EC, DSA and PKCS8 (incl. Ed25519's
        # "30 2e 02 01 00") carry it.
        return len(b) > offset + 2 and b[offset + 1] == 0x01 and b[offset + 2] in (0x00, 0x01)
    # Encrypted PKCS8: the first element is the algorithm SEQUENCE and the OID sits
    # directly inside it. The inner SEQUENCE takes a short form (floor 0x0a: an old
    # encrypted PKCS8 algorithm SEQUENCE is 28 bytes), or 0x81 or 0x82 followed by
    # its length bytes, then the OID tag right after those bytes.
    if b[offset] != 0x30 or len(b) <= offset + 1:
        return False
    inner = b[offset + 1]
    if 0x0a <= inner < 0x80:
        oid_at = offset + 2
    elif inner == 0x81:
        if len(b) <= offset + 2 or b[offset + 2] < 0x80:
            return False
        oid_at = offset + 3
    elif inner == 0x82:
        if len(b) <= offset + 3 or b[offset + 2] == 0:
            return False
        oid_at = offset + 4
    else:
        return False
    return len(b) > oid_at and b[oid_at] == 0x06


def _pgp_secret_key_packet(b):
    # An OpenPGP secret-key packet: an old-format tag whose low two bits give
    # the length type (0x94 one byte, 0x95 two, 0x96 four, 0x97 none), or the
    # new-format 0xC5 (a one-octet length under 192, a two-octet length of
    # 192-223 plus the next byte plus 192, or a 0xFF followed by a four-octet
    # big-endian length), then a version byte the secret-key data carries.
    # The length, in every length form, is plausible for a key: 20 to 65535
    # bytes.
    if len(b) < 2:
        return False
    tag = b[0]
    if tag in (0x94, 0x95, 0x96, 0x97):
        version_at = 1 + {0x94: 1, 0x95: 2, 0x96: 4, 0x97: 0}[tag]
        versions = (3, 4, 5, 6)
    elif tag == 0xC5:
        if b[1] < 192:
            version_at = 2
        elif b[1] < 224:
            version_at = 3
        elif b[1] == 0xFF:
            version_at = 6
        else:
            return False
        versions = (4, 5, 6)
    else:
        return False
    if len(b) <= version_at:
        return False
    if tag == 0x94:
        length = b[1]
    elif tag == 0x95:
        length = b[1] * 256 + b[2]
    elif tag == 0x96:
        length = b[1] * 256 ** 3 + b[2] * 256 ** 2 + b[3] * 256 + b[4]
    elif tag == 0x97:
        length = None
    elif b[1] < 192:
        length = b[1]
    elif b[1] < 224:
        length = (b[1] - 192) * 256 + b[2] + 192
    else:
        # A 0xFF first length octet: a four-octet big-endian length.
        length = b[2] * 256 ** 3 + b[3] * 256 ** 2 + b[4] * 256 + b[5]
    if length is not None and not 20 <= length <= 65535:
        return False
    return b[version_at] in versions


def key_shaped(run, pgp=False):
    # Does the base64 run start like private-key data? The run is at most the
    # first 96 bytes of the candidate (at least 16 characters); decode the first
    # 4*k characters (k = min(len(run)//4, 24)) and look at the decoded bytes:
    # a plausible DER key start, the v1 private-key container magic, or -- under
    # a PGP header only -- an OpenPGP secret-key packet. A decode error is not
    # key-shaped. This is a shape test on a few decoded bytes, not a parser: it
    # flags the common private-key encodings and, rarely, non-key bytes that
    # happen to start that way; a flag refuses the artifact, it never lets a key
    # pass.
    k = min(len(run) // 4, 24)
    if 4 * k < 16:
        return False
    try:
        decoded = base64.b64decode(run[:4 * k], validate=True)
    except binascii.Error:
        return False
    if not decoded:
        return False
    if _der_key_start(decoded):
        return True
    magic = KEY_CONTAINER_MAGIC
    if len(decoded) >= len(magic):
        if decoded[:len(magic)] == magic:
            return True
    elif len(decoded) >= 12 and decoded[:12] == magic[:12]:
        return True
    return pgp and _pgp_secret_key_packet(decoded)

# A refusal lists the hits it collected, but collection stops at this many:
# beyond it the rest is only reported as "more hits not listed".
HIT_LIMIT = 200

# The most of a dpkg .list/.md5sums file read for the package note; larger data
# is refused, not read.
Dpkg_MAX = 8 * 1024 * 1024

# At most this many package stems are kept per hit path, from .list and .md5sums
# together; the rest are only counted.
Dpkg_KEEP = 8

# A single budget for everything the package naming lookup stores (kept stems,
# checksum records, duplicate counts, hit member digests): once it is used up,
# nothing more is stored, only a not-kept counter.
Dpkg_BUDGET = 1000

# At most this many omitted stems are remembered per hit path (the rest are only
# a lower bound); each remembered one draws on the global budget.
Dpkg_OMITTED = 64

# The only PEM labels a message may carry, chosen by the code: the matched bytes
# are never copied into a message.
PEM_LABELS = ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY",
              "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK")

# Naming only: at most 64 bytes from a detection match, at most 4 words of [A-Z0-9-]{1,20}
# after "-----BEGIN ". The detection regex itself is untouched; this only names a match.
PEM_LABEL_WORDS = re.compile(rb"[A-Z0-9-]{1,20}(?: [A-Z0-9-]{1,20}){0,3}")
PEM_LABEL_SPAN = 64


def pem_label(data, pos):
    # A bounded name only: from at most 64 bytes at the detection match, take at most 4 words
    # of [A-Z0-9-]{1,20} after "-----BEGIN ". The fixed label is the words up to "PRIVATE
    # KEY", plus " BLOCK" when it follows; anything else is the fixed fallback, so a label
    # can never carry a secret and a run of words can never be copied unbounded.
    window = data[pos:pos + PEM_LABEL_SPAN]
    rest = window[len(b"-----BEGIN "):]
    match = PEM_LABEL_WORDS.match(rest)
    if match is None:
        return "other PRIVATE KEY label"
    # The word class admits '-', so the word holding the header's closing dashes has
    # swallowed them, and base64 following the header without a line break is glued to
    # them ("KEY-----MHcCAQEEIA"), with the "-----END " header possibly in the window too.
    # The closing dashes always sit in the word ending the header -- the one that ends in
    # "KEY" or "BLOCK" before the dashes; a dash run anywhere else is inside a prefix word.
    # Stop at that word so the label stops at the header and never carries base64.
    raw_words = match.group(0).decode("ascii").split(" ")
    words = []
    for index, word in enumerate(raw_words):
        head, dashes, _tail = word.partition("-----")
        if not dashes:
            words.append(word.rstrip("-") if index == len(raw_words) - 1 else word)
            continue
        if head in ("KEY", "BLOCK"):
            words.append(head)
            break
        words.append(word)
    if "PRIVATE" not in words:
        return "other PRIVATE KEY label"
    i = words.index("PRIVATE")
    if i + 1 >= len(words) or words[i + 1] != "KEY":
        return "other PRIVATE KEY label"
    label = " ".join(words[:i + 2])
    if i + 2 < len(words) and words[i + 2] == "BLOCK":
        label += " BLOCK"
    return label if label in PEM_LABELS else "other PRIVATE KEY label"


# A name must never carry a secret: after escaping, an exact needle form is withheld wherever
# it sits, and so is a run of 16+ hex characters, or 20+ base64 characters ([A-Za-z0-9+=],
# no '/') within a single path component -- '/' is a separator, never part of a run, so an
# ordinary path is shown in full.
HEX_RUN = re.compile(r"[0-9a-fA-F]{16,}")
B64_RUN = re.compile(r"[A-Za-z0-9+=]{20,}")


def needle_text_forms(needles):
    """Every needle spelling that is printable ASCII (raw, hex, HEX, base64), for withholding
    from names: a name must never carry a secret, in any of its forms."""
    forms = set()
    for value in needles:
        hex_text = value.hex()
        forms.add(hex_text)
        forms.add(hex_text.upper())
        forms.add(base64.b64encode(value).decode("ascii"))
        forms.add(base64.b64encode(value).rstrip(b"=").decode("ascii"))
        if value.isascii():
            forms.add(value.decode("ascii"))
    return forms


def escape_name(name, needle_forms=()):
    # Withhold secrets against the ORIGINAL name first, before anything is escaped: any exact
    # printable needle form, longest first. Escaping first would break the match.
    for form in sorted(needle_forms, key=len, reverse=True):
        if form in name:
            name = name.replace(form, "<withheld>")
    # A name carrying ANY byte outside printable ASCII is not printed in escaped form: the
    # escapes could spell something. The whole name is withheld.
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in name):
        return "<name withheld: non-printable bytes>"
    # Then escape ':' so a name can never carry a newline or start with "::".
    text = name.replace(":", "\\x3a")
    # Then the run rules per path component: '/' is a separator, never part of a run, so an
    # ordinary path is shown in full.
    text = "/".join(
        B64_RUN.sub("<long run withheld>", HEX_RUN.sub("<long run withheld>", part))
        for part in text.split("/"))
    return text if len(text) <= 200 else text[:200] + "..."


def forms(raw, label):
    """The four spellings one material can wear in an artifact, each named by its material and
    form: a message may say which form matched, never the matched bytes."""
    hex_bytes = raw.hex().encode("ascii")
    return ((raw, f"{label} (raw)"), (hex_bytes, f"{label} (hex)"),
            (hex_bytes.upper(), f"{label} (HEX)"), (base64.b64encode(raw).rstrip(b"="), f"{label} (base64)"))


def private_needles(private):
    seed = (private / "seed").read_bytes()
    if len(seed) != 32:
        raise ValueError("invalid TEST seed length")
    material = [("seed", seed)]
    for role in ROLES:
        pem = (private / f"TEST-{role}.key").read_bytes()
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != uki.KEY_BITS:
            raise ValueError("unexpected TEST signing key")
        # A partial export may omit the PEM wrapper and the public modulus.
        numbers = key.private_numbers()
        material += [
            (f"TEST-{role} key PEM", pem),
            (f"TEST-{role} key DER PKCS8",
             key.private_bytes(serialization.Encoding.DER,
                               serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())),
            (f"TEST-{role} key DER traditional",
             key.private_bytes(serialization.Encoding.DER,
                               serialization.PrivateFormat.TraditionalOpenSSL,
                               serialization.NoEncryption())),
        ] + [(f"TEST-{role} key private number {name}",
              number.to_bytes((number.bit_length() + 7) // 8, "big"))
             for name, number in (("d", numbers.d), ("p", numbers.p), ("q", numbers.q))]
    # value -> the material and form it names. The value set is exactly the old one: every
    # material and its sha256, each raw, hex, HEX and base64.
    needles = {}
    for label, raw in material:
        for value, what in forms(raw, label) + forms(hashlib.sha256(raw).digest(), f"sha256 of {label}"):
            needles.setdefault(value, what)
    return needles


def find_hits(data, needles, start=0, end=None, spans=None):
    """Every hit in `data` within [start, end), as (start, end, what), bounded: at most
    HIT_LIMIT positions per search (the PEM regex, the no-line-break candidate, and each
    needle) per scan. The searches
    use find/search bounds on the buffer itself, never a copy of it. Returns (hits, capped,
    excepted): capped is true when a search stopped at its cap with more positions still
    matching, so the run must say more were not listed; excepted counts the PEM hits that
    exactly match a recorded excepted block (when spans is given) -- they count nowhere
    else: not in the cap, not in capped, so a run of excepted copies cannot hide a real
    hit past the cap. The offsets locate a hit; they are never printed: a message may
    name WHERE and WHAT, never the matched bytes or where in the secret they sat."""
    if end is None:
        end = len(data)
    hits = []
    capped = False
    excepted = 0
    pem_starts = set()
    pos = start
    while pos < end:
        match = PRIVATE_PEM.search(data, pos, end)
        if match is None:
            break
        what = "PEM private key block (%s)" % pem_label(data, match.start())
        if spans is not None and _pem_hit_excepted(data, match.start(), what, spans):
            excepted += 1
        elif len(hits) >= HIT_LIMIT:
            capped = True
            break
        else:
            hits.append((match.start(), match.end(), what))
        pem_starts.add(match.start())
        pos = match.end()
    # A no-line-break candidate is a hit only when its run decodes to key-shaped
    # bytes; one the line-break rule already reported at the same offset is not
    # listed twice. Only real hits count: a run that is not key-shaped advances
    # the search but counts nothing and does not set the truncated flag, so a
    # long stretch of harmless runs cannot push a real key past the cap. The
    # run is read from the buffer in a slice of at most 96 bytes, never copied
    # whole; the PGP decision reads the header the candidate matched (up to the
    # start of the run, at most 64 bytes), never past it.
    pos = start
    found = 0
    while pos < end:
        match = NOBREAK_CANDIDATE.search(data, pos, end)
        if match is None:
            break
        run = data[match.start(1):min(match.end(1), match.start(1) + 96)]
        header = data[match.start():min(match.start(1), match.start() + 64)]
        if match.start() not in pem_starts and key_shaped(run, b"PGP" in header):
            what = "PEM private key block (%s)" % pem_label(data, match.start())
            if spans is not None and _pem_hit_excepted(data, match.start(), what, spans):
                excepted += 1
            elif found == HIT_LIMIT:
                capped = True
                break
            elif len(hits) >= HIT_LIMIT:
                capped = True
                break
            else:
                found += 1
                hits.append((match.start(), match.end(), what))
        pos = match.end()
    for value, label in needles.items():
        next_start = data.find(value, start, end)
        found = 0
        while next_start >= 0 and found < HIT_LIMIT:
            hits.append((next_start, next_start + len(value), label))
            next_start = data.find(value, next_start + 1, end)
            found += 1
        if found == HIT_LIMIT and next_start >= 0:
            capped = True
    return hits, capped, excepted


# The one narrow exception: GnuTLS compiles its published self-test keys into the
# Debian library, so one exact member of one exact version carries PEM blocks that
# are not leaks. A new package version has a new digest, and the exception falls
# away. Only the member at EXCEPTED_PATH (compared after stripping a leading "./"
# or "/") whose whole content hashes to EXCEPTED_SHA256 (Debian libgnutls30t64
# 3.8.9-3+deb13u4 amd64) qualifies, and it may hold at most EXCEPTED_MAX_BLOCKS
# PEM blocks.
EXCEPTED_PATH = "usr/lib/x86_64-linux-gnu/libgnutls.so.30.40.3"
EXCEPTED_SHA256 = "4b14edde42e7cbeefd8a6d88d035e096f2e6412a535388bb1d073a1c196e2822"
EXCEPTED_MAX_BLOCKS = 12

# A recorded excepted block runs through the end of its -----END ...----- line,
# at most this many bytes; a block with no END line within the bound is not
# recorded, so raw copies of it are not excepted. The END label mirrors the
# BEGIN label: prefix words, PRIVATE KEY, and an optional BLOCK.
EXCEPTED_BLOCK_MAX = 8 * 1024
_END_LINE = re.compile(rb"-----END (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----")


def _excepted_path(name):
    # The one form the member name is compared in: after stripping a leading
    # "./" or "/".
    if name.startswith("./"):
        name = name[2:]
    elif name.startswith("/"):
        name = name[1:]
    return name == EXCEPTED_PATH


def excepted_block_info(data, start=0, end=None):
    # The PEM blocks of one region: (count, the set of their recorded byte spans,
    # each from the start of the header through the end of the block's
    # -----END ...----- line, bounded at 8 KiB), or None when the region holds
    # more than EXCEPTED_MAX_BLOCKS blocks, in which case nothing in it is
    # excepted. A block with no END line within the bound is not recorded.
    if end is None:
        end = len(data)
    found, _capped, _excepted = find_hits(data, {}, start, end)
    count = 0
    spans = set()
    for block_start, _block_end, what in found:
        if what.startswith("PEM private key block"):
            count += 1
            span = _excepted_span(data, block_start, end)
            if span is not None:
                spans.add(span)
    if count > EXCEPTED_MAX_BLOCKS:
        return None
    return count, spans


def excepted_block_spans(rootfs):
    # A raw scan can run before the member scan (directory order), so read the
    # excepted member once at the start: it qualifies only when path and digest
    # both match. An absent member, a different digest, or more than
    # EXCEPTED_MAX_BLOCKS blocks leaves the set empty and excepts nothing.
    if rootfs is None:
        return set()
    try:
        with tarfile.open(rootfs, "r:") as archive:
            stream = None
            for member in archive:
                if member.isfile() and member.offset_data is not None and _excepted_path(member.name):
                    stream = archive.extractfile(member)
                    break
            if stream is None:
                return set()
            with stream:
                data = stream.read()
    except Exception:
        return set()
    if hashlib.sha256(data).hexdigest() != EXCEPTED_SHA256:
        return set()
    info = excepted_block_info(data)
    return info[1] if info is not None else set()


def _excepted_span(data, start, end):
    # One block's recorded bytes: from the start of its header through the end
    # of its -----END ...----- line, at most EXCEPTED_BLOCK_MAX bytes. A block
    # with no END line within the bound is not recorded: None.
    limit = min(start + EXCEPTED_BLOCK_MAX, end, len(data))
    match = _END_LINE.search(data, start, limit)
    if match is None:
        return None
    pos = match.end()
    if pos < limit and data[pos:pos + 2] == b"\r\n":
        pos += 2
    elif pos < limit and data[pos:pos + 1] in (b"\n", b"\r"):
        pos += 1
    return bytes(data[start:min(pos, limit)])


def _pem_hit_excepted(data, start, what, spans):
    # A raw-copy hit is excepted only when the same number of bytes from the
    # hit start equals one of the recorded blocks exactly. Needle hits (our key
    # material, any encoding) are never excepted, and any other PEM hit is
    # refused as today.
    if not what.startswith("PEM private key block") or not spans:
        return False
    for block in spans:
        if start + len(block) <= len(data) and bytes(data[start:start + len(block)]) == block:
            return True
    return False


def excepted_line(place, count):
    # One report line per excepted file: where, the pinned digest, how many
    # self-test blocks. Block bytes are never printed.
    return ("excepted: %s sha256 %s: %d self-test PEM blocks "
            "(published library test keys)" % (place, EXCEPTED_SHA256, count))


class Hits:
    """Every hit of one run. Collection stops at HIT_LIMIT; the rest is not listed."""

    def __init__(self):
        self.entries = []
        self.truncated = False

    def add(self, place, what, member=None):
        if self.truncated:
            return
        if len(self.entries) >= HIT_LIMIT:
            self.truncated = True
            return
        self.entries.append((place, what, member))


def scan_initrd(path, needles, hits, spans=None, excepted_lines=None):
    # Dracut may put an uncompressed early archive before the compressed cpio.
    # Scan whole streams, including entries shadowed by later ones. Never extract
    # archive paths or follow links as root. The report carries the stream index only.
    data = uki.read(path)
    stream = 0
    with tempfile.TemporaryDirectory() as work:
        while data and not hits.truncated:
            data = data.lstrip(b"\0")
            if not data:
                break
            if data.startswith((b"070701", b"070702")):
                data = data[uki._cpio(data, 0, {}):]
                continue
            unpacked, data = uki._stream(data, subprocess.run, uki.TOOLS)
            stream += 1
            with tempfile.TemporaryFile(dir=work) as archive:
                archive.write(unpacked)
                archive.flush()
                del unpacked
                with mmap.mmap(archive.fileno(), 0, access=mmap.ACCESS_READ) as contents:
                    found, capped, excepted_here = find_hits(contents, needles, spans=spans)
                    for _start, _end, what in found:
                        hits.add("initrd.img stream %d" % stream, what)
                        if hits.truncated:
                            break
                    if capped:
                        hits.truncated = True
                    if excepted_here and excepted_lines is not None:
                        excepted_lines.append(excepted_line("initrd.img stream %d" % stream, excepted_here))


def _rootfs_layout(path):
    """The data layout of the tar's regular members, from the header stream alone, in order:
    (name, offset_data, size, sparse, member). A member is sparse when TarInfo.issparse() says
    so: for a sparse member the stored bytes are not the logical bytes, so it is a sparse
    member, place not attributed -- the whole-file scan still covers its stored bytes."""
    with tarfile.open(path, "r:") as archive:
        for member in archive:
            if member.isfile() and member.offset_data is not None:
                yield (member.name, member.offset_data, member.size, member.issparse(), member)


def scan_rootfs_member(member):
    # A raw member's stored bytes are scanned in place within the tar's mapping, so this only
    # decompresses members with a recognised signature. Returns (kind, contents), or None for
    # a raw member.
    header = member.read(6)
    if header.startswith(b"\x1f\x8b"):
        decompress, kind = gzip.open, "gzip"
    elif header.startswith(b"\xfd7zXZ\x00"):
        decompress, kind = lzma.open, "xz"
    elif header.startswith(b"BZh"):
        decompress, kind = bz2.open, "bzip2"
    elif header.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            from compression import zstd
        except ImportError:
            raise ValueError("cannot scan zstd rootfs member without a standard-library decoder") from None
        decompress, kind = zstd.open, "zstd"
    else:
        return None

    member.seek(0)
    contents = bytearray()
    with decompress(member, "rb") as stream:
        while chunk := stream.read(min(1024 * 1024, uki.MAX_UNPACKED - len(contents) + 1)):
            if len(contents) + len(chunk) > uki.MAX_UNPACKED:
                raise ValueError("compressed rootfs member too large to scan")
            contents.extend(chunk)
    return kind, contents


def _scan_rootfs_members(path, needles, hits, needle_forms, data, spans, excepted_lines):
    # The raw member scan never copies: each search runs with bounds on the one mapping,
    # [offset_data, offset_data + size). A sparse member gets no raw member place: the
    # whole-file scan still covers its stored bytes. An excepted member's PEM blocks are
    # excepted here and recorded by exact span for the raw scans; its needle hits are
    # never excepted.
    with tarfile.open(path, "r:") as archive:
        for name, offset_data, member_size, sparse, member in _rootfs_layout(path):
            if hits.truncated:
                break
            if not sparse and member_size:
                place = "rootfs.tar member %s (raw)" % escape_name(name, needle_forms)
                found, capped, _excepted = find_hits(data, needles, offset_data, offset_data + member_size)
                excepted = None
                if _excepted_path(name) and \
                        hashlib.sha256(data[offset_data:offset_data + member_size]).hexdigest() == EXCEPTED_SHA256:
                    excepted = excepted_block_info(data, offset_data, offset_data + member_size)
                if excepted is not None and excepted[0]:
                    if spans is not None:
                        spans.update(excepted[1])
                    if excepted_lines is not None:
                        excepted_lines.append(excepted_line(EXCEPTED_PATH, excepted[0]))
                for _start, _end, what in found:
                    if excepted is not None and excepted[0] and what.startswith("PEM private key block"):
                        continue
                    hits.add(place, what, name)
                    if hits.truncated:
                        break
                if capped:
                    hits.truncated = True
            if hits.truncated:
                break
            with archive.extractfile(member) as contents:
                unpacked = scan_rootfs_member(contents)
            if unpacked is None:
                continue
            kind, unpacked_data = unpacked
            place = "rootfs.tar member %s (%s)" % (escape_name(name, needle_forms), kind)
            found, capped, _excepted = find_hits(unpacked_data, needles)
            for _start, _end, what in found:
                hits.add(place, what, name)
                if hits.truncated:
                    break
            if capped:
                hits.truncated = True


def scan_rootfs(path, needles, hits, needle_forms=(), data=None, spans=None, excepted_lines=None):
    # The caller maps the tar once; the member scan searches that mapping, never a slice of
    # it. A direct call (no mapping given) maps the tar itself. Signed members are
    # additionally scanned decompressed, bounded by uki.MAX_UNPACKED; only a signed member's
    # bytes pass through the archive.
    if data is not None:
        _scan_rootfs_members(path, needles, hits, needle_forms, data, spans, excepted_lines)
        return
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapping:
        _scan_rootfs_members(path, needles, hits, needle_forms, mapping, spans, excepted_lines)


# The image keeps dpkg's database under /usr (build-rootfs.sh moves it there); older trees
# still carry it under /var. Only the tar's own data is read, never the network.
DpkgINFO_DIRS = (
    ("sysimage", "usr/lib/sysimage/dpkg/info"),
    ("var", "var/lib/dpkg/info"),
)


def _norm_path(path):
    # The one form every path is compared in: a bare relative path, with neither the
    # "/" of a .list line, nor the "./" of a tar member, nor the bare form of a md5sums line.
    for prefix in ("./", "/"):
        if path.startswith(prefix):
            path = path[len(prefix):]
    return path


def _dpkg_info_member(name):
    """(location, stem, kind) for a dpkg .list/.md5sums member of either database directory,
    with or without a leading ./ on the member name; None otherwise."""
    for location, directory in DpkgINFO_DIRS:
        for prefix in ("./" + directory + "/", directory + "/"):
            if name.startswith(prefix) and name.endswith((".list", ".md5sums")):
                stem = name[len(prefix):]
                if name.endswith(".list"):
                    return location, stem[:-len(".list")], "list"
                return location, stem[:-len(".md5sums")], "md5sums"
    return None


def _dpkg_pass(path, wanted):
    """One pass over the archive, answering only about the hit paths (at most HIT_LIMIT of
    them): the hit members' md5 digests (streamed, never copied), the dpkg package stems
    for those paths only (at most Dpkg_KEEP kept per path, from .list and .md5sums together,
    the rest only counted), checksum records for kept stems, a per-location count of dpkg
    files that were too large or unreadable, and how often each hit path occurs. Nothing
    else is indexed: a .list is read to find the hit paths inside it, not to map the whole
    system; unusable dpkg data leaves only its counter. Every stored entry draws on one
    global budget (Dpkg_BUDGET); once it is used up, nothing more is stored, only the
    not-kept counter.
    """
    seen = {"sysimage": {}, "var": {}}        # {location: {hit path: [(stem, is_list), ordered, <= Dpkg_KEEP]}}
    omitted = {"sysimage": {}, "var": {}}     # {location: {hit path: set of stems, at most Dpkg_OMITTED}}
    omitted_capped = {"sysimage": {}, "var": {}}  # {location: {hit path: bool}} -- the count is a lower bound
    owner_dropped = {"sysimage": set(), "var": set()}  # hit paths whose .list stems were omitted
    records = {"sysimage": {}, "var": {}}    # {location: {stem: {hit path: md5}}}
    unknown_count = {"sysimage": 0, "var": 0}        # unusable files, per location
    md5_digests, path_count = {}, {}
    stored, unkept = 0, 0

    def keep():
        # The one global budget for the whole lookup: True when the entry may be stored.
        nonlocal stored, unkept
        if stored >= Dpkg_BUDGET:
            unkept += 1
            return False
        stored += 1
        return True

    def mark_omitted(location, n, stem, is_list, over_budget=False):
        # One omitted stem counts once: a per-path set, at most Dpkg_OMITTED stems,
        # each stored one drawn on the global budget. Past the bound, or over the
        # budget, the count is only a lower bound ("at least"). A .list stem that was
        # omitted means owner information was dropped for the path.
        stems = omitted[location].setdefault(n, set())
        if stem not in stems:
            if len(stems) >= Dpkg_OMITTED or over_budget or not keep():
                omitted_capped[location][n] = True
            else:
                stems.add(stem)
        if is_list:
            owner_dropped[location].add(n)

    def add_stem(location, n, stem, is_list):
        # One shared per-path stem list (at most Dpkg_KEEP, from both kinds): a stem
        # seen in both a .list and a .md5sums counts once.
        entries = seen[location].setdefault(n, [])
        for i, (s, was_list) in enumerate(entries):
            if s == stem:
                if is_list and not was_list:
                    entries[i] = (stem, True)
                return
        if len(entries) >= Dpkg_KEEP:
            mark_omitted(location, n, stem, is_list)
        elif keep():
            entries.append((stem, is_list))
        else:
            mark_omitted(location, n, stem, is_list, over_budget=True)

    with tarfile.open(path, "r:") as archive:
        for member in archive:
            norm = _norm_path(member.name)
            if norm in wanted:
                if norm in path_count:
                    path_count[norm] += 1
                elif keep():
                    path_count[norm] = 1
            if not member.isfile():
                continue
            if norm in wanted and norm not in md5_digests and keep():
                md5 = hashlib.md5(usedforsecurity=False)
                with archive.extractfile(member) as stream:
                    while chunk := stream.read(1024 * 1024):
                        md5.update(chunk)
                md5_digests[norm] = md5.hexdigest()
            info = _dpkg_info_member(member.name)
            if info is None:
                continue
            location, stem, kind = info
            try:
                with archive.extractfile(member) as stream:
                    blob = stream.read(Dpkg_MAX + 1)
            except Exception:
                unknown_count[location] += 1
                continue
            if len(blob) > Dpkg_MAX:
                unknown_count[location] += 1
                continue
            text = blob.decode("utf-8", "replace")
            if kind == "list":
                for line in text.splitlines():
                    if line.strip():
                        n = _norm_path(line)
                        if n in wanted:
                            add_stem(location, n, stem, True)
            else:
                for line in text.splitlines():
                    # "md5  path", or "md5 *path" for a conffile.
                    if len(line) > 34 and re.fullmatch(r"[0-9a-f]{32}", line[:32]) \
                            and line[32] == " " and line[33] in (" ", "*"):
                        n = _norm_path(line[34:])
                        if n in wanted:
                            add_stem(location, n, stem, False)
                            # A checksum record is kept only for a kept stem, lazily on
                            # the first wanted row: a package with no hit path leaves no
                            # record at all. Every stored row draws on the budget; a row
                            # refused by it counts as not kept.
                            if not any(s == stem for s, _ in seen[location][n]):
                                continue
                            package = records[location].get(stem)
                            if package is not None and n in package:
                                continue
                            if not keep():
                                continue
                            if package is None:
                                package = records[location].setdefault(stem, {})
                            package[n] = line[:32]
    return {"seen": seen, "omitted": omitted, "omitted_capped": omitted_capped,
            "owner_dropped": owner_dropped, "records": records,
            "unknown_count": unknown_count,
            "md5_digests": md5_digests, "path_count": path_count,
            "unkept": unkept}


def rootfs_package_notes(path, member_names, needle_forms=()):
    """For every hit member, from the tar's own dpkg data: which package owns it, and whether
    the member's stored bytes match that package's recorded md5sums. This separates a real
    leak from an unrelated key example a package ships inside one of its files. The md5 only
    compares the bytes against Debian's own record; it is never a security decision.
    One pass over the archive answers only about the hit paths; dpkg files that are too
    large to read, or unreadable, leave a per-location count, and a hit with no usable owner
    under a nonzero count is "ownership unknown", never "no owning package". A hit path may
    be listed by several packages: at most Dpkg_KEEP are kept, the omitted ones are
    remembered per path (at most Dpkg_OMITTED of them, the count exact; past the bound it is
    a lower bound, "and at least N more packages list this path"), and everything the lookup
    stores draws on one global budget; once it is used up the report says "package details
    incomplete: N more records not kept". A hit with no usable owner is "ownership unknown"
    (unreadable dpkg data, or owner information dropped by a cap or the budget), never
    "no owning package", which is said only when the lookup for the path was complete. The
    note is one of:
    "package <name>, matches its md5sums", "package <name>, differs from its md5sums",
    "package <name>, no md5sums record", "package <name>, checksum comparison unavailable",
    "no owning package",
    "ownership unknown (N dpkg files unreadable or too large)",
    "ownership unknown (lookup incomplete)",
    "duplicate member, md5 verdict not given".
    Returns (notes, unkept): the per-member notes and the budget's not-kept count.
    """
    wanted = {_norm_path(name) for name in member_names}
    data = _dpkg_pass(path, wanted)
    seen = data["seen"]
    omitted, omitted_capped = data["omitted"], data["omitted_capped"]
    owner_dropped = data["owner_dropped"]
    records, unknown_count = data["records"], data["unknown_count"]
    md5_digests, path_count = data["md5_digests"], data["path_count"]
    unkept = data["unkept"]
    # The database lives in one of the two directories; the image's /usr copy wins.
    location = "sysimage" if (seen["sysimage"] or records["sysimage"]
                              or unknown_count["sysimage"]) else "var"
    notes = {}
    for name in member_names:
        norm = _norm_path(name)
        if path_count.get(norm, 0) > 1:
            notes[name] = "duplicate member, md5 verdict not given"
            continue
        entries = seen[location].get(norm)
        owner_stems = [s for s, is_list in entries if is_list] if entries else []
        if not owner_stems:
            if unknown_count[location]:
                # Dpkg data in this location could not be used; ownership cannot be decided.
                notes[name] = ("ownership unknown (%d dpkg files unreadable or too large)"
                               % unknown_count[location])
            elif norm in owner_dropped[location]:
                # A cap or the budget dropped owner information for this path.
                notes[name] = "ownership unknown (lookup incomplete)"
            else:
                # The lookup for this path was complete: nothing owns it.
                notes[name] = "no owning package"
            continue
        owner = owner_stems[0]
        recorded = records[location].get(owner, {}).get(norm)
        if recorded is None:
            note = "package %s, no md5sums record" % escape_name(owner, needle_forms)
        elif norm not in md5_digests:
            # The record is kept, but the member's digest was not computed (budget).
            note = "package %s, checksum comparison unavailable" % escape_name(owner, needle_forms)
        else:
            verdict = ("matches its md5sums" if md5_digests[norm] == recorded
                       else "differs from its md5sums")
            note = "package %s, %s" % (escape_name(owner, needle_forms), verdict)
        # Every kept package for this path is named, up to Dpkg_KEEP of them.
        others = [s for s, _ in entries if s != owner]
        if others:
            note += "; also listed by " + ", ".join(escape_name(s, needle_forms) for s in others)
        more = len(omitted[location].get(norm, set()))
        if more:
            if omitted_capped[location].get(norm):
                note += "; and at least %d more packages list this path" % more
            else:
                note += "; and %d more packages list this path" % more
        notes[name] = note
    return notes, unkept


def render_hits(hits, notes):
    lines = ["private key material detected in TEST artifact:"]
    for place, what, member in hits.entries:
        line = "  %s: %s" % (place, what)
        note = notes.get(member) if member is not None else None
        if note:
            line += "; " + note
        lines.append(line)
    if hits.truncated:
        lines.append("  more hits not listed")
    return "\n".join(lines)


def check_candidate(directory, needles):
    # Search binary files across page boundaries without copying the whole tar into memory.
    # A refusal names every hit it collected (HIT_LIMIT of them) and refuses once, at the
    # end, exactly as before. Any error -- an open, a mmap, a search, a scan -- fails closed:
    # the hits found so far are printed, then the error's type name (never its message, which
    # may carry bytes), and the exit is non-zero.
    hits = Hits()
    needle_forms = needle_text_forms(needles)
    # A raw scan can run before the member scan (directory order), so the excepted
    # block spans are computed first, reading that member once at the start.
    rootfs_candidate = directory / "rootfs.tar"
    spans = excepted_block_spans(rootfs_candidate if rootfs_candidate.is_file() else None)
    excepted_lines = []
    rootfs = None
    error = None
    for path in directory.iterdir():
        if hits.truncated:
            break
        try:
            if path.is_symlink() or not path.is_file() or not path.stat().st_size:
                if error is None:
                    error = "unexpected entry in TEST artifact"
                continue
            with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                # Member and initrd hits are collected and listed before whole-file hits, so
                # whole-file hits get whatever room is left of the cap and cannot push them
                # out of it. The tar is this one mapping: scan_rootfs searches it in place.
                if path.name == "rootfs.tar":
                    rootfs = path
                    try:
                        scan_rootfs(path, needles, hits, needle_forms, data, spans, excepted_lines)
                    except BaseException as exc:
                        if error is None:
                            error = type(exc).__name__
                    if not hits.truncated:
                        found, capped, excepted_here = find_hits(data, needles, spans=spans)
                        for _start, _end, what in found:
                            hits.add("rootfs.tar (whole file)", what)
                            if hits.truncated:
                                break
                        if capped:
                            hits.truncated = True
                        if excepted_here:
                            excepted_lines.append(excepted_line("rootfs.tar (whole file)", excepted_here))
                else:
                    if path.name == "initrd.img":
                        try:
                            scan_initrd(path, needles, hits, spans, excepted_lines)
                        except BaseException as exc:
                            if error is None:
                                error = type(exc).__name__
                    if not hits.truncated:
                        place = escape_name(path.name, needle_forms)
                        found, capped, excepted_here = find_hits(data, needles, spans=spans)
                        for _start, _end, what in found:
                            hits.add(place, what)
                            if hits.truncated:
                                break
                        if capped:
                            hits.truncated = True
                        if excepted_here:
                            excepted_lines.append(excepted_line(place, excepted_here))
        except BaseException as exc:
            if error is None:
                error = type(exc).__name__
    if excepted_lines:
        print("\n".join(excepted_lines))
    if not hits.entries and error is None:
        if hits.truncated:
            # A truncated scan never finished; it may not report success.
            raise ValueError("scan truncated: the search stopped at its cap before the scan finished")
        return
    if hits.entries:
        member_names = {member for _place, _what, member in hits.entries if member is not None}
        notes = {}
        unkept = 0
        if member_names:
            try:
                notes, unkept = rootfs_package_notes(rootfs, member_names, needle_forms)
            except Exception as exc:
                if error is None:
                    error = type(exc).__name__
        message = render_hits(hits, notes)
        if unkept:
            message += "\npackage details incomplete: %d more records not kept" % unkept
        if error is not None:
            raise ValueError(message + "\nscan error (type only): %s" % error)
        raise ValueError(message)
    raise ValueError("scan error (type only): %s" % error)


def check_uki(directory, *, signed):
    # Bind the job's usrhash check to the actual .cmdline. The embedded initrd
    # must be exactly the scanned archive plus the builder's plain cpio prefix.
    record_name = "TEST-staging.signed.json" if signed else "TEST-staging.record.json"
    record = uki.load_record((directory / record_name).read_bytes(), signed=signed)
    image = uki.read(directory / ("TEST-staging.efi" if signed else "TEST-staging.unsigned.efi"))
    expected = record["signed"]["image_sha256"] if signed else record["unsigned_sha256"]
    if uki.sha256(image) != expected:
        raise ValueError("UKI digest mismatch")
    parts = uki.measured(image)
    if parts["cmdline"] != record["cmdline"].encode("ascii"):
        raise ValueError("UKI command line differs from its record")
    prefix = uki.cmdline_initrd_prefix(parts["cmdline"])
    if parts["initrd"] != prefix + uki.read(directory / "initrd.img"):
        raise ValueError("UKI contains a different initrd")
    return record


if __name__ == "__main__":
    candidate = Path(sys.argv[1])
    check_candidate(candidate, private_needles(Path(sys.argv[2])))
    unsigned = check_uki(candidate, signed=False)
    signed = check_uki(candidate, signed=True)
    if unsigned != {k: v for k, v in signed.items() if k != "signed"}:
        raise ValueError("signed and unsigned UKI records disagree")
