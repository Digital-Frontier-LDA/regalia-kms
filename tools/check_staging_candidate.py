"""Check the flat TEST artifact before upload, without printing file contents."""
import base64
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

# The daemon itself contains the words PRIVATE KEY. Require a PEM header and
# the start of encoded data. Also catch JSON-escaped line endings and PGP armor.
EOL = rb"(?:\r?\n|(?:\\r)?\\n)"
PRIVATE_PEM = re.compile(
    rb"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----[ \t]*" + EOL
    + rb"(?:[A-Za-z-]+:[^\r\n\\]*" + EOL + rb")*(?:" + EOL + rb")?"
    + rb"[ \t]*[A-Za-z0-9+/]{2,}={0,2}[ \t]*(?:" + EOL + rb"|$)"
)


def scan(data, needles):
    if PRIVATE_PEM.search(data) or any(data.find(value) >= 0 for value in needles):
        raise ValueError("private key material detected in TEST artifact")


def scan_initrd(path, needles):
    # Dracut may put an uncompressed early archive before the compressed cpio.
    # Scan whole streams, including entries shadowed by later ones. Never extract
    # archive paths or follow links as root.
    data = uki.read(path)
    with tempfile.TemporaryDirectory() as work:
        while data:
            data = data.lstrip(b"\0")
            if not data:
                break
            if data.startswith((b"070701", b"070702")):
                data = data[uki._cpio(data, 0, {}):]
                continue
            unpacked, data = uki._stream(data, subprocess.run, uki.TOOLS)
            with tempfile.TemporaryFile(dir=work) as archive:
                archive.write(unpacked)
                archive.flush()
                del unpacked
                with mmap.mmap(archive.fileno(), 0, access=mmap.ACCESS_READ) as contents:
                    scan(contents, needles)


def scan_rootfs_member(member, needles):
    header = member.read(6)
    if header.startswith(b"\x1f\x8b"):
        decompress = gzip.open
    elif header.startswith(b"\xfd7zXZ\x00"):
        decompress = lzma.open
    elif header.startswith(b"BZh"):
        decompress = bz2.open
    elif header.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            from compression import zstd
        except ImportError:
            raise ValueError("cannot scan zstd rootfs member without a standard-library decoder") from None
        decompress = zstd.open
    else:
        return  # The raw tar was already scanned.

    member.seek(0)
    contents = bytearray()
    with decompress(member, "rb") as stream:
        while chunk := stream.read(min(1024 * 1024, uki.MAX_UNPACKED - len(contents) + 1)):
            if len(contents) + len(chunk) > uki.MAX_UNPACKED:
                raise ValueError("compressed rootfs member too large to scan")
            contents.extend(chunk)
    scan(contents, needles)


def scan_rootfs(path, needles):
    with tarfile.open(path, "r:") as archive:
        for member in archive:
            if member.isfile():
                with archive.extractfile(member) as contents:
                    scan_rootfs_member(contents, needles)


def private_needles(private):
    seed = (private / "seed").read_bytes()
    if len(seed) != 32:
        raise ValueError("invalid TEST seed length")
    material = {seed}
    for role in ROLES:
        pem = (private / f"TEST-{role}.key").read_bytes()
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != uki.KEY_BITS:
            raise ValueError("unexpected TEST signing key")
        material.add(pem)
        for encoding in (serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL):
            material.add(key.private_bytes(serialization.Encoding.DER, encoding, serialization.NoEncryption()))
        # A partial export may omit the PEM wrapper and the public modulus.
        numbers = key.private_numbers()
        for number in (numbers.d, numbers.p, numbers.q):
            material.add(number.to_bytes((number.bit_length() + 7) // 8, "big"))

    needles = set()
    for raw in material | {hashlib.sha256(value).digest() for value in material}:
        hex_bytes = raw.hex().encode("ascii")
        needles.update((raw, hex_bytes, hex_bytes.upper(), base64.b64encode(raw).rstrip(b"=")))
    return needles


def check_candidate(directory, needles):
    # Search binary files across page boundaries without copying the whole tar into memory.
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError("unexpected entry in TEST artifact")
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            scan(data, needles)
        if path.name == "initrd.img":
            scan_initrd(path, needles)
        elif path.name == "rootfs.tar":
            scan_rootfs(path, needles)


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
