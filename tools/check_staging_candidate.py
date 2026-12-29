"""Check the flat TEST artifact before upload, without printing file contents."""
import base64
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

from deploy.baremetal import uki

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


def scan_rootfs(path, needles):
    with tarfile.open(path, "r:") as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith((".gz", ".xz")):
                continue
            decompress = gzip.open if member.name.endswith(".gz") else lzma.open
            with archive.extractfile(member) as compressed, decompress(compressed, "rb") as stream:
                contents = bytearray()
                while chunk := stream.read(1024 * 1024):
                    contents.extend(chunk)
                    if len(contents) > uki.MAX_UNPACKED:
                        raise ValueError("compressed rootfs member too large to scan")
                scan(contents, needles)


def check_candidate(directory, seed):
    if len(seed) != 32:
        raise ValueError("invalid TEST seed length")
    fingerprint = hashlib.sha256(seed).digest()
    needles = set()
    for raw in (seed, fingerprint):
        hex_bytes = raw.hex().encode("ascii")
        needles.update((raw, hex_bytes, hex_bytes.upper(), base64.b64encode(raw).rstrip(b"=")))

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


def check_uki(directory):
    # Bind the job's usrhash check to the actual .cmdline. The embedded initrd
    # must be exactly the scanned archive plus the builder's plain cpio prefix.
    record = uki.load_record((directory / "TEST-staging.record.json").read_bytes(), signed=False)
    image = uki.read(directory / "TEST-staging.unsigned.efi")
    if uki.sha256(image) != record["unsigned_sha256"]:
        raise ValueError("unsigned UKI digest mismatch")
    parts = uki.measured(image)
    if parts["cmdline"] != record["cmdline"].encode("ascii"):
        raise ValueError("UKI command line differs from its record")
    prefix = uki.cmdline_initrd_prefix(parts["cmdline"])
    if parts["initrd"] != prefix + uki.read(directory / "initrd.img"):
        raise ValueError("UKI contains a different initrd")


if __name__ == "__main__":
    candidate = Path(sys.argv[1])
    check_candidate(candidate, Path(sys.argv[2]).read_bytes())
    check_uki(candidate)
