"""Check the flat TEST artifact before upload, without printing file contents."""
import base64
import hashlib
import mmap
import re
import sys
from pathlib import Path

# The daemon itself contains the words PRIVATE KEY. Require a PEM header and
# the start of encoded data, including the optional legacy encryption headers.
PRIVATE_PEM = re.compile(
    rb"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----[ \t]*\r?\n"
    rb"(?:Proc-Type:[^\r\n]*\r?\nDEK-Info:[^\r\n]*\r?\n\r?\n)?"
    rb"[ \t]*[A-Za-z0-9+/]{2,}={0,2}[ \t]*(?:\r?\n|$)"
)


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
            if PRIVATE_PEM.search(data) or any(data.find(value) >= 0 for value in needles):
                raise ValueError("private key material detected in TEST artifact")


if __name__ == "__main__":
    check_candidate(Path(sys.argv[1]), Path(sys.argv[2]).read_bytes())
