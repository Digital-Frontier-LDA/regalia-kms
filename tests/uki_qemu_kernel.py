"""Build the QEMU changed-kernel fixture with its checked-in payload digest."""
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from deploy.baremetal import bootpins, uki

# The pinned kernel with 4096 R bytes appended. The QEMU test checks this
# exact relationship as well as the change it causes to the PCR prediction.
QEMU_KERNEL_SHA256 = "92d4e1faf0f88cf6a958c22539dd41a7f7c4294e4d71ab30c46bbca847e724b1"


def build_fixture(inputs, uname, name, out_dir, *, inventory, unlock_client, packages, release=False):
    # This synthetic kernel is not a package payload. Emit a strict legacy
    # record, and check its derivation from the pinned input before building.
    pins = bootpins.load()
    uki.require(not release and name == "e2e-k2" and uname == pins["linux"]["uname"] and "microcode" not in inputs
                and set(packages) == {"linux", "stub"}, "wrong QEMU changed-kernel fixture inputs")
    with tempfile.TemporaryDirectory() as work:
        kernel = Path(work) / "kernel"
        stub = Path(work) / "stub"
        bootpins.unpack("linux", pins["linux"], packages["linux"], kernel)
        bootpins.unpack("stub", pins["stub"], packages["stub"], stub)
        bootpins.verify("stub", pins["stub"], inputs["stub"])
        candidate = uki.read(inputs["linux"])
        uki.require(candidate == uki.read(kernel) + b"R" * 4096 and uki.sha256(candidate) == QEMU_KERNEL_SHA256,
                    "the changed kernel differs from the checked-in QEMU fixture")
        image = Path(work) / "changed"
        image.write_bytes(candidate)
        return uki._build(dict(inputs, linux=image, stub=stub), uname, name, out_dir, subprocess.run, uki.TOOLS,
                          inventory, unlock_client, packages=None)


if __name__ == "__main__":
    with patch.object(uki, "build", build_fixture):
        sys.exit(uki.main(["build", *sys.argv[1:]]))
