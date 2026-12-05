"""Build the QEMU changed-kernel fixture with its checked-in payload digest."""
import sys
from unittest.mock import patch

from deploy.baremetal import bootpins, uki

# The pinned kernel with 4096 R bytes appended. The QEMU test checks this
# exact relationship as well as the change it causes to the PCR prediction.
QEMU_KERNEL_SHA256 = "92d4e1faf0f88cf6a958c22539dd41a7f7c4294e4d71ab30c46bbca847e724b1"
verify = bootpins.verify


def verify_qemu_kernel(role, pin, path):
    if role == "linux":
        pin = dict(pin, sha256=QEMU_KERNEL_SHA256)
    return verify(role, pin, path)


if __name__ == "__main__":
    with patch.object(bootpins, "verify", verify_qemu_kernel):
        sys.exit(uki.main(["build", *sys.argv[1:]]))
