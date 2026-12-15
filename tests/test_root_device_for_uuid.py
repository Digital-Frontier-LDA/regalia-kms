"""Regression test for the e2e3 fixture root device handling.

The unlock side only accepts /dev/disk/by-uuid/<canonical lowercase uuid>
(deploy/baremetal/unlock.py: ROOT_DEVICE_RE). The fixture must therefore
derive that path from the LUKS volume UUID (cryptsetup luksUUID) instead
of passing the raw /dev/loopN path, which is exactly what root_request /
validate_boot_config refuse.

Needs no devices, no root, no VM and no network: pure helper + validator.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import threenode

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from deploy.baremetal import unlock


class RootDeviceForUuidTest(unittest.TestCase):
    CANONICAL = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"

    def test_canonical_uuid_maps_to_accepted_root_device(self):
        device = threenode.root_device_for_uuid(self.CANONICAL)
        self.assertEqual(device, "/dev/disk/by-uuid/" + self.CANONICAL)
        # The validator boot_config / the Go client rely on must accept it.
        self.assertEqual(unlock.root_request(device), "cryptsetup:" + device)

    def test_non_canonical_inputs_are_refused(self):
        bad_inputs = [
            ("uppercase", "3F2504E0-4F89-41D3-9A0C-0305E82C3301"),
            ("short", "3f2504e0-4f89-41d3"),
            ("empty", ""),
            ("loop-path", "/dev/loop3"),
        ]
        for label, bad in bad_inputs:
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    threenode.root_device_for_uuid(bad)


if __name__ == "__main__":
    unittest.main()
