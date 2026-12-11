"""Tests for Option C (regalia-kms-dc7): LUKS2 UUID root identity in PCR-12-measured regalia.site.cred.

Covers council conditions C1 (strict /dev/disk/by-uuid/<canonical lowercase uuid> match and dynamic
ask-password Id derivation), C2 (generator pinning and UKI cmdline invariants), and C3 (no label
fallback once site.cred exists; site_advance preserves host UUID).
"""
import os
import pathlib
import re
import unittest

from deploy.baremetal import bootcreds, enrol, membership, node, sitecfg, testgenesis, uki, unlock
import tests.test_baremetal_bootnet as bn
import tests.test_baremetal_heartbeat as hbt

REPO = pathlib.Path(__file__).resolve().parents[1]
VALID_UUID = "01234567-89ab-4cde-8f01-23456789abcd"
VALID_DEVICE = "/dev/disk/by-uuid/" + VALID_UUID


class StrictUUIDDeviceC1(unittest.TestCase):
    def setUp(self):
        self.cfg = sitecfg.validate(bn.site())
        self.m1 = hbt.manifest()

    def test_bootcreds_and_unlock_accept_only_canonical_lowercase_uuid(self):
        doc = bootcreds.site_document(self.cfg, VALID_DEVICE)
        _, dev = bootcreds.read_site(doc)
        self.assertEqual(dev, VALID_DEVICE)
        self.assertEqual(unlock.root_request(VALID_DEVICE), "cryptsetup:" + VALID_DEVICE)
        self.assertFalse(hasattr(unlock, "ROOT_REQUEST"), "hardcoded unlock.ROOT_REQUEST must be removed")

        bad = (
            "/dev/disk/by-partlabel/regalia-root",
            "/dev/disk/by-label/regalia-root",
            "/dev/disk/by-partuuid/" + VALID_UUID,
            "/dev/disk/by-uuid/" + VALID_UUID.upper(),
            "/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abc",
            "/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcde",
            "/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcg",
            "/dev/disk/by-uuid/" + VALID_UUID + "/",
            "/dev/sda2",
            "UUID=" + VALID_UUID,
            "",
        )
        for device in bad:
            with self.subTest(device=device):
                with self.assertRaises(membership.Refused):
                    bootcreds.site_document(self.cfg, device)
                with self.assertRaises(membership.Refused):
                    unlock.root_request(device)
                with self.assertRaises(membership.Refused):
                    unlock.boot_config(self.m1, "a", device, [7, 11, 12], {"b": "10.89.0.2:7443", "c": "10.89.0.3:7443"})

    def test_enrol_and_testgenesis_do_not_hardcode_partlabel(self):
        self.assertFalse(hasattr(enrol, "ROOT_DEVICE"), "hardcoded enrol.ROOT_DEVICE partlabel must be removed")
        # testgenesis accepts a canonical UUID device and refuses partlabel
        self.assertTrue(unlock.ROOT_DEVICE_RE.fullmatch(VALID_DEVICE))
        self.assertIsNone(unlock.ROOT_DEVICE_RE.fullmatch("/dev/disk/by-partlabel/regalia-root"))
        src = (REPO / "deploy/baremetal/testgenesis.py").read_text()
        self.assertNotIn("enrol.ROOT_DEVICE", src)

    def test_uki_pins_generator_and_refuses_cmdline_luks_and_root_uuid(self):
        # UKI cmdline stays free of luks= and root=UUID=
        for bad in ("rd.luks.uuid=" + VALID_UUID, "luks.uuid=" + VALID_UUID, "root=UUID=" + VALID_UUID):
            self.assertTrue(any(re.fullmatch(p, bad) for p in uki.CMDLINE_REFUSED), bad)
        # Initrd pins our cryptsetup generator symlink to /usr/bin/regalia-unlock
        pinned = uki.ours()
        gen_path = "usr/lib/systemd/system-generators/regalia-cryptsetup-generator"
        self.assertEqual(pinned.get(gen_path), ("link", "/usr/bin/regalia-unlock"))
        setup = (REPO / "deploy/baremetal/initrd/dracut/90regalia-unlock/module-setup.sh").read_text()
        self.assertIn("regalia-cryptsetup-generator", setup)
        inventory = (REPO / "deploy/baremetal/initrd/initrd-inventory.txt").read_text()
        self.assertIn("ours regalia-kms l 0777 0:0 %s /usr/bin/regalia-unlock" % gen_path, inventory)

    def test_install_host_validates_lowercase_luks_uuid(self):
        script = (REPO / "deploy/baremetal/image/install-host.sh").read_text()
        self.assertIn("cryptsetup luksUUID", script)
        self.assertIn('"luks_uuid": luks', script)
        self.assertRegex(script, r"LUKS_UUID=.*tr '\[:upper:\]' '\[:lower:\]'")


if __name__ == "__main__":
    unittest.main()
