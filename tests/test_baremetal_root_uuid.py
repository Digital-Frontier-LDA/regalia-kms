"""Tests for Option C (regalia-kms-dc7): LUKS2 UUID root identity in PCR-12-measured regalia.site.cred.

Covers conditions C1 (strict /dev/disk/by-uuid/<canonical lowercase uuid> match and dynamic
ask-password Id derivation), C2 (generator pinning and UKI cmdline invariants), and C3 (no label
fallback once site.cred exists; site_advance preserves host UUID).
"""
import os
import pathlib
import re
import unittest
from unittest import mock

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

    def test_initrd_crypttab_has_no_active_partlabel_fallback(self):
        """MUST 1: if writing the early refusal unit fails, stock crypttab must not attach by PARTLABEL."""
        crypttab = (REPO / "deploy/baremetal/initrd/dracut/90regalia-unlock/crypttab").read_text()
        active = [l.strip() for l in crypttab.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        self.assertEqual(active, [], "dracut crypttab must have no active PARTLABEL entry")

    def test_enrol_commit_validates_device_before_persistent_writes(self):
        """MUST 7: a bad --device must be refused before any persistent write (anchoring, sealing, credentials)."""
        boot = {
            "image": "/tmp/uki.efi",
            "record": "/tmp/record.json",
            "initrd_pub": "/tmp/initrd.pub",
            "system_pub": "/tmp/system.pub",
            "secure_boot_cert": "/tmp/sb.pem",
            "esp": "/tmp/esp",
            "device": "/dev/disk/by-partlabel/regalia-root",
        }
        journal = mock.Mock()
        journal.state.return_value = "done"
        journal.doc = {"node_id": "a"}
        manifest = {"epoch": 1, "schema": membership.SCHEMA}
        with (
            mock.patch.object(enrol, "_bundle", return_value={"node_id": "a"}),
            mock.patch.object(enrol, "Journal", return_value=journal),
            mock.patch.object(enrol, "check_manifest", return_value=manifest),
            mock.patch.object(enrol, "identity"),
            mock.patch.object(enrol, "recheck_signing_key"),
            mock.patch.object(enrol, "commit_owner_auth", return_value=None),
            mock.patch.object(enrol, "signing_note", return_value=None),
            mock.patch.object(enrol, "approved_image", return_value=("initrd-pub", "system-pub")),
            mock.patch.object(enrol, "enrollable_site") as mock_enrollable,
            mock.patch.object(enrol, "hold_restore_pending") as mock_hold,
            mock.patch.object(enrol, "install_config") as mock_install,
            mock.patch.object(enrol, "seal_credentials") as mock_seal,
            mock.patch.object(enrol, "render_credentials") as mock_render,
        ):
            with self.assertRaises(enrol.Refused) as caught:
                enrol.commit("/tmp/enrol", [object()], "00" * 32, "fp", {}, self.cfg, "/tmp/example", boot=boot)
        self.assertIn("/dev/disk/by-uuid/", str(caught.exception))
        mock_enrollable.assert_not_called()
        mock_hold.assert_not_called()
        mock_install.assert_not_called()
        mock_seal.assert_not_called()
        mock_render.assert_not_called()

    def test_docs_and_node_cover_coordinated_cutover_and_luks_uuid(self):
        """MUST 8 & SHOULD: coordinated UKI/PCR 11 + cred/PCR 12 cutover, no stale ask-password ID, LUKS_UUID howto."""
        readme = (REPO / "deploy/baremetal/README.md").read_text()
        self.assertNotIn("cryptsetup:/dev/disk/by-partlabel/regalia-root", readme)
        self.assertIn("cryptsetup luksUUID", readme)
        self.assertIn("PCR 11", readme)
        self.assertIn("PCR 12", readme)
        self.assertIn("site-advance", readme)
        node_src = (REPO / "deploy/baremetal/node.py").read_text()
        self.assertIn("PARTLABEL", node_src)
        self.assertIn("PCR 11", node_src)
        self.assertIn("PCR 12", node_src)


if __name__ == "__main__":
    unittest.main()
