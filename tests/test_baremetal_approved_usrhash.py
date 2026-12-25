"""os_probe.Host.approved_usrhashes (q-20, regalia-kms-r1s.12): which /usr images the ceremony approved for this node, and
os_probe.Host.etcd_configured (regalia-kms-2kmi): under which topology profile etcd's configuration is judged. Both read
from files root can write and believed only through the root's signature and the TPM's record. No TPM and no root needed:
the TPM is the membership tests' fake. Apart from tests/test_baremetal_os_probe.py, which imports nothing third-party."""
import json
import os
import pathlib
import unittest
from unittest import mock

from deploy.baremetal import etcdconf, measurements, node, os_probe, rollout
from deploy.baremetal import membership as m
import tests.test_baremetal_heartbeat as hbt
import tests.test_baremetal_image_policy as ipt
import tests.test_baremetal_rollout as rt
from tests.test_baremetal_etcdconf import GENESIS, certificate
from tests.test_baremetal_membership_v5 import single5

ROOT = pathlib.Path(__file__).resolve().parents[1]


class TheApprovedUsrhashIsAnchored(rt.Case):
    """Host.approved_usrhashes for real: a signed chain, the measurements store and a TPM anchor (the fake TPM of the
    membership tests), in a directory. Root on the host can write every file here; it can neither sign a manifest nor make
    the TPM record another one."""

    USRHASH = "6e" * 32                  # what test_baremetal_image_policy.signed() gives every image

    def setUp(self):
        super().setUp()
        self.root = hbt.pub(hbt.ROOT)
        self.doc = ipt.signed(ipt.UKI_ONE, a=ipt.KEY, b=ipt.KEY, c=ipt.KEY)
        self.m1 = self.under(self.doc)
        self.anchor = m.HighWater("0x1500016", lock_path=os.path.join(self.d, "hw.lock"), run=hbt.FakeTpm())
        self.anchor.define()
        m.Store(os.path.join(self.d, "membership.json"), self.root, self.anchor).commit(rt.sign(self.m1))
        self.store = measurements.Documents(os.path.join(self.d, measurements.STORE_DIR))
        self.store.put(self.doc)
        self.publish(rt.sign(self.m1))
        self.config = json.loads((ROOT / "deploy/baremetal/node.example.json").read_text(encoding="utf-8"))
        self.config.update(node_id="a", root_key=self.root, state_dir=self.d)

    def publish(self, *envelopes):
        pathlib.Path(self.d, node.PUBLISHED).write_text(json.dumps(list(envelopes)), encoding="utf-8")

    def ask(self, method="approved_usrhashes"):
        path = os.path.join(self.d, "node.json")
        pathlib.Path(path).write_text(json.dumps(self.config), encoding="utf-8")
        with mock.patch.dict(os.environ), mock.patch.object(rollout.membership, "HighWater", return_value=self.anchor):
            os.environ.pop("TPM2TOOLS_TCTI", None)
            return getattr(os_probe.Host(), method)(path)

    def refuses(self, reason, method="approved_usrhashes"):
        with self.assertRaises((m.Refused, ValueError)) as caught:
            self.ask(method)
        self.assertIn(reason, str(caught.exception))

    def rival(self):
        """Another measurements document, approving an image the ceremony never saw, held in the store."""
        rival = json.loads(json.dumps(self.doc))
        for entry in rival["nodes"].values():
            entry["accepted"][0]["usr_roothash"] = "bd" * 32
        self.store.put(rival)
        return self.under(rival)

    def test_the_tip_the_tpm_records_approves_its_images(self):
        self.assertEqual(self.ask(), (measurements.version(self.doc), {self.USRHASH}))

    def test_etcd_s_configuration_is_judged_under_the_profile_of_the_manifest_the_tpm_records(self):
        """Root on the host can write both the configuration and the chain file; the profile is the anchored manifest's."""
        at = pathlib.Path(self.d, "etcd.conf.yml")
        with mock.patch.object(etcdconf, "CONFIG_PATH", str(at)):
            self.refuses("cannot read", "etcd_configured")
            single = etcdconf.render(single5(1, ""), "a", GENESIS, {"a": certificate("etcd-a", 0)}, None)[0]
            at.write_text(single, encoding="utf-8")
            self.refuses("is not on the service mesh", "etcd_configured")
            mesh = single.replace(etcdconf.LOOPBACK_PEER_URL, "https://[fd72:6567:6c61::1]:2380")
            at.write_text(mesh, encoding="utf-8")
            self.assertEqual(self.ask("etcd_configured"), m.MULTI_NODE)
            self.publish(dict(rt.sign(self.m1), manifest=self.rival()))
            self.refuses("signature", "etcd_configured")

    def test_a_replaced_tip_with_no_valid_signature_approves_nothing(self):
        """The chain file and the measurements replaced together: every digest agrees, and only the signature does not."""
        self.publish(dict(rt.sign(self.m1), manifest=self.rival()))
        self.refuses("signature")

    def test_a_signed_tip_the_tpm_does_not_record_approves_nothing(self):
        self.publish(rt.sign(self.rival()))
        self.refuses("CONFLICT")

    def test_a_tip_the_tpm_is_past_or_behind_approves_nothing(self):
        both = ipt.signed(ipt.UKI_BOTH, a=ipt.KEY, b=ipt.KEY, c=ipt.KEY)
        self.store.put(both)
        m2 = self.under(both, epoch=2, prev=m.digest(self.m1))
        self.publish(rt.sign(self.m1), rt.sign(m2))
        self.refuses("has not anchored yet")
        m.Store(os.path.join(self.d, "membership.json"), self.root, self.anchor).commit(rt.sign(m2))
        self.assertEqual(self.ask()[1], {self.USRHASH})
        self.publish(rt.sign(self.m1))
        self.refuses("ROLLBACK")

    def test_node_json_cannot_choose_another_anchor(self):
        self.config.update(nv_epoch="0x01500026")
        self.refuses("not index 0x1500016 of the host's TPM")

    def test_a_document_the_tip_does_not_commit_to_is_not_read(self):
        for name in os.listdir(self.store.directory):
            os.unlink(os.path.join(self.store.directory, name))
        self.rival()
        self.refuses("which this node does not hold")


if __name__ == "__main__":
    unittest.main()
