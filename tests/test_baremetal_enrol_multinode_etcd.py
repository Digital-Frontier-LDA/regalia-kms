"""The first slice of multi-node etcd enrolment (docs/design/multi-node-etcd-enrolment.md):
enrol_etcd on a three-node manifest makes and seals THIS member's peer key, writes its certificate, and
journals a binding that verifies under the manifest — instead of refusing. A node that is not a member of
the manifest is refused and writes nothing. Renewal of a multi-node member is refused until the render
step's slice (slice 4): no key, no TPM call, no file. A member the manifest names without a signing key
(no manifest before schema v4 carries one) is refused the same way, and so is a whole manifest before
schema v4. The trusted bundle and etcd.conf.yml are not written by this step: they are the render step's
(`enrol render`, slice 2, tests/test_baremetal_enrol_multinode_render.py). No TPM here: as in
tests/test_baremetal_enrol_etcd.py, the signing key's signature and systemd-creds are stood in for, and
the recipe they are given is what is checked."""
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from deploy.baremetal import enrol, etcdconf, membership
from tests.test_baremetal_enrol_etcd import CREDENTIAL, CONFIG, PEER, Step
from tests.test_baremetal_membership_v4 import nodes4
from tests.test_baremetal_membership_v5 import manifest5


class TheFirstSlice(Step):
    def setUp(self):
        super().setUp()
        self.manifest = manifest5(1, "", nodes4())          # a three-node cluster: a, b, c
        self.genesis = membership.digest(self.manifest)

    def test_a_three_node_manifest_makes_this_member_s_key_certificate_and_binding_instead_of_refusing(self):
        with self.replaces() as order:
            said = self.step()
        # The sealed key, then the public certificate, and nothing else: the bundle and the
        # configuration are not written until the other members' bindings and the round trip are in.
        self.assertEqual(order, [CREDENTIAL, PEER])
        self.assertEqual(self.there(), [CREDENTIAL, PEER])
        # The certificate is the sealed key's, self-signed.
        key = serialization.load_pem_private_key(self.sealed[0], None)
        cert = x509.load_pem_x509_certificate(self.read(PEER))
        self.assertEqual(cert.public_key().public_numbers(), key.public_key().public_numbers())
        cert.verify_directly_issued_by(cert)
        # The binding verifies under the manifest for this member, and the journal holds it.
        done = self.journal.get("etcd")
        self.assertEqual(done["state"], "done")
        self.assertEqual(set(done["files"]), {CREDENTIAL, PEER})
        self.assertEqual(done["files"], self.digests())
        self.assertEqual(etcdconf.verify(self.manifest, done["binding"], self.read(PEER).decode())["node_id"], "a")
        # The step says what is still missing.
        self.assertIn(CONFIG, said)

    def test_a_second_run_makes_nothing_more(self):
        self.step()
        before = self.digests()
        self.step()
        self.assertEqual(self.digests(), before)
        self.assertEqual((len(self.sealed), len(self.signed)), (1, 1), "a whole set is kept, with no TPM call")

    def test_a_node_that_is_not_a_member_of_the_manifest_is_refused_and_writes_nothing(self):
        with self.assertRaisesRegex(enrol.Refused, "is not a member of the manifest"):
            self.step(manifest5(1, "", nodes4(a="QUARANTINED")))
        self.assertEqual((self.there(), self.sealed, self.signed, self.journal.state("etcd")), ([], [], [], None))

    def test_renewal_of_a_multi_node_member_is_refused_before_anything_is_made(self):
        """Slice 4's (ETCD.md, Replacing the peer key): every other member must trust the new certificate first,
        so until then the command is not built — no key, no TPM call, no file, no journal, before anything is read."""
        with self.assertRaisesRegex(enrol.Refused, "renewal of a multi-node member is not built yet"):
            self.step(renew=True)
        self.assertEqual((self.there(), self.sealed, self.signed, self.journal.state("etcd")), ([], [], [], None))

    def test_a_manifest_before_schema_v4_is_refused_before_any_key_is_made(self):
        """Its members carry no signing key, so the binding cannot be signed (enrol commit does not run the
        step for them either): no key, no TPM call, no file, no journal."""
        from tests.test_baremetal_heartbeat import manifest as lab
        with self.assertRaisesRegex(enrol.Refused, "has no signing key in the manifest"):
            self.step(lab())
        self.assertEqual((self.there(), self.sealed, self.signed, self.journal.state("etcd")), ([], [], [], None))


if __name__ == "__main__":
    unittest.main()
