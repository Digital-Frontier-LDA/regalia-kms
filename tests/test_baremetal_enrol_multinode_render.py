"""The render step of multi-node etcd enrolment (docs/design/multi-node-etcd-enrolment.md, slice 2): from the
owner's file of the members' (certificate, binding) pairs and the measured round trip, the step writes the bundle
(all three certificates, member order) and the configuration LAST, so regalia-etcd.service, skipped until the
configuration is there, never starts on part of a set. Every pair verifies under the node's own verified manifest
before anything is written: refused with nothing written, a member missing, a binding that does not verify, a pair
for a node the manifest does not name, a round trip above the cap, and a file the step did not write. A cut run is
finished by the next one; a second run with the same input writes nothing new; a binding rendered before is never
gone back on. No TPM here: the step signs and seals nothing — the bindings are each member's own, made at its
enrolment, and they verify under the manifest's public signing keys — and it runs no command, so no host's
systemd-creds is read or written, and nothing the owner's ceremony wrote is written back."""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import types
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec

from deploy.baremetal import enrol, etcdconf, membership, node
from tests.test_baremetal_enrol_etcd import BUNDLE, CONFIG, Crash, Step
from tests.test_baremetal_membership_v4 import NODE_KEYS, p256_sig
from tests.test_baremetal_membership_v5 import manifest5, nodes4, single5

ISSUED = {"a": "2026-01-01T00:00:00Z", "b": "2026-01-02T00:00:00Z", "c": "2026-01-03T00:00:00Z"}
LATER = "2026-02-01T00:00:00Z"


class TheRender(Step):
    def setUp(self):
        super().setUp()
        self.manifest = manifest5(1, "", nodes4())          # a three-node cluster: a, b, c
        self.genesis = membership.digest(self.manifest)
        self.pems, self.bindings = {}, {}
        for nid in ("a", "b", "c"):
            self.pems[nid] = enrol._etcd_certificate(ec.generate_private_key(ec.SECP256R1()), nid)
            self.bindings[nid] = etcdconf.sign(etcdconf.binding(nid, self.pems[nid], ISSUED[nid]),
                                               lambda raw, nid=nid: p256_sig(NODE_KEYS[nid], raw))
        self.pairs_path = self.d + "/pairs.json"
        self.write_pairs()

    def write_pairs(self, nodes=("a", "b", "c"), pems=None, bindings=None, path=None):
        """The owner's file: one (certificate, binding) pair per member, as collected from the members' disks and
        journals. `nodes` in the order the owner put them in the file — not necessarily the manifest's."""
        path = path or self.pairs_path
        pems, bindings = pems or self.pems, bindings or self.bindings
        with open(path, "w") as f:
            json.dump({"schema": "regalia.etcd-pairs/v1",
                       "pairs": [{"cert": pems[nid], "binding": bindings[nid]} for nid in nodes]}, f)
        return path

    def render(self, rtt=120, pairs=None, manifest=None):
        out = io.StringIO()
        self.journal = enrol.Journal(self.dir, "a")          # as a new process reads it
        enrol.enrol_render(self.journal, manifest or self.manifest, self.genesis, pairs or self.pairs_path, rtt,
                           prefix=self.prefix, out=out)
        return out.getvalue()

    def test_it_writes_the_bundle_then_the_configuration_last_checked_and_journaled(self):
        with self.replaces() as order:
            said = self.render(rtt=120)
        self.assertEqual(order, [BUNDLE, CONFIG], "the bundle first, the configuration LAST")
        self.assertEqual(self.there(), [BUNDLE, CONFIG])
        for path in (BUNDLE, CONFIG):
            self.assertEqual(os.stat(self.at(path)).st_mode & 0o7777, 0o644)
        # the bundle: all three certificates, in the manifest's member order, and public only
        self.assertEqual(self.read(BUNDLE).decode(), "".join(self.pems[n].strip() + "\n" for n in ("a", "b", "c")))
        self.assertNotIn(b"PRIVATE KEY", self.read(BUNDLE), "the bundle holds only public certificates")
        # the configuration passes check under the multi-node profile and names the three at their mesh URLs
        config = etcdconf.check(self.read(CONFIG).decode(), membership.MULTI_NODE)
        nodes = etcdconf.members(self.manifest)
        self.assertEqual(config["name"], "a")
        self.assertEqual(config["initial-cluster"], ",".join("%s=%s" % (n, etcdconf.peer_url(nodes[n])) for n in nodes))
        self.assertEqual(config["initial-cluster-token"], "regalia-" + self.genesis[:32])
        # the epoch it rendered from, and each rendered binding's issued_at per member
        done = self.journal.get("etcd_render")
        self.assertEqual((done["state"], done["files"]), ("done", self.digests()))
        self.assertEqual(done["epoch"], 1)
        self.assertEqual(done["seen"], dict(ISSUED))
        self.assertNotIn("previous", done)
        self.assertIn("epoch 1", said)
        self.assertIn(config["initial-cluster"], said)

    def test_the_bundle_is_in_member_order_no_matter_the_order_of_the_file(self):
        self.write_pairs(nodes=("c", "a", "b"))
        self.render()
        self.assertEqual(self.read(BUNDLE).decode(), "".join(self.pems[n].strip() + "\n" for n in ("a", "b", "c")))
        etcdconf.check(self.read(CONFIG).decode(), membership.MULTI_NODE)

    def test_a_second_run_with_the_same_input_writes_nothing_new(self):
        self.render()
        before = self.digests()
        with open(self.pairs_path, "rb") as f:
            owner_file = f.read()
        with self.replaces() as order:
            self.render()
        self.assertEqual(order, [], "nothing new is written")
        self.assertEqual(self.digests(), before)
        with open(self.pairs_path, "rb") as f:
            self.assertEqual(f.read(), owner_file, "the owner's file is read, not written")
        self.assertEqual((len(self.sealed), len(self.signed)), (0, 0), "the step seals and signs nothing")
        self.assertEqual(self.journal.get("etcd_render")["seen"], dict(ISSUED))

    def test_a_missing_member_is_refused_and_writes_nothing(self):
        self.write_pairs(nodes=("a", "b"))
        with self.assertRaisesRegex(membership.Refused, "no certificate of c is bound by its signing key under epoch 1"):
            self.render()
        self.assertEqual((self.there(), self.sealed, self.signed, self.journal.state("etcd_render")), ([], [], [], None))

    def test_a_binding_that_does_not_verify_is_refused_and_writes_nothing(self):
        # a signature the node's signing key did not make
        bindings = dict(self.bindings)
        bindings["c"] = etcdconf.sign(etcdconf.binding("c", self.pems["c"], ISSUED["c"]),
                                      lambda raw: p256_sig(NODE_KEYS["a"], raw))
        self.write_pairs(bindings=bindings)
        with self.assertRaisesRegex(membership.Refused, "signature does not verify"):
            self.render()
        self.assertEqual((self.there(), self.journal.state("etcd_render")), ([], None))
        # a binding for another certificate than the one carried
        bindings = dict(self.bindings)
        bindings["c"] = etcdconf.sign(etcdconf.binding("c", self.pems["a"], ISSUED["c"]),
                                      lambda raw: p256_sig(NODE_KEYS["c"], raw))
        self.write_pairs(bindings=bindings)
        with self.assertRaisesRegex(membership.Refused, "the binding is for another certificate than c's"):
            self.render()
        self.assertEqual((self.there(), self.journal.state("etcd_render")), ([], None))

    def test_a_pair_for_a_node_the_manifest_does_not_name_is_refused(self):
        pems = dict(self.pems)
        pems["d"] = enrol._etcd_certificate(ec.generate_private_key(ec.SECP256R1()), "d")
        bindings = dict(self.bindings)
        bindings["d"] = etcdconf.sign(etcdconf.binding("d", pems["d"], ISSUED["a"]),
                                      lambda raw: p256_sig(NODE_KEYS["d"], raw))
        self.write_pairs(nodes=("a", "b", "c", "d"), pems=pems, bindings=bindings)
        with self.assertRaisesRegex(membership.Refused, "d has no signing key in the manifest at epoch 1"):
            self.render()
        self.assertEqual((self.there(), self.journal.state("etcd_render")), ([], None))

    def test_a_round_trip_above_the_cap_is_refused_and_writes_nothing(self):
        for rtt in (501, 0):
            with self.subTest(rtt):
                with self.assertRaisesRegex(membership.Refused, "the measured p99 round trip"):
                    self.render(rtt=rtt)
        self.assertEqual((self.there(), self.journal.state("etcd_render")), ([], None))

    def test_the_timings_come_from_the_round_trip(self):
        for rtt, beat, election in ((40, 100, 1000), (120, 120, 1200), (499, 500, 5000)):
            with self.subTest(rtt):
                self.render(rtt=rtt)
                config = etcdconf.check(self.read(CONFIG).decode(), membership.MULTI_NODE)
                self.assertEqual((config["heartbeat-interval"], config["election-timeout"]), (beat, election))

    def test_a_file_in_the_way_that_this_step_did_not_write_is_refused_and_left(self):
        for path in (BUNDLE, CONFIG):
            with self.subTest(path):
                os.makedirs(os.path.dirname(self.at(path)), exist_ok=True)
                with open(self.at(path), "wb") as f:
                    f.write(b"someone else's\n")
                with self.assertRaisesRegex(enrol.Refused, "%s is there and this step did not write it" % re.escape(path)):
                    self.render()
                self.assertEqual((self.read(path), self.there(), self.journal.state("etcd_render")),
                                 (b"someone else's\n", [path], None))
                os.unlink(self.at(path))

    def test_a_cut_run_is_finished_by_the_next_and_the_configuration_never_stands_alone(self):
        def crash_at(count):
            def crash(done):
                if done == count:
                    raise Crash()
            return crash

        cuts = [dict(before=crash_at(n)) for n in (0, 1)] + [dict(after=crash_at(n)) for n in (1, 2)]
        for i, cut in enumerate(cuts):
            with self.subTest("%d-%s" % (i, str(sorted(cut)))):
                shutil.rmtree(self.prefix)
                os.mkdir(self.prefix, 0o755)
                os.unlink(self.dir + "/journal.json")
                with self.replaces(**cut), self.assertRaises(Crash):
                    self.render()
                self.assertEqual(enrol.Journal(self.dir, "a").state("etcd_render"), "started")
                self.assertTrue(self.there() == [BUNDLE, CONFIG] or CONFIG not in self.there(),
                                "the configuration is written last, so a cut run leaves none, or the whole set")
                self.render()
                self.assertEqual((self.digests(), self.journal.state("etcd_render"), self.there()),
                                 (self.journal.get("etcd_render")["files"], "done", [BUNDLE, CONFIG]))

    def test_a_newer_binding_of_a_member_re_renders_the_bundle_and_rewrites_the_configuration_unchanged(self):
        """The slice-4 flow leans on this: the owner carries the member's new pair, the bundle re-renders from it,
        and both files are re-written, the configuration with its content unchanged because it names the bundle's
        path, not its content."""
        self.render()
        config_before = self.read(CONFIG)
        pems = dict(self.pems)
        pems["b"] = enrol._etcd_certificate(ec.generate_private_key(ec.SECP256R1()), "b")
        bindings = dict(self.bindings)
        bindings["b"] = etcdconf.sign(etcdconf.binding("b", pems["b"], LATER),
                                      lambda raw: p256_sig(NODE_KEYS["b"], raw))
        with self.replaces() as order:
            self.render(pairs=self.write_pairs(pems=pems, bindings=bindings, path=self.d + "/pairs-new.json"))
        self.assertEqual(order, [BUNDLE, CONFIG])
        self.assertEqual(self.read(BUNDLE).decode(), "".join(pems[n].strip() + "\n" for n in ("a", "b", "c")))
        self.assertEqual(self.read(CONFIG), config_before)
        done = self.journal.get("etcd_render")
        self.assertEqual((done["state"], done["files"]), ("done", self.digests()))
        self.assertEqual(done["seen"], {"a": ISSUED["a"], "b": LATER, "c": ISSUED["c"]})

    def test_a_rollback_to_a_binding_rendered_before_is_refused_and_the_files_stay(self):
        self.render()
        pems = dict(self.pems)
        pems["b"] = enrol._etcd_certificate(ec.generate_private_key(ec.SECP256R1()), "b")
        bindings = dict(self.bindings)
        bindings["b"] = etcdconf.sign(etcdconf.binding("b", pems["b"], LATER),
                                      lambda raw: p256_sig(NODE_KEYS["b"], raw))
        self.render(pairs=self.write_pairs(pems=pems, bindings=bindings, path=self.d + "/pairs-new.json"))
        before = self.digests()
        with self.assertRaisesRegex(membership.Refused, "older than the one rendered before"):
            self.render()
        self.assertEqual(self.digests(), before)

    def test_a_quarantined_member_s_seen_survives_and_its_older_binding_stays_refused_on_return(self):
        """A node that leaves the members (quarantine) keeps its newest rendered issued_at in the journal: on its
        return to ACTIVE, a binding older than what was rendered before it is still refused."""
        pems = dict(self.pems)
        pems["b"] = enrol._etcd_certificate(ec.generate_private_key(ec.SECP256R1()), "b")
        bindings = dict(self.bindings)
        bindings["b"] = etcdconf.sign(etcdconf.binding("b", pems["b"], LATER),
                                      lambda raw: p256_sig(NODE_KEYS["b"], raw))
        self.render(pairs=self.write_pairs(pems=pems, bindings=bindings, path=self.d + "/pairs-later.json"))
        m2 = manifest5(2, membership.digest(self.manifest), nodes4(b="QUARANTINED"))
        self.render(pairs=self.write_pairs(nodes=("a", "c"), path=self.d + "/pairs-quar.json"), manifest=m2)
        done = self.journal.get("etcd_render")
        self.assertEqual((done["state"], done["epoch"]), ("done", 2))
        self.assertEqual(done["seen"], {"a": ISSUED["a"], "b": LATER, "c": ISSUED["c"]},
                         "the quarantined member's rendered binding stays in seen, never dropped")
        self.assertNotIn("b=", json.loads(self.read(CONFIG))["initial-cluster"])
        # b returns to ACTIVE; only its ISSUED (older) binding is offered: refused, the files stand as rendered
        m3 = manifest5(3, membership.digest(m2), nodes4())
        before = self.digests()
        with self.assertRaisesRegex(membership.Refused, "the newest binding of b .* older than the one rendered before"):
            self.render(manifest=m3)
        self.assertEqual(self.digests(), before)

    def test_a_re_run_with_the_same_set_journals_the_newer_epoch_and_seen_without_writing(self):
        """The files are unchanged, but the record takes the newer epoch and the newer binding's issued_at: no write."""
        self.render()
        m2 = manifest5(2, membership.digest(self.manifest), nodes4())
        bindings = dict(self.bindings)
        bindings["b"] = etcdconf.sign(etcdconf.binding("b", self.pems["b"], LATER),
                                      lambda raw: p256_sig(NODE_KEYS["b"], raw))
        with self.replaces() as order:
            self.render(pairs=self.write_pairs(bindings=bindings, path=self.d + "/pairs-later.json"), manifest=m2)
        self.assertEqual(order, [], "the same set renders: nothing is written")
        done = self.journal.get("etcd_render")
        self.assertEqual((done["state"], done["epoch"]), ("done", 2))
        self.assertEqual(done["seen"], {"a": ISSUED["a"], "b": LATER, "c": ISSUED["c"]})

    def test_a_carried_certificate_with_a_block_or_text_around_it_is_refused_before_anything_is_written(self):
        """The owner's file is untrusted text: a certificate carried with a private key block after it, or text
        before it, is refused, and the binding's cert_sha256 (over the DER) does not save it."""
        key_block = "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBg\n-----END PRIVATE KEY-----\n"
        for label, text in (("a private key block after it", self.pems["b"] + key_block),
                           ("text before it", "operator's note\n" + self.pems["b"])):
            with self.subTest(label):
                pems = dict(self.pems)
                pems["b"] = text
                self.write_pairs(pems=pems)                    # the binding is for the certificate; the extra bytes change nothing
                with self.assertRaisesRegex(membership.Refused, "the one certificate and nothing else"):
                    self.render()
                self.assertEqual((self.there(), self.sealed, self.signed, self.journal.state("etcd_render")),
                                 ([], [], [], None))

    def test_a_carried_certificate_with_whitespace_around_it_is_rendered_canonical(self):
        pems = dict(self.pems)
        pems["b"] = "   \n" + self.pems["b"] + "\n  \n"        # only whitespace around the one certificate
        self.write_pairs(pems=pems)
        self.render()
        self.assertEqual(self.read(BUNDLE).decode(),
                         "".join(p.strip() + "\n" for p in (self.pems["a"], self.pems["b"], self.pems["c"])))
        self.assertNotIn(b"PRIVATE KEY", self.read(BUNDLE), "the bundle holds only public certificates")
        self.assertEqual(self.journal.get("etcd_render")["seen"], dict(ISSUED))

    def test_a_single_node_manifest_is_refused_and_writes_nothing(self):
        with self.assertRaisesRegex(enrol.Refused, "the render step is the multi-node one"):
            self.render(manifest=single5(1, ""))
        self.assertEqual((self.there(), self.journal.state("etcd_render")), ([], None))

    def test_a_manifest_before_schema_v4_is_refused_and_writes_nothing(self):
        """Its members carry no signing key, so no binding verifies under it."""
        from tests.test_baremetal_heartbeat import manifest as lab
        with self.assertRaisesRegex(enrol.Refused, "no manifest before v4 carries a signing key"):
            self.render(manifest=lab())
        self.assertEqual((self.there(), self.journal.state("etcd_render")), ([], None))


class TheCommand(TheRender):
    """`enrol render --pairs FILE --rtt N`, for a host whose commit has finished."""

    def again(self, **kw):
        store = types.SimpleNamespace(load=lambda: self.manifest,
                                      envelopes=lambda after_epoch=0: [{"manifest": self.manifest}])
        here = types.SimpleNamespace(store=lambda: store, tcti="device:/dev/tpmrm1")
        with mock.patch.object(enrol, "_bundle", lambda directory: {"node_id": "a"}), \
                mock.patch.object(node, "load", lambda path: self.assertEqual(path, self.prefix + enrol.stored(enrol.NODE_JSON))), \
                mock.patch.object(node, "Node", lambda cfg, run: here):
            enrol.render_again(self.dir, self.pairs_path, 120, run=None, prefix=self.prefix, out=io.StringIO(), **kw)

    def test_it_renders_from_the_node_s_own_verified_store(self):
        self.journal.done("heartbeat_first")
        self.again()
        self.assertEqual(self.there(), [BUNDLE, CONFIG])
        self.assertIn(self.genesis[:32], json.loads(self.read(CONFIG))["initial-cluster-token"])

    def test_a_host_whose_commit_has_not_finished_is_refused(self):
        with self.assertRaisesRegex(enrol.Refused, "run `enrol commit` first"):
            self.again()
        self.assertEqual(self.there(), [])

    def test_the_command_line(self):
        calls = []
        with mock.patch.object(enrol, "render_again", lambda directory, pairs, rtt: calls.append((directory, pairs, rtt))):
            with mock.patch.object(enrol.os, "geteuid", lambda: 1000), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(enrol.main(["render", "--pairs", "p.json", "--rtt", "120"]), 2)
            self.assertEqual(calls, [])
            with mock.patch.object(enrol.os, "geteuid", lambda: 0):
                self.assertEqual(enrol.main(["render", "--pairs", "p.json", "--rtt", "120"]), 0)
                self.assertEqual(enrol.main(["render", "--pairs", "p.json", "--rtt", "120",
                                             "--enrol-dir", self.dir]), 0)
        self.assertEqual(calls, [(enrol.ENROL_DIR, "p.json", 120), (self.dir, "p.json", 120)])

    def test_the_help_names_the_inputs_and_no_option_chooses_a_seal(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            enrol.main(["render", "--help"])
        help_text = out.getvalue()
        self.assertIn("--pairs", help_text)
        self.assertIn("--rtt", help_text)
        self.assertNotIn("--seal", help_text)


if __name__ == "__main__":
    unittest.main()
