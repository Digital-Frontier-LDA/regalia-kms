"""Making a chain bundle (regalia-kms-fvg): `recover export` on each other node, and `owner.py countersign` off the nodes; and
`owner.py sign-recovery` taking the peer's export for the one-peer path (#387). What comes out is judged by the same verifier
the recovering node uses. The nodes' TPM keys and the owner's tokens are software keys here."""
import contextlib
import functools
import hashlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import types
import unittest
import unittest.mock

from deploy.baremetal import chainbundle, membership as m, node as node_module, owner, recover
import tests.test_baremetal_chainbundle as cb
from tests.test_baremetal_heartbeat import FakeTpm
from tests.test_baremetal_membership import ROOT, ROOT_PUB
from tests.test_baremetal_membership_v4 import K_A, NODE_KEYS, OWNER_KEYS, STRANGER, ed25519, manifest4, nodes4, p256_sig, typed
from tests.test_baremetal_membership_v5 import single5
from tests.test_baremetal_recover import Key

T0 = cb.T0
SITE = "site-b"                                                  # the recovering node's
TOKEN = ["--module", "/nonexistent.so", "--serial", "1"]


class Making(cb.Case):
    """Node b recovers; a and c hold the same chain of three epochs."""

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.session_id = recover.session_id(self.session)
        self.record = [{"epoch": 1, "digest": m.digest(self.m1), "verified": True}, {"epoch": 2, "digest": m.digest(self.m2), "verified": True}]
        self.token, self.shown, self.signed_by_node = Key(cb.BUNDLE_KEY), [], []

    def node(self, name="a", chain=None, manifest=None):
        """What export uses of a node.Node: its published chain, and the manifest its anchor agrees with."""
        chain = self.chain if chain is None else chain
        directory = os.path.join(self.d, name)
        os.makedirs(directory, exist_ok=True)
        pathlib.Path(directory, "chain.json").write_bytes(m.canonical(chain))
        return types.SimpleNamespace(node_id=name, cfg={"root_key": ROOT_PUB}, path=lambda what: os.path.join(directory, what),
                                     manifest=lambda **kw: chain[-1]["manifest"] if manifest is None else manifest)

    def signer(self, key):
        def sign(message):
            self.signed_by_node.append(message)
            return p256_sig(key, message)
        return sign

    def export(self, name="a", key=None, node=None, now=T0 + 30, **kw):
        args = dict(site_id=SITE, target="b", purpose="recover", session=self.session_id, issued=T0)
        args.update(kw)
        return recover.export(node or self.node(name), sign=self.signer(key or NODE_KEYS[name]), now=lambda: now, **args)

    def typing(self, line=None):
        def confirm(text):
            self.shown.append(text)
            return text.rsplit("Type exactly: ", 1)[1].split("\n", 1)[0] if line is None else line
        return confirm

    def countersign(self, raw, line=None, **kw):
        args = dict(root_key=ROOT_PUB, record_lines=self.record, purpose="recover", node_id="b", session=self.session_id, issued=T0,
                    open_signer=lambda: self.token, confirm=self.typing(line), say=lambda text: None)
        args.update(kw)
        return owner.countersign(raw, **args)

    def altered(self, raw, sign_as=None, **change):
        """The export `raw` with its statement changed and, with `sign_as`, signed again by that key."""
        doc = json.loads(raw)
        doc["statement"].update(change)
        if sign_as is not None:
            doc["peer_sig"] = p256_sig(sign_as, chainbundle.message("peer", doc["statement"]))
        return m.canonical(doc)


class Export(Making):
    def test_what_two_nodes_export_and_the_owner_countersigns_is_what_the_node_takes(self):
        for purpose in ("recover", "reanchor"):
            with self.subTest(purpose):
                raws = [self.countersign(self.export(name, purpose=purpose), purpose=purpose) for name in ("a", "c")]
                agreed = self.verify(*raws, purpose=purpose, last_known=self.m2, counter=3, records=[(3, m.digest(self.m3))])
                self.assertEqual((agreed.epoch, agreed.exporters, agreed.chain), (3, ("a", "c"), self.chain))

    def test_an_export_is_no_bundle_until_the_owner_signed_it(self):
        raw = self.export()
        self.refused("fields mismatch", self.verify, raw)
        with self.assertRaises(m.Refused):                           # nor does a bundle pass for an export
            self.countersign(self.countersign(raw))

    def test_the_session_s_age_is_judged_by_this_node_s_own_time(self):
        self.export(now=T0 + recover.SESSION_TTL)
        signed = len(self.signed_by_node)
        for now in (T0 + recover.SESSION_TTL + 1, T0 - 1):
            with self.subTest(now - T0):
                self.refused("the recovery session is", self.export, now=now)
        self.assertEqual(len(self.signed_by_node), signed)           # refused before the key is used

    def test_nothing_is_exported_that_the_other_side_would_refuse(self):
        quarantined = self.signed(self.m1, self.m2, manifest4(3, m.digest(self.m2), nodes4(a="QUARANTINED"), issued_at="2026-10-04T11:00:00Z"))
        for label, reason, args in (                                  # a chain is published in its own case: all of them use one file
                ("the node itself", "its own recovery", lambda: {"target": "a"}),
                ("a node the chain does not have", "d is not a node of", lambda: {"target": "d"}),
                ("this node may not authorize", "a may not authorize", lambda: {"node": self.node(chain=quarantined)}),
                ("a single-node chain", "single-node", lambda: {"node": self.node(chain=self.signed(single5(1, "")))}),
                ("another key than the manifest's", "peer bundle signature", lambda: {"key": STRANGER}),
                ("another purpose", "purpose is one of", lambda: {"purpose": "recount"}),
                ("no site", "site_id is malformed", lambda: {"site_id": ""}),
                ("no boot in the session", "the session is", lambda: {"session": cb.NONCE}),
                ("a short nonce", "nonce", lambda: {"session": "0f:boot-1"})):
            with self.subTest(label):
                self.refused(reason, self.export, **args())

    def test_the_published_chain_is_the_one_the_tpm_agrees_with(self):
        """node.manifest() judges the published chain against the anchor; the file is then read again for its bytes."""
        self.refused("changed while it was read", self.export, node=self.node(manifest=self.m2))

    def command(self, node, out, said, uid=0):
        """`recover export` on `node`, to the file `out`: its status."""
        argv = ["export", "--config", "/etc/regalia/node.json", "--site", SITE, "--node-id", "b", "--purpose", "recover",
                "--session", self.session_id, "--session-issued", str(T0), "--out", out]
        with unittest.mock.patch("os.geteuid", return_value=uid), unittest.mock.patch("deploy.baremetal.node.load", return_value=node.cfg), \
                unittest.mock.patch("deploy.baremetal.node.Node", return_value=node), \
                unittest.mock.patch("deploy.baremetal.node.node_beat_signer",
                                    return_value=types.SimpleNamespace(_sign=self.signer(NODE_KEYS["a"]))), \
                unittest.mock.patch.object(recover, "_authenticated_now", return_value=T0 + 30), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            return recover.main(argv)

    def anchored(self, published):
        """Node a with its own manifest() over a TPM anchor whose counter is at 3 and whose record is still at 2 (it stopped, or
        is about to write it), and the first `published` manifests in its published chain."""
        hw = m.HighWater("0x1500016", lock_path=self.d + "/hw.lock", run=FakeTpm())
        hw.define()
        digests = [m.digest(manifest) for manifest in (self.m1, self.m2, self.m3)]
        hw.anchor(2, lambda epoch: digests[epoch - 1] if epoch else m.HighWater.ZERO)
        self.assertEqual(hw._write("nvincrement", hw.index).returncode, 0)
        self.assertEqual((hw.value(), hw._record()), (3, (2, digests[1])))
        node = self.node(chain=self.chain[:published])
        node.anchor = lambda **kw: hw
        node.manifest = functools.partial(node_module.Node.manifest, node, patience=0)
        return node

    def test_a_chain_that_ends_below_this_node_s_own_counter_is_not_signed(self):
        """The node accepted epoch 3 and its published chain still ends at 2. Its services may go on with 2 for that moment; an
        export would give another node, as this one's newest, a chain without the change."""
        node, out, said = self.anchored(published=2), os.path.join(self.d, "a.export.json"), io.StringIO()
        self.assertEqual(node.manifest(), self.m2)
        self.refused("ends at epoch 2, below this node's TPM counter 3", self.export, node=node)
        self.assertEqual(self.command(node, out, said), 1, said.getvalue())
        self.assertIn("ends at epoch 2, below this node's TPM counter 3", said.getvalue())
        self.assertFalse(os.path.exists(out))
        self.assertEqual(self.signed_by_node, [])

    def test_once_the_chain_reaches_the_counter_it_is_signed(self):
        """The record may still be one behind: the chain holds its manifest too."""
        doc = json.loads(self.export(node=self.anchored(published=3)))
        self.assertEqual((doc["statement"]["epoch"], doc["statement"]["tip_digest"]), (3, m.digest(self.m3)))

    def test_the_second_read_of_the_anchor_is_held_to_the_counter_too(self):
        """A CONFLICT may be a commit racing the read, so the anchor is read once more: by then the counter may have moved."""
        for counter, reason in ((3, "below this node's TPM counter 3"), (2, None)):
            with self.subTest(counter):
                anchor = types.SimpleNamespace(verify=unittest.mock.Mock(side_effect=[m.Refused("CONFLICT: a commit raced the read"), counter]))
                node = self.node(chain=self.chain[:2])
                node.anchor = lambda anchor=anchor, **kw: anchor
                node.manifest = functools.partial(node_module.Node.manifest, node, patience=0)
                if reason is None:
                    self.assertEqual(json.loads(self.export(node=node))["statement"]["epoch"], 2)
                else:
                    self.refused(reason, self.export, node=node)
                    self.assertEqual(self.signed_by_node, [])
                self.assertEqual(anchor.verify.call_count, 2)

    def test_the_command_writes_a_new_file_and_prints_what_to_do_with_it(self):
        out, said, node = os.path.join(self.d, "a.export.json"), io.StringIO(), self.node()
        run = functools.partial(self.command, node, out, said)
        self.assertEqual(run(uid=1000), 2)
        self.assertFalse(os.path.exists(out))
        self.assertEqual(run(), 0, said.getvalue())
        written = pathlib.Path(out).read_bytes()
        doc, _ = chainbundle.opened(written, root_key=ROOT_PUB, target="b", purpose="recover", session=self.session)
        self.assertEqual((doc["statement"]["site_id"], doc["statement"]["exporter"], doc["chain"]), (SITE, "a", self.chain))
        self.assertIn("countersign", said.getvalue())
        self.assertEqual(run(), 1)                                   # a file that is there is never written over
        self.assertEqual(pathlib.Path(out).read_bytes(), written)

    def test_the_session_command_prints_the_site_the_export_needs(self):
        node, said = self.node("b"), io.StringIO()
        node.cfg["run_dir"], node.site = self.d, {"site": SITE}
        with unittest.mock.patch("os.geteuid", return_value=0), unittest.mock.patch("deploy.baremetal.node.load", return_value=node.cfg), \
                unittest.mock.patch("deploy.baremetal.node.Node", return_value=node), \
                unittest.mock.patch.object(recover, "new_session", return_value=self.session), \
                unittest.mock.patch.object(recover, "_authenticated_now", return_value=T0), contextlib.redirect_stdout(said):
            self.assertEqual(recover.main(["session", "--config", "/etc/regalia/node.json"]), 0)
        self.assertIn("SESSION %s ISSUED %d SITE %s " % (self.session_id, T0, SITE), said.getvalue())


class Countersign(Making):
    def test_it_shows_what_is_signed_and_the_operator_types_it(self):
        raw = self.export()
        self.countersign(raw)
        text = self.shown[0]
        for part in ("a", "b", SITE, "epoch 3", m.digest(self.m3), self.session_id, "a LOWER BOUND", 'policy_version: "p1" -> "p2"',
                     hashlib.sha256(bytes.fromhex(typed(cb.BUNDLE_KEY)["key"])).hexdigest()):
            self.assertIn(part, text)
        self.assertIn("countersign a for b recover 3 %s\n" % m.digest(self.m3)[:8], text)
        self.assertEqual(self.token.signed, [chainbundle.message("owner", json.loads(raw)["statement"])])

    def test_nothing_is_signed_for_another_operation(self):
        """The operator gives what the RECOVERING node's console printed; the export must say the same."""
        raw = self.export()
        for label, args in (("another node", {"node_id": "c"}), ("another purpose", {"purpose": "reanchor"}),
                            ("another nonce", {"session": "1e" * 16 + ":boot-1"}), ("another boot", {"session": cb.NONCE + ":boot-0"}),
                            ("another time", {"issued": T0 + 1})):
            with self.subTest(label):
                self.refused("not this operation's", self.countersign, raw, **args)
        self.refused("is not this countersignature's", self.countersign, raw, line="yes")
        self.assertEqual(self.token.signed, [])

    def test_the_peer_s_signature_and_chain_are_checked_first(self):
        raw = self.export()
        for label, reason, bad in (
                ("not the peer's key", "peer bundle signature", self.altered(raw, sign_as=STRANGER)),
                ("another node's key", "peer bundle signature", self.altered(raw, sign_as=NODE_KEYS["c"])),
                ("renamed", "peer bundle signature", self.altered(raw, exporter="c")),
                ("the recovering node itself", "its own recovery", self.altered(raw, sign_as=NODE_KEYS["b"], exporter="b")),
                ("another tip", "not its chain's tip", self.altered(raw, sign_as=NODE_KEYS["a"], epoch=2, tip_digest=m.digest(self.m2))),
                ("another chain", "is not over the chain", self.altered(raw, sign_as=NODE_KEYS["a"], chain_sha256="ab" * 32)),
                ("cut", "", raw[:-1])):
            with self.subTest(label):
                self.refused(reason, self.countersign, bad)
        with self.assertRaises(m.Refused):
            self.countersign(raw, root_key=typed(STRANGER)["key"])
        self.assertEqual((self.token.signed, self.shown), ([], []))

    def test_the_signing_record_is_a_floor(self):
        raw = self.export()
        later = manifest4(4, m.digest(self.m3), nodes4(), issued_at="2026-10-04T12:00:00Z")
        fork = manifest4(2, m.digest(self.m1), nodes4(), issued_at="2026-10-04T10:30:00Z")
        for reason, lines in (("below what this machine signed (epoch 4)", [{"epoch": 4, "digest": m.digest(later), "verified": True}]),
                              ("does not hold, at epoch 2, the manifest this machine signed", [{"epoch": 2, "digest": m.digest(fork), "verified": True}]),
                              ("no verified signature", [{"epoch": 3, "digest": m.digest(self.m3), "verified": False}])):
            with self.subTest(reason):
                self.refused(reason, self.countersign, raw, record_lines=lines)
        self.assertEqual(self.token.signed, [])

    def test_a_key_with_another_role_does_not_countersign(self):
        """The node would refuse it too; here it is said while the right token can still be plugged in."""
        raw = self.export()
        for label, key in (("an approval key", OWNER_KEYS[0]), ("a node's", NODE_KEYS["c"]), ("the anchor policy key", K_A), ("the root", ROOT)):
            with self.subTest(label):
                token = types.SimpleNamespace(public=lambda key=key: typed(key)["key"], sign=lambda message: self.fail("signed"))
                self.refused("already has another role", self.countersign, raw, open_signer=lambda: token)
        self.assertEqual(self.shown, [])

    def test_a_token_that_signs_wrongly_gives_no_bundle(self):
        token = types.SimpleNamespace(public=self.token.public, sign=ed25519(78).sign)
        self.refused("owner bundle signature", self.countersign, self.export(), open_signer=lambda: token)


class OwnerCommands(Making):
    """owner.py's command lines, off the nodes."""

    def main(self, op, export, out, extra=(), key=None, purpose="recover", says=None):
        argv = [op, "--root-key", ROOT_PUB, "--record", os.path.join(self.d, "record.jsonl"), "--purpose", purpose, "--node-id", "b",
                "--session", self.session_id, "--session-issued", str(T0), "--out", out, *TOKEN, *extra]
        if export is not None:
            path = os.path.join(self.d, "given.json")
            pathlib.Path(path).write_bytes(export)
            argv += ["--export", path]
        said = io.StringIO()

        def typed_line(prompt):
            return said.getvalue().rsplit("Type exactly: ", 1)[1].split("\n", 1)[0] if says is None else says
        with unittest.mock.patch.object(owner, "off_the_nodes"), \
                unittest.mock.patch("deploy.baremetal.cardrecord.read_signing_record", return_value=self.record), \
                unittest.mock.patch("deploy.baremetal.p11sign.Pkcs11Signer", return_value=key or self.token), \
                unittest.mock.patch("deploy.baremetal.keyfd.tty_line", side_effect=typed_line), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            return owner.main(argv), said.getvalue()

    def test_countersign_writes_a_bundle_the_node_takes(self):
        raws = []
        for name in ("a", "c"):
            out = os.path.join(self.d, name + ".bundle.json")
            status, said = self.main("countersign", self.export(name), out)
            self.assertEqual(status, 0, said)
            raws.append(pathlib.Path(out).read_bytes())
        self.assertEqual(self.verify(*raws).exporters, ("a", "c"))
        status, said = self.main("countersign", self.export("c"), out)      # never over a file that is there
        self.assertEqual((status, pathlib.Path(out).read_bytes()), (1, raws[1]), said)

    def test_a_refused_countersign_writes_nothing(self):
        out = os.path.join(self.d, "never.json")
        self.assertEqual(self.main("countersign", self.export(), out, says="no")[0], 1)
        self.assertEqual(self.main("countersign", self.export()[:-1], out)[0], 1)
        self.assertFalse(os.path.exists(out))

    def test_sign_recovery_takes_the_peer_s_name_from_its_signed_export(self):
        for purpose in ("recover", "reanchor"):
            with self.subTest(purpose):
                out = os.path.join(self.d, purpose + ".json")
                status, said = self.main("sign-recovery", self.export(purpose=purpose), out, key=Key(OWNER_KEYS[0]), purpose=purpose)
                self.assertEqual(status, 0, said)
                self.assertIn("%s b from a 3 %s no collector" % (purpose, m.digest(self.m3)[:8]), said)
                signed = json.loads(pathlib.Path(out).read_bytes())
                self.assertEqual(signed["statement"]["peer"], "a")
                recover.verify_owner(self.m3, signed, purpose, "b", self.session_id, T0 + 60, peer="a")

    def test_sign_recovery_signs_nothing_over_an_export_that_does_not_hold(self):
        out, token, raw = os.path.join(self.d, "never.json"), Key(OWNER_KEYS[0]), self.export()
        chain = os.path.join(self.d, "chain.json")
        pathlib.Path(chain).write_bytes(m.canonical(self.chain))
        for label, reason, export, extra in (
                ("a name the peer did not sign", "peer bundle signature", self.altered(raw, exporter="c"), ()),
                ("another session", "not this operation's", self.altered(raw, sign_as=NODE_KEYS["a"], nonce="1e" * 16), ()),
                ("a bare chain, which says nobody", "names that peer", None, ("--chain", chain)),
                ("both", "--export or --chain", raw, ("--chain", chain)),
                ("neither", "--export or --chain", None, ())):
            with self.subTest(label):
                status, said = self.main("sign-recovery", export, out, extra=extra, key=token)
                self.assertEqual(status, 1, said)
                self.assertIn(reason, said)
        self.assertEqual(token.signed, [])
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
