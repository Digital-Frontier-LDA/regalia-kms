"""The owner's co-signature of a heartbeat for a hand recovery (#199 step 4a, deploy/baremetal/owner.py): proposed and
signed by the node as regalia-sync, shown and confirmed before the owner's key signs, and taken into the node's
Freshness under the owner's one-hour cap. Each node is beat's test node (a fake TPM and a software signing key); the
owner's key is a software Ed25519 key standing in for the YubiKey (Pkcs11Signer's Ed25519 path is tested against
SoftHSM in test_baremetal_p11sign)."""
import contextlib
import hashlib
import json
import unittest
import unittest.mock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from deploy.baremetal import heartbeat as hb
from deploy.baremetal import membership as m
from deploy.baremetal import owner, recover, trails
from tests.test_baremetal_beat import Case
from tests.test_baremetal_membership_v4 import OWNER_KEYS, STRANGER, manifest4, nodes4, pub
from tests.test_baremetal_membership_v5 import MULTI, manifest5, single5


class FakeStore:
    def __init__(self, case):
        self.case = case

    def load(self):
        return self.case.man


class FakeNode:
    """What owner.propose and owner.accept use of a node.Node."""

    def __init__(self, case, node_id):
        self.case, self.node_id, self.parts = case, node_id, case.nodes[node_id]

    def store(self):
        return FakeStore(self.case)

    def freshness(self):
        return self.parts.freshness

    def clock(self):
        return self.case.clock


class OwnerKey:
    """A stand-in for p11sign.Pkcs11Signer(alg="ed25519"): public() needs no PIN; every sign() is counted."""

    def __init__(self, key):
        self.key, self.signed = key, []

    def public(self):
        return pub(self.key)

    def sign(self, message):
        self.signed.append(message)
        return self.key.sign(message)


class Owner(Case):
    def setUp(self):
        super().setUp()
        self.a = FakeNode(self, "a")
        self.key = OwnerKey(OWNER_KEYS[1])
        self.typed, self.said = None, []

    def confirm(self, text):
        self.said.append(text)
        return self.typed

    def proposed(self):
        return owner.propose(self.a, self.nodes["a"].signer, self.events.append)

    def test_a_node_opened_by_hand_and_the_owner_make_a_heartbeat_for_an_hour(self):
        proposal = self.proposed()
        body = proposal["heartbeat"]
        self.assertEqual((body["sequence"], hb.parse_time(body["expires_at"], "e") - hb.parse_time(body["issued_at"], "i")), (1, 3600))
        _, digest = owner.shown(body)
        self.typed = "%d %s" % (body["epoch"], digest[:8].upper())
        envelope = owner.owner_sign(proposal, self.man, lambda: self.key, self.confirm, say=self.said.append)
        self.assertIn("SHA-256 %s" % digest, self.said[0])
        self.assertEqual([s["party"] for s in envelope["signatures"]], ["a", m.OWNER])
        self.assertEqual(owner.accept(self.a, envelope, self.events.append), 3600)
        self.assertEqual(self.nodes["a"].freshness.held(), envelope)
        # the other two take it from a by pull, as any heartbeat
        for n in ("b", "c"):
            self.nodes[n].freshness.accept(envelope, self.man)
        self.assertEqual([(e["event"], e["outcome"]) for e in self.events], [("owner-beat-propose", "ALLOW"), ("owner-beat", "ALLOW")])

    def test_nothing_is_signed_unless_the_operator_typed_this_heartbeat(self):
        proposal = self.proposed()
        body = proposal["heartbeat"]
        _, digest = owner.shown(body)
        for typed in (None, "", "%d" % body["epoch"], "%d %s" % (body["epoch"] + 1, digest[:8]), "%d %s" % (body["epoch"], digest[1:9]),
                      "%d %s" % (body["epoch"], digest[:7]), "%d %s extra" % (body["epoch"], digest[:8])):
            with self.subTest(typed=typed):
                self.typed = typed
                self.refused("are not this heartbeat's: nothing is signed", owner.owner_sign, proposal, self.man, lambda: self.key, self.confirm)
        self.assertEqual(self.key.signed, [])

    def test_a_key_that_is_not_the_owners_is_refused_before_anything_is_shown(self):
        proposal = self.proposed()
        stranger = OwnerKey(STRANGER)
        self.refused("is not one of the manifest's owner_keys: nothing is signed", owner.owner_sign, proposal, self.man, lambda: stranger, self.confirm)
        self.assertEqual((self.said, stranger.signed), ([], []))
        later = manifest4(2, m.digest(self.man), nodes4())
        self.refused("is not for this node's current manifest (epoch 2)", owner.owner_sign, proposal, later, lambda: self.key, self.confirm)

    def test_the_node_takes_only_its_own_proposal_with_the_owner_and_never_beyond_the_hour(self):
        proposal = self.proposed()
        body = proposal["heartbeat"]
        sig = {"party": m.OWNER, "key": self.key.public(), "sig": self.key.key.sign(hb.DOMAIN + m.canonical(body)).hex()}
        for reason, signatures in (("in that order", [sig] + proposal["signatures"]), ("in that order", proposal["signatures"])):
            with self.subTest(reason):
                self.refused(reason, owner.accept, self.a, dict(proposal, signatures=signatures), self.events.append)
        self.assertEqual(self.events[-1]["outcome"], "DENY")
        # a six-hour body with the owner's signature: the cap is heartbeat.verify's, whatever was proposed
        long = dict(body, sequence=2, expires_at=owner.beat.stamp(hb.parse_time(body["issued_at"], "i") + 21600))
        mine = self.nodes["a"].signer(long, self.man)
        theirs = {"party": m.OWNER, "key": self.key.public(), "sig": self.key.key.sign(hb.DOMAIN + m.canonical(long)).hex()}
        self.refused("a heartbeat the owner signed lives at most 3600 s", owner.accept, self.a, {"heartbeat": long, "signatures": [mine, theirs]},
                     self.events.append)
        self.assertIsNone(self.nodes["a"].freshness.held())

    def test_only_a_counting_node_under_v4_proposes(self):
        self.man = manifest4(1, "", nodes4(a="QUARANTINED"))
        self.refused("a does not count toward heartbeat_signers", self.proposed)
        self.man = dict(self.man, schema=m.SCHEMA)
        self.refused("only under a regalia.membership/v4 manifest", self.proposed)
        self.assertEqual(self.nodes["a"].signing.value(), 0)

    def test_a_rule_that_does_not_name_the_owner_is_refused_and_a_v5_rule_that_does_proposes(self):
        # decision Q2 (regalia-kms-dx7): a single-node node signs its own heartbeats, {1, [n]}; the owner's beat is refused
        self.man = single5(1, "", nodes4(b="RETIRED", c="RETIRED"))
        m.validate(self.man)   # a valid single-node manifest: the refusal below is the owner rule's, not the format's
        self.assertEqual(self.man["heartbeat_signers"], {"threshold": 1, "parties": ["a"]})
        self.refused("the owner co-signs heartbeats only when heartbeat_signers names the owner: under epoch 1", self.proposed)
        self.assertEqual(self.nodes["a"].signing.value(), 0)
        self.man = manifest5(1, "", nodes4(), MULTI)
        self.assertEqual(self.proposed()["heartbeat"]["sequence"], 1)


class SingleNodeRecovery(unittest.TestCase):
    """sign_recovery under a single-node tip (docs/design/single-node.md 4.7): the collector is mandatory,
    the statement is v2 with collector_epoch, and for recount also collector_sequence."""

    def setUp(self):
        import tests.test_baremetal_membership_v5 as v5
        from tests.test_baremetal_membership import ROOT, ROOT_PUB, sign
        import deploy.baremetal.membership as mm
        self.v5 = v5
        self.ROOT = ROOT
        self.ROOT_PUB = ROOT_PUB
        self._sign_fn = sign
        self.key = OwnerKey(OWNER_KEYS[0])
        # a single-node chain at epoch 3, root-signed, with the owner key in owner_keys
        self.chain = []
        cur = None
        for e in range(1, 4):
            man = v5.single5(e, mm.digest(cur) if cur else "")
            man["owner_keys"] = [{"alg": "ed25519", "key": pub(OWNER_KEYS[0])}]
            env = self._sign_fn(man, ROOT)
            cur = mm.accept(cur, env, ROOT_PUB)
            self.chain.append(env)
        self.record = [{"epoch": 1, "digest": mm.digest(self.chain[0]["manifest"]), "verified": True}]
        self.now = 1000
        self.issued = 1000
        self.typed = None
        self.said = []

    def confirm(self, text):
        self.said.append(text)
        return self.typed

    def refused(self, reason, fn, *args, **kw):
        import deploy.baremetal.membership as mm
        with self.assertRaises(mm.Refused) as caught:
            fn(*args, **kw)
        self.assertIn(reason, str(caught.exception))

    def beat_witness(self, collector, sequences, stream, identity="id" * 32, T0=1790000000, epoch=None):
        """A verified collector receipt over a beat-propose export (no mocks): what witness_epoch and
        witness_sequence run against in the derivation tests. The epoch the witness holds is `epoch`
        (default: the highest sequence, as in the single-witness test)."""
        top = epoch if epoch is not None else max(sequences)
        return self.witness_of(collector, [{"event": "beat-propose", "outcome": "ALLOW", "sequence": sequence, "epoch": top}
                                           for sequence in sequences], stream, identity, T0)

    def witness_of(self, collector, events, stream="site-a.sync", identity="id" * 32, T0=1790000000):
        """A verified collector receipt over an export of `events`, the lines of one trail."""
        out, chain = [], trails.LINE_CHAIN_START
        for i, event in enumerate(events):
            line = json.dumps(dict(event, at=T0 + i), sort_keys=True)
            raw = line.encode() + b"\n"
            out.append({"sequence": i + 1, "detail": {"line": line, "line_sha256": hashlib.sha256(raw).hexdigest()}})
            chain = trails.line_chain(chain, raw)
        preimage = ("%s\n%s\n%s\n%d\n%s\n%s\n%s" % (trails.RECEIPT_DOMAIN, identity, stream, len(out),
                                                   "e" * 64, hashlib.sha256(raw).hexdigest(), chain)).encode()
        receipt = {"sequence": len(out), "event_hash": "e" * 64,
                   "line_sha256": hashlib.sha256(raw).hexdigest(), "line_chain": chain,
                   "signature": collector.sign(preimage).hex()}
        return (out, receipt, [pub(collector)], identity, stream)

    def do_sign(self, purpose="recover", witnesses=None, collector_sequence=None, counter_epoch=None):
        self.typed = None
        self.said = []
        from deploy.baremetal import recover
        tip = recover.verify_chain(self.chain, self.ROOT_PUB)
        want = "%s a 3 %s" % (purpose, m.digest(tip)[:8])
        # under single-node, the "no collector" suffix is absent
        self.typed = want
        if witnesses:
            mock_ctx = contextlib.ExitStack()
            mock_ctx.enter_context(
                unittest.mock.patch("deploy.baremetal.recover.witness_epoch", return_value=1))
            # witness_sequence is called for recount; for recover/reanchor it is not, so patch it
            # to return 7: a witnessed sequence of 0 is refused
            mock_ctx.enter_context(
                unittest.mock.patch("deploy.baremetal.recover.witness_sequence", return_value=7))
        else:
            mock_ctx = contextlib.ExitStack()
            mock_ctx.enter_context(
                unittest.mock.patch("deploy.baremetal.recover.witness_epoch",
                                    side_effect=AssertionError("should not be called")))
            mock_ctx.enter_context(
                unittest.mock.patch("deploy.baremetal.recover.witness_sequence",
                                    side_effect=AssertionError("should not be called")))
        with mock_ctx:
            return owner.sign_recovery(self.chain, self.ROOT_PUB, self.record, purpose, "a", "s-1",
                                       lambda: self.key, self.confirm, self.now,
                                       witnesses=witnesses, counter_epoch=counter_epoch,
                                       say=self.said.append, issued=self.issued,
                                       collector_sequence=collector_sequence)

    def test_single_node_requires_witness(self):
        """Under single-node the collector is mandatory: no witness, no statement."""
        from deploy.baremetal import membership as mm
        self.assertRaisesRegex(mm.Refused, "audit collector is mandatory",
                               self.do_sign, "recover", witnesses=None)
        self.assertEqual(self.key.signed, [])

    def test_single_node_statement_has_collector_epoch(self):
        """Under single-node with a witness, the statement is v2 and carries collector_epoch."""
        from deploy.baremetal import recover
        signed = self.do_sign("recover", witnesses=[(None, None, None, None, "site-a.sync")])
        st = signed["statement"]
        self.assertIn("collector_epoch", st)
        self.assertEqual(st["collector_epoch"], 1)
        # v2 prefix
        msg = recover.message(st)
        self.assertIn(b"v2", msg)

    def test_single_node_recount_requires_collector_sequence(self):
        """A recount statement under single-node derives collector_sequence from the witness
        (the do_sign helper mocks witness_sequence to return 7, so the statement carries 7)."""
        from deploy.baremetal import recover
        signed = self.do_sign("recount", witnesses=[(None, None, None, None, "site-a.sync")], collector_sequence=None)
        st = signed["statement"]
        self.assertIn("collector_sequence", st)
        self.assertEqual(st["collector_sequence"], 7)
        raw = recover.message(st)
        self.assertTrue(raw.startswith(b"regalia-recount/v2\0"))

    def test_single_node_recount_with_a_collector_sequence_the_witness_does_not_hold_is_refused(self):
        """The operator cannot pass a collector_sequence the witness does not hold: the value is witnessed,
        never free (review defcc750, finding 2). The do_sign helper mocks witness_sequence to return 7, so a
        passed 42 is refused."""
        from deploy.baremetal import membership as mm
        self.refused("is not what the collector's witnessed exports hold",
                     self.do_sign, "recount", witnesses=[(None, None, None, None, "site-a.sync")], collector_sequence=42)

    def test_single_node_recount_derives_collector_sequence_from_the_witness(self):
        """A recount under single-node with no collector_sequence given derives it from the witness itself
        (recover.witness_sequence over the same exports the epoch came from), never from the operator
        (review defcc750, finding 2). A real collector receipt is verified, so the derivation is witnessed.

        The epoch is also derived from the same witness: witness_epoch returns the highest epoch ALLOW in
        the export. The export has epoch=3 for every beat-propose event, so witness_epoch returns 3.
        The statement must carry collector_epoch=3 and collector_sequence=7 (the highest sequence)."""
        from deploy.baremetal import recover
        T0 = 1790000000
        collector = Ed25519PrivateKey.generate()
        keys = [pub(collector)]
        out, chain = [], trails.LINE_CHAIN_START
        for i, sequence in enumerate((3, 1, 7)):
            line = json.dumps({"event": "beat-propose", "outcome": "ALLOW", "sequence": sequence,
                               "epoch": 3, "at": T0 + i}, sort_keys=True)
            raw = line.encode() + b"\n"
            out.append({"sequence": i + 1, "detail": {"line": line, "line_sha256": hashlib.sha256(raw).hexdigest()}})
            chain = trails.line_chain(chain, raw)
        preimage = ("%s\n%s\n%s\n%d\n%s\n%s\n%s" % (trails.RECEIPT_DOMAIN, "id" * 32, "site-a.sync", len(out),
                                                   "e" * 64, hashlib.sha256(raw).hexdigest(), chain)).encode()
        receipt = {"sequence": len(out), "event_hash": "e" * 64,
                   "line_sha256": hashlib.sha256(raw).hexdigest(), "line_chain": chain,
                   "signature": collector.sign(preimage).hex()}
        witness = (out, receipt, keys, "id" * 32, "site-a.sync")
        # witness_epoch and witness_sequence both run against the real receipt; no mocks
        from deploy.baremetal import recover
        tip = recover.verify_chain(self.chain, self.ROOT_PUB)
        self.typed = "recount a 3 %s" % m.digest(tip)[:8]
        signed = owner.sign_recovery(self.chain, self.ROOT_PUB, self.record, "recount", "a", "s-1",
                                     lambda: self.key, self.confirm, self.now,
                                     witnesses=[witness], counter_epoch=None,
                                     say=self.said.append, issued=self.issued,
                                     collector_sequence=None)
        st = signed["statement"]
        self.assertEqual(st["collector_epoch"], 3)
        self.assertEqual(st["collector_sequence"], 7)
        raw = recover.message(st)
        self.assertTrue(raw.startswith(b"regalia-recount/v2\0"))

    def test_recount_sequence_is_the_max_over_every_witness(self):
        """Two witnesses: the collector's sequence is the MAX over ALL of them, as the epoch is (council
        2026-11-24 on PR #778, M2). The higher sequence is in the SECOND witness, and the statement must
        carry it -- not what the first witness alone held. Both witnesses hold the same epoch (3, the
        chain's tip) so the epoch check does not refuse; only the sequence differs between them."""
        collector = Ed25519PrivateKey.generate()
        # the first witness alone holds sequence 3; the second holds 7. Both run against real receipts,
        # both at epoch 3 (the chain's tip, so witness_epoch <= tip and the collector does not refuse).
        w1 = self.beat_witness(collector, [1, 3], "site-a.sync", epoch=3)
        w2 = self.beat_witness(collector, [4, 7], "site-a.sync", epoch=3)
        # what a reader of the first witness alone would see:
        self.assertEqual(recover.witness_sequence(*w1), 3)
        self.assertEqual(recover.witness_sequence(*w2), 7)
        tip = recover.verify_chain(self.chain, self.ROOT_PUB)
        self.typed = "recount a 3 %s" % m.digest(tip)[:8]
        signed = owner.sign_recovery(self.chain, self.ROOT_PUB, self.record, "recount", "a", "s-1",
                                     lambda: self.key, self.confirm, self.now,
                                     witnesses=[w1, w2], counter_epoch=None,
                                     say=self.said.append, issued=self.issued,
                                     collector_sequence=None)
        st = signed["statement"]
        self.assertEqual(st["collector_epoch"], 3)
        self.assertEqual(st["collector_sequence"], 7)
        # a passed value is held to the same max: what only the FIRST witness holds is refused
        self.refused("is not what the collector's witnessed exports hold",
                     owner.sign_recovery, self.chain, self.ROOT_PUB, self.record, "recount", "a", "s-1",
                     lambda: self.key, self.confirm, self.now, witnesses=[w1, w2], counter_epoch=None,
                     say=lambda text: None, issued=self.issued, collector_sequence=3)

    def sign_with(self, *witnesses, purpose="recover"):
        tip = recover.verify_chain(self.chain, self.ROOT_PUB)
        self.typed = "%s a 3 %s" % (purpose, m.digest(tip)[:8])
        return owner.sign_recovery(self.chain, self.ROOT_PUB, self.record, purpose, "a", "s-1", lambda: self.key, self.confirm,
                                   self.now, witnesses=list(witnesses), say=lambda text: None, issued=self.issued)

    def test_single_node_takes_the_sync_stream_whatever_the_host_calls_its_site(self):
        """The shipper's stream is <SITE>.sync, and SITE is the host's own setting (audit-ship.env; "sitea" in the unit's
        example): it need not hold the node ID, so a rule on the name would refuse the owner's recovery of a real host."""
        collector = Ed25519PrivateKey.generate()
        for stream in ("sitea.sync", "e2e3-a.sync", "site-a.sync", "kms.north-1.sync"):
            with self.subTest(stream=stream):
                st = self.sign_with(self.beat_witness(collector, [1, 3], stream, epoch=3))["statement"]
                self.assertEqual((st["node_id"], st["collector_epoch"]), ("a", 3))

    def test_single_node_refuses_a_witness_of_another_trail(self):
        """Every witness is of a sync stream: that trail holds the epochs. Another trail's, a name with no site, and one the
        collector could not hold are refused before anything is shown or signed, beside a good one too."""
        collector = Ed25519PrivateKey.generate()
        good = self.beat_witness(collector, [1, 3], "sitea.sync", epoch=3)
        for stream in ("sitea.admission", "sitea.sync.enrol", "sitea-sync", "sync", ".sync", "", "site a.sync", "sitea.sync\n", "s" * 60 + ".sync"):
            bad = self.beat_witness(collector, [1, 3], stream, epoch=3)
            for witnesses in ([bad], [good, bad]):
                with self.subTest(stream=stream, witnesses=len(witnesses)):
                    self.refused("a sync stream", self.sign_with, *witnesses)
        self.refused("a sync stream", self.sign_with, good[:4])                     # no stream named at all
        self.assertEqual(self.key.signed, [])

    def test_single_node_refuses_a_witness_that_names_no_epoch(self):
        """The collector's word is mandatory here. A stream with no ALLOW line that names an epoch says nothing: counted as
        epoch 0 it would pass, alone or behind a good one."""
        collector = Ed25519PrivateKey.generate()
        good = self.beat_witness(collector, [1, 3], "site-a.sync", epoch=3)
        for case, event in (("denied", {"event": "beat-propose", "outcome": "DENY", "epoch": 3}),
                            ("no epoch", {"event": "sync-apply", "outcome": "ALLOW"}),
                            ("no manifest", {"event": "sync-apply", "outcome": "ALLOW", "epoch": 0})):
            silent = self.witness_of(collector, [event])
            for witnesses in ([silent], [good, silent]):
                with self.subTest(case=case, witnesses=len(witnesses)):
                    self.refused("names no epoch", self.sign_with, *witnesses)
        self.assertEqual(len(self.key.signed), 0)

    def test_a_recount_refuses_a_witnessed_sequence_of_zero(self):
        """The sequence is the recount's floor: a witness that holds no heartbeat of the node gives none."""
        collector = Ed25519PrivateKey.generate()
        for case, event in (("no heartbeat", {"event": "sync-apply", "outcome": "ALLOW", "epoch": 3}),
                            ("denied", {"event": "beat-propose", "outcome": "DENY", "epoch": 3, "sequence": 9})):
            witness = self.witness_of(collector, [{"event": "sync-apply", "outcome": "ALLOW", "epoch": 3}, event])
            with self.subTest(case=case):
                self.refused("hold no heartbeat sequence", self.sign_with, witness, purpose="recount")
        self.assertEqual(len(self.key.signed), 0)

    def test_the_owner_is_shown_each_witness_before_typing(self):
        """Two hosts may have the same SITE, and the highest epoch hides a stream that is behind: each witness is shown with
        its stream, the identity of the certificate that shipped it, and its own highest epoch."""
        collector, shown = Ed25519PrivateKey.generate(), []
        confirm = self.confirm
        self.confirm = lambda text: shown.append(text) or confirm(text)
        self.sign_with(self.beat_witness(collector, [1], "site-a.sync", identity="aa" * 32, epoch=2),
                       self.beat_witness(collector, [3], "site-a.sync", identity="bb" * 32, epoch=3))
        self.assertEqual(len(shown), 1)
        self.assertIn("saw at most epoch 3", shown[0])
        for identity, epoch in (("aa" * 32, 2), ("bb" * 32, 3)):
            with self.subTest(epoch=epoch):
                self.assertTrue("\n    site-a.sync, shipped by %s: epoch %d\n" % (identity, epoch) in shown[0])

    def _replacement_chain(self):
        """A single-node chain where node a is revoked at epoch 2 (REVOKED_STOLEN) and replaced by d at
        epoch 3, so the replacement tip lists the revoked node a BEFORE the live node d."""
        first = self.v5.single5(1, "", [self.v5.one("a")])
        first["owner_keys"] = [{"alg": "ed25519", "key": pub(OWNER_KEYS[0])}]
        e1 = self._sign_fn(first, self.ROOT)
        cur = m.accept(None, e1, self.ROOT_PUB)

        stolen = self.v5.single5(2, m.digest(cur), [self.v5.one("a", "REVOKED_STOLEN")])
        stolen["owner_keys"] = [{"alg": "ed25519", "key": pub(OWNER_KEYS[0])}]
        e2 = self._sign_fn(stolen, self.ROOT)
        cur = m.accept(cur, e2, self.ROOT_PUB)

        third = self.v5.single5(3, m.digest(cur), [self.v5.one("a", "REVOKED_STOLEN"), self.v5.one("d", i=3)], nid="d")
        third["owner_keys"] = [{"alg": "ed25519", "key": pub(OWNER_KEYS[0])}]
        e3 = self._sign_fn(third, self.ROOT)
        m.accept(cur, e3, self.ROOT_PUB)
        record = [{"epoch": 1, "digest": m.digest(first), "verified": True}]
        return [e1, e2, e3], record

    def test_single_node_replacement_tip_is_signed_for_the_live_node(self):
        """A replacement tip lists the revoked node first (a REVOKED_STOLEN, d live): it has one live node, and d's statement is
        signed over d's witness."""
        chain, record = self._replacement_chain()
        tip = recover.verify_chain(chain, self.ROOT_PUB)
        self.assertEqual([n["node_id"] for n in tip["nodes"]], ["a", "d"])
        self.typed = "recover d 3 %s" % m.digest(tip)[:8]
        signed = owner.sign_recovery(chain, self.ROOT_PUB, record, "recover", "d", "s-1",
                                     lambda: self.key, self.confirm, self.now,
                                     witnesses=[self.beat_witness(Ed25519PrivateKey.generate(), [1, 3], "sitea.sync", epoch=3)],
                                     say=self.said.append, issued=self.issued)
        self.assertEqual(signed["statement"]["node_id"], "d")
        self.assertEqual(signed["statement"]["collector_epoch"], 3)

    def test_single_node_replacement_tip_selects_the_sole_live_node(self):
        """A replacement tip has exactly one live node (the revoked one is terminal), and the tip's node order names the
        revoked node first: the live-node check counts states, so a two-node single-node tip is still signed over its
        sole live node's witness (regalia-kms-dx7.42, N1: the check must not take the first listed node)."""
        chain, record = self._replacement_chain()
        tip = recover.verify_chain(chain, self.ROOT_PUB)
        self.assertEqual([n["node_id"] for n in tip["nodes"]], ["a", "d"])
        self.assertEqual([n["state"] for n in tip["nodes"]], ["REVOKED_STOLEN", "ACTIVE"])
        self.typed = "recover d 3 %s" % m.digest(tip)[:8]
        signed = owner.sign_recovery(chain, self.ROOT_PUB, record, "recover", "d", "s-1",
                                     lambda: self.key, self.confirm, self.now,
                                     witnesses=[self.beat_witness(Ed25519PrivateKey.generate(), [1, 3], "sitea.sync", epoch=3)],
                                     say=self.said.append, issued=self.issued)
        self.assertEqual(signed["statement"]["node_id"], "d")

    def test_single_node_tip_with_no_live_node_is_refused(self):
        """On a single-node tip with no live node (sole node a REVOKED_STOLEN, no replacement yet),
        sign_recovery refuses whatever the witness."""
        chain, record = self._replacement_chain()
        revoked_chain = chain[:2]
        tip = recover.verify_chain(revoked_chain, self.ROOT_PUB)
        collector = Ed25519PrivateKey.generate()
        w_a = self.beat_witness(collector, [1, 2], "site-a.sync", epoch=2)
        self.typed = "recover a 2 %s" % m.digest(tip)[:8]
        self.refused("exactly one live node", owner.sign_recovery, revoked_chain, self.ROOT_PUB, record,
                     "recover", "a", "s-1", lambda: self.key, self.confirm, self.now,
                     witnesses=[w_a], say=lambda text: None, issued=self.issued)
        self.assertEqual(self.key.signed, [])

    def test_multi_node_names_the_peer_and_keeps_the_no_collector_escape(self):
        """Under a multi-node tip the statement names the node that gave the chain (v3; regalia-kms-fvg): without a name
        nothing is signed. The 'no collector' escape works, and the statement holds no collector_epoch."""
        from tests.test_baremetal_membership import sign, ROOT, ROOT_PUB
        import deploy.baremetal.membership as mm
        import tests.test_baremetal_membership_v5 as v5
        # a multi-node chain at epoch 3
        chain = []
        cur = None
        for e in range(1, 4):
            man = v5.manifest5(e, mm.digest(cur) if cur else "", v5.nodes4())
            man["owner_keys"] = [{"alg": "ed25519", "key": pub(OWNER_KEYS[0])}]
            env = self._sign_fn(man, ROOT)
            cur = mm.accept(cur, env, ROOT_PUB)
            chain.append(env)
        record = [{"epoch": 1, "digest": mm.digest(chain[0]["manifest"]), "verified": True}]
        from deploy.baremetal import recover
        tip = recover.verify_chain(chain, ROOT_PUB)

        def signing(**peer):
            return owner.sign_recovery(chain, ROOT_PUB, record, "recover", "a", "s-1",
                                       lambda: self.key, self.confirm, self.now,
                                       witnesses=None, say=self.said.append, issued=self.issued, **peer)
        for line in ("recover a 3 %s no collector", "recover a from b 3 %s no collector"):        # whatever is typed
            self.typed = line % m.digest(tip)[:8]
            self.refused("names that peer", signing)
        self.assertEqual((self.said, self.key.signed), ([], []))             # refused before anything is shown or signed
        st = signing(peer="b")["statement"]
        self.assertEqual(st["peer"], "b")
        self.assertNotIn("collector_epoch", st)
        self.assertTrue(recover.message(st).startswith(b"regalia-recover/v3\0"))


if __name__ == "__main__":
    unittest.main()
