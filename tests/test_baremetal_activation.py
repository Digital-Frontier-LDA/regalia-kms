"""deploy/baremetal/activation.py (#432): activation by quorum. Two of the three nodes normally (any two such pairs
share a node, whose grant record refuses an overlap); the owner only on the recovery path, with the other node
parties stopped in the current manifest, never alone; each node's grant record counted on its TPM, standing only
while it matches, and busy for the recovery wait after a start without it."""
import os
import pathlib
import re
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from deploy.baremetal import activation as act, beat, heartbeat, lease as runtime_lease, membership as m
from tests.test_baremetal_membership_v4 import NODE_KEYS, OWNER_KEYS, STRANGER, manifest4, nodes4, p256_sig, pub

T0 = 1790000000
RULE = {"threshold": 2, "parties": ["a", "b", "c", m.OWNER]}       # genesis's (manifest.py)


stamp = beat.stamp


def lease(man, **over):
    out = {"schema": act.SCHEMA, "node_id": "a", "site": "site-a", "registry_digest": "sha256:" + "ab" * 32,
           "activation_epoch": 7, "manifest_epoch": man["epoch"], "manifest_digest": m.digest(man),
           "not_before": stamp(T0), "expires_at": stamp(T0 + 600)}
    out.update(over)
    return out


def signed(body, *parties):
    raw = act.message(body)
    sigs = []
    for party in parties:
        if party == m.OWNER:
            sigs.append({"party": m.OWNER, "key": pub(OWNER_KEYS[0]), "sig": OWNER_KEYS[0].sign(raw).hex()})
        else:
            sigs.append({"party": party, "key": pub(NODE_KEYS[party]), "sig": p256_sig(NODE_KEYS[party], raw)})
    return {"lease": body, "signatures": sigs}


class Case(unittest.TestCase):
    def setUp(self):
        self.m1 = manifest4(1, "", nodes4(), activation_signers=dict(RULE))

    def refused(self, reason, fn, *args):
        with self.assertRaises(m.Refused) as caught:
            fn(*args)
        self.assertIn(reason, str(caught.exception))


class Format(Case):
    def test_its_own_domain_and_the_one_bound_shared_with_the_go_gate(self):
        raw = act.message(lease(self.m1))
        self.assertTrue(raw.startswith(b"regalia-activation/v2\0"))
        for other in (m.DOMAIN, heartbeat.DOMAIN, runtime_lease.DOMAIN):
            self.assertFalse(raw.startswith(other))
        gate = (pathlib.Path(__file__).resolve().parents[1] / "internal" / "fencing" / "gate.go").read_text()
        minutes = int(re.search(r"const MaxLeaseDuration = (\d+) \* time\.Minute", gate).group(1))
        self.assertEqual(act.MAX_LEASE_S, minutes * 60)
        self.assertEqual(act.RECOVERY_WAIT_S, max(act.MAX_LEASE_S, runtime_lease.MAX_LIFETIME) + 2 * act.SKEW_S)

    def test_what_a_lease_may_not_be(self):
        cases = [("lives at most 600", dict(expires_at=stamp(T0 + 601))), ("expires_at must be after", dict(expires_at=stamp(T0))),
                 ("site must be a registry site", dict(site="a")), ("registry_digest must be", dict(registry_digest="ab" * 32)),
                 ("activation_epoch must be", dict(activation_epoch=0)), ("activation_epoch must be", dict(activation_epoch=True)),
                 ("recovery.fenced must be printable", dict(recovery={"fenced": "x" * 513, "quarantine_epoch": 1})),
                 ("recovery.fenced must be printable", dict(recovery={"fenced": "off\n", "quarantine_epoch": 1})),
                 ("the quarantine epoch is above", dict(recovery={"fenced": "b and c off until epoch 2", "quarantine_epoch": 2}))]
        for reason, over in cases:
            with self.subTest(reason):
                self.refused(reason, act.validate, lease(self.m1, **over))


class Quorum(Case):
    def test_two_of_the_three_nodes_activate_and_one_never_does(self):
        body = lease(self.m1)
        self.assertEqual(act.verify(signed(body, "a", "b"), self.m1), body)
        self.assertEqual(act.verify(signed(body, "b", "c"), self.m1), body)        # the subject need not sign
        self.refused("1 of the nodes signed (a); activation needs 2", act.verify, signed(body, "a"), self.m1)

    def test_the_owner_counts_only_on_the_recovery_path(self):
        body = lease(self.m1)
        self.refused("counts only on the recovery path", act.verify, signed(body, "a", m.OWNER), self.m1)
        self.refused("the owner alone never activates", act.verify, signed(lease(self.m1, recovery={"fenced": "x", "quarantine_epoch": 1}), m.OWNER), self.m1)
        self.refused("a recovery block without the owner", act.verify,
                     signed(lease(self.m1, recovery={"fenced": "x", "quarantine_epoch": 1}), "a", "b"), self.m1)

    def test_recovery_needs_every_other_node_party_stopped_in_the_current_manifest(self):
        """{a, b} and {c, owner} do not intersect: the owner's path is open only once a and b no longer count."""
        rec = {"fenced": "a and b are powered off and will not rejoin until they hold epoch 2", "quarantine_epoch": 2}
        m2 = manifest4(2, m.digest(self.m1), nodes4(a="QUARANTINED", b="QUARANTINED"), activation_signers=dict(RULE))
        body = lease(m2, node_id="c", site="site-c", recovery=rec)
        self.assertEqual(act.verify(signed(body, "c", m.OWNER), m2)["node_id"], "c")
        m2b = manifest4(2, m.digest(self.m1), nodes4(a="QUARANTINED"), activation_signers=dict(RULE))
        body = lease(m2b, node_id="c", site="site-c", recovery=rec)
        self.refused("b is not", act.verify, signed(body, "c", m.OWNER), m2b)

    def test_an_older_lease_is_counted_under_the_current_signers(self):
        """No serving gap at an epoch change; a node the current manifest stopped counting is not counted."""
        body = lease(self.m1)
        m2 = manifest4(2, m.digest(self.m1), nodes4(), activation_signers=dict(RULE))
        self.assertEqual(act.verify(signed(body, "a", "b"), m2), body)
        m2q = manifest4(2, m.digest(self.m1), nodes4(b="QUARANTINED"), activation_signers=dict(RULE))
        self.refused("activation needs 2", act.verify, signed(body, "a", "b"), m2q)
        self.refused("newer than this node's 1", act.verify, signed(lease(m2), "a", "b"), self.m1)
        other = manifest4(1, "", nodes4(c="DRAINING"), activation_signers=dict(RULE))
        self.refused("another manifest at epoch 1", act.verify, signed(lease(other), "a", "b"), self.m1)

    def test_a_forged_or_foreign_signature_is_refused_never_counted(self):
        body = lease(self.m1)
        env = signed(body, "a", "b")
        env["signatures"][1] = dict(env["signatures"][1], key=pub(STRANGER), sig=p256_sig(STRANGER, act.message(body)))
        with self.assertRaises(m.Refused):
            act.verify(env, self.m1)
        heartbeat_sig = signed(body, "a", "b")
        heartbeat_sig["signatures"][1]["sig"] = p256_sig(NODE_KEYS["b"], heartbeat.DOMAIN + m.canonical(body))
        with self.assertRaises(m.Refused):
            act.verify(heartbeat_sig, self.m1)


class Counter:
    def __init__(self, value=0, absent=False):
        self.v, self.absent = value, absent

    def value(self):
        if self.absent:
            raise m.Refused("cannot read NV index 0x1500019: the index is not defined")
        return self.v

    def advance(self, n, allowance=None):
        assert n > self.v and n - self.v <= (allowance or 1)
        self.v = n


class Record(Case):
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "activation-grant.json")

    def granted(self, counter, started=T0 - 3600):
        rec = act.GrantRecord(counter, self.path, started)
        _, expires = rec.check(lease(self.m1), T0)
        rec.record(lease(self.m1), expires, T0)
        return rec

    def test_a_grant_is_counted_recorded_and_then_binds_the_next(self):
        counter = Counter()
        rec = self.granted(counter)
        self.assertEqual(counter.v, 1)
        self.assertEqual(rec.state(T0)[0], {"grants": 1, "activation_epoch": 7, "site": "site-a", "node_id": "a", "expires_at": T0 + 600})
        self.refused("an epoch is granted once", rec.check, lease(self.m1), T0 + 10)
        rec.check(lease(self.m1, activation_epoch=8, not_before=stamp(T0 + 10), expires_at=stamp(T0 + 610)), T0 + 10)   # same site: may overlap
        self.refused("OVERLAP: this node granted site site-a on a until", rec.check,
                     lease(self.m1, site="site-b", activation_epoch=8, not_before=stamp(T0 + 300), expires_at=stamp(T0 + 900)), T0 + 300)
        # past the expiry but within the skew margin: still refused (the two Gates' clocks differ); after it, granted
        self.refused("skew margin", rec.check, lease(self.m1, site="site-b", activation_epoch=8, not_before=stamp(T0 + 600),
                                                     expires_at=stamp(T0 + 1200)), T0 + 600)
        free = T0 + 600 + act.SKEW_S
        rec.check(lease(self.m1, site="site-b", activation_epoch=8, not_before=stamp(free), expires_at=stamp(free + 600)), free)

    def test_the_same_site_on_another_node_is_a_second_signer_not_a_renewal(self):
        """d9: a lease for site S on node a and one for S on node c are two active signers for one key."""
        rec = self.granted(Counter())                       # site-a on a, until T0 + 600
        self.refused("OVERLAP", rec.check, lease(self.m1, node_id="c", activation_epoch=8, not_before=stamp(T0 + 60),
                                                  expires_at=stamp(T0 + 660)), T0 + 60)
        rec.check(lease(self.m1, activation_epoch=8, not_before=stamp(T0 + 60), expires_at=stamp(T0 + 660)), T0 + 60)   # renewal: a, site-a

    def test_a_record_that_does_not_stand_makes_the_node_busy_for_the_wait(self):
        counter = Counter()
        self.granted(counter)
        counter.v = 2                                         # the disk restored to an older record: 1 grant, the TPM says 2
        later = act.GrantRecord(counter, self.path, started=T0 + 100)
        self.refused("does not stand", later.check, lease(self.m1, activation_epoch=8, not_before=stamp(T0 + 200), expires_at=stamp(T0 + 800)), T0 + 200)
        free = T0 + 100 + act.RECOVERY_WAIT_S
        later.check(lease(self.m1, site="site-b", activation_epoch=8, not_before=stamp(free), expires_at=stamp(free + 600)), free)
        os.unlink(self.path)                                  # and lost: the same
        self.refused("does not stand", act.GrantRecord(counter, self.path, started=free).check,
                     lease(self.m1, activation_epoch=9, not_before=stamp(free), expires_at=stamp(free + 600)), free)

    def test_a_node_that_never_granted_waits_too_and_an_absent_index_signs_nothing(self):
        rec = act.GrantRecord(Counter(), self.path, started=T0)
        self.refused("does not stand", rec.check, lease(self.m1), T0)
        rec2 = act.GrantRecord(Counter(absent=True), self.path, started=T0 - 3600)
        self.refused("the index is not defined", rec2.check, lease(self.m1), T0)

    def test_a_standing_record_skips_the_recovery_wait_after_restart(self):
        counter = Counter()
        self.granted(counter)
        restarted = act.GrantRecord(counter, self.path, started=T0 + 10)
        last, busy = restarted.state(T0 + 10)
        self.assertIsNone(busy)
        self.assertEqual(last["grants"], 1)
        restarted.check(lease(self.m1, activation_epoch=8, not_before=stamp(T0 + 10), expires_at=stamp(T0 + 610)), T0 + 10)

    def test_the_recovery_wait_ends_at_exact_720_second_boundary(self):
        rec = act.GrantRecord(Counter(), self.path, started=T0)
        self.refused("does not stand", rec.check,
                     lease(self.m1, not_before=stamp(T0 + 719), expires_at=stamp(T0 + 1319)), T0 + 719)
        rec.check(lease(self.m1, not_before=stamp(T0 + 720), expires_at=stamp(T0 + 1320)), T0 + 720)

    def test_time_bounds(self):
        rec = act.GrantRecord(Counter(), self.path, started=T0 - 3600)
        self.refused("ahead of this node's authenticated time", rec.check, lease(self.m1, not_before=stamp(T0 + 61), expires_at=stamp(T0 + 600)), T0)
        self.refused("already expired", rec.check, lease(self.m1), T0 + 600)


class SignerSide(Record):
    def test_the_signer_checks_its_key_its_rule_and_its_manifest_then_records_then_signs(self):
        counter = Counter()
        rec = act.GrantRecord(counter, self.path, started=T0 - 3600)
        signer = act.Signer("a", rec, lambda raw: p256_sig(NODE_KEYS["a"], raw), pub(NODE_KEYS["a"]))
        sig = signer(lease(self.m1), self.m1, T0)
        self.assertEqual((sig["party"], counter.v), ("a", 1))
        self.assertEqual(act.verify({"lease": lease(self.m1), "signatures": [sig, signed(lease(self.m1), "b")["signatures"][0]]}, self.m1)["site"], "site-a")
        wrong = act.Signer("a", rec, lambda raw: "00", pub(STRANGER))
        self.refused("this node's signing key is not", wrong, lease(self.m1, activation_epoch=8), self.m1, T0)
        m2 = manifest4(2, m.digest(self.m1), nodes4(a="QUARANTINED"), activation_signers=dict(RULE))
        self.refused("does not count toward activation", signer, lease(m2, activation_epoch=8), m2, T0)
        self.refused("only for its own current manifest", signer, lease(self.m1, activation_epoch=8),
                     manifest4(2, m.digest(self.m1), nodes4(), activation_signers=dict(RULE)), T0)
        self.assertEqual(counter.v, 1)                        # nothing refused moved the counter


class Issuance(Record):
    """The proposer is the node to be activated; one other node co-signs over sync, after its own checks."""

    def node(self, name, counter=None, started=T0 - 3600):
        path = os.path.join(self.d, "%s-grant.json" % name)
        rec = act.GrantRecord(counter or Counter(), path, started)
        return act.Signer(name, rec, lambda raw, k=NODE_KEYS[name]: p256_sig(k, raw), pub(NODE_KEYS[name]))

    def clock(self, at=T0, authenticated=True):
        return lambda: (at, authenticated)

    def test_a_node_proposes_its_own_activation_and_a_peer_co_signs_it(self):
        a, b = self.node("a"), self.node("b")
        events = []

        def ask(peer, body):
            return act.cosign(self.m1, peer, "a", body, self.clock(), b, lambda: True)
        env = act.propose("a", "site-a", "sha256:" + "ab" * 32, self.m1, self.clock(), a, ask, ["b"], events.append)
        self.assertEqual([s["party"] for s in env["signatures"]], ["a", "b"])
        self.assertEqual(act.verify(env, self.m1)["activation_epoch"], 1)
        self.assertEqual((a.record.counter.v, b.record.counter.v, events[-1]["outcome"]), (1, 1, "ALLOW"))

    def test_what_a_co_signer_refuses(self):
        b = self.node("b")
        body = lease(self.m1, activation_epoch=1)
        cases = [("has not pulled from every node", dict(synced=lambda: False)),
                 ("time is not authenticated", dict(clock=self.clock(authenticated=False))),
                 ("a node proposes only its own", dict(caller="c")),
                 ("does not count toward activation", dict(me="d"))]
        for reason, over in cases:
            with self.subTest(reason):
                args = dict(manifest=self.m1, me="b", caller="a", lease=body, clock=self.clock(), signer=b, synced=lambda: True)
                args.update(over)
                self.refused(reason, act.cosign, *args.values())
        self.refused("a recovery lease is the owner's", act.cosign, self.m1, "b", "a",
                     dict(body, recovery={"fenced": "x", "quarantine_epoch": 1}), self.clock(), b, lambda: True)
        self.assertEqual(b.record.counter.v, 0)               # nothing refused was granted

    def test_a_partition_minority_cannot_activate_a_second_site(self):
        """b granted a; c proposes site-c while a's lease runs: b refuses (OVERLAP), and with b the only other
        counting party reachable from c, c is not activated."""
        a, b, c = self.node("a"), self.node("b"), self.node("c")
        act.propose("a", "site-a", "sha256:" + "ab" * 32, self.m1, self.clock(), a,
                    lambda peer, body: act.cosign(self.m1, peer, "a", body, self.clock(), b, lambda: True), ["b"], lambda e: None)
        events = []
        with self.assertRaises(m.Refused) as caught:
            act.propose("c", "site-c", "sha256:" + "ab" * 32, self.m1, self.clock(T0 + 60), c,
                        lambda peer, body: act.cosign(self.m1, peer, "c", body, self.clock(T0 + 60), b, lambda: True), ["b"], events.append)
        self.assertIn("OVERLAP", str(caught.exception))
        self.assertEqual(events[-1]["outcome"], "DENY")

    def test_one_retry_above_the_co_signer_s_last_grant_never_a_loop(self):
        a, b = self.node("a"), self.node("b")
        b.record.record(lease(self.m1, activation_epoch=40), T0 + 600, T0)        # b granted a at epoch 40, a's record lost
        asked = []

        def ask(peer, body):
            asked.append(body["activation_epoch"])
            return act.cosign(self.m1, peer, "a", body, self.clock(), b, lambda: True)
        env = act.propose("a", "site-a", "sha256:" + "ab" * 32, self.m1, self.clock(), a, ask, ["b"], lambda e: None)
        self.assertEqual((asked, env["lease"]["activation_epoch"]), ([1, 41], 41))

    def test_a_refused_probe_costs_the_proposer_nothing_so_a_renews_through_c_when_b_fails(self):
        """ed's scenario: a active with b; standby c probes and is refused (b holds a's grant). c recorded nothing, so
        when b goes down a renews through c."""
        a, b, c = self.node("a"), self.node("b"), self.node("c")
        cos = lambda me, caller, signer, at: (lambda peer, body: act.cosign(self.m1, me, caller, body, self.clock(at), signer, lambda: True))
        act.propose("a", "site-a", "sha256:" + "ab" * 32, self.m1, self.clock(), a, cos("b", "a", b, T0), ["b"], lambda e: None)
        with self.assertRaises(m.Refused):
            act.propose("c", "site-c", "sha256:" + "ab" * 32, self.m1, self.clock(T0 + 60), c, cos("b", "c", b, T0 + 60), ["b"], lambda e: None)
        self.assertEqual(c.record.counter.v, 0)               # the probe recorded nothing on c
        env = act.propose("a", "site-a", "sha256:" + "ab" * 32, self.m1, self.clock(T0 + 120), a, cos("c", "a", c, T0 + 120), ["c"], lambda e: None)
        self.assertEqual([s["party"] for s in env["signatures"]], ["a", "c"])

    def test_two_requests_at_once_for_different_sites_get_one_grant(self):
        """d9's race: the record's check and write are one step under the grant lock."""
        b = self.node("b")
        orig = b.record.check

        def slow_check(body, now):
            out = orig(body, now)
            time.sleep(0.2)                                   # widen the window between check and record
            return out
        b.record.check = slow_check
        results = []

        def ask(caller, site):
            try:
                act.cosign(self.m1, "b", caller, lease(self.m1, node_id=caller, site=site, activation_epoch=1), self.clock(), b, lambda: True)
                results.append("ALLOW")
            except m.Refused as refused:
                results.append(str(refused))
        threads = [threading.Thread(target=ask, args=("a", "site-a")), threading.Thread(target=ask, args=("c", "site-c"))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("ALLOW"), 1, results)
        self.assertEqual(b.record.counter.v, 1)

    def test_the_proposer_s_own_late_refusal_is_recorded_in_its_trail(self):
        """d9: a's record moved between the advisory pre-check and its own signature: a DENY line, then Refused."""
        a, b = self.node("a"), self.node("b")
        events = []

        def ask(peer, body):
            sig = act.cosign(self.m1, peer, "a", body, self.clock(), b, lambda: True)
            a.record.record(lease(self.m1, site="site-x", activation_epoch=99), T0 + 600, T0)   # a co-signed another site meanwhile
            return sig
        with self.assertRaises(m.Refused):
            act.propose("a", "site-a", "sha256:" + "ab" * 32, self.m1, self.clock(), a, ask, ["b"], events.append)
        self.assertEqual(events[-1]["outcome"], "DENY")
        self.assertIn("co-signed by b, refused by this node's own record", events[-1]["reason"])

    def test_a_recordless_restart_after_a_future_skewed_grant_waits_past_dual_active_window(self):
        """A future-skewed grant (not_before=T0+60, expires_at=T0+660) followed by a recordless restart at T0
        stays busy past T0+660 (closing the 60 s dual-active window) and allows co-signing at T0+720."""
        counter = Counter()
        b = self.node("b", counter)
        l1 = lease(self.m1, node_id="a", site="site-a", activation_epoch=1,
                   not_before=stamp(T0 + 60), expires_at=stamp(T0 + 660))
        sig1 = act.cosign(self.m1, "b", "a", l1, self.clock(T0), b, lambda: True)
        self.assertEqual((sig1["party"], counter.v), ("b", 1))
        os.unlink(b.record.path)
        b_restarted = self.node("b", counter, started=T0)
        l2_early = lease(self.m1, node_id="c", site="site-c", activation_epoch=2,
                         not_before=stamp(T0 + 660), expires_at=stamp(T0 + 1260))
        self.refused("does not stand", act.cosign, self.m1, "b", "c", l2_early,
                     self.clock(T0 + 660), b_restarted, lambda: True)
        l2 = lease(self.m1, node_id="c", site="site-c", activation_epoch=2,
                   not_before=stamp(T0 + 720), expires_at=stamp(T0 + 1320))
        sig2 = act.cosign(self.m1, "b", "c", l2, self.clock(T0 + 720), b_restarted, lambda: True)
        self.assertEqual((sig2["party"], counter.v), ("b", 2))


class FailedWrite(Issuance):
    """regalia-kms-5df: a grant whose record write fails after the counter moved, the process running on. The record no
    longer stands, and the node started long ago: it must not be free to sign for another site while the lease it signed
    before the failure still runs."""

    def granted_b(self):
        """b, up for an hour, has co-signed site-a on a at T0, until T0 + 600."""
        path = pathlib.Path(self.d, "b-grant.json")
        path.unlink(missing_ok=True)
        b = self.node("b")
        self.cosigned(b, "a", 1, T0)
        return b

    def cosigned(self, b, caller, epoch, at, life=600):
        body = lease(self.m1, node_id=caller, site="site-" + caller, activation_epoch=epoch, not_before=stamp(at),
                     expires_at=stamp(at + life))
        return act.cosign(self.m1, "b", caller, body, self.clock(at), b, lambda: True)

    def fail_replace(self, b):
        with mock.patch.object(act.os, "replace", side_effect=OSError("replace failed")), self.assertRaisesRegex(OSError, "replace failed"):
            self.cosigned(b, "a", 2, T0 + 60)

    def fail_file_sync(self, b):
        with mock.patch.object(act.os, "fsync", side_effect=OSError("fsync failed")), self.assertRaisesRegex(OSError, "fsync failed"):
            self.cosigned(b, "a", 2, T0 + 60)

    def fail_readback(self, b):
        moved = b.record.counter.advance

        def advance(n, allowance=None):
            moved(n, allowance)
            raise m.Refused("the counter could not be read back")
        with mock.patch.object(b.record.counter, "advance", advance):
            self.refused("could not be read back", self.cosigned, b, "a", 2, T0 + 60)

    def lose_the_record(self, b):
        self.cosigned(b, "a", 2, T0 + 60)
        os.unlink(b.record.path)

    def test_no_other_site_is_co_signed_until_the_wait_from_the_failure_has_passed(self):
        for fault in (self.fail_replace, self.fail_file_sync, self.fail_readback, self.lose_the_record):
            with self.subTest(fault.__name__):
                b = self.granted_b()
                fault(b)
                self.assertEqual(b.record.counter.v, 2)       # the counter moved, the record on disk does not match it
                self.refused("does not stand", self.cosigned, b, "c", 3, T0 + 120)          # site-a's lease runs until T0 + 600
                self.refused("does not stand", self.cosigned, b, "a", 3, T0 + 120)          # nor the same site: every grant waits
                free = T0 + 60 + act.RECOVERY_WAIT_S
                self.refused("does not stand", self.cosigned, b, "c", 3, free - 1)
                self.assertEqual(b.record.counter.v, 2)       # nothing refused moved the counter
                self.assertEqual(self.cosigned(b, "c", 3, free)["party"], "b")
                last, busy = b.record.state(free)             # and that grant wrote a record that stands: recovered
                self.assertEqual((last["grants"], last["site"], busy), (3, "site-c", None))

    def test_nor_does_the_node_activate_its_own_site(self):
        b, c = self.granted_b(), self.node("c")
        self.fail_replace(b)

        def activate(at):
            return act.propose("b", "site-b", "sha256:" + "ab" * 32, self.m1, self.clock(at), b,
                               lambda peer, body: act.cosign(self.m1, peer, "b", body, self.clock(at), c, lambda: True), ["c"], lambda e: None)
        self.refused("does not stand", activate, T0 + 120)
        self.assertEqual(c.record.counter.v, 0)               # refused before any co-signer was asked
        env = activate(T0 + 60 + act.RECOVERY_WAIT_S)
        self.assertEqual([s["party"] for s in env["signatures"]], ["b", "c"])

    def test_each_failure_restarts_the_wait(self):
        b = self.granted_b()
        self.fail_replace(b)
        again = T0 + 60 + act.RECOVERY_WAIT_S
        with mock.patch.object(act.os, "replace", side_effect=OSError("replace failed")), self.assertRaises(OSError):
            self.cosigned(b, "a", 3, again)
        self.refused("does not stand", self.cosigned, b, "c", 4, again + act.RECOVERY_WAIT_S - 1)
        self.cosigned(b, "c", 4, again + act.RECOVERY_WAIT_S)

    def test_a_shorter_renewal_never_shortens_what_the_record_holds(self):
        """The lease until T0 + 600 still runs after a renewal until T0 + 90, whether that renewal's directory sync failed
        (its record is in place, its signature never left) or it succeeded; and after a restart too."""
        for fault in ([None, OSError("directory fsync failed")], [None, None]):
            with self.subTest(fault=fault):
                b = self.granted_b()
                with mock.patch.object(act.os, "fsync", side_effect=fault):
                    if fault[1] is None:
                        self.cosigned(b, "a", 2, T0 + 60, life=30)
                    else:
                        with self.assertRaisesRegex(OSError, "directory fsync failed"):
                            self.cosigned(b, "a", 2, T0 + 60, life=30)
                for node in (b, self.node("b", b.record.counter, started=T0 + 100)):
                    last, busy = node.record.state(T0 + 150)
                    self.assertEqual((last["grants"], last["expires_at"], busy), (2, T0 + 600, None))
                    self.refused("OVERLAP", self.cosigned, node, "c", 3, T0 + 150)
                self.cosigned(b, "c", 3, T0 + 600 + act.SKEW_S)


if __name__ == "__main__":
    unittest.main()
