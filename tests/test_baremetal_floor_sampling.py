"""node.Sync.between_rounds (#432, D32): a restarted issuer's RevisionFloor is fed every few seconds between pull rounds,
not once a round, so its one-lease warm-up ends within FLOOR_SAMPLE_S of a lease after its etcd watch's first fresh
applied.json. KERNEL-UPDATE step 3.5's "serving, then one lease more" and the drills rely on it (62's read of #504).
regalia-kms-131: on a single-node host, each FLOOR_SAMPLE_S tick also wakes the proposer when the committed manifest's
(epoch, digest) advances past the one last stepped on; multi-node hosts never read the manifest store in the wait."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from deploy.baremetal import beat, lease, node, sitecfg
from deploy.baremetal import heartbeat as hb
from deploy.baremetal import membership as m
import tests.test_baremetal_heartbeat as hbt
from tests.test_baremetal_membership_v4 import NODE_KEYS, manifest4, nodes4, p256_sig, pub
from tests.test_baremetal_membership_v5 import single5
from tests.test_baremetal_single_node_network import multi_site, single_site

CLUSTER, EPOCH, REVISION = "c1" * 8, 0, 7


def key(man):
    return (man["epoch"], m.digest(man))


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


class Stub:
    """What between_rounds needs of a Sync: observe_state, and the class's FLOOR_SAMPLE_S."""
    FLOOR_SAMPLE_S = node.Sync.FLOOR_SAMPLE_S
    between_rounds = node.Sync.between_rounds

    def __init__(self, clock, fresh_from):
        self.clock, self.fresh_from, self.samples = clock, fresh_from, []
        self.floor = lease.RevisionFloor(clock=clock)

    def observe_state(self):
        self.samples.append(self.clock.t)
        if self.clock.t >= self.fresh_from:                  # the daemon's applied.json, fresh from then on
            self.floor.applied(CLUSTER, EPOCH, REVISION)


class BetweenRounds(unittest.TestCase):
    def test_the_floor_is_sampled_every_few_seconds_through_a_pull_interval(self):
        clock = Clock()
        sync = Stub(clock, fresh_from=0)
        start = clock.t
        sync.between_rounds(lambda: False, 60, clock=clock, sleep=clock.sleep)
        gaps = [b - a for a, b in zip([start] + sync.samples, sync.samples)]
        self.assertGreaterEqual(len(sync.samples), 60 // node.Sync.FLOOR_SAMPLE_S - 1)
        self.assertLessEqual(max(gaps), node.Sync.FLOOR_SAMPLE_S + 1)
        self.assertGreaterEqual(clock.t - start, 60)

    def test_it_stops_when_asked(self):
        clock = Clock()
        sync = Stub(clock, fresh_from=0)
        start = clock.t
        sync.between_rounds(lambda: clock.t - start >= 12, 60, clock=clock, sleep=clock.sleep)
        self.assertLess(clock.t - start, 14)

    def test_a_restarted_issuer_issues_within_a_lease_and_a_sample_of_its_first_fresh_state(self):
        """The watch's file is fresh 7 s after sync started (the daemon came up later, as on a host): the floor issues by
        7 + one lease + FLOOR_SAMPLE_S, inside one pull round. Sampled once a round, it would still be closed then."""
        clock = Clock()
        sync = Stub(clock, fresh_from=clock.t + 7)
        sync.observe_state()                                     # the round's own sample, at sync start: not fresh yet
        bound = sync.fresh_from + lease.MAX_LIFETIME + node.Sync.FLOOR_SAMPLE_S + 1
        sync.between_rounds(lambda: clock.t >= bound, 60, clock=clock, sleep=clock.sleep)
        sync.floor.require(CLUSTER, EPOCH, REVISION)             # issues: a sample a lease old, watched for a lease
        once_a_round = lease.RevisionFloor(clock=clock)          # the old cadence: one sample at the start, none since
        once_a_round.started = sync.floor.started
        with self.assertRaises(m.Refused):
            once_a_round.require(CLUSTER, EPOCH, REVISION)


class ObserveState(unittest.TestCase):
    def test_an_unreadable_watch_file_is_a_missed_sample_never_the_end_of_the_loop(self):
        """c4's read of #525: an I/O error reading applied.json (EIO, /proc) is caught like a refusal, so a sample every
        5 s cannot end Sync.run; the floor records nothing for it."""
        from unittest import mock
        stub = type("S", (), {"observe_state": node.Sync.observe_state})()
        stub.floor = lease.RevisionFloor(clock=Clock())
        for failure in (OSError(5, "Input/output error"), m.Refused("stale")):
            with self.subTest(type(failure).__name__), mock.patch.object(lease, "read_applied", side_effect=failure):
                stub.observe_state()
        self.assertEqual(stub.floor.seen, [])


class SoleSignerWake(unittest.TestCase):
    """regalia-kms-131: single-read beat_step + Proposer.step(manifest=...) and startup-bound _sole gate.
    Every interleaving uses a real beat.Proposer (rand=0 so the wake half is tested independently of jitter)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.clock = Clock()
        self.clock.t = float(hbt.T0)
        self.authenticated = True
        self.events = []

    def make_proposer(self, manifest_fn, nid="a"):
        tpm = hbt.FakeTpm()
        counter = hb.Counter("0x1500018", lock_path=os.path.join(self.d, "%s-hb.lock" % nid), run=tpm)
        counter.define()
        signing = hb.Counter("0x150001c", lock_path=os.path.join(self.d, "%s-sign.lock" % nid), run=tpm)
        signing.define()
        auth_clock = lambda: (int(self.clock.t), self.authenticated)
        ticks = lambda: int((self.clock.t - hbt.T0) * 1000) + 5000
        freshness = hb.Freshness(counter, auth_clock, ticks, os.path.join(self.d, "%s-freshness.json" % nid))
        signer = beat.Signer(nid, signing, lambda msg: p256_sig(NODE_KEYS[nid], msg), pub(NODE_KEYS[nid]))

        def ask(peer, body, signature):
            raise AssertionError("single-node proposer must not ask peer %s" % peer)

        proposer = beat.Proposer(nid, manifest_fn, freshness, auth_clock, signer, ask, self.events.append, rand=lambda: 0.0)
        return proposer, freshness

    def make_sync(self, manifest_fn, sole=True):
        s = object.__new__(node.Sync)
        s._sole = sole
        s._beat_key = None
        s.beat_unable = None
        s.manifest = manifest_fn
        s.trail = self.events.append
        s.samples = []
        s.observe_state = lambda: s.samples.append(self.clock.t)
        return s

    def fake_node(self, site, store):
        directory = self.d

        class FakeNode:
            cfg = {"measurements": ""}
            tcti = None
            run = None

            def __init__(self):
                self.site = sitecfg.validate(site)

            def documents(self):
                return None

            def store(self):
                return store

            def freshness(self):
                return None

            def path(self, name):
                return os.path.join(directory, name)

        return FakeNode()

    def test_single_read_interleaving_records_stepped_epoch_and_wakes_for_next(self):
        """A concurrent commit landing after Sync.manifest() returns epoch 1 does not cause Proposer.step to reread
        epoch 2: beat_step reads once, Proposer steps epoch 1, _beat_key records epoch 1, and the next FLOOR_SAMPLE_S
        tick wakes once and signs a verified epoch-2 heartbeat."""
        solo1 = single5(1, "")
        solo2 = single5(2, m.digest(solo1))
        store, reads = [solo1], []

        def read_manifest():
            reads.append(self.clock.t)
            man = store[0]
            if len(reads) == 1:
                store[0] = solo2
            return man

        sync = self.make_sync(read_manifest, sole=True)
        proposer, freshness = self.make_proposer(read_manifest)
        sync.beat_step(proposer)
        self.assertEqual(len(reads), 1, "Proposer.step(manifest=...) must not reread the manifest store")
        self.assertEqual(sync._beat_key, key(solo1))
        self.assertEqual(hb.verify(freshness.held(), solo1)["epoch"], 1)

        start = self.clock.t
        sync.between_rounds(lambda: self.clock.t >= start + 15, 60, clock=self.clock, sleep=self.clock.sleep, proposer=proposer)
        body = hb.verify(freshness.held(), solo2)
        self.assertEqual(body["epoch"], 2)
        self.assertEqual(hb.parse_time(body["issued_at"], "issued_at"), int(start + node.Sync.FLOOR_SAMPLE_S))
        self.assertEqual(sync._beat_key, key(solo2))
        self.assertEqual([e["epoch"] for e in self.events if e.get("outcome") == "ALLOW"], [1, 2])
        self.assertEqual(len(reads), 4, "1 regular read + 1 read per FLOOR_SAMPLE_S tick, zero inner reads")

    def test_failed_first_regular_beat_step_does_not_disable_wake(self):
        """When the first regular beat_step fails to read the manifest, _beat_key stays None while _sole stays True;
        once the store recovers with epoch 2, the first healthy FLOOR_SAMPLE_S tick wakes and signs epoch 2."""
        solo1 = single5(1, "")
        solo2 = single5(2, m.digest(solo1))
        start = self.clock.t
        recover_at = start + node.Sync.FLOOR_SAMPLE_S + 1

        def read_manifest():
            if self.clock.t < recover_at:
                raise m.Refused("the store is busy")
            return solo2

        sync = self.make_sync(read_manifest, sole=True)
        proposer, freshness = self.make_proposer(read_manifest)
        sync.beat_step(proposer)
        self.assertIsNone(sync._beat_key)
        self.assertTrue(sync._sole)
        self.assertIsNone(freshness.held())
        self.assertEqual([e["outcome"] for e in self.events], ["DENY"])

        sync.between_rounds(lambda: self.clock.t >= start + 15, 60, clock=self.clock, sleep=self.clock.sleep, proposer=proposer)
        body = hb.verify(freshness.held(), solo2)
        self.assertEqual(body["epoch"], 2)
        self.assertEqual(hb.parse_time(body["issued_at"], "issued_at"), int(start + 2 * node.Sync.FLOOR_SAMPLE_S))
        self.assertEqual(sync._beat_key, key(solo2))
        self.assertIsNone(sync.beat_unable)
        self.assertEqual([e["epoch"] for e in self.events if e.get("outcome") == "ALLOW"], [2])

    def test_transient_wake_read_failure_skips_one_tick_and_recovers(self):
        """A Refused reading the manifest on tick 1 of between_rounds skips only that tick without changing _beat_key;
        tick 2 reads epoch 2, wakes, and signs a verified epoch-2 heartbeat."""
        solo1 = single5(1, "")
        solo2 = single5(2, m.digest(solo1))
        state = {"man": solo1, "refuse_until": None}
        seen_before_tick2 = []

        def read_manifest():
            if state["refuse_until"] is not None and self.clock.t < state["refuse_until"]:
                raise m.Refused("transient store read failure")
            if state["refuse_until"] is not None and not seen_before_tick2:
                seen_before_tick2.append(sync._beat_key)
            return state["man"]

        sync = self.make_sync(read_manifest, sole=True)
        proposer, freshness = self.make_proposer(read_manifest)
        sync.beat_step(proposer)
        self.assertEqual(sync._beat_key, key(solo1))
        self.assertEqual(hb.verify(freshness.held(), solo1)["epoch"], 1)

        start = self.clock.t
        state["man"] = solo2
        state["refuse_until"] = start + node.Sync.FLOOR_SAMPLE_S + 1
        sync.between_rounds(lambda: self.clock.t >= start + 15, 60, clock=self.clock, sleep=self.clock.sleep, proposer=proposer)
        self.assertEqual(seen_before_tick2, [key(solo1)], "tick 1's refusal must leave _beat_key unchanged")
        denies = [e for e in self.events if e.get("outcome") == "DENY"]
        self.assertEqual(len(denies), 1, "wake-read refusal must be reported via beat_deny")
        self.assertEqual(denies[0]["event"], "beat-propose")
        self.assertIn("transient store read failure", denies[0]["reason"])
        self.assertIsNone(sync.beat_unable)
        self.assertTrue(sync._sole)
        body = hb.verify(freshness.held(), solo2)
        self.assertEqual(body["epoch"], 2)
        self.assertEqual(hb.parse_time(body["issued_at"], "issued_at"), int(start + 2 * node.Sync.FLOOR_SAMPLE_S))
        self.assertEqual(sync._beat_key, key(solo2))

    def test_pre_proposal_refusal_keeps_beat_key_deduplicates_audit_and_retries_on_recovery(self):
        """A pre-proposal Refused inside Proposer.step (unauthenticated time) leaves _beat_key unchanged, deduplicates
        the beat-propose DENY audit entry across retries, and signs epoch 2 on the tick time authenticates."""
        solo1 = single5(1, "")
        solo2 = single5(2, m.digest(solo1))
        store = [solo1]
        sync = self.make_sync(lambda: store[0], sole=True)
        proposer, freshness = self.make_proposer(lambda: store[0])
        sync.beat_step(proposer)
        self.assertEqual(sync._beat_key, key(solo1))

        store[0] = solo2
        self.authenticated = False
        sync.beat_step(proposer)
        self.assertEqual(sync._beat_key, key(solo1), "pre-proposal refusal must not mark epoch 2 handled")
        denies = [e for e in self.events if e.get("outcome") == "DENY"]
        self.assertEqual(len(denies), 1)
        self.assertIn("time is not authenticated", denies[0]["reason"])

        start = self.clock.t
        auth_at = start + 2 * node.Sync.FLOOR_SAMPLE_S

        def observe_and_authenticate():
            sync.samples.append(self.clock.t)
            if self.clock.t >= auth_at:
                self.authenticated = True

        sync.observe_state = observe_and_authenticate
        step_attempts = []
        real_step = proposer.step

        def tracked_step(*args, **kwargs):
            step_attempts.append((self.clock.t, self.authenticated))
            return real_step(*args, **kwargs)

        proposer.step = tracked_step
        sync.between_rounds(lambda: self.clock.t >= start + 20, 60, clock=self.clock, sleep=self.clock.sleep, proposer=proposer)
        self.assertEqual(step_attempts, [(start + node.Sync.FLOOR_SAMPLE_S, False), (auth_at, True)],
                         "still-unauthenticated tick must retry proposer.step before recovery tick succeeds")
        self.assertEqual(len([e for e in self.events if e.get("outcome") == "DENY"]), 1,
                         "repeated pre-proposal refusal must be deduplicated by beat_deny")
        body = hb.verify(freshness.held(), solo2)
        self.assertEqual(body["epoch"], 2)
        self.assertEqual(hb.parse_time(body["issued_at"], "issued_at"), int(auth_at))
        self.assertEqual(sync._beat_key, key(solo2))
        self.assertIsNone(sync.beat_unable)

    def test_commit_between_regular_beat_step_and_between_rounds_wakes_on_first_tick(self):
        """A commit to epoch 2 landing after the regular beat_step on epoch 1 and before between_rounds begins wakes
        on the first FLOOR_SAMPLE_S tick and signs a verified epoch-2 heartbeat."""
        solo1 = single5(1, "")
        solo2 = single5(2, m.digest(solo1))
        store = [solo1]
        sync = self.make_sync(lambda: store[0], sole=True)
        proposer, freshness = self.make_proposer(lambda: store[0])
        sync.beat_step(proposer)
        self.assertEqual(sync._beat_key, key(solo1))
        self.assertEqual(hb.verify(freshness.held(), solo1)["epoch"], 1)

        store[0] = solo2
        start = self.clock.t
        sync.between_rounds(lambda: self.clock.t >= start + 15, 60, clock=self.clock, sleep=self.clock.sleep, proposer=proposer)
        body = hb.verify(freshness.held(), solo2)
        self.assertEqual(body["epoch"], 2)
        self.assertEqual(hb.parse_time(body["issued_at"], "issued_at"), int(start + node.Sync.FLOOR_SAMPLE_S))
        self.assertEqual(sync._beat_key, key(solo2))
        self.assertEqual([e["epoch"] for e in self.events if e.get("outcome") == "ALLOW"], [1, 2])

    def test_multi_node_between_rounds_never_reads_manifest_or_steps_proposer(self):
        """Multi-node zero-read invariant: a Sync initialized with a multi-node sitecfg (and any _sole=False Sync)
        performs zero manifest()/Store.load() calls and zero proposer.step() calls across a 30 s wait with a
        committing store, while observe_state() still runs every FLOOR_SAMPLE_S."""
        multi1 = manifest4(1, "", nodes4())
        multi2 = manifest4(2, m.digest(multi1), nodes4())
        start = self.clock.t
        manifest_reads, step_calls = [], []

        class FakeStore:
            def load(self_store):
                manifest_reads.append(self.clock.t)
                return multi2 if self.clock.t >= start + 6 else multi1

        store = FakeStore()
        proposer, _ = self.make_proposer(store.load)
        real_step = proposer.step

        def tracked_step(*args, **kwargs):
            step_calls.append(self.clock.t)
            return real_step(*args, **kwargs)

        proposer.step = tracked_step

        with mock.patch.object(node.measurements, "migrate"):
            multi_sync = node.Sync(self.fake_node(multi_site(), store))
            single_sync = node.Sync(self.fake_node(single_site(), store))
        self.assertFalse(multi_sync._sole)
        self.assertTrue(single_sync._sole)

        samples = []
        multi_sync.observe_state = lambda: samples.append(self.clock.t)
        multi_sync.between_rounds(lambda: self.clock.t >= start + 30, 60, clock=self.clock, sleep=self.clock.sleep, proposer=proposer)
        self.assertEqual(manifest_reads, [], "multi-node between_rounds must perform zero Store.load()/manifest() calls")
        self.assertEqual(step_calls, [], "multi-node between_rounds must perform zero proposer.step() calls")
        self.assertEqual(len(samples), 6, "observe_state() must still run every FLOOR_SAMPLE_S")

        stub_sync = self.make_sync(store.load, sole=False)
        stub_start = self.clock.t
        stub_sync.between_rounds(lambda: self.clock.t >= stub_start + 30, 60, clock=self.clock, sleep=self.clock.sleep, proposer=proposer)
        self.assertEqual(manifest_reads, [])
        self.assertEqual(step_calls, [])
        self.assertEqual(len(stub_sync.samples), 6)


if __name__ == "__main__":
    unittest.main()
