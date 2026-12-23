"""e2e/lib/threenode.py never makes a file in a node's state directory by READING it (regalia-kms-mx6f).

The fixture's process is root; a node's state directory is regalia-sync's. deploy.baremetal's state objects take a lock file
beside their state (membership._exclusive: O_CREAT, 0600), so a read from the fixture before the node's sync ever took the
lock made it root's, and the sync was refused it (EACCES) every round after.

Rootless, on the real node.Node, heartbeat.Freshness and membership._exclusive in a temporary directory:

  * Cause: the product's own read makes a missing lock, 0600, its caller's.
  * Consequence: a lock its caller cannot open refuses the sync's side; made by the sync first, both sides read.
  * Harness: none of the fixture's reads makes the lock (red before the fix: each one did).

WHAT THE SIMULATION SHOWS, AND WHAT IT DOES NOT. root:root 0600 needs a root to make, and the proof host has none. Mode 0000
on a file this test owns stands in for it: to a process without CAP_DAC_OVERRIDE that is neither root nor in its group, both
give the same answer to open(O_RDWR), EACCES. So it shows what _exclusive and Freshness do with a lock they may not open. It
does not show a file of uid 0 being made, nor that the failed run's lock was one: render_state_files prints that at the next
failure."""
import inspect
import json
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import threenode  # noqa: E402
from deploy.baremetal import heartbeat, membership, node  # noqa: E402
import tests.test_baremetal_heartbeat as hbt  # noqa: E402
import tests.test_baremetal_node as nodes  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK = "freshness.json.lock"
AS_ROOT = "root opens a file whatever its mode: the stand-in for another uid's lock needs a caller that is not root"


class State(unittest.TestCase):
    """A Cluster with no machine behind it, and node a's real configuration over an empty state directory."""

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        patch = unittest.mock.patch.dict(os.environ)          # tpm_of sets and clears the session bus
        patch.start()
        self.addCleanup(patch.stop)
        sleep = unittest.mock.patch.object(threenode.time, "sleep", lambda seconds: None)      # fresh()'s 2 s between its reads
        sleep.start()
        self.addCleanup(sleep.stop)
        self.c = object.__new__(threenode.Cluster)
        self.c._tpm_lock = threading.RLock()
        self.n = threenode.NodeHere(self.work, "a", 1)
        self.c.nodes, self.c.services = {"a": self.n}, {"a": ()}
        self.c.manifest = {"epoch": 1, "schema": membership.QUORUM_SCHEMAS[0]}
        etc = self.n.dir / "etc"
        for d in (etc, self.n.state, self.n.admission, self.n.run, self.n.admission_log):
            d.mkdir(parents=True)
        (etc / "site.json").write_text(json.dumps(nodes.SITE))
        (etc / "wg-service.key").write_text(nodes.PRIVATE + "\n")
        self.n.cfg_path.write_text(json.dumps({
            "schema": node.SCHEMA, "node_id": "a", "site": str(etc / "site.json"), "root_key": hbt.pub(hbt.ROOT),
            "tcti": "device:/dev/tpmrm0", "nv_epoch": "0x01500016", "nv_heartbeat": "0x01500018", "nv_signing": "0x0150001c",
            "state_dir": str(self.n.state), "admission_dir": str(self.n.admission), "run_dir": str(self.n.run),
            "admission_log_dir": str(self.n.admission_log), "wg_service_key": str(etc / "wg-service.key"),
            "measurements": str(etc / "measurements.json"), "pcrs": [7, 11],
            "time_servers": ["nts.netnod.se", "ptbtime1.ptb.de", "time.cloudflare.com"], "pull_interval": 60, "beat_interval_s": 900}))
        self.lock = self.n.state / LOCK

    def sync(self):
        """The node's freshness state as its regalia-sync holds it: the product's own object, not seen Through."""
        return node.Node(node.load(str(self.n.cfg_path))).freshness()

    def entries(self):
        return sorted(p.name for p in self.n.state.iterdir())

    def reads(self):
        """Every fixture read of a node's heartbeat, by name, with its answer while the node holds none."""
        return {"heartbeat_left": (lambda: self.c.heartbeat_left("a"), None),
                "heartbeat_signers": (lambda: self.c.heartbeat_signers("a"), []),
                "holds_heartbeat": (lambda: self.c.holds_heartbeat("a", 1), False),
                "fresh": (lambda: self.c.fresh(["a"], 1, 0.05), {"a": False}),
                "node().freshness().held()": (lambda: self.c.node("a").freshness().held(), None)}


class Cause(State):
    def test_the_product_s_read_makes_a_missing_lock_its_caller_s(self):
        self.assertEqual(self.entries(), [])
        self.assertIsNone(self.sync().held())
        self.assertEqual(self.entries(), [LOCK])
        made = self.lock.stat()
        self.assertEqual((made.st_uid, stat.S_IMODE(made.st_mode) & 0o077), (os.geteuid(), 0))


@unittest.skipIf(os.geteuid() == 0, AS_ROOT)
class Consequence(State):
    def test_a_lock_the_sync_may_not_open_refuses_its_every_read(self):
        self.lock.touch()
        self.lock.chmod(0)                                    # stands in for root:root 0600 (module docstring)
        for _ in range(2):                                    # every round, not the first only
            with self.assertRaises(PermissionError):
                self.sync().held()
        with self.assertRaises(PermissionError):
            self.sync().accept({}, {})                        # refused at the lock, before the envelope is looked at

    def test_made_by_the_sync_first_both_sides_read(self):
        self.assertIsNone(self.sync().held())
        for name, (read, none) in self.reads().items():
            with self.subTest(name):
                self.assertEqual(read(), none)
        self.assertIsNone(self.sync().held())

    def test_the_fixture_s_read_first_does_not_cost_the_sync_its_lock(self):
        """The failed run's order: the fixture reads, then the sync's first round. A lock the fixture made is root's on a
        runner, so the stand-in closes it to this process."""
        for name, (read, none) in self.reads().items():
            with self.subTest(name):
                self.assertEqual(read(), none)
                if self.lock.exists():
                    self.lock.chmod(0)
                try:
                    self.assertIsNone(self.sync().held())
                finally:
                    self.lock.unlink(missing_ok=True)


class Harness(State):
    def test_no_read_makes_a_file(self):
        for name, (read, none) in self.reads().items():
            with self.subTest(name):
                self.assertEqual(read(), none)
                try:
                    self.assertEqual(self.entries(), [])
                finally:
                    self.lock.unlink(missing_ok=True)

    def test_a_heartbeat_the_sync_took_is_read(self):
        """With the sync's lock there the reads are the product's: not a fixture that always says none."""
        sync = self.sync()
        self.assertIsNone(sync.held())
        expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))
        sync._write({"envelope": {"heartbeat": {"epoch": 1, "expires_at": expires}, "signatures": [{"party": "a"}, {"party": "b"}]},
                     "floor": None, "allowance": None})
        self.assertTrue(3500 < self.c.heartbeat_left("a") <= 3600)
        self.assertEqual(self.c.heartbeat_signers("a"), ["a", "b"])
        self.assertTrue(self.c.holds_heartbeat("a", 1))
        self.assertFalse(self.c.holds_heartbeat("a", 2))
        with unittest.mock.patch.object(heartbeat, "verify"):
            self.assertEqual(self.c.fresh(["a"], 1, 5), {"a": True})

    def test_any_other_call_that_would_make_a_lock_is_refused_by_name(self):
        here = self.c.node("a")
        for label, call in (("Store.load", lambda: here.store().load()), ("Freshness.check", lambda: here.freshness().check({})),
                            ("HighWater.record", lambda: here.anchor().record())):
            with self.subTest(label), self.assertRaisesRegex(threenode.LockNotMade, re.escape(label)):
                call()
        self.assertEqual(self.entries(), [])

    def test_the_table_names_every_method_that_takes_its_own_lock(self):
        through_another = {"Freshness": {"check"}}            # it calls live_until, which takes the lock
        for cls in (membership.HighWater, heartbeat.Counter, membership.Store, heartbeat.Freshness):
            takes = {name for name, method in inspect.getmembers(cls, inspect.isfunction)
                     if not name.startswith("_") and "_exclusive(self.lock_path)" in inspect.getsource(method)}
            with self.subTest(cls.__name__):
                self.assertTrue(takes)
                self.assertEqual(set(threenode.LOCK_TAKING[cls.__name__]), takes | through_another.get(cls.__name__, set()))


class StateFiles(State):
    def test_each_file_s_owner_and_mode_and_never_its_contents(self):
        (self.n.state / "freshness.json").write_text("CONTENTS-NEVER-SHOWN")
        (self.n.state / "freshness.json").chmod(0o600)
        (self.n.state / "measurements").mkdir()
        (self.n.state / "measurements" / "one.json").write_text("CONTENTS-NEVER-SHOWN")
        (self.n.state / "a name\nof two lines").touch()
        out = threenode.render_state_files(self.c)
        st = (self.n.state / "freshness.json").stat()
        self.assertIn("----- a state files (owner and mode)\n. uid=", out)
        self.assertIn("\nfreshness.json uid=%d gid=%d -rw-------\n" % (st.st_uid, st.st_gid), out)
        self.assertIn("\nmeasurements/one.json uid=", out)
        self.assertIn("\n(a name withheld) uid=", out)
        self.assertNotIn("CONTENTS", out)
        self.assertNotIn("two lines", out)

    def test_one_node_s_missing_directory_costs_that_node_only_and_nothing_raises(self):
        self.c.nodes["b"] = threenode.NodeHere(self.work, "b", 2)
        out = threenode.render_state_files(self.c)
        self.assertIn("----- a state files (owner and mode)\n. uid=", out)
        self.assertIn("----- b state files (owner and mode)\nunavailable: FileNotFoundError", out)
        self.assertEqual(threenode.render_state_files(object()), "----- state files unavailable: AttributeError")

    def test_every_scenario_prints_them_before_its_close(self):
        scripts = [p for p in sorted((ROOT / "e2e").glob("*.py")) if "threenode.Cluster(" in p.read_text()]
        self.assertGreaterEqual(len(scripts), 11)
        for path in scripts:
            with self.subTest(path.name):
                before, close, _ = path.read_text().rpartition("cluster.close()\n")
                self.assertTrue(close)
                self.assertIn("print(threenode.render_state_files(cluster))", before[-700:])


if __name__ == "__main__":
    unittest.main()
