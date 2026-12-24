"""e2e/lib/threenode.py's tpm2-abrmd route (regalia-afi, #592, #605), its only one: each node's units reach their TPM
only through their own node's tpm2-abrmd (its bus, its raw socket hidden),
this process's TPM calls only inside tpm_of (outside, no session bus: a forgotten one fails closed), and the raw unlock
client only while none of the node's units runs. Unit tests on a Cluster with no machine behind it, so the rules are held
here and not only by a scenario that needs a runner."""
import ast
import contextlib
import io
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import unittest.mock
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import threenode  # noqa: E402


class RetiredSwitch(unittest.TestCase):
    """REGALIA_E2E_TPM chose the raw socket until #592: a job that still sets it, to any value, is refused, so neither
    route is ever read from a configuration written for the switch."""
    def test_unset_passes(self):
        threenode.refuse_retired_switch({})

    def test_any_value_is_refused(self):
        for value in ("socket", "abrmd", "", "ABRMD"):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, r"REGALIA_E2E_TPM=.*the switch is gone \(#592\)"):
                threenode.refuse_retired_switch({"REGALIA_E2E_TPM": value})

    def test_a_cluster_asks_before_anything_else(self):
        with unittest.mock.patch.dict(os.environ, REGALIA_E2E_TPM="socket"), \
                self.assertRaisesRegex(RuntimeError, "the switch is gone"):
            threenode.Cluster(pathlib.Path("/nonexistent"))


class Node(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.n = threenode.NodeHere(self.work, "a", 1)

    def test_its_tcti_is_the_raw_socket_while_no_abrmd_runs(self):
        self.assertEqual(self.n.tcti, "swtpm:path=%s" % (self.work / "a" / "tpm.sock"))

    def test_its_tcti_is_tabrmd_while_its_abrmd_runs(self):
        self.n.abrmd = object()
        self.assertEqual(self.n.tcti, "tabrmd:bus_name=com.intel.tss2.Tabrmd.a,bus_type=session")

    def test_each_nodes_tcti_names_its_own_abrmd(self):
        """TEAMLEAD-grafana: closed by construction. Every object made from a node's configuration carries its node's
        name, so under another node's bus it finds no owner and fails closed, whichever object makes the call."""
        tctis = {node: threenode.abrmd_tcti(node) for node in ("a", "b", "c", "d")}
        self.assertEqual(len(set(tctis.values())), 4)
        for node, tcti in tctis.items():
            with self.subTest(node):
                self.assertEqual(tcti, "tabrmd:bus_name=%s,bus_type=session" % threenode.abrmd_name(node))
                self.assertTrue(threenode.abrmd_name(node).endswith("." + node))

    def test_a_node_id_that_cannot_be_a_dbus_name_element_is_refused(self):
        for node in ("", "1a", "a-b", "a.b", "x" * 33):
            with self.subTest(node=node), self.assertRaisesRegex(RuntimeError, "D-Bus name element"):
                threenode.abrmd_name(node)

    def test_its_bus_is_under_its_own_directory(self):
        self.assertEqual(self.n.bus_address, "unix:path=%s" % (self.work / "a" / "dbus" / "bus"))

    def test_a_unit_is_given_its_bus_and_its_raw_tpm_hidden(self):
        sock = self.work / "a" / "tpm.sock"
        self.assertEqual(threenode.unit_tpm_properties(self.n),
                         ["Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%s" % (self.work / "a" / "dbus" / "bus"),
                          "InaccessiblePaths=-%s" % sock, "InaccessiblePaths=-%s.ctrl" % sock])


class BusConfig(unittest.TestCase):
    def test_it_listens_on_the_node_socket_only_and_tss_alone_owns_the_name(self):
        name = threenode.abrmd_name("a")
        root = ET.fromstring(threenode.bus_config("/w/a/dbus/bus", name).split("\n", 2)[2])
        self.assertEqual([e.text for e in root.iter("listen")], ["unix:path=/w/a/dbus/bus"])
        owners = [(p.get("user"), p.get("context"), a.get("own")) for p in root.iter("policy") for a in p if a.get("own")]
        self.assertEqual(sorted(owners, key=str), sorted([(None, "default", "*"), ("tss", None, name)], key=str))
        denied = [a.get("own") for p in root.iter("policy") for a in p if a.tag == "deny" and a.get("own")]
        self.assertEqual(denied, ["*"])

    def test_it_lets_the_bus_replies_through(self):
        """#605 run 40449316347: a bus with no receive rules denied its own replies, and every client hung."""
        root = ET.fromstring(threenode.bus_config("/w/a/dbus/bus", threenode.abrmd_name("a")).split("\n", 2)[2])
        received = {a.get("receive_type") for p in root.iter("policy") for a in p if a.tag == "allow" and a.get("receive_type")}
        self.assertEqual(received, {"method_call", "method_return", "error", "signal"})


def cluster(work):
    c = object.__new__(threenode.Cluster)
    c._tpm_lock = threading.RLock()
    c.nodes = {name: threenode.NodeHere(work, name, i + 1) for i, name in enumerate("ab")}
    c.services = {"a": (), "b": ()}
    return c


class TpmOf(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = cluster(self.work)
        self.c.nodes["a"].abrmd = self.c.nodes["b"].abrmd = object()
        patch = unittest.mock.patch.dict(os.environ)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)

    def test_the_node_bus_is_set_inside_and_gone_after(self):
        with self.c.tpm_of("a") as n:
            self.assertIs(n, self.c.nodes["a"])
            self.assertEqual(os.environ["DBUS_SESSION_BUS_ADDRESS"], self.c.nodes["a"].bus_address)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)

    def test_gone_after_a_call_that_raised(self):
        with self.assertRaises(ValueError), self.c.tpm_of("a"):
            raise ValueError
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)

    def test_another_node_inside_is_refused_loudly_and_the_outer_call_keeps_its_bus(self):
        """TEAMLEAD-grafana on a0dfa53d: one bus at a time, so a nested call for another node would reach the wrong TPM."""
        with self.c.tpm_of("a"):
            with self.assertRaisesRegex(RuntimeError, "a TPM call for node b inside one for node a"):
                with self.c.tpm_of("b"):
                    self.fail("b's call ran")
            self.assertEqual(os.environ["DBUS_SESSION_BUS_ADDRESS"], self.c.nodes["a"].bus_address)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)
        with self.c.tpm_of("b"):                      # and nothing was left held: b on its own is fine
            self.assertEqual(os.environ["DBUS_SESSION_BUS_ADDRESS"], self.c.nodes["b"].bus_address)

    def test_the_same_node_inside_is_allowed_and_keeps_its_bus(self):
        with self.c.tpm_of("a"):
            with self.c.tpm_of("a"):
                with self.c.tpm_of("a"):
                    self.assertEqual(os.environ["DBUS_SESSION_BUS_ADDRESS"], self.c.nodes["a"].bus_address)
            self.assertEqual(os.environ["DBUS_SESSION_BUS_ADDRESS"], self.c.nodes["a"].bus_address)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)

    def test_a_node_with_no_abrmd_gets_no_bus(self):
        self.c.nodes["b"].abrmd = None
        with self.c.tpm_of("b") as n:
            self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)
            self.assertEqual(n.tcti, n.raw_tcti)

    def test_the_longest_hold_is_measured_by_the_outermost_call(self):
        clock = iter([100.0, 100.5, 200.0, 203.25])
        with unittest.mock.patch.object(threenode.time, "monotonic", side_effect=lambda: next(clock)):
            with self.c.tpm_of("a"):
                with self.c.tpm_of("a"):              # inner: not timed
                    pass
            with self.c.tpm_of("b"):
                pass
        self.assertEqual(self.c.tpm_longest_hold, (3.25, "b"))

    def test_one_node_at_a_time_across_threads(self):
        inside, release, other = threading.Event(), threading.Event(), []

        def hold():
            with self.c.tpm_of("a"):
                inside.set()
                release.wait(5)
        t = threading.Thread(target=hold)
        t.start()
        inside.wait(5)

        def enter():
            with self.c.tpm_of("b"):
                other.append(os.environ.get("DBUS_SESSION_BUS_ADDRESS"))
        u = threading.Thread(target=enter)
        u.start()
        u.join(0.3)
        self.assertEqual(other, [])                   # b waits while a's call is in
        release.set()
        t.join(5)
        u.join(5)
        self.assertEqual(other, [self.c.nodes["b"].bus_address])


class NodeThrough(unittest.TestCase):
    """A scenario's own `cluster.node(n).store().load()` (three-node-recovery's step 7 read one outside tpm_of, and failed
    closed): every call down the chain is made inside n's tpm_of, its bus set."""
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.seen = []
        seen = self.seen

        def bus():
            return os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        lock = self.work / "membership.json.lock"      # the real Store has one (membership.py), and the node made it: Through
        lock.touch()                                      # takes no lock it would have to create (regalia-kms-mx6f)
        Store = type("Store", (), {"__module__": "deploy.baremetal.membership", "lock_path": str(lock),
                                   "load": lambda self: seen.append(("load", bus())) or {"epoch": 3}})

        class Node:
            def __init__(self, cfg):
                self.cfg = cfg

            def store(self):
                seen.append(("store", bus()))
                return Store()
        Node.__module__ = "deploy.baremetal.node"
        for target, value in ((threenode.node, "Node"), (threenode.node, "load")):
            patch = unittest.mock.patch.object(target, value, Node if value == "Node" else (lambda path: {"tcti": threenode.abrmd_tcti("a")}))
            patch.start()
            self.addCleanup(patch.stop)
        env = unittest.mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)

    def test_abrmd_mode_every_call_down_the_chain_is_inside_its_bus(self):
        c = cluster(self.work)
        c.nodes["a"].abrmd = object()
        here = c.node("a")
        self.assertEqual(here.cfg, {"tcti": threenode.abrmd_tcti("a")})            # an attribute, as it is
        self.assertEqual(here.store().load()["epoch"], 3)
        bus = c.nodes["a"].bus_address
        self.assertEqual(self.seen, [("store", bus), ("load", bus)])
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)

    def test_what_is_not_deploy_baremetals_comes_back_as_it_is(self):
        c = cluster(self.work)
        self.assertEqual(threenode.through(c, "a", {"epoch": 3}), {"epoch": 3})
        self.assertIsInstance(threenode.through(c, "a", type("X", (), {"__module__": "deploy.baremetal.lease"})()), threenode.Through)
        self.assertNotIsInstance(threenode.through(c, "a", type("Y", (), {"__module__": "deploy.baremetalx"})()), threenode.Through)

class InitrdOnly(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = cluster(self.work)
        self.listed = ""
        patch = unittest.mock.patch.object(threenode, "sh", side_effect=lambda *a, **k: types.SimpleNamespace(stdout=self.listed, returncode=0))
        self.sh = patch.start()
        self.addCleanup(patch.stop)

    def test_nothing_running_passes(self):
        self.c._initrd_only("a", "unlock")
        self.assertIn("e2e3-a-*", self.sh.call_args[0])

    def test_its_services_running_is_refused(self):
        self.c.services["a"] = ("sync",)
        with self.assertRaisesRegex(RuntimeError, "unlock on a while its services run"):
            self.c._initrd_only("a", "unlock")

    def test_a_unit_of_its_still_active_is_refused(self):
        self.listed = "e2e3-a-deliver-3.service loaded active running deliver\n"
        with self.assertRaisesRegex(RuntimeError, "enrol on a while its units run .*e2e3-a-deliver-3.service"):
            self.c._initrd_only("a", "enrol")

    def test_another_nodes_units_and_the_collector_are_not_its(self):
        self.listed = "e2e3-b-sync.service loaded active running x\ne2e3-audit-collector.service loaded active running x\n"
        self.c._initrd_only("a", "unlock")

    def test_unlock_and_enrol_ask_it_before_they_touch_the_tpm(self):
        class Refused(Exception):
            pass
        self.c.loops = {"a": "/dev/loop9"}
        for method in (self.c.unlock, self.c.enrol):
            with self.subTest(method.__name__), unittest.mock.patch.object(self.c, "_initrd_only", side_effect=Refused) as guard, \
                    unittest.mock.patch.object(self.c, "tpm_of", side_effect=AssertionError("the TPM before the guard")), \
                    unittest.mock.patch.object(threenode.unlock, "luks_meta", side_effect=AssertionError("the disk before the guard")):
                with self.assertRaises(Refused):
                    method("a")
                guard.assert_called_once_with("a", method.__name__)


class Units(unittest.TestCase):
    """Both of the fixture's unit builders, the services' (properties: _run, _as_sync) and root's (as_root: deliver, the
    operator's tools), give a node's unit its TPM route: its bus, and its raw socket hidden."""
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.ran = []
        patch = unittest.mock.patch.object(threenode, "sh", side_effect=lambda *a, **k: self.ran.append(a))
        patch.start()
        self.addCleanup(patch.stop)

    def built(self):
        c = cluster(self.work)
        c.code = self.work
        c.members = lambda: list(c.nodes.values())
        c.member = lambda name: c.nodes[name]
        c.as_root("a", "deliver-2", ["true"])
        return {"properties": c.properties("a", "sync"), "as_root": [p for argv in self.ran for p in argv]}

    def test_both_builders(self):
        want = threenode.unit_tpm_properties(threenode.NodeHere(self.work, "a", 1))
        for builder, props in self.built().items():
            with self.subTest(builder):
                for prop in want:
                    self.assertIn(prop, props)
                self.assertNotIn("Environment=DBUS_SESSION_BUS_ADDRESS=" + threenode.NodeHere(self.work, "b", 2).bus_address, props)

def aborted():
    """A finished process killed by SIGABRT, as b's tpm2-abrmd was by its GLib assertion (regalia-q84)."""
    proc = subprocess.Popen([sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGABRT)"])
    proc.wait()
    return proc


class AbrmdDeath(unittest.TestCase):
    """regalia-q84: run 40943800172's three-node-theft said only GDBus ServiceUnknown ':1.0' from the client after b's
    tpm2-abrmd had aborted itself; the death is said by name, with its signal and its log."""
    GLIB = "GLib:ERROR:../../../glib/ghash.c:507:g_hash_table_remove_node: assertion failed: (hash_table->nnodes > 0)\nBail out!\n"

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = cluster(self.work)
        self.c.nodes["a"].abrmd = object()
        self.c.nodes["b"].abrmd = aborted()
        self.c.nodes["b"].dir.mkdir(parents=True, exist_ok=True)
        (self.c.nodes["b"].dir / "abrmd.log").write_text(self.GLIB)
        patch = unittest.mock.patch.dict(os.environ)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("GITHUB_STEP_SUMMARY", None)   # regalia-q84: a death is named in the job's summary; not a test's

    def test_a_dead_abrmd_is_named_with_its_signal_and_its_log(self):
        said = self.c.abrmd_death("b")
        self.assertTrue(said.startswith("b's tpm2-abrmd died while its TPM ran (killed by SIGABRT) | its log: "), said)
        self.assertIn("g_hash_table_remove_node: assertion failed", said)

    def test_a_running_none_or_stand_in_abrmd_is_not_a_death(self):
        self.assertIsNone(self.c.abrmd_death("a"))                    # the other tests' stand-in
        running = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.addCleanup(running.wait)
        self.addCleanup(running.kill)
        self.c.nodes["a"].abrmd = running
        self.assertIsNone(self.c.abrmd_death("a"))
        self.c.nodes["a"].abrmd = None                                # stopped with its TPM (_abrmd_down)
        self.assertIsNone(self.c.abrmd_death("a"))

    def test_an_exit_code_is_said_as_one(self):
        proc = subprocess.Popen([sys.executable, "-c", "raise SystemExit(3)"])
        proc.wait()
        self.c.nodes["b"].abrmd = proc
        self.assertIn("(exit 3)", self.c.abrmd_death("b"))

    @unittest.skipUnless(hasattr(threenode.signal, "SIGRTMIN"), "real-time signals: Linux")
    def test_a_signal_with_no_name_is_said_by_its_number(self):
        """CodeRabbit on #636: SIGRTMIN+1 is a valid signal that signal.Signals cannot name; that ValueError replaced the
        diagnostic (and, in close, stopped the cleanup)."""
        rt = int(threenode.signal.SIGRTMIN) + 1
        proc = subprocess.Popen([sys.executable, "-c", "import os; os.kill(os.getpid(), %d)" % rt])
        proc.wait()
        self.c.nodes["b"].abrmd = proc
        self.assertIn("(killed by signal %d)" % rt, self.c.abrmd_death("b"))

    def test_stopping_a_dead_abrmd_reports_it_once_so_a_power_cycle_cannot_erase_it(self):
        """CodeRabbit on #636: power_cycle's _abrmd_down cleared the dead process and started another, so a check after it
        saw only the replacement. _abrmd_down is every path that clears n.abrmd; it says and keeps the death first."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.c._abrmd_down(self.c.nodes["b"])
            self.c._abrmd_down(self.c.nodes["b"])                     # cleared: nothing more to say
        self.assertIsNone(self.c.nodes["b"].abrmd)
        self.assertEqual(len(self.c.abrmd_deaths), 1)
        self.assertTrue(self.c.abrmd_deaths[0].startswith("b's tpm2-abrmd died while its TPM ran (killed by SIGABRT)"))
        self.assertEqual(out.getvalue(), "e2e3: " + self.c.abrmd_deaths[0] + "\n"
                         "e2e3: no stack of b's tpm2-abrmd, death 1: nothing was set up to keep one for this process\n")     # regalia-kms-2xa2

    def test_stopping_a_running_abrmd_reports_nothing(self):
        running = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.addCleanup(running.wait)
        self.addCleanup(running.kill)
        self.c.nodes["a"].abrmd = running
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.c._abrmd_down(self.c.nodes["a"])
        self.assertEqual((out.getvalue(), self.c.__dict__.get("abrmd_deaths", [])), ("", []))
        self.assertIsNotNone(running.poll())                          # and it was stopped

    def test_a_call_for_a_node_whose_abrmd_died_is_refused_by_name_and_releases_the_lock(self):
        ran = []                                                      # not self.fail: its error would be wrapped too
        with self.assertRaisesRegex(RuntimeError, r"^b's tpm2-abrmd died while its TPM ran \(killed by SIGABRT\)"):
            with self.c.tpm_of("b"):
                ran.append("b")
        self.assertEqual(ran, [], "the call ran against a dead tpm2-abrmd")
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)
        with self.c.tpm_of("a"):                                      # nothing left held
            pass

    def test_a_call_that_failed_because_the_abrmd_died_inside_says_so_with_the_client_error_as_its_cause(self):
        b = self.c.nodes["b"]
        dead, b.abrmd = b.abrmd, object()                             # alive on entry
        client = RuntimeError("tpm2_nvread 0x01500016 failed: GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown")
        with self.assertRaisesRegex(RuntimeError, "b's tpm2-abrmd died while its TPM ran") as caught:
            with self.c.tpm_of("b"):
                b.abrmd = dead                                        # ...and dies during the call
                raise client
        self.assertIs(caught.exception.__cause__, client)

    def test_a_failure_with_the_abrmd_alive_is_raised_unchanged(self):
        with self.assertRaises(ValueError), self.c.tpm_of("a"):
            raise ValueError


class Replacement:
    """A supervised restart's daemon as these tests see it (not a Popen: abrmd_death takes it for running) until stopped."""
    pid = 4242

    def __init__(self):
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = -15

    kill = terminate

    def wait(self, timeout=None):
        return self.returncode


class AbrmdSupervision(unittest.TestCase):
    """regalia-q84: #787's three-node-outage lost c's TPM for the rest of the run when its tpm2-abrmd aborted on the GLib
    assertion again (run 47661695795). The fixture's daemon is supervised: each death's evidence kept BEFORE a restart,
    at most ABRMD_RESTARTS restarts per node per scenario, each counted only once a probe through it answers, a death past
    the bound never restarted and failing the run, and a recovery counted only after a fresh admission."""

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = cluster(self.work)
        for n in self.c.nodes.values():
            n.dir.mkdir(parents=True, exist_ok=True)
        self.c.nodes["a"].abrmd = object()
        self.b = self.c.nodes["b"]
        self.b.abrmd = aborted()
        (self.b.dir / "abrmd.log").write_text(AbrmdDeath.GLIB)
        (self.b.dir / "tpm.log").write_bytes(b"x" * 1234)
        env = unittest.mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for name in ("DBUS_SESSION_BUS_ADDRESS", "GITHUB_STEP_SUMMARY"):
            os.environ.pop(name, None)
        for constant, value in (("ABRMD_READY_S", 0.3), ("ABRMD_AWAIT_S", 3)):
            patch = unittest.mock.patch.object(threenode, constant, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.spawned, self.at_spawn, self.answers = [], [], True

        def spawn(n, flush=False):
            # what had been kept when the restart began: the evidence first, always
            self.at_spawn.append(([dict(e) for e in self.c.__dict__.get("abrmd_evidence", [])], (n.dir / "abrmd.log").read_text()))
            replacement = Replacement()
            self.spawned.append((n.name, flush, replacement))
            return replacement
        self.c._abrmd_spawn = spawn
        self.c._abrmd_probe = lambda n: self.answers
        self.c._sync_unserving = lambda name, since: None    # its sync serves: the gate's other half is tests/test_threenode_unit_restart.py's
        self.out = io.StringIO()

    def said(self, fn, *args):
        with contextlib.redirect_stdout(self.out):
            return fn(*args)

    def die_again(self):
        self.b.abrmd = aborted()

    def test_a_death_is_kept_then_the_daemon_is_restarted_once_it_answers(self):
        self.c.services["b"] = ("sync", "wg-apply", "admission")
        dead = self.b.abrmd
        evidence = self.said(self.c.supervise_abrmd, "b")
        self.assertEqual([(name, flush) for name, flush, _ in self.spawned], [("b", True)])     # --flush-all on a restart
        [(kept, log)] = self.at_spawn
        self.assertEqual(len(kept), 1, "the death was not kept before the restart")
        self.assertTrue(kept[0]["death"].startswith("b's tpm2-abrmd died while its TPM ran (killed by SIGABRT) | its log: "))
        self.assertIn("g_hash_table_remove_node: assertion failed", kept[0]["death"])
        self.assertEqual((kept[0]["pid"], kept[0]["returncode"], kept[0]["tpm_log_bytes"]), (dead.pid, -int(signal.SIGABRT), 1234))
        self.assertRegex(kept[0]["seen_utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn("e2e3-supervisor", log)
        self.assertIn("death 1 on b; tpm.log was 1234 bytes", log)
        self.assertIn("Bail out!", log, "the daemon's own lines were not kept")
        self.assertIs(self.b.abrmd, self.spawned[0][2])
        self.assertEqual(evidence["restart"], 1)
        said = self.out.getvalue()                                                   # the death's log tail has lines of its own
        self.assertTrue(said.startswith("e2e3: " + kept[0]["death"] + "\n"), said[:300])
        self.assertIn("e2e3: b's tpm2-abrmd restarted (restart 1 of at most 2, --flush-all) and answers; its recovery counts only "
                      "after a fresh admission", said.splitlines())
        self.assertEqual(self.c.abrmd_deaths, [kept[0]["death"]])
        self.assertIn("b", self.c._abrmd_pending)

    def test_a_running_a_stopped_or_a_stand_in_daemon_is_left_alone(self):
        self.assertIsNone(self.said(self.c.supervise_abrmd, "a"))
        self.b.abrmd = None
        self.assertIsNone(self.said(self.c.supervise_abrmd, "b"))
        self.assertEqual((self.spawned, self.out.getvalue()), ([], ""))

    def test_a_restart_that_does_not_answer_is_given_up_and_fails_the_run(self):
        self.answers = False
        dead = self.b.abrmd
        evidence = self.said(self.c.supervise_abrmd, "b")
        [(_, _, replacement)] = self.spawned
        self.assertEqual(replacement.returncode, -15, "the replacement that never answered was left running")
        self.assertIs(self.b.abrmd, dead, "a daemon that never answered was put in place")
        self.assertTrue(evidence["outcome"].startswith("restart 1 of at most 2 did not answer"), evidence["outcome"])
        self.assertIn("e2e3: FAIL b's tpm2-abrmd: restart 1 of at most 2 did not answer", self.out.getvalue())
        self.assertIsNone(self.said(self.c.supervise_abrmd, "b"))                      # given up: not tried again
        self.assertEqual(len(self.spawned), 1)
        self.c._abrmd_supervised = True
        with self.assertRaisesRegex(RuntimeError, r"(?s)^b's tpm2-abrmd died .*\| not restarted: restart 1 of at most 2 did not answer"):
            with self.c.tpm_of("b"):
                pass
        with self.assertRaisesRegex(RuntimeError, "fixture tpm2-abrmd supervision failed .*b: restart 1"):
            self.said(self.c.abrmd_report)

    def test_past_the_bound_the_daemon_is_not_restarted_and_the_run_fails(self):
        for _ in range(threenode.ABRMD_RESTARTS):
            self.said(self.c.supervise_abrmd, "b")
            self.die_again()
        third = self.b.abrmd
        evidence = self.said(self.c.supervise_abrmd, "b")
        self.assertEqual(len(self.spawned), threenode.ABRMD_RESTARTS)
        self.assertIs(self.b.abrmd, third)
        self.assertEqual(evidence["death_on_node"], 3)
        self.assertIn("past the bound of 2 restarts per node per scenario", evidence["outcome"])
        self.assertIn("e2e3: FAIL b's tpm2-abrmd: death 3 is past the bound", self.out.getvalue())
        self.assertEqual(len(self.c.abrmd_deaths), 3, "a death was not said")
        self.c._abrmd_supervised = True
        with self.assertRaisesRegex(RuntimeError, r"(?s)^b's tpm2-abrmd died .*\| not restarted: death 3 is past the bound"):
            with self.c.tpm_of("b"):
                pass
        with self.assertRaisesRegex(RuntimeError, "supervision failed"):
            self.said(self.c.abrmd_report)

    def test_a_death_found_at_a_stop_counts_toward_the_bound(self):
        for _ in range(threenode.ABRMD_RESTARTS):
            self.said(self.c.supervise_abrmd, "b")
            self.die_again()
        self.said(self.c._abrmd_down, self.b)                                           # a power cycle finds the third
        self.assertIsNone(self.b.abrmd)
        self.assertIn("e2e3: FAIL b's tpm2-abrmd: death 3 is past the bound of 2 per node per scenario (found at a stop)", self.out.getvalue())
        with self.assertRaisesRegex(RuntimeError, "found at a stop"):
            self.said(self.c.abrmd_report)

    def test_one_death_is_recorded_once_whoever_finds_it(self):
        self.said(self.c._abrmd_down, self.b)
        self.assertIsNone(self.said(self.c.supervise_abrmd, "b"))
        self.assertEqual((len(self.c.abrmd_evidence), len(self.c.abrmd_deaths), self.spawned), (1, 1, []))
        self.die_again()
        self.answers = False
        self.said(self.c.supervise_abrmd, "b")                                         # given up: still in place, dead
        self.said(self.c._abrmd_down, self.b)                                           # ...and then stopped
        self.assertEqual((len(self.c.abrmd_evidence), len(self.c.abrmd_deaths)), (2, 2))

    def test_a_call_waits_for_the_supervised_replacement(self):
        self.c._abrmd_supervised = True
        restart = threading.Timer(0.3, lambda: self.c.supervise_abrmd("b"))
        with contextlib.redirect_stdout(self.out):
            restart.start()
            with self.c.tpm_of("b") as n:
                self.assertIs(n.abrmd, self.spawned[0][2])
                self.assertEqual(os.environ["DBUS_SESSION_BUS_ADDRESS"], n.bus_address)
            restart.join(5)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)

    def test_a_call_with_no_replacement_in_time_is_refused_by_name(self):
        self.c._abrmd_supervised = True
        with unittest.mock.patch.object(threenode, "ABRMD_AWAIT_S", 0.5), \
                self.assertRaisesRegex(RuntimeError, r"(?s)^b's tpm2-abrmd died .*\| no supervised restart within"):
            with self.c.tpm_of("b"):
                pass
        with self.c.tpm_of("a"):                                                       # nothing left held
            pass

    def admission(self, at, serve_until=10 ** 15):
        """The node's admission file and the lease it holds, as its admission service writes them, both dated `at`."""
        (self.b.run / "admission").mkdir(parents=True, exist_ok=True)
        self.b.admission.mkdir(parents=True, exist_ok=True)
        document = {"epoch": 1, "serve_until_boottime_ms": serve_until}
        for path in (self.b.run / "admission" / "admission.json", self.b.admission / "lease.json"):
            path.write_text(json.dumps(document))
            os.utime(path, (at, at))
        return document

    def test_the_recovery_counts_only_after_a_fresh_admission(self):
        self.c.services["b"] = ("sync", "wg-apply", "admission")
        self.said(self.c.supervise_abrmd, "b")
        since = self.c._abrmd_pending["b"]
        self.admission(since - 60)                                                     # the lease it held before the death
        with self.assertRaises(threenode.RecoveryPending):
            self.said(self.c.lease, "b")
        self.assertTrue(self.said(self.c.recovery_pending, "b"))
        self.admission(since + 5, serve_until=0)                                       # written after, but not serving
        with self.assertRaises(threenode.RecoveryPending):
            self.said(self.c.lease, "b")
        document = self.admission(since + 5)
        self.assertEqual(self.said(self.c.lease, "b"), document)
        self.assertFalse(self.said(self.c.recovery_pending, "b"))
        self.assertIn("e2e3: b's recovery from its tpm2-abrmd restart counted: a fresh admission at", self.out.getvalue())
        self.said(self.c.abrmd_report)                                                 # within the bound, counted: no failure

    def test_a_recovery_never_counted_fails_the_run(self):
        self.c.services["b"] = ("admission",)
        self.said(self.c.supervise_abrmd, "b")
        with self.assertRaisesRegex(RuntimeError, "b: recovery never counted"):
            self.said(self.c.abrmd_report)
        self.assertIn("e2e3: FAIL b's recovery from its tpm2-abrmd restart was never counted", self.out.getvalue())

    def pending(self):
        self.c.services["b"] = ("sync", "wg-apply", "admission")
        self.said(self.c.supervise_abrmd, "b")
        self.assertIn("b", self.c._abrmd_pending)

    def test_a_negative_check_on_a_pending_node_never_ends_green(self):
        """Review F1 on #800: lease() said None while the recovery was pending, which is what "holds no lease" waits for
        (three-node-wan's until(lambda: not cluster.lease(issuer)), leases, recovery, replace). Every form now fails."""
        self.pending()
        with self.assertRaises(threenode.RecoveryPending):                        # a direct read: not cluster.lease("c")
            not self.said(self.c.lease, "b")
        with contextlib.redirect_stdout(self.out):
            stopped = threenode.until(lambda: not self.c.lease("b"), 0.3, 0.1)    # three-node-wan's form
            served = threenode.until(lambda: self.c.lease("b"), 0.3, 0.1)         # the positive form, at its deadline
        self.assertIsInstance(stopped, threenode.RecoveryPending)
        self.assertIsNot(stopped, True)                                           # wan's `stopped is True`: a failed check
        for got in (stopped, served):
            with self.assertRaisesRegex(RuntimeError, "gated by a pending tpm2-abrmd recovery"):
                bool(got)                                                         # ok(bool(until(...))), `not until(...)`
            with self.assertRaisesRegex(RuntimeError, "gated by a pending tpm2-abrmd recovery"):
                not got
        self.assertGreater(self.c.abrmd_gated_reads["b"], 0)

    def test_a_scenario_that_reads_a_pending_node_does_not_end_green(self):
        """As a scenario's own ok() and main() would see it: the negative check raises (the scenario fails), and even when
        the recovery counts later, an answer fresh() gave on the gate fails the run at close."""
        self.pending()
        results = []

        def scenario():
            results.append(not self.c.lease("b"))                                 # "b holds no lease"
        with self.assertRaises(threenode.RecoveryPending):
            self.said(scenario)
        self.assertEqual(results, [], "the negative check got an answer from the gate")
        self.c.manifest = {"epoch": 1, "schema": threenode.membership.QUORUM_SCHEMAS[0]}
        with unittest.mock.patch.object(self.c, "node", side_effect=AssertionError("read the TPM of a node not yet recovered")):
            self.assertEqual(self.said(self.c.fresh, ["b"], 1, 0.1), {"b": False})
        self.assertIn("e2e3: FAIL fresh() answered for b while its recovery from a tpm2-abrmd restart was pending", self.out.getvalue())
        self.admission(time.time() + 5)                                           # the recovery counts afterwards...
        self.assertFalse(self.said(self.c.recovery_pending, "b"))
        with self.assertRaisesRegex(RuntimeError, r"supervision failed .*b: fresh\(\) answered while its recovery was pending"):
            self.said(self.c.abrmd_report)                                        # ...and the run still fails

    def test_a_power_cycle_ends_a_pending_recovery_after_its_daemon_is_down(self):
        """Review F3 on #800: the pending entry is dropped under the guard, AFTER the stop, so a restart that completes
        while the stop waits for the guard cannot leave it behind (a false "recovery never counted")."""
        real_down = self.c._abrmd_down

        def down(n, bus=False):
            self.c.__dict__.setdefault("_abrmd_pending", {})["b"] = time.time()  # a restart that finished just before
            real_down(n, bus)
        self.c._abrmd_down = down
        self.said(self.c._abrmd_power_off, self.b)
        self.assertEqual(self.c._abrmd_pending, {})
        self.assertIn("e2e3: b powered off before a fresh admission counted its recovery", self.out.getvalue())
        self.said(self.c.abrmd_report)                                            # one death, no pending: no failure

    def test_a_gated_read_is_refused_after_tpm_of_waits_out_a_restart(self):
        """CodeRabbit on #800 (threenode.py:2507, Major): fresh() checked the gate, then tpm_of waited out the restart
        that created the pending entry, and the read went through the new daemon as a real answer. The gate is checked
        again after the read, so a restart waited out inside tpm_of is gated as well. Deterministic (review on b798a88b):
        the restart lands at the first sleep of tpm_of's wait, after fresh()'s entry check and after the wait took the
        dead daemon as the one it waits on, exactly the window, whatever the machine's speed."""
        self.c.services["b"] = ("sync", "wg-apply", "admission")
        self.c._abrmd_supervised = True
        self.c.manifest = {"epoch": 1, "schema": threenode.membership.QUORUM_SCHEMAS[0]}
        held = types.SimpleNamespace(held=lambda: {"signatures": [{"party": "b"}]})
        self.c.node = lambda name: types.SimpleNamespace(freshness=lambda: held)
        real_sleep, landed = time.sleep, []
        entry_checks = []
        real_pending = self.c.recovery_pending

        def pending(name):
            entry_checks.append(bool(landed))
            return real_pending(name)
        self.c.recovery_pending = pending

        def sleep(seconds):
            if not landed:                                                       # the first sleep: tpm_of's wait (_abrmd_await)
                landed.append(True)
                self.c.supervise_abrmd("b")
            real_sleep(min(seconds, 0.05))
        with unittest.mock.patch("deploy.baremetal.heartbeat.verify"), contextlib.redirect_stdout(self.out), \
                unittest.mock.patch.object(threenode.time, "sleep", sleep):
            got = self.c.fresh(["b"], 1, 0.1)
        self.assertEqual(landed, [True], "the restart did not land in tpm_of's wait")
        self.assertEqual(entry_checks[0], False, "the entry check ran after the restart: not the window under test")
        self.assertEqual(got, {"b": False}, "a read through the restarted daemon was taken while its recovery was pending")
        self.assertIn("e2e3: FAIL fresh() answered for b while its recovery from a tpm2-abrmd restart was pending", self.out.getvalue())
        with self.assertRaisesRegex(RuntimeError, r"b: fresh\(\) answered while its recovery was pending"):
            self.said(self.c.abrmd_report)

    def test_a_lease_read_while_a_restart_lands_is_refused(self):
        """The sweep of 2507 (review on b798a88b): lease() checked the gate, then read the admission file; a restart that
        lands during the read made that read the gate's, not the node's. lease() checks again after it."""
        self.c.services["b"] = ("sync", "wg-apply", "admission")
        document = self.admission(time.time() - 60)                              # the lease it held before the death

        def read(name):
            self.said(self.c.supervise_abrmd, name)                              # the restart lands during the read
            return document
        self.c._lease_document = read
        with self.assertRaises(threenode.RecoveryPending):
            self.said(self.c.lease, "b")
        self.assertIn("b", self.c._abrmd_pending)
        self.assertEqual(self.c.abrmd_gated_reads["b"], 1)

    def test_a_heartbeat_read_before_its_generations_admission_is_discarded(self):
        """CodeRabbit's reply on #800 (2507): fresh() read the heartbeat while the recovery was pending, then the post-read
        check counted a fresh admission that completed between the read and the check, and took the read. The read is tied
        to the generation it began in: one taken before that generation's admission is discarded. Deterministic hooks: the
        restart lands at the first sleep of tpm_of's wait, the admission completes inside the read."""
        self.c.services["b"] = ("sync", "wg-apply", "admission")
        self.c._abrmd_supervised = True
        self.c.manifest = {"epoch": 1, "schema": threenode.membership.QUORUM_SCHEMAS[0]}
        reads = []

        def held():
            reads.append(dict(self.c._abrmd_pending))
            if len(reads) == 1:                                                  # the admission completes during this read
                self.admission(time.time() + 5)
                return {"signatures": [{"party": "b"}]}
            return None                                                          # any later read: no heartbeat
        self.c.node = lambda name: types.SimpleNamespace(freshness=lambda: types.SimpleNamespace(held=held))
        real_sleep, landed = time.sleep, []

        def sleep(seconds):
            if not landed:
                landed.append(True)
                self.c.supervise_abrmd("b")
            real_sleep(min(seconds, 0.05))
        with unittest.mock.patch("deploy.baremetal.heartbeat.verify"), contextlib.redirect_stdout(self.out), \
                unittest.mock.patch.object(threenode.time, "sleep", sleep):
            got = self.c.fresh(["b"], 1, 0.5)
        self.assertEqual(landed, [True])
        self.assertIn("b", reads[0], "the first read was not taken while the recovery was pending")
        self.assertEqual(got, {"b": False}, "a heartbeat read before its generation's admission was taken")

    def test_a_lease_read_before_its_generations_admission_is_discarded(self):
        """The same for lease(): a restart lands during the read, and its fresh admission completes before the check after
        it. The document read belongs to the generation before; it is refused."""
        self.c.services["b"] = ("sync", "wg-apply", "admission")
        document = self.admission(time.time() - 60)

        def read(name):
            self.said(self.c.supervise_abrmd, name)                              # the restart lands during the read...
            self.admission(time.time() + 5)                                      # ...and its admission completes before the check
            return document
        self.c._lease_document = read
        with self.assertRaises(threenode.RecoveryPending):
            self.said(self.c.lease, "b")

    def test_the_pending_entry_exists_before_the_replacement_is_in_place(self):
        """Whoever sees the replacement (tpm_of's wait) sees its recovery gated: the entry is made first."""
        self.c.services["b"] = ("admission",)
        seen = []
        real = self.c.recovery_pending

        class Watched(dict):
            def __setitem__(inner, key, value):
                seen.append(("pending", self.b.abrmd is self.spawned[-1][2]))
                dict.__setitem__(inner, key, value)
        self.c._abrmd_pending = Watched()
        self.said(self.c.supervise_abrmd, "b")
        self.assertEqual(seen, [("pending", False)], "the replacement was in place before its recovery was gated")
        self.assertTrue(self.said(real, "b"))

    def test_a_call_that_finds_the_replacement_already_in_place_does_not_wait_for_another(self):
        """CodeRabbit on #800 (threenode.py:848): tpm_of saw the dead daemon, the supervisor put the replacement in place,
        and the wait then waited for a change of the replacement (25 s) and failed the call. It waits on the daemon it
        saw dead."""
        self.c._abrmd_supervised = True
        real, restarted = self.c.abrmd_death, []

        def death_then_restart(name, *seen):
            said = real(name, *seen)
            if said and not restarted:
                restarted.append(name)
                self.said(self.c.supervise_abrmd, name)                          # the replacement, just after the look
            return said
        self.c.abrmd_death = death_then_restart
        with unittest.mock.patch.object(threenode, "ABRMD_AWAIT_S", 1), self.c.tpm_of("b") as n:
            self.assertIs(n.abrmd, self.spawned[0][2])

    def test_a_rejected_replacement_that_ignores_sigterm_is_killed_and_kept_for_close(self):
        """CodeRabbit on #800 (threenode.py:1013): terminate() and wait(10) under suppress(Exception) lost the handle of a
        replacement that outlived SIGTERM. It is killed, and one whose exit is not confirmed even then is kept for close."""
        self.answers = False
        stubborn = []

        class Stubborn(Replacement):
            def terminate(inner):
                stubborn.append("term")

            def kill(inner):
                stubborn.append("kill")

            def wait(inner, timeout=None):
                raise subprocess.TimeoutExpired("tpm2-abrmd", timeout)
        self.c._abrmd_spawn = lambda n, flush=False: self.spawned.append((n.name, flush, Stubborn())) or self.spawned[-1][2]
        self.said(self.c.supervise_abrmd, "b")
        self.assertEqual(stubborn, ["term", "kill"])
        self.assertEqual(self.c._abrmd_unreaped, [self.spawned[0][2]])
        self.assertIn("e2e3: FAIL b's tpm2-abrmd: restart 1 of at most 2 did not answer", self.out.getvalue())

    def test_a_restart_while_admission_starts_is_gated(self):
        """CodeRabbit on #800 (threenode.py:1020): start() launched admission and recorded its services only after
        _esp_advance, so a restart between them was not gated. It marks the services it starts first, under the guard."""
        self.c.services["b"] = ()
        self.c._abrmd_starting = {"b": ("sync", "wg-apply", "admission")}
        self.said(self.c.supervise_abrmd, "b")
        self.assertIn("b", self.c._abrmd_pending)

    def test_a_second_restart_during_the_check_is_not_counted_by_the_first(self):
        """CodeRabbit on #800 (threenode.py:1069): recovery_pending compared the files with one restart's time and then
        deleted whatever entry was there, a second restart's included. It removes only the entry it judged."""
        self.pending()
        since = self.c._abrmd_pending["b"]
        document = self.admission(since + 5)
        later = since + 100

        def read(name):
            self.c._abrmd_pending["b"] = later                                   # a second restart, during the read
            return document
        self.c._lease_document = read
        self.assertTrue(self.said(self.c.recovery_pending, "b"))
        self.assertEqual(self.c._abrmd_pending, {"b": later})

    def test_any_death_signal_is_supervised_alike(self):
        """#804's run 47699700880 at 84d9ceef: c's tpm2-abrmd killed by SIGSEGV in three-node-recovery, and a's by SIGABRT
        in three-node-reanchor. A death is a death, whatever signal: each is kept, restarted within the bound, gated, and
        counted toward it alike; the third, whatever its signal, is not restarted."""
        self.c.services["b"] = ("sync", "wg-apply", "admission")

        def killed_by(sig):
            proc = subprocess.Popen([sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.%s)" % sig.name])
            proc.wait()
            return proc
        outcomes = []
        for sig in (signal.SIGSEGV, signal.SIGKILL, signal.SIGABRT):
            self.b.abrmd = killed_by(sig)
            evidence = self.said(self.c.supervise_abrmd, "b")
            self.assertEqual(evidence["returncode"], -int(sig))
            self.assertIn("(killed by %s)" % sig.name, evidence["death"])
            outcomes.append(evidence["outcome"])
        self.assertTrue(outcomes[0].startswith("restarted (restart 1 of at most 2, --flush-all)"), outcomes[0])
        self.assertTrue(outcomes[1].startswith("restarted (restart 2 of at most 2, --flush-all)"), outcomes[1])
        self.assertIn("past the bound of 2 restarts", outcomes[2])
        self.assertEqual([flush for _, flush, _ in self.spawned], [True, True])
        self.assertIn("b", self.c._abrmd_pending)
        with self.assertRaisesRegex(RuntimeError, "b: death 3 is past the bound"):
            self.said(self.c.abrmd_report)

    def close_cluster(self):
        c = self.c
        c.members, c.audit, c.single, c.loops, c.work, c.stop_threads = (lambda: []), False, False, {}, self.work, False
        return c

    def test_close_fails_the_run_when_a_daemon_was_given_up(self):
        """Review F4 on #800: close() itself reports, last, and raises: the logs are kept first. Both evidence
        keeps are mocked (keep and keep_deaths alike), so nothing is ever written under /tmp."""
        c = self.close_cluster()
        c.abrmd_given_up = [("b", None, "death 3 is past the bound of 2 restarts per node per scenario: not restarted")]
        with unittest.mock.patch.object(threenode, "sh"), unittest.mock.patch.object(threenode.tpmdiag, "keep") as keep, \
                unittest.mock.patch.object(threenode.tpmdiag, "keep_deaths"):  # regalia-kms-257p: no real evidence write under /tmp
            with self.assertRaisesRegex(RuntimeError, "fixture tpm2-abrmd supervision failed .*b: death 3 is past the bound"):
                self.said(c.close)
        keep.assert_called_once()

    def test_close_keeps_a_recorded_death_and_passes_within_the_bound(self):
        self.said(self.c.supervise_abrmd, "b")                                    # b runs no admission: reported only
        c = self.close_cluster()
        with unittest.mock.patch.object(threenode, "sh"), unittest.mock.patch.object(threenode.tpmdiag, "keep"), \
                unittest.mock.patch.object(threenode.tpmdiag, "keep_deaths") as deaths:
            self.said(c.close)
        deaths.assert_called_once_with(c.abrmd_evidence, self.work.name)
        self.assertIn("e2e3: fixture tpm2-abrmd deaths in this scenario", self.out.getvalue())

    def test_a_node_running_only_sync_is_gated_on_its_sync(self):
        """regalia-kms-b4l: three-node-netns runs no admission. Its nodes' syncs lose the broker as any other's do."""
        self.c.services["b"] = ("sync", "wg-apply")
        self.c._sync_unserving = lambda name, since: ("b's sync is not running", False)
        self.said(self.c.supervise_abrmd, "b")
        self.assertIn("b", self.c.__dict__.get("_abrmd_pending", {}))
        with self.assertRaisesRegex(threenode.RecoveryPending, "b's sync is not running"):
            self.said(self.c.lease, "b")
        self.c._sync_unserving = lambda name, since: None
        self.assertIs(self.said(self.c.recovery_pending, "b"), False)
        self.said(self.c.abrmd_report)

    def test_a_node_running_no_admission_is_not_gated_and_its_restart_is_said(self):
        self.c.services["b"] = ("wg-apply",)
        evidence = self.said(self.c.supervise_abrmd, "b")
        self.assertEqual(self.c.__dict__.get("_abrmd_pending", {}), {})
        self.assertIn("no admission runs on b", evidence["outcome"])
        document = self.admission(0)
        self.assertEqual(self.said(self.c.lease, "b"), document)

    def test_the_report_says_every_death_and_none_when_none(self):
        self.said(self.c.abrmd_report)
        self.assertEqual(self.out.getvalue(), "e2e3: no fixture tpm2-abrmd died in this scenario\n")
        self.said(self.c.supervise_abrmd, "b")                                         # b runs no admission here
        self.out = io.StringIO()
        self.said(self.c.abrmd_report)
        said = self.out.getvalue()
        self.assertIn("e2e3: fixture tpm2-abrmd deaths in this scenario (regalia-q84; bound: 2 restarts per node): a 0, b 1", said)
        self.assertIn('"tpm_log_bytes": 1234', said)

    def test_the_job_summary_names_each_death(self):
        summary = self.work / "summary"
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        self.said(self.c.supervise_abrmd, "b")
        self.assertRegex(summary.read_text(), r"^abrmd-death \(regalia-q84\): b, death 1 \(bound: 2 restarts per node\) at .*SIGABRT")

    def test_the_watcher_looks_at_every_node_and_a_failing_supervisor_fails_the_run(self):
        looked = []

        def supervise(name):
            looked.append(name)
            if name == "b":
                raise OSError("no such file")
        self.c.supervise_abrmd = supervise
        self.c.stop_threads = False

        def sleep(seconds):
            self.c.stop_threads = True
        with unittest.mock.patch.object(threenode.time, "sleep", sleep):
            self.said(self.c._abrmd_watch)
        self.assertEqual(looked, ["a", "b"])
        self.assertIn("e2e3: FAIL b's tpm2-abrmd: the supervisor failed on b: OSError('no such file')", self.out.getvalue())
        with self.assertRaisesRegex(RuntimeError, "the supervisor failed on b"):
            self.said(self.c.abrmd_report)


class AbrmdSpawnAndProbe(unittest.TestCase):
    """The daemon as it is started (first, and on a supervised restart) and the supervisor's probe, which never touches
    this process's environment (tpm_of's) nor its lock."""

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = cluster(self.work)
        self.n = self.c.nodes["a"]
        self.n.dir.mkdir(parents=True)
        env = unittest.mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)

    def test_only_root_and_tss_can_reach_the_node_bus(self):
        bus = self.n.bus

        def start(argv, **kwargs):
            if argv[0] == "dbus-daemon":
                self.assertEqual(bus.parent.stat().st_mode & 0o777, 0o710)
                bus.touch()
            return object()

        self.c._abrmd_catch_route = lambda n: (None, "a test's")              # regalia-kms-2xa2: tests/test_threenode_abrmd_stack.py's
        with unittest.mock.patch.object(threenode.shutil, "chown") as chown, \
                unittest.mock.patch.object(threenode.subprocess, "Popen", side_effect=start), \
                unittest.mock.patch.object(self.c, "abrmd_answers", return_value=True), \
                unittest.mock.patch.object(self.c, "_abrmd_watch_start"):
            self.c._abrmd_up(self.n)
        chown.assert_has_calls([unittest.mock.call(bus.parent, "root", "tss"), unittest.mock.call(bus, "root", "tss")])
        self.assertEqual(bus.stat().st_mode & 0o777, 0o660)

    def test_a_restart_flushes_what_the_dead_daemon_held_and_a_first_start_does_not(self):
        self.c._abrmd_catch_route = lambda n: (None, "a test's")              # the broker's own command, with nothing around it
        with unittest.mock.patch.object(threenode.subprocess, "Popen") as popen:
            self.c._abrmd_spawn(self.n)
            self.c._abrmd_spawn(self.n, flush=True)
        first, restart = [call.args[0] for call in popen.call_args_list]
        self.assertEqual(first, ["tpm2-abrmd", "--session", "--dbus-name=" + threenode.abrmd_name("a"), "--tcti=" + self.n.raw_tcti])
        self.assertEqual(restart, first + ["--flush-all"])
        for call in popen.call_args_list:
            self.assertEqual((call.kwargs["user"], call.kwargs["group"]), ("tss", "tss"))
            self.assertEqual(call.kwargs["env"]["DBUS_SESSION_BUS_ADDRESS"], self.n.bus_address)

    def test_the_probe_gives_the_bus_to_its_client_alone(self):
        answer = types.SimpleNamespace(returncode=0, stdout="0123456789abcdef\n", stderr="")
        with unittest.mock.patch.object(threenode, "sh", return_value=answer) as sh:
            self.assertIs(self.c._abrmd_probe(self.n), True)
        self.assertEqual(sh.call_args.args[:3], ("tpm2_getrandom", "-T", threenode.abrmd_tcti("a")))
        self.assertEqual(sh.call_args.kwargs["env"]["DBUS_SESSION_BUS_ADDRESS"], self.n.bus_address)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)

    def test_no_answer_a_wrong_answer_or_a_hang_is_not_ready(self):
        for effect in (types.SimpleNamespace(returncode=1, stdout="", stderr="ServiceUnknown"),
                       types.SimpleNamespace(returncode=0, stdout="nope", stderr=""),
                       subprocess.TimeoutExpired("tpm2_getrandom", 5)):
            with self.subTest(effect=effect), unittest.mock.patch.object(
                    threenode, "sh", **({"side_effect": effect} if isinstance(effect, Exception) else {"return_value": effect})):
                self.assertIs(self.c._abrmd_probe(self.n), False)


class Tail(unittest.TestCase):
    """regalia-89s (c6 on #636): a failure's log tail is read from the log's end, never the whole file, and says what the
    whole-file read said."""
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_the_tail_is_the_whole_file_reads_tail(self):
        for text in ("", "short\n", "x" * 5000 + "end\n", "é€😀" * 700 + "last line\n", "é" * 400):
            path = self.d / "log"
            path.write_text(text)
            for limit in (1, 800):
                with self.subTest(size=len(text), limit=limit):
                    self.assertEqual(threenode.Cluster._tail(path, limit), path.read_text(errors="replace")[-limit:])

    def test_a_long_log_is_not_read_whole(self):
        path = self.d / "log"
        path.write_bytes(b"x" * (4 << 20) + b"GLib:ERROR Bail out!\n")
        read = []
        real_open = open

        def spy(*args, **kwargs):
            f = real_open(*args, **kwargs)
            real_read = f.read
            f.read = lambda *a: read.append(len(chunk := real_read(*a))) or chunk
            return f
        with unittest.mock.patch("builtins.open", spy):
            tail = threenode.Cluster._tail(path)
        self.assertTrue(tail.endswith("GLib:ERROR Bail out!\n"))
        self.assertTrue(read, "the spy saw no read: the tail was not read through open()")
        self.assertLessEqual(sum(read), 4 * 800)

    def test_a_log_that_grows_during_the_read_is_still_read_bounded(self):
        """CodeRabbit on #637: abrmd_answers reads a running daemon's log; what it appends after the size is taken is not
        read, so the read stays bounded however much it writes meanwhile."""
        path = self.d / "log"
        path.write_bytes(b"x" * 10000 + b"the line before\n")
        read = []
        real_open = open

        def spy(*args, **kwargs):
            f = real_open(*args, **kwargs)
            real_read = f.read

            def grown_read(*a):
                with real_open(path, "ab") as w:                      # the daemon writes 1 MiB between fstat and read
                    w.write(b"y" * (1 << 20))
                chunk = real_read(*a)
                read.append(len(chunk))
                return chunk
            f.read = grown_read
            return f
        with unittest.mock.patch("builtins.open", spy):
            tail = threenode.Cluster._tail(path)
        self.assertTrue(tail.endswith("the line before\n"), tail[-40:])
        self.assertEqual(read, [4 * 800])

    def test_a_missing_log_is_none(self):
        self.assertEqual(threenode.Cluster._tail(self.d / "missing"), "(none)")


class AbrmdAnswers(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = cluster(self.work)
        (self.work / "a").mkdir()
        (self.work / "a" / "abrmd.log").write_text("tpm2-abrmd: the end of its log\n")
        patch = unittest.mock.patch.dict(os.environ)
        patch.start()
        self.addCleanup(patch.stop)

    def answer(self, **done):
        return unittest.mock.patch.object(threenode, "sh", return_value=types.SimpleNamespace(**dict({"stdout": "", "stderr": "", "returncode": 0}, **done)))

    def test_a_stopped_tpm_has_none_to_ask(self):
        with self.answer(returncode=1) as sh:
            self.assertTrue(self.c.abrmd_answers("a"))
        sh.assert_not_called()

    def test_an_answer_is_sixteen_hex_digits(self):
        self.c.nodes["a"].abrmd = object()
        with self.answer(stdout="0123456789abcdef\n") as sh:
            self.assertIs(self.c.abrmd_answers("a"), True)
        self.assertEqual(sh.call_args[0][:3], ("tpm2_getrandom", "-T", threenode.abrmd_tcti("a")))
        self.assertEqual(sh.call_args[1]["timeout"], 5)

    def test_no_answer_fails_with_its_log(self):
        self.c.nodes["a"].abrmd = object()
        for done in ({"returncode": 1, "stderr": "Failed to get proxy"}, {"stdout": "not an answer"}):
            with self.subTest(done), self.answer(**done):
                self.assertFalse(self.c.abrmd_answers("a", check=False))
                with self.assertRaisesRegex(RuntimeError, "a's tpm2-abrmd does not answer.*the end of its log"):
                    self.c.abrmd_answers("a")

    def test_a_call_that_hangs_is_no_answer(self):
        self.c.nodes["a"].abrmd = object()
        with unittest.mock.patch.object(threenode, "sh", side_effect=subprocess.TimeoutExpired("tpm2_getrandom", 5)):
            with self.assertRaisesRegex(RuntimeError, "no answer in 5 s"):
                self.c.abrmd_answers("a")



# the units a scenario starts whose own command line takes a node's tcti (with its bus, which the unit carries): only a
# "--tcti" in a sequence that names one of these is the unit's. tpm2-tools take --tcti too (the long -T), so the flag
# alone says nothing (df-grafana-7e on #608)
UNITS_TAKING_A_TCTI = ("deploy.baremetal.reanchor",)          # three-node-reanchor's re-anchor tool at b's console


def around_the_route(source):
    """The lines of `source` that read a node's tcti anywhere but inside the route, read from the parse and not a line
    pattern (df-grafana-7e on #607 and #608, regalia-u90). Reported:
    - `.tcti` / `.raw_tcti` read off anything but the name a `with ….tpm_of(…) as n:` binds, lexically inside that block,
      so a node kept under another name (`node = cluster.nodes[b]`, then `node.tcti`) is found too;
    - that name rebound inside its block (`n = cluster.nodes[c]`, `for n in …`), after which `n.tcti` is another node's;
    - `getattr(…, "tcti")` and `attrgetter("tcti")`, whatever they are read from.
    One exception: the value right after a "--tcti" in a call's arguments or a list that also names a unit in
    UNITS_TAKING_A_TCTI, which is that unit's own command line. Lexical: a function defined inside the block and called
    after it reads as inside; the abrmd jobs still fail that closed at run time, with no bus outside tpm_of."""
    found = []
    attrs = ("tcti", "raw_tcti")

    def unit_args(seq):
        if not any(isinstance(e, ast.Constant) and e.value in UNITS_TAKING_A_TCTI for e in seq):
            return set()
        return {id(seq[i]) for i in range(1, len(seq)) if isinstance(seq[i - 1], ast.Constant) and seq[i - 1].value == "--tcti"}

    def visit(node, bound):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            inner = set(bound)
            for item in node.items:
                visit(item.context_expr, bound)
                call = item.context_expr
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "tpm_of"
                        and isinstance(item.optional_vars, ast.Name)):
                    inner.add(item.optional_vars.id)
                elif item.optional_vars is not None:          # another manager's `as n` rebinds a route name: reported
                    visit(item.optional_vars, inner)
                    inner -= {t.id for t in ast.walk(item.optional_vars) if isinstance(t, ast.Name)}
            for statement in node.body:
                visit(statement, inner)
            return
        if (isinstance(node, ast.Attribute) and node.attr in attrs
                and not (isinstance(node.value, ast.Name) and node.value.id in bound)):
            found.append(node.lineno)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id in bound:
            found.append(node.lineno)
        if (isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) in ("getattr", "attrgetter")
                and any(isinstance(a, ast.Constant) and a.value in attrs for a in node.args)):
            found.append(node.lineno)
        skip = unit_args(node.args) if isinstance(node, ast.Call) else unit_args(node.elts) if isinstance(node, (ast.List, ast.Tuple)) else set()
        for child in ast.iter_child_nodes(node):
            if id(child) not in skip:
                visit(child, bound)

    visit(ast.parse(source), frozenset())
    return found


class ScenariosUseTheRoute(unittest.TestCase):
    """#605's follow-up: a scenario's own TPM call on a node's tcti read anywhere but inside `cluster.tpm_of` skips the
    route. It has no bus and fails closed at run time (three-node-reanchor's step 3 and snapshot did); this
    finds it before a runner does. It reads the scenarios that use the three-node fixture."""

    def test_no_scenario_reads_a_tcti_around_tpm_of(self):
        e2e = pathlib.Path(__file__).resolve().parents[1] / "e2e"
        scenarios = sorted(p for p in e2e.glob("*.py") if "threenode" in p.read_text())
        self.assertGreater(len(scenarios), 5)                       # the glob reads the scenarios, not nothing
        found = ["%s:%d" % (p.name, line) for p in scenarios for line in around_the_route(p.read_text())]
        self.assertEqual(found, [], "use `with cluster.tpm_of(name) as n:` and n.tcti")

    def test_the_control_the_forms_reanchor_had_are_found(self):
        self.assertEqual(around_the_route('gone = sh("tpm2_nvundefine", "-T", cluster.nodes[b].tcti, "-C", "o", index)\n'), [1])
        self.assertEqual(around_the_route("tcti = cluster.nodes[b].tcti\n"), [1])        # its snapshot's, kept for "-T", tcti

    def test_a_node_kept_under_another_name_is_found(self):
        self.assertEqual(around_the_route('node = cluster.nodes[b]\nsh("tpm2_nvread", "-T", node.tcti)\n'), [2])
        self.assertEqual(around_the_route('n = cluster.node(b)\nsh("tpm2_getcap", "-T", n.raw_tcti)\n'), [2])

    def test_inside_the_route_is_not(self):
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n:\n    sh("tpm2_nvundefine", "-T", n.tcti)\n'), [])
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n:\n    return _snapshot(n.tcti)\n'), [])

    def test_the_routes_name_after_its_block_is_found(self):
        """`n` is still bound once the block ends, but the bus is gone: lexical, not by name."""
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n:\n    pass\nsh("-T", n.tcti)\n'), [3])

    def test_a_tcti_in_a_with_items_own_expression_is_found(self):
        self.assertEqual(around_the_route('with session(cluster.nodes[b].tcti) as h:\n    pass\n'), [1])

    def test_another_context_managers_name_is_not_the_route(self):
        self.assertEqual(around_the_route('with open(p) as n:\n    sh("-T", n.tcti)\n'), [2])

    def test_a_units_own_tcti_is_not(self):
        self.assertEqual(around_the_route('argv = ["-m", "deploy.baremetal.reanchor", "--tcti", cluster.nodes[b].tcti, "--node-id", b]\n'), [])
        self.assertEqual(around_the_route('run("-m", "deploy.baremetal.reanchor", "--tcti", cluster.nodes[b].tcti)\n'), [])

    def test_a_tpm2_tools_long_tcti_is_found(self):
        """7e on #608: tpm2-tools take --tcti as the long -T, so the flag alone is no unit's."""
        self.assertEqual(around_the_route('sh("tpm2_nvread", "--tcti", cluster.nodes[b].tcti, index)\n'), [1])
        self.assertEqual(around_the_route('argv = ["--tpm-index", index, "--tcti", cluster.nodes[b].tcti]\n'), [1])

    def test_the_route_name_rebound_inside_its_block_is_found(self):
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n:\n    n = cluster.nodes[c]\n    sh("-T", n.tcti)\n'), [2])
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n:\n    for n in cluster.nodes.values():\n        sh("-T", n.tcti)\n'), [2])

    def test_the_route_name_rebound_by_another_with_is_found(self):
        """7e on bb526069: an inner `with open(p) as n:` rebinds the route's n, and its n.tcti is not the route's."""
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n:\n    with open(p) as n:\n        sh("-T", n.tcti)\n'),
                         [2, 3])
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n, open(p) as n:\n    sh("-T", n.tcti)\n'), [1, 2])

    def test_the_same_nodes_route_re_entered_is_not(self):
        self.assertEqual(around_the_route('with cluster.tpm_of(b) as n:\n    with cluster.tpm_of(b) as n:\n        sh("-T", n.tcti)\n'), [])

    def test_a_tcti_read_by_getattr_is_found(self):
        self.assertEqual(around_the_route('t = getattr(cluster.nodes[b], "tcti")\n'), [1])
        self.assertEqual(around_the_route('t = operator.attrgetter("raw_tcti")(cluster.nodes[b])\n'), [1])

    def test_a_tcti_after_another_flag_is_found(self):
        self.assertEqual(around_the_route('argv = ["--node-id", cluster.nodes[b].tcti]\n'), [1])
        self.assertEqual(around_the_route('argv = ["-m", "deploy.baremetal.reanchor", "--node-id", cluster.nodes[b].tcti]\n'), [1])


if __name__ == "__main__":
    unittest.main()
