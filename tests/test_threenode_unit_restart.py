"""regalia-kms-b4l: a three-node fixture node whose TPM broker died and came back answered no peer for the rest of its boot.
regalia-sync reads the TPM at every round and exits when it does not answer (fail closed: node.main's exit 2); on a host its
unit's Restart=always starts it again. The fixture's transient unit carried the installed unit's identity and not its
Restart=, so the listeners were gone until the node's next power cycle, while its admission, another process, took a fresh
lease from the peers and the fixture counted the node as recovered.

Three things are held here:
- Restarted: a sync restarted as the fixture's unit says answers its peers again;
- EveryUnit: every long-running unit the fixture starts restarts as the installed unit it stands for does;
- Gate: a node's recovery from a broker restart does not count until its own sync serves again, and a sync that nothing will
  start again is named at once.

No systemd, root, swtpm or tpm2-abrmd is needed: the REAL node.main, Sync.run, pull round, store and unlock listener run in a
child process on loopback, over a fake TPM whose route can be cut, and Unit below restarts the child by the Restart= the
fixture's own _run hands to systemd-run, as systemd would. The other two read the commands the fixture would run."""
import ast
import configparser
import contextlib
import io
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "e2e" / "lib"))
import threenode  # noqa: E402

from deploy.baremetal import membership as m  # noqa: E402
from deploy.baremetal import node  # noqa: E402
import tests.test_baremetal_node as tbn  # noqa: E402
import tests.test_threenode_abrmd as abrmd  # noqa: E402

UNITS = ROOT / "deploy" / "baremetal" / "units"
CHILD = "import sys; sys.path.insert(0, sys.argv[1]); import tests.test_threenode_unit_restart as t; t.serve(int(sys.argv[2]), sys.argv[3])"


# ---- the child: regalia-sync, its TPM route cut while the file `cut` exists ----

class Serving(node.Sync):
    """node.Sync with its own run(), pull_round(), publish() and manifest() (what reads the TPM, and what ends when it does not
    answer). Only what they do not need here is left out: the heartbeats, the metrics and the peers' protocol."""

    def __init__(self, here):
        self.node, self.store, self.freshness = here, here.store(), None
        self.trail, self.rounds, self.published = (lambda event: None), node.RoundLog(), None
        self.refusals = types.SimpleNamespace(flush=lambda: None)

    def server(self):
        return types.SimpleNamespace(handle=lambda raw, address: b"{}", dropped=lambda address, reason: None)

    def unlock_peer(self):
        # an answer that needs the store, and so the TPM: a listener that only accepts is not one that serves
        return types.SimpleNamespace(peer_id="a", audit=lambda event: None,
                                     handle=lambda raw, caller=None: {"epoch": self.manifest()["epoch"]})

    def caller(self, address):
        return "b"

    def watch(self):
        return types.SimpleNamespace(step=lambda: None)

    def proposer(self):
        return None

    def observe_state(self):
        pass

    def beat_step(self, proposer, manifest=None):
        pass

    def membership_metrics(self):
        pass

    def between_rounds(self, stop, interval, **kw):
        time.sleep(0.1)


def serve(port, cut):
    """One run of `node ... sync` with its unlock listener on 127.0.0.1:`port`; exits with node.main's code."""
    case = tbn.Case()
    case.setUp()
    try:
        here = case.node()
        anchor = here.anchor()
        anchor.define()
        m.Store(here.path("membership.json"), tbn.ROOT, anchor).commit(case.e1)
        tpm = here.run

        def route(argv, **kw):
            if os.path.exists(cut):
                return subprocess.CompletedProcess(argv, 1, b"", b"the resource manager is gone")
            return tpm(argv, **kw)
        here.run = route
        here.sources = lambda manifest: {}                  # no peer to pull from: the round still reads the store
        node.load, node.Node, node.Sync = (lambda path: here.cfg), (lambda cfg: here), Serving
        node.bind_when_up = lambda where, stop, family=socket.AF_INET: socket.create_server(
            ("127.0.0.1", port if family == socket.AF_INET else 0))
        code = node.main(["sync"])
    finally:
        case.doCleanups()
    sys.exit(code)


# ---- the parent ----

class Unit:
    """What systemd does with a Type=simple service's Restart= when its process ends. RestartSec is not waited out in full:
    how long is not what is tested."""

    def __init__(self, argv, properties, scratch):
        self.env = dict(os.environ, TMPDIR=str(scratch))     # a killed child removes nothing: its files go with the test's directory
        self.argv, self.restart, self.codes, self.stopping, self.process = argv, properties.get("Restart", "no"), [], False, None
        self.lock, self.thread = threading.Lock(), threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while True:
            with self.lock:
                if self.stopping:
                    return
                self.process = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                                cwd=str(ROOT), env=self.env)
            code = self.process.wait()
            self.codes.append(code)
            if not (self.restart == "always" or (self.restart == "on-failure" and code != 0)):
                return
            time.sleep(0.2)

    def stop(self):
        with self.lock:
            self.stopping = True
            if self.process is not None and self.process.poll() is None:
                self.process.kill()
        self.thread.join(30)


def restarts(settings):
    """Of a unit's settings, every one that says when it is started again."""
    return {key: value for key, value in settings.items() if key.startswith(("Restart", "StartLimit"))}


def installed(service, instance=""):
    """What the shipped unit says of its restarts, its drop-ins (and those of `instance`) read after it, as systemd does."""
    parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    parser.optionxform = str
    unit = UNITS / ("regalia-%s.service" % service)
    drop_ins = [d for name in dict.fromkeys((service, service + instance)) for d in sorted((UNITS / ("regalia-%s.service.d" % name)).glob("*.conf"))]
    if str(unit) not in parser.read([str(path) for path in [unit] + drop_ins], encoding="utf-8"):
        raise AssertionError("no installed unit %s" % unit.name)
    return restarts({key: value for section in ("Unit", "Service") for key, value in parser[section].items()})


def given(argv):
    """The -p settings of one systemd-run command."""
    return dict(argv[i + 1].split("=", 1) for i, word in enumerate(argv) if word == "-p")


class Restarted(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)

    def fixture(self, service):
        """The -p properties the fixture's _run gives systemd-run for `service`."""
        ran = []

        def sh(*argv, **kw):
            ran.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")
        c = abrmd.cluster(self.work)
        c.code = self.work
        c.members = lambda: list(c.nodes.values())
        c.member = lambda name: c.nodes[name]
        with unittest.mock.patch.object(threenode, "sh", sh):
            c._run(c.nodes["a"], service)
        [argv] = ran
        self.assertEqual(argv[0], "systemd-run")
        return given(argv)

    def ask(self):
        """The unlock listener's answer, or None: no connection (what the node's peers were told), or none given."""
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as conn:
                conn.sendall(b"{}")
                conn.shutdown(socket.SHUT_WR)
                reply = b""
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return json.loads(reply)
                    reply += chunk
        except (OSError, ValueError):
            return None

    def across_a_broker_death(self, properties, wait):
        """regalia-sync under a unit with `properties`: it answers, its TPM route is cut until it has exited, and the route
        comes back. Returns (whether it answers again within `wait` s, the exit codes)."""
        with socket.create_server(("127.0.0.1", 0)) as free:
            self.port = free.getsockname()[1]
        cut = self.work / "cut"
        unit = Unit([sys.executable, "-Es", "-c", CHILD, str(ROOT), str(self.port), str(cut)], properties, self.work)
        self.addCleanup(unit.stop)
        unit.thread.start()
        answers = lambda: self.ask() == {"epoch": 1}         # noqa: E731
        self.assertIs(threenode.until(answers, 60, 0.1), True, "the control: it never answered (exit codes %s)" % unit.codes)
        cut.touch()
        self.assertIs(threenode.until(lambda: bool(unit.codes), 30, 0.1), True, "it did not exit with its TPM gone")
        self.assertIsNone(self.ask(), "something still answers with the TPM gone")
        cut.unlink()
        return threenode.until(answers, wait, 0.1) is True, unit.codes

    def test_the_fixture_s_sync_answers_its_peers_again_once_its_broker_is_back(self):
        again, codes = self.across_a_broker_death(self.fixture("sync"), 30)
        self.assertEqual(codes[0], 2, "not the fail-closed exit")
        self.assertTrue(again, "the broker is back and nothing listens: the node serves no peer until its next power cycle")

    def test_so_does_a_host_s(self):
        again, codes = self.across_a_broker_death(installed("sync"), 30)
        self.assertEqual((again, codes[0]), (True, 2))

    def test_with_no_restart_it_never_does(self):
        """The failure itself, whatever the fixture passes: the exit is final, though the TPM answers again."""
        again, codes = self.across_a_broker_death({}, 3)
        self.assertEqual((again, codes), (False, [2]))


class EveryUnit(unittest.TestCase):
    """Each unit the fixture leaves running on a node, or to be triggered there, against the installed unit it stands for. The
    commands are those of the fixture's own start(), _ship_start() and _audit_start()."""
    STANDS_FOR = {"sync": ("sync",), "admission": ("admission",), "wg-watch": ("wg-apply",), "esp-watch": ("esp-advance",),
                  "ship-sync": ("audit-ship@", "sync"), "ship-admission": ("audit-ship@", "admission"),
                  "ship-esp-advances": ("audit-ship@", "esp-advances")}
    # shorter than the installed unit's 15 s, so that the fixture's 60 s wait for the anchor holds several retries (_esp_watch)
    ON_PURPOSE = {"esp-watch": {"RestartSec": "2s"}}
    WAITED_FOR = {"boot-session", "wg-apply"}          # run once at start: the fixture waits for each and raises when it fails

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.ran, self.shipper = [], ""

        def sh(*argv, **kw):
            self.ran.append(argv)
            said = "active\n" if argv[:3] == ("systemctl", "is-active", threenode.COLLECTOR_UNIT) else \
                self.shipper if argv[:2] == ("systemctl", "is-active") else ""
            return subprocess.CompletedProcess(argv, 0, said, "")
        patch = unittest.mock.patch.object(threenode, "sh", sh)
        patch.start()
        self.addCleanup(patch.stop)
        self.c = c = abrmd.cluster(self.work)
        c.work = c.code = self.work
        c.members = lambda: list(c.nodes.values())
        c.member = lambda name: c.nodes[name]
        c.audit, c.tool_trails, c.time = True, {}, {"a": True, "b": True}
        c.audit_dir, c.audit_bin = self.work / "audit", self.work / "bin"
        c._leave_initrd = c._authtime_resume = c._esp_advance = c._caught_up = lambda *args: None
        n = c.nodes["a"]
        for directory in (n.state, n.run / "admission", n.log, n.admission_log, c.esp("a")):
            directory.mkdir(parents=True, exist_ok=True)
        (n.state / node.PUBLISHED).write_text("[]")

    def units(self):
        """{unit, less the node's prefix: its systemd-run command}, for all that start() starts on a."""
        self.c.start("a", ("sync", "wg-apply", "admission"))
        commands = [argv for argv in self.ran if argv[0] == "systemd-run"]
        names = [argv[argv.index("--unit") + 1] for argv in commands]
        self.assertEqual(len(set(names)), len(names), "a unit was started twice")
        prefix = self.c.unit("a", "")
        self.assertTrue(all(name.startswith(prefix) for name in names), names)
        return {name[len(prefix):]: argv for name, argv in zip(names, commands)}

    def test_every_unit_of_a_node_is_known_here(self):
        """A unit added to the fixture is added here too, with the installed unit it stands for."""
        units = self.units()
        self.assertEqual({name for name, argv in units.items() if "--wait" in argv}, self.WAITED_FOR)
        self.assertEqual(set(units) - self.WAITED_FOR, set(self.STANDS_FOR))

    def test_each_restarts_as_its_installed_unit_does(self):
        units = self.units()
        for name, stands_for in self.STANDS_FOR.items():
            with self.subTest(name):
                want = installed(*stands_for)
                self.assertIn(want.get("Restart"), ("always", "on-failure"))      # the control: the shipped unit does restart
                self.assertEqual(restarts(given(units[name])), dict(want, **self.ON_PURPOSE.get(name, {})))

    def test_a_started_node_s_sync_is_expected_to_run_until_the_node_is_stopped(self):
        """What tells a sync that was lost from one the fixture has not started yet, or stops itself (Gate)."""
        self.c.start("a", ("admission",))
        self.assertNotIn("a", self.c.__dict__.get("_sync_expected", {}))
        self.c.start("a", ("sync", "wg-apply", "admission"))
        self.assertIn("a", self.c.__dict__.get("_sync_expected", {}))
        self.c.stop("a", power=None)
        self.assertNotIn("a", self.c._sync_expected)

    def test_the_collector_has_no_installed_unit_to_follow(self):
        """The audit collector runs outside the nodes and this repository ships no unit for it: its command says nothing of
        restarts. The day a unit is shipped, this fails, and the fixture's follows it."""
        (self.work / "bin").mkdir()
        with unittest.mock.patch.object(threenode.shutil, "copy"), unittest.mock.patch.object(threenode.shutil, "chown"), \
                unittest.mock.patch.object(threenode.os, "chmod"), unittest.mock.patch.object(threenode.os, "access", return_value=True):
            self.c._audit_start()
        [argv] = [argv for argv in self.ran if argv[0] == "systemd-run"]
        self.assertEqual(argv[argv.index("--unit") + 1], threenode.COLLECTOR_UNIT)
        self.assertEqual(restarts(given(argv)), {})
        self.assertEqual([path.name for path in UNITS.iterdir() if "audit-collector" in path.name], [])

    def test_nothing_else_in_the_fixture_leaves_a_unit_running(self):
        """Every other systemd-run in the fixture is waited for (--wait): a new one that is not must be covered above."""
        tree = ast.parse(pathlib.Path(threenode.__file__).read_text(encoding="utf-8"))
        leaves = set()
        for scope in [tree] + [part for part in tree.body if isinstance(part, ast.ClassDef)]:
            for function in (part for part in scope.body if isinstance(part, ast.FunctionDef)):
                for part in ast.walk(function):
                    words = [e.value for e in (part.args if isinstance(part, ast.Call) else part.elts if isinstance(part, ast.List) else ())
                             if isinstance(e, ast.Constant)]
                    if "systemd-run" in words and "--wait" not in words:
                        leaves.add(function.name)
        self.assertEqual(leaves, {"_run", "_ship_start", "_audit_start"})

    def test_a_shipper_waiting_out_its_restart_is_started_now(self):
        """With a Restart=, a shipper that failed is "activating" for its RestartSec= and its unit still exists: a second
        systemd-run under that name would be refused. It is stopped first."""
        self.shipper = "activating\n"
        self.c._ship_start("a")
        unit = self.c.unit("a", "ship-sync")
        did = [argv[1] if argv[0] == "systemctl" else argv[0] for argv in self.ran if unit in argv]
        self.assertIn("stop", did)
        self.assertLess(did.index("stop"), did.index("systemd-run"))


class Gate(unittest.TestCase):
    """What a's recovery from a tpm2-abrmd restart waits for: a fresh admission, which is a CLIENT of its peers, and its own
    sync, which serves them. Every test here starts from a fresh, live admission."""
    LISTENING = ("10.89.0.1:7443", "[fd00::1]:7444")
    GONE = "a's sync is not running after its broker restart"

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = c = abrmd.cluster(self.work)
        self.n = n = c.nodes["a"]
        self.since = time.time() - 30
        c.services["a"] = ("sync", "wg-apply", "admission")
        c._sync_expected = {"a": 1.0}                                                  # as start() leaves it
        c._abrmd_pending = {"a": self.since}
        c.abrmd_evidence = [{"node": "a", "death": "a's tpm2-abrmd died while its TPM ran"}]
        for directory in (n.dir / "etc", n.state, n.admission, n.run / "admission"):
            directory.mkdir(parents=True)
        self.site({"sync_port": 7444})
        for path in (n.run / "admission" / "admission.json", n.admission / "lease.json"):
            path.write_text(json.dumps({"epoch": 1, "serve_until_boottime_ms": 10 ** 15}))
            os.utime(path, (self.since + 10,) * 2)
        self.state, self.listening = "active", self.LISTENING
        self.round(self.since + 12)

        def sh(*argv, **kw):
            if argv == ("systemctl", "is-active", "e2e3-a-sync"):
                said = self.state
            elif argv[:4] == ("ip", "netns", "exec", "e2e3-a"):
                said = "".join("LISTEN 0 100 %s 0.0.0.0:*\n" % address for address in self.listening)
            else:
                raise AssertionError("not a question of the gate's: %r" % (argv,))
            return subprocess.CompletedProcess(argv, 0, said, "")
        patch = unittest.mock.patch.object(threenode, "sh", sh)
        patch.start()
        self.addCleanup(patch.stop)
        self.out = io.StringIO()

    def site(self, service_mesh):
        (self.n.dir / "etc" / "site.json").write_text(json.dumps(
            {"boot_mesh": {"address": "10.89.0.1", "unlock_port": 7443}, "service_mesh": service_mesh}))

    def round(self, at):
        """The file sync writes at the end of each of its rounds (heartbeat_watch.Watch.step)."""
        path = self.n.state / "heartbeat-watch.json"
        path.write_text("{}")
        os.utime(path, (at, at))

    def said(self, fn, *args):
        with contextlib.redirect_stdout(self.out):
            return fn(*args)

    def test_it_counts_once_sync_serves(self):
        self.assertIs(self.said(self.c.recovery_pending, "a"), False)
        self.assertEqual(self.c._abrmd_pending, {})
        self.assertNotIn("FAIL", self.out.getvalue())
        self.said(self.c.abrmd_report)

    def test_a_sync_nothing_will_start_again_is_named_at_once(self):
        for state in ("inactive", "failed"):
            with self.subTest(state):
                self.setUp()
                self.state = state
                for _ in range(3):
                    self.assertIs(self.said(self.c.recovery_pending, "a"), True)
                self.assertEqual(self.out.getvalue().count("e2e3: FAIL " + self.GONE), 1, self.out.getvalue())
                with self.assertRaisesRegex(threenode.RecoveryPending, self.GONE):
                    self.said(self.c.lease, "a")
                with self.assertRaisesRegex(threenode.RecoveryPending, self.GONE):      # not four failed unlocks later
                    self.said(self.c.unlock, "b")
                self.c._abrmd_pending.clear()                                          # a power cycle later: the run still fails
                with self.assertRaisesRegex(RuntimeError, self.GONE):
                    self.said(self.c.abrmd_report)

    def test_the_supervisor_names_it_with_no_read_of_the_node(self):
        """In the run this comes from, the only read of the node was one whose answer the scenario did not check."""
        self.state = "inactive"
        self.c.stop_threads, self.c.supervise_abrmd = False, lambda name: None

        def sleep(seconds):
            self.c.stop_threads = True
        with unittest.mock.patch.object(threenode.time, "sleep", sleep):
            self.said(self.c._abrmd_watch)
        self.assertIn("e2e3: FAIL " + self.GONE, self.out.getvalue())

    def test_a_sync_not_serving_yet_is_waited_for_and_said(self):
        """Restarting, not listening, or no round finished since: none counts, none is a failure yet, and each is what a read
        of the node says it waits for. `active` alone is not enough: a sync whose TPM call is about to fail is still active."""
        served = (self.since + 12, self.LISTENING)
        for what, state, (at, listening), words in (
                ("its unit restarts it", "activating", served, "a's sync is not running .*activating"),
                ("its state cannot be read", "", served, "a's sync is not running .*unknown"),
                ("no unlock listener", "active", (served[0], self.LISTENING[1:]), "a's sync is not listening on .*7443"),
                ("no lease listener", "active", (served[0], self.LISTENING[:1]), "a's sync is not listening on .*7444"),
                ("no round since", "active", (self.since - 5, self.LISTENING), "a's sync has finished no round")):
            with self.subTest(what):
                self.setUp()
                self.state, self.listening = state, listening
                self.round(at)
                self.assertIs(self.said(self.c.recovery_pending, "a"), True)
                self.assertNotIn("FAIL", self.out.getvalue())
                with self.assertRaisesRegex(threenode.RecoveryPending, words):
                    self.said(self.c.lease, "a")
                with self.assertRaisesRegex(RuntimeError, "a: recovery never counted .*" + words):     # and at close it is one
                    self.said(self.c.abrmd_report)
                self.state, self.listening = "active", self.LISTENING
                self.round(self.since + 20)
                self.assertIs(self.said(self.c.recovery_pending, "a"), False)
                self.said(self.c.abrmd_report)

    def test_no_round_at_all_is_waited_for_too(self):
        (self.n.state / "heartbeat-watch.json").unlink()
        self.assertIs(self.said(self.c.recovery_pending, "a"), True)

    def test_a_sync_the_fixture_stops_itself_is_not_a_loss(self):
        """stop() ends the units, then clears the node's services; the supervisor's look may fall between the two."""
        self.c.member, self.c.tool_trails, looked = (lambda name: self.c.nodes[name]), {}, []

        def sh(*argv, **kw):
            if argv[:2] == ("systemctl", "stop") and argv[2] == "e2e3-a-wg-apply":      # admission and sync are stopped by now
                looked.append(self.c.recovery_pending("a"))
            return subprocess.CompletedProcess(argv, 0, "inactive" if argv[1] == "is-active" else "", "")
        with unittest.mock.patch.object(threenode, "sh", sh):
            self.said(self.c.stop, "a", None)
        self.assertEqual(looked, [True])
        self.assertNotIn("FAIL", self.out.getvalue())

    def test_a_sync_not_started_yet_is_not_a_loss(self):
        """A node started again after a crash of its services: its last admission is still live, its sync not yet started."""
        self.c.services["a"], self.c._abrmd_starting = (), {"a": ("sync", "wg-apply", "admission")}
        self.c._sync_expected, self.state = {}, "inactive"
        self.assertIs(self.said(self.c.recovery_pending, "a"), True)
        self.assertNotIn("FAIL", self.out.getvalue())

    def test_a_recovery_counted_by_another_look_meanwhile_is_counted(self):
        """The supervisor's look and the scenario's read judge the same restart at once: the later one says what the first did."""
        document = self.c._lease_document("a")

        def read(name):
            self.c._abrmd_pending.pop("a")
            return document
        self.c._lease_document = read
        self.assertIs(self.said(self.c.recovery_pending, "a"), False)

    def test_a_node_that_runs_no_sync_waits_for_its_admission_only(self):
        self.c.services["a"], self.state = ("admission",), "inactive"
        self.assertIs(self.said(self.c.recovery_pending, "a"), False)
        self.assertNotIn("FAIL", self.out.getvalue())

    def test_a_single_node_has_no_peer_to_listen_for(self):
        """Its sync opens no tunnel listener (Sync.run): its finished round is the proof."""
        self.site(None)
        self.listening = ()
        self.assertIs(self.said(self.c.recovery_pending, "a"), False)


if __name__ == "__main__":
    unittest.main()
