"""regalia-kms-b4l: a three-node fixture node whose TPM broker died and came back answered no peer for the rest of its boot.
regalia-sync reads the TPM at every round and exits when it does not answer (fail closed: node.main's exit 2); on a host its
unit's Restart=always starts it again. The fixture's transient unit carried the installed unit's identity and not its
Restart=, so the listeners were gone until the node's next power cycle, while its admission, another process, took a fresh
lease from the peers and the fixture counted the node as recovered.

Three things are held here:
- Restarted: a sync restarted as the fixture's unit says answers its peers again;
- EveryUnit: every long-running unit the fixture starts restarts as the installed unit it stands for does;
- Gate: a node's recovery from a broker restart does not count until its own sync serves again, by a round of the process that
  runs now; a sync that nothing will start again is named at once, whatever the node's admission says, and one that does not
  serve within a bound is named then. An unlock waits for the peers its boot configuration names, and is refused by a lost one;
- Restarts: a sync or admission that systemd restarted on a node whose broker did not die fails the run.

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
import tests.test_baremetal_bootnet as tbb  # noqa: E402
import tests.test_baremetal_heartbeat as hbt  # noqa: E402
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


class Started(unittest.TestCase):
    """The fixture's own start(), _ship_start(), _audit_start() and stop() on a node, every command they run kept in `ran`.
    `restarted`: {unit: what systemd says of its restarts}."""

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.ran, self.shipper, self.restarted = [], "", {}

        def sh(*argv, **kw):
            self.ran.append(argv)
            if argv[:2] == ("systemctl", "show") and argv[-1] == "NRestarts":
                return subprocess.CompletedProcess(argv, 0, "NRestarts=%s\n" % self.restarted.get(argv[2], 0), "")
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


class EveryUnit(Started):
    """Each unit the fixture leaves running on a node, or to be triggered there, against the installed unit it stands for."""
    STANDS_FOR = {"sync": ("sync",), "admission": ("admission",), "wg-watch": ("wg-apply",), "esp-watch": ("esp-advance",),
                  "ship-sync": ("audit-ship@", "sync"), "ship-admission": ("audit-ship@", "admission"),
                  "ship-esp-advances": ("audit-ship@", "esp-advances")}
    # shorter than the installed unit's 15 s, so that the fixture's 60 s wait for the anchor holds several retries (_esp_watch)
    ON_PURPOSE = {"esp-watch": {"RestartSec": "2s"}}
    WAITED_FOR = {"boot-session", "wg-apply"}          # run once at start: the fixture waits for each and raises when it fails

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


class Restarts(Started):
    """systemd starts a sync or an admission that ended again, so a run no longer fails for want of it: stop() reads how often
    it did before the units are gone. Only a broker that died, or a scenario that said so, explains a restart."""

    def ran_with(self, restarted, before=lambda: None, during=lambda: None):
        """a started, `during` it, and stopped after systemd restarted its units so often. Returns (what was said, what the
        report at close raised, or None)."""
        before()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.c.start("a", ("sync", "wg-apply", "admission"))
            during()
            self.restarted = {self.c.unit("a", service): times for service, times in restarted.items()}
            self.c.stop("a", power=None)
            try:
                self.c.abrmd_report()
                failure = None
            except RuntimeError as raised:
                failure = str(raised)
        return out.getvalue(), failure

    def died(self, name):
        self.c.__dict__.setdefault("abrmd_evidence", []).append({"node": name, "death": "%s's tpm2-abrmd died while its TPM ran" % name})

    def test_one_that_nothing_explains_fails_the_run(self):
        for service in ("sync", "admission"):
            with self.subTest(service):
                self.setUp()
                said, failure = self.ran_with({service: 2})
                self.assertRegex(said, "e2e3: FAIL a's %s was restarted 2 time" % service)
                self.assertRegex(failure or "", "a's %s was restarted 2 time" % service)

    def test_they_are_read_before_the_units_are_gone(self):
        """The units are --collect: once stopped, nothing remembers how often they were restarted."""
        self.ran_with({})
        for service in ("sync", "admission"):
            unit = self.c.unit("a", service)
            did = [argv[1] for argv in self.ran if argv[0] == "systemctl" and unit in argv]
            self.assertIn("show", did)
            self.assertLess(did.index("show"), did.index("stop"))

    def test_none_is_said_and_no_failure(self):
        said, failure = self.ran_with({})
        self.assertRegex(said, "a stops; .*sync 0, admission 0")
        self.assertIsNone(failure)

    def test_a_broker_that_died_since_its_start_explains_it(self):
        said, failure = self.ran_with({"sync": 1}, during=lambda: self.died("a"))
        self.assertRegex(said, "a stops; .*sync 1, admission 0")
        self.assertNotIn("FAIL", said)
        self.assertIsNone(failure)

    def test_another_node_s_broker_or_an_earlier_death_does_not(self):
        for what, how in (("another node's", {"during": lambda: self.died("b")}), ("before its start", {"before": lambda: self.died("a")})):
            with self.subTest(what):
                self.setUp()
                _, failure = self.ran_with({"sync": 1}, **how)
                self.assertRegex(failure or "", "a's sync was restarted 1 time")

    def test_a_count_that_cannot_be_read_is_not_none(self):
        _, failure = self.ran_with({"sync": "?"})
        self.assertRegex(failure or "", "a's sync .*could not be read")

    def test_one_the_scenario_expects_is_said_until_the_node_stops(self):
        self.assertTrue(hasattr(self.c, "expect_restarts"), "a scenario cannot say that it expects a restart")
        said, failure = self.ran_with({"sync": 3}, before=lambda: self.c.expect_restarts("a", "its anchor is gone"))
        self.assertRegex(said, "a stops; .*sync 3, admission 0.*expected: its anchor is gone")
        self.assertIsNone(failure)
        _, failure = self.ran_with({"sync": 3})                    # its next start: expected no more
        self.assertRegex(failure or "", "a's sync was restarted 3 time")

    def test_the_only_scenario_that_expects_one_says_so_before_the_start(self):
        """three-node-reanchor's step 5: b's sync refuses its undefined anchor, and its unit starts it again, until it is stopped."""
        sources = {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "e2e").glob("*.py")}
        self.assertEqual({name for name, source in sources.items() if ".expect_restarts(" in source}, {"three-node-reanchor.py"})
        step = sources["three-node-reanchor.py"].split('header("5  ', 1)[1].split("header(", 1)[0]
        self.assertLess(step.index("cluster.expect_restarts(b, "), step.index("cluster.start(b, SERVICES)"))


class Asked(AssertionError):
    """unlock() went past its gate, to the node's own initrd and the peers."""


class Gate(unittest.TestCase):
    """What a's recovery from a tpm2-abrmd restart waits for: a fresh admission, which is a CLIENT of its peers, and its own
    sync, which serves them. Every test here starts from a fresh, live admission, 30 s after the restart."""
    LISTENING = ("10.89.0.1:7443", "[fd00::1]:7444")
    GONE = "a's sync is not running after its broker restart"
    # its unit's RestartSec=, the time between two rounds, a round with both peers silent (each asked twice, 10 s each time),
    # and 30 s for the process to start and for the round's own TPM work
    BOUND = 5 + 10 + 2 * 2 * 10 + 30

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, True)
        self.c = c = abrmd.cluster(self.work)
        self.n = n = c.nodes["a"]
        self.since, self.mono = time.time() - 30, time.monotonic() - 30
        c.services["a"] = ("sync", "wg-apply", "admission")
        c._sync_expected = {"a": self.mono - 1000}                                     # as start() leaves it
        c._abrmd_pending = {"a": self.since}
        c.abrmd_evidence = [{"node": "a", "death": "a's tpm2-abrmd died while its TPM ran"}]
        for directory in (n.dir / "etc", n.state, n.admission, n.run / "admission"):
            directory.mkdir(parents=True)
        self.site({"sync_port": 7444})
        for path in (n.run / "admission" / "admission.json", n.admission / "lease.json"):
            path.write_text(json.dumps({"epoch": 1, "serve_until_boottime_ms": 10 ** 15}))
            os.utime(path, (self.since + 10,) * 2)
        self.state, self.listening = "active", self.LISTENING
        self.began(1)                                               # its unit started it again 1 s after the broker's restart
        self.round(self.since + 12)

        def sh(*argv, **kw):
            if argv == ("systemctl", "is-active", "e2e3-a-sync"):
                said = self.state
            elif argv == ("systemctl", "show", "e2e3-a-sync", "-p", "NRestarts"):
                said = "NRestarts=0\n"
            elif argv == ("systemctl", "show", "e2e3-a-sync", "-p", "ExecMainStartTimestampMonotonic"):
                said = "ExecMainStartTimestampMonotonic=%s\n" % self.started
            elif argv[:4] == ("ip", "netns", "exec", "e2e3-b"):     # unlock()'s first step in b's own initrd
                self.found.append(self.state)
                raise Asked("unlock() went on to ask its peers while a's sync was %s" % self.state)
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

    def began(self, after):
        """a's running sync was started `after` seconds past the broker's restart, as systemd says it: CLOCK_MONOTONIC, in us."""
        self.started = int((self.mono + after) * 1e6)

    def said(self, fn, *args):
        with contextlib.redirect_stdout(self.out):
            return fn(*args)

    def at(self, after):
        """The fixture's clocks, `after` seconds past the broker's restart (`self.after`, which a test may move on)."""
        self.after = after
        return unittest.mock.patch.multiple(threenode.time, time=lambda: self.since + self.after, monotonic=lambda: self.mono + self.after)

    def look(self, after):
        with self.at(after):
            return self.said(self.c.recovery_pending, "a")

    def admitted(self, at):
        for path in (self.n.run / "admission" / "admission.json", self.n.admission / "lease.json"):
            os.utime(path, (at, at))

    def unlock_b(self, held=None):
        """unlock() of b, which holds the manifest `held` (every node ACTIVE unless given), up to where it would ask its peers:
        Asked, with what a's sync was then in `self.found`."""
        self.found, held, c = [], held or hbt.manifest(), self.c
        c.loops, c.devices, c.site_pcr = {"b": "/dev/none"}, {"b": "/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcd"}, False
        c._initrd_only = lambda name, what: None
        c.node = lambda name: types.SimpleNamespace(store=lambda: types.SimpleNamespace(load=lambda: held))
        etc = c.nodes["b"].dir / "etc"
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "site.json").write_text(json.dumps(tbb.site("b")))
        with unittest.mock.patch.dict(os.environ):                  # tpm_of's
            self.said(c.unlock, "b")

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
                    self.unlock_b()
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

    # ---- the round, by the process that serves now ----

    def test_a_round_of_the_process_before_this_one_does_not_count(self):
        """A sync finishes a round after the broker's restart and ends. Its unit starts another, which binds both its ports and
        then has a whole round to go: the file is the first one's, and says nothing of the TPM route of the second."""
        self.began(20)
        self.assertIs(self.said(self.c.recovery_pending, "a"), True, "the round before its start was taken for its own")
        with self.assertRaisesRegex(threenode.RecoveryPending, "a's sync has finished no round since it was started again"):
            self.said(self.c.lease, "a")
        self.round(self.since + 25)
        self.assertIs(self.said(self.c.recovery_pending, "a"), False)
        self.said(self.c.abrmd_report)

    def test_nor_does_it_hide_a_sync_that_crash_loops(self):
        """Each look finds the unit active and listening, and the one round that was ever finished newer than the broker's restart."""
        for after in range(16, self.BOUND + 1):
            self.began(after - after % 8)                           # never before the round of 12 s
            self.assertIs(self.look(after), True, "%d s after the restart" % after)
        self.assertNotIn("FAIL", self.out.getvalue())
        self.assertIs(self.look(self.BOUND + 1), True)
        self.assertRegex(self.out.getvalue(), "e2e3: FAIL a's sync has finished no round since it was started again")

    def test_a_start_that_cannot_be_read_is_waited_for(self):
        """0 is systemd's "never": taken as a time, it would be the machine's boot, and every round would be later."""
        for started in ("", "0", "n/a"):
            with self.subTest(started):
                self.setUp()
                self.started = started
                self.assertIs(self.said(self.c.recovery_pending, "a"), True)
                with self.assertRaisesRegex(threenode.RecoveryPending, "when a's sync was started cannot be read"):
                    self.said(self.c.lease, "a")

    # ---- a look that stalls ----

    QUESTIONS = {"its unit": "is-active", "its listeners": "-Hltn", "its start": "ExecMainStartTimestampMonotonic"}

    def stalls(self, word):
        """The command with `word` in it never answers: it ends at the timeout it was given, or not at all."""
        asked = threenode.sh

        def sh(*argv, **kw):
            if word not in argv:
                return asked(*argv, **kw)
            self.assertIsNotNone(kw.get("timeout"), "%s is waited for without a bound" % " ".join(argv))
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        return unittest.mock.patch.object(threenode, "sh", sh)

    def test_a_question_that_stalls_is_a_sync_not_serving_yet(self):
        """Not a loss at once, nor an answer: waited for within the bound as any sync that does not serve, and lost past it."""
        for what, word in self.QUESTIONS.items():
            with self.subTest(what):
                self.setUp()
                with self.stalls(word):
                    self.assertIs(self.look(30), True)
                    self.assertNotIn("FAIL", self.out.getvalue())
                    with self.at(31), self.assertRaisesRegex(threenode.RecoveryPending, "a's sync serves .*%s.* gave no answer in" % word):
                        self.said(self.c.lease, "a")
                    self.assertIs(self.look(self.BOUND + 1), True)
                self.assertRegex(self.out.getvalue(), "e2e3: FAIL .*a's sync serves .* gave no answer in")

    def test_and_each_is_given_far_less_than_the_bound(self):
        asked, given = threenode.sh, []

        def sh(*argv, **kw):
            given.append(kw.get("timeout"))
            return asked(*argv, **kw)
        with unittest.mock.patch.object(threenode, "sh", sh):
            self.assertIs(self.said(self.c.recovery_pending, "a"), False)
        self.assertEqual(len(given), len(self.QUESTIONS))
        self.assertNotIn(None, given, "a question of the look has no timeout")
        self.assertLessEqual(sum(given), self.BOUND / 4)

    def test_a_stall_on_one_node_leaves_the_supervisor_to_the_others(self):
        for what, word in self.QUESTIONS.items():
            with self.subTest(what):
                self.setUp()
                looked = []
                self.c.stop_threads, self.c.supervise_abrmd = False, looked.append

                def sleep(seconds):
                    self.c.stop_threads = True
                with self.stalls(word), unittest.mock.patch.object(threenode.time, "sleep", sleep):
                    self.said(self.c._abrmd_watch)
                self.assertEqual(looked, ["a", "b"])
                self.assertEqual(self.c.__dict__.get("abrmd_given_up", []), [])

    # ---- the services stopped, and not the node, with the recovery pending ----

    def test_a_stop_of_the_services_alone_does_not_count_the_recovery(self):
        """The node then runs no sync to wait for, and the admission it wrote before the stop is still fresh and live."""
        self.state = "activating"
        self.stopped(None)
        self.assertEqual(self.c.services["a"], ())
        self.assertIs(self.said(self.c.recovery_pending, "a"), True, "counted, and its sync never served")
        with self.assertRaisesRegex(threenode.RecoveryPending, "its services are stopped"):
            self.said(self.c.lease, "a")
        self.assertNotIn("FAIL", self.out.getvalue())

    def test_and_the_sync_started_after_it_is_judged(self):
        for what, serves in (("it serves", True), ("it never does", False)):
            with self.subTest(what):
                self.setUp()
                self.state = "activating"
                self.stopped(None)
                self.look(35)                                       # the supervisor's, while nothing runs there
                self.c.services["a"] = ("sync", "wg-apply", "admission")
                self.c._sync_expected["a"], self.state = self.mono + 40, "active" if serves else "activating"
                self.began(40)
                if serves:
                    self.round(self.since + 50)
                self.assertIs(self.look(60), not serves)
                self.assertNotIn("FAIL", self.out.getvalue())
                self.look(40 + self.BOUND + 1)
                self.assertEqual("e2e3: FAIL " + self.GONE in self.out.getvalue(), not serves)

    def test_a_start_during_the_look_does_not_count_it_either(self):
        """The services are read once for the whole look: none for its sync, then admission's, would skip the first question."""
        runs = [(), ("sync", "wg-apply", "admission")]
        self.c._runs = lambda name: runs.pop(0) if len(runs) > 1 else runs[0]
        self.state = "activating"
        self.assertIs(self.said(self.c.recovery_pending, "a"), True, "counted, and its sync was never looked at")

    def stopped(self, power, meanwhile=lambda: None):
        """The fixture's own stop() of a, its sync `self.state` until its unit is stopped; `meanwhile` once it is."""
        c, asked = self.c, threenode.sh
        c.member, c.tool_trails, c.time, c._authtime_halt = (lambda name: c.nodes[name]), {}, {"a": True}, (lambda name: None)
        c.power_cycle = lambda name, orderly: c._abrmd_power_off(c.nodes[name])

        def sh(*argv, **kw):
            if argv[:2] == ("systemctl", "is-active") or argv[-2:] == ("ss", "-Hltn") or argv[-1] == "ExecMainStartTimestampMonotonic":
                return asked(*argv, **kw)
            if argv[:3] == ("systemctl", "stop", "e2e3-a-sync"):
                self.state = "inactive"
            if argv[:3] == ("systemctl", "stop", "e2e3-a-wg-apply"):                    # admission and sync are stopped by now
                meanwhile()
            return subprocess.CompletedProcess(argv, 0, "NRestarts=0\n" if argv[:2] == ("systemctl", "show") else "", "")
        with unittest.mock.patch.object(threenode, "sh", sh):
            self.said(c.stop, "a", power)

    def test_a_sync_the_fixture_stops_itself_is_not_a_loss(self):
        """stop() ends the units, then clears the node's services; the supervisor's look may fall between the two."""
        looked = []
        self.stopped(None, lambda: looked.append(self.c.recovery_pending("a")))
        self.assertEqual(looked, [True])
        self.assertNotIn("FAIL", self.out.getvalue())

    def test_a_sync_a_scenario_stops_by_hand_is_not_a_loss_meanwhile(self):
        """one-node's step 4 stops a's sync, and nothing else, to see its admission refuse; the broker may die just then."""
        self.assertTrue(hasattr(self.c, "sync_down"), "a scenario cannot say that it stops a node's sync itself")
        self.admitted(self.since - 60)
        self.state = "inactive"
        with self.c.sync_down("a"):
            self.assertIs(self.look(500), True)
        self.assertNotIn("FAIL", self.out.getvalue())
        self.assertIs(self.look(500), True)                         # back, says the scenario: from here on it is one
        self.assertIn("e2e3: FAIL " + self.GONE, self.out.getvalue())

    # ---- a loss, whatever the node's admission says ----

    def test_a_lost_sync_is_named_with_no_fresh_admission(self):
        """A lone survivor, both its peers off, and a single node whose sync is its only issuer can take no fresh lease: exactly
        the nodes whose sync the others, or the node itself, wait for."""
        for what, mesh in (("a lone survivor", {"sync_port": 7444}), ("a single node", None)):
            with self.subTest(what):
                self.setUp()
                self.site(mesh)
                self.admitted(self.since - 60)
                self.state = "inactive"
                self.assertIs(self.said(self.c.recovery_pending, "a"), True)
                self.assertIn("e2e3: FAIL " + self.GONE, self.out.getvalue())
                with self.assertRaisesRegex(threenode.RecoveryPending, self.GONE):
                    self.unlock_b()
                with self.assertRaisesRegex(RuntimeError, self.GONE):
                    self.said(self.c.abrmd_report)

    def test_a_node_that_runs_no_admission_waits_for_its_sync(self):
        """three-node-netns starts sync and wg-apply only."""
        for path in (self.n.run / "admission" / "admission.json", self.n.admission / "lease.json"):
            path.unlink()
        self.c.services["a"], self.state = ("sync", "wg-apply"), "activating"
        self.assertIs(self.said(self.c.recovery_pending, "a"), True)
        self.state = "active"
        self.assertIs(self.said(self.c.recovery_pending, "a"), False)
        self.assertIn("a's recovery from its tpm2-abrmd restart counted", self.out.getvalue())
        self.said(self.c.abrmd_report)

    def test_a_power_cycle_drops_no_loss(self):
        """The power cycle ends the pending recovery: a sync that was gone by then, and not looked at yet, is looked at first."""
        self.admitted(self.since - 60)
        self.state = "inactive"
        self.stopped("cycle")
        self.assertEqual(self.c._abrmd_pending, {})
        self.assertRegex(self.out.getvalue(), "a powered off .*its sync was lost")
        with self.assertRaisesRegex(RuntimeError, self.GONE):
            self.said(self.c.abrmd_report)

    def test_a_power_cycle_during_its_restart_is_no_loss(self):
        self.admitted(self.since - 60)
        self.state = "activating"
        self.stopped("cycle")
        self.assertEqual(self.c._abrmd_pending, {})
        self.assertNotIn("FAIL", self.out.getvalue())
        self.said(self.c.abrmd_report)

    # ---- the bound ----

    def test_the_bound_is_a_restart_and_a_round(self):
        self.assertTrue(hasattr(self.c, "sync_recovery_s"), "the wait for a sync has no bound")
        self.assertEqual((installed("sync")["RestartSec"], node.sync.DEADLINE), ("5s", 10))
        self.assertEqual(self.c.sync_recovery_s(), self.BOUND)
        self.assertLess(self.BOUND, 120)                            # the shortest wait a scenario gives a node's lease after a start

    def test_a_sync_that_does_not_serve_by_the_bound_is_lost(self):
        """Its unit never ends: crash-looping it is active, then activating; hung it stays active."""
        served = (self.since + 12, self.LISTENING)
        for what, states, (at, listening), words in (
                ("crash-looping", ("active", "activating"), (self.since - 5, self.LISTENING), "a's sync "),
                ("its state cannot be read", ("", ""), served, "a's sync is not running .*unknown"),
                ("active, not listening", ("active", "active"), (served[0], ()), "a's sync is not listening on .*7443 and 7444"),
                ("listening, no round since", ("active", "active"), (self.since - 5, self.LISTENING), "a's sync has finished no round")):
            for fresh in (True, False):
                with self.subTest(what, fresh_admission=fresh):
                    self.setUp()
                    self.listening = listening
                    self.round(at)
                    self.admitted(self.since + (10 if fresh else -60))
                    for after in range(1, self.BOUND):
                        self.state = states[after % 2]
                        self.assertIs(self.look(after), True)
                    self.assertNotIn("FAIL", self.out.getvalue())
                    for after in (self.BOUND + 1, self.BOUND + 2):
                        self.state = states[after % 2]
                        self.assertIs(self.look(after), True)
                    self.assertEqual(self.out.getvalue().count("e2e3: FAIL a's sync "), 1, self.out.getvalue())
                    with self.at(self.BOUND + 3), self.assertRaisesRegex(threenode.RecoveryPending, words):
                        self.unlock_b()
                    self.c._abrmd_pending.clear()                   # a power cycle later: the run still fails
                    with self.assertRaisesRegex(RuntimeError, words):
                        self.said(self.c.abrmd_report)

    def test_an_automatic_restart_within_the_bound_is_never_a_loss(self):
        """The slowest one there is: sync ends, its unit waits out RestartSec= ("activating", a queued restart too), it listens,
        and its first round waits for two silent peers, twice each. Looked at every second."""
        self.admitted(self.since - 60)
        self.round(self.since - 5)
        for after in range(60):
            self.state = "activating" if 1 <= after < 7 else "active"
            self.listening = self.LISTENING if after == 0 or after >= 10 else ()
            if after == 50:
                self.round(self.since + after)
            if after == 55:
                self.admitted(self.since + after)
            self.assertIs(self.look(after), after < 55, "%d s after the restart" % after)
        self.assertNotIn("FAIL", self.out.getvalue())
        self.said(self.c.abrmd_report)

    def test_the_bound_runs_from_when_its_sync_last_served(self):
        """A lone survivor waits for its admission as long as its peers are off. Its sync, served since, may be restarted later."""
        self.admitted(self.since - 60)
        self.assertIs(self.look(599), True)
        self.state = "activating"
        self.assertIs(self.look(600), True)
        self.assertNotIn("FAIL", self.out.getvalue())
        self.assertIs(self.look(599 + self.BOUND + 1), True)
        self.assertIn("e2e3: FAIL " + self.GONE, self.out.getvalue())

    def test_and_from_its_own_start(self):
        """A node whose services were stopped with the recovery pending, and started again long after the broker's restart."""
        self.c._sync_expected["a"], self.state = self.mono + 580, "activating"
        self.assertIs(self.look(600), True)
        self.assertNotIn("FAIL", self.out.getvalue())
        self.assertIs(self.look(580 + self.BOUND + 1), True)
        self.assertIn("e2e3: FAIL " + self.GONE, self.out.getvalue())

    def test_a_refusal_the_scenario_expects_is_not_a_loss(self):
        self.assertTrue(hasattr(self.c, "expect_restarts"), "a scenario cannot say that it expects a restart")
        self.c.expect_restarts("a", "its anchor is gone")
        self.state = "activating"
        self.assertIs(self.look(500), True)
        self.assertNotIn("FAIL", self.out.getvalue())

    # ---- an unlock that needs the node as a peer ----

    def test_an_unlock_waits_for_a_peer_s_sync_to_serve_again(self):
        self.state = "activating"

        def sleep(seconds):
            self.after += seconds
            if self.after >= 40:
                self.state = "active"
        with self.at(30), unittest.mock.patch.object(threenode.time, "sleep", sleep), self.assertRaises(Asked):
            self.unlock_b()
        self.assertEqual(self.found, ["active"], "its peers were asked while a's sync could not answer")

    def test_and_is_refused_once_the_bound_has_passed(self):
        self.state = "activating"

        def sleep(seconds):
            self.after += seconds
            self.assertLess(self.after, 2 * self.BOUND, "it waits without a bound")
        with self.at(30), unittest.mock.patch.object(threenode.time, "sleep", sleep), \
                self.assertRaisesRegex(threenode.RecoveryPending, "unlock.. for b: " + self.GONE):
            self.unlock_b()

    def test_it_does_not_wait_for_a_peer_s_admission(self):
        """A lone survivor whose sync serves gives the keys: its own lease waits for the nodes it unlocks."""
        self.admitted(self.since - 60)
        with self.at(30), unittest.mock.patch.object(threenode.time, "sleep", side_effect=AssertionError("it waited")), \
                self.assertRaises(Asked):
            self.unlock_b()

    def test_it_does_not_wait_for_a_node_its_boot_configuration_does_not_name(self):
        """b's client asks the peers that the manifest b HOLDS lets authorize, and no other."""
        self.state = "inactive"
        for state in ("MAINTENANCE", "DRAINING", "QUARANTINED", "RETIRED", "REVOKED_STOLEN"):
            with self.subTest(state), self.assertRaises(Asked):
                self.unlock_b(hbt.manifest(a=state))
        self.c.manifest = hbt.manifest(a="QUARANTINED")             # an epoch b was off for: its client still asks a
        with self.assertRaisesRegex(threenode.RecoveryPending, self.GONE):
            self.unlock_b()

    def test_a_loss_refuses_it_after_the_peer_s_power_cycle_too(self):
        """The power cycle ends the pending recovery, not the loss: the run fails whatever this unlock does."""
        self.state = "inactive"
        self.stopped("cycle")
        self.assertEqual(self.c._abrmd_pending, {})
        self.c.services["a"], self.state = ("sync", "wg-apply", "admission"), "active"
        with self.assertRaisesRegex(threenode.RecoveryPending, "unlock.. for b: " + self.GONE):
            self.unlock_b()

    def test_and_after_a_later_broker_restart_its_sync_came_back_from(self):
        self.c.abrmd_sync_lost = {("a", self.since - 600): self.GONE}
        with self.assertRaisesRegex(threenode.RecoveryPending, "unlock.. for b: " + self.GONE):
            self.unlock_b()

    def test_a_loss_of_the_node_s_own_does_not(self):
        """b's sync was lost before its power cycle: b asks its peers now, and is asked nothing."""
        self.c.abrmd_sync_lost = {("b", self.since - 600): "b's sync is not running"}
        with self.assertRaises(Asked):
            self.unlock_b()

    def test_an_unlock_waits_for_a_peer_s_dead_broker_to_be_replaced(self):
        """Between a broker's death and its replacement nothing is pending yet, and the sync before it may still listen."""
        self.c._abrmd_pending.clear()
        self.n.abrmd, alive = abrmd.aborted(), object()

        def sleep(seconds):
            self.after += seconds
            if self.after >= 40 and self.n.abrmd is not alive:
                self.c._abrmd_pending["a"] = self.since + 40        # before the replacement is in place, as supervise_abrmd does
                self.n.abrmd = alive
                self.round(self.since + 41)
        with self.at(30), unittest.mock.patch.object(threenode.time, "sleep", sleep), self.assertRaises(Asked):
            self.unlock_b()
        self.assertIs(self.n.abrmd, alive, "its peers were asked with a's broker dead")

    def test_and_is_refused_when_it_is_not(self):
        for what, given_up in (("nothing replaces it", False), ("given up", True)):
            with self.subTest(what):
                self.setUp()
                self.c._abrmd_pending.clear()
                self.n.abrmd = abrmd.aborted()
                self.c.abrmd_given_up = [("a", self.n.abrmd, "past the bound")] if given_up else []

                def sleep(seconds):
                    self.after += seconds
                    self.assertFalse(given_up, "it waited for a broker that is not restarted")
                    self.assertLess(self.after, 2 * self.BOUND, "it waits without a bound")
                with self.at(30), unittest.mock.patch.object(threenode.time, "sleep", sleep), \
                        self.assertRaisesRegex(threenode.RecoveryPending, "unlock.. for b: a's tpm2-abrmd died"):
                    self.unlock_b()

    def test_a_dead_broker_of_a_node_that_runs_no_sync_is_not_waited_for(self):
        """A peer that is off answers nobody, whatever its broker does: the scenario knows it is down."""
        self.c._abrmd_pending.clear()
        self.c.services["a"], self.n.abrmd = (), abrmd.aborted()
        with unittest.mock.patch.object(threenode.time, "sleep", side_effect=AssertionError("it waited")), self.assertRaises(Asked):
            self.unlock_b()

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
