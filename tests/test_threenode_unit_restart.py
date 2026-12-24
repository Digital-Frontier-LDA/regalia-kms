"""regalia-kms-b4l: a three-node fixture node whose TPM broker died and came back answered no peer for the rest of its boot.
regalia-sync reads the TPM at every round and exits when it does not answer (fail closed: node.main's exit 2); on a host its
unit's Restart=always starts it again. The fixture's transient unit carried the installed unit's identity and not its
Restart=, so the listeners were gone until the node's next power cycle, while its admission, another process, took a fresh
lease from the peers and the fixture counted the node as recovered.

No systemd, root, swtpm or tpm2-abrmd is needed: the REAL node.main, Sync.run, pull round, store and unlock listener run in a
child process on loopback, over a fake TPM whose route can be cut, and Unit below restarts the child by the Restart= the
fixture's own _run hands to systemd-run, as systemd would."""
import configparser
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

LONG_RUNNING = ("sync", "admission")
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


def installed(service):
    """The shipped unit's Restart= and RestartSec=."""
    parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    parser.optionxform = str
    parser.read(ROOT / "deploy" / "baremetal" / "units" / ("regalia-%s.service" % service))
    return {key: parser["Service"][key] for key in ("Restart", "RestartSec")}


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
        return dict(argv[i + 1].split("=", 1) for i, word in enumerate(argv) if word == "-p")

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

    def test_every_long_running_service_restarts_in_the_fixture_as_its_installed_unit_does(self):
        for service in LONG_RUNNING:
            with self.subTest(service):
                want = installed(service)
                self.assertEqual(want["Restart"], "always")                 # the control: the shipped unit does restart
                got = self.fixture(service)
                self.assertEqual({key: got.get(key) for key in want}, want)


if __name__ == "__main__":
    unittest.main()
