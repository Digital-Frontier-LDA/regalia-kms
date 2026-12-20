"""Tests for tests/swtpm_socket.py: the short socket path, and a simulator stopped only by its owner (regalia-kms-0jav)."""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import swtpm_socket as helper
from tests.swtpm_socket import MAX_CTRL_BYTES, remove_dir, running_swtpm, start_swtpm, swtpm_socket

VECTORS = pathlib.Path(__file__).resolve().parent / "vectors"
# A stand-in for swtpm on the PATH: it records its pid in its state directory, then answers SIGTERM as told.
STAND_IN = """#!%s
import os, signal, sys, time
signal.signal(signal.SIGTERM, %s)
value = lambda option: sys.argv[sys.argv.index(option) + 1].split("=", 1)[1]
for path in [value("--tpmstate") + "/started"] + [value("--pid")] * %d:
    with open(path + ".new", "w") as f:
        f.write(str(os.getpid()))
    os.rename(path + ".new", path)
while True:
    time.sleep(0.05)
"""
PROMPT, SLOW, DEAF = "lambda *a: sys.exit(0)", "lambda *a: (time.sleep(1), sys.exit(0))", "signal.SIG_IGN"


class SwtpmSocketTests(unittest.TestCase):
    def setUp(self):
        self.before = tuple(helper._not_ended)

    def end_leftovers(self):
        """End whatever this test left running."""
        for swtpm in [s for s in helper._not_ended if s not in self.before]:
            self.forget(swtpm)

    def clean_up_after(self, case, dirs):
        """Whatever happens next: `case`'s own cleanups, then what they left running, then `dirs`, guarded too."""
        self.addCleanup(lambda: [remove_dir(d) for d in dirs if os.path.exists(d)])
        self.addCleanup(self.end_leftovers)
        self.addCleanup(case.doCleanups)

    def stand_in(self, on_term=PROMPT, ready=True):
        """Put the stand-in first on the PATH. Not `ready`: it never writes its pid file, as a start that hangs."""
        d = tempfile.mkdtemp()
        self.addCleanup(helper.shutil.rmtree, d, True)
        path = pathlib.Path(d, "swtpm")
        path.write_text(STAND_IN % (sys.executable, on_term, ready))
        path.chmod(0o700)
        patch = mock.patch.dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"])
        patch.start()
        self.addCleanup(patch.stop)

    def set_up(self, dummy):
        """As the swtpm tests do: the state directory, then the socket."""
        state = tempfile.mkdtemp()
        dirs = [state]
        self.clean_up_after(dummy, dirs)
        dummy.addCleanup(remove_dir, state)
        sock = swtpm_socket(dummy)
        dirs.append(os.path.dirname(sock))
        return state, sock

    def forget(self, swtpm):
        """End a swtpm the helper was made to fail on, with nothing patched."""
        swtpm.proc.kill()
        swtpm.proc.wait(10)                                   # or raise, and its directories stay
        swtpm.stderr.close()
        if swtpm in helper._not_ended:
            helper._not_ended.remove(swtpm)

    def assert_gone(self, pid):
        with self.assertRaises(ProcessLookupError):           # ended and reaped: it was this process's child
            os.kill(int(pid), 0)

    def test_short_path_bound_and_removed_on_cleanup(self):
        dummy = unittest.TestCase()
        self.addCleanup(dummy.doCleanups)
        long_tmpdir = "/tmp/" + "x" * 120
        with mock.patch.dict(os.environ, {"TMPDIR": long_tmpdir}):
            sock = swtpm_socket(dummy)
        sock_dir = os.path.dirname(sock)
        self.assertTrue(sock_dir.startswith("/tmp/sw"), sock_dir)
        self.assertTrue(os.path.isdir(sock_dir))
        self.assertLess(len((sock + ".ctrl").encode("utf-8")), MAX_CTRL_BYTES)
        self.assertTrue(dummy.doCleanups())
        self.assertFalse(os.path.exists(sock_dir))

    def test_context_manager_removes_dirs_on_exit_and_error(self):
        self.stand_in()
        with running_swtpm() as (state, sock):
            pid = pathlib.Path(state, "started").read_text()
            os.kill(int(pid), 0)                              # it runs
            self.assertLess(len((sock + ".ctrl").encode("utf-8")), MAX_CTRL_BYTES)
        self.assert_gone(pid)
        self.assertEqual([os.path.exists(d) for d in (state, os.path.dirname(sock))], [False, False])
        with self.assertRaisesRegex(RuntimeError, "boom"):
            with running_swtpm() as (state, sock):
                pid = pathlib.Path(state, "started").read_text()
                raise RuntimeError("boom")
        self.assert_gone(pid)
        self.assertEqual([os.path.exists(d) for d in (state, os.path.dirname(sock))], [False, False])

    def test_overlong_name_raises_and_does_not_leak_dir(self):
        allocated = []
        real_mkdtemp = tempfile.mkdtemp

        def track(*args, **kwargs):
            d = real_mkdtemp(*args, **kwargs)
            allocated.append(d)
            return d

        dummy = unittest.TestCase()
        with mock.patch("tests.swtpm_socket.tempfile.mkdtemp", side_effect=track):
            with self.assertRaises(AssertionError):
                swtpm_socket(dummy, "a" * MAX_CTRL_BYTES)
        self.assertEqual(len(allocated), 1)
        self.assertFalse(os.path.exists(allocated[0]))

    def test_a_slow_stop_is_waited_for_before_anything_is_removed(self):
        self.stand_in(SLOW)
        dummy = unittest.TestCase()
        state, sock = self.set_up(dummy)
        swtpm, seen = start_swtpm(dummy, state, sock), []
        real = helper.shutil.rmtree
        with mock.patch.object(helper.shutil, "rmtree", lambda d, *a: (seen.append((d, swtpm.proc.returncode)), real(d, *a))):
            self.assertTrue(dummy.doCleanups())
        self.assertEqual(seen, [(os.path.dirname(sock), 0), (state, 0)])   # it ended by itself first

    def test_a_half_finished_setup_leaves_no_simulator(self):
        self.stand_in(ready=False)
        dummy = unittest.TestCase()
        state, sock = self.set_up(dummy)
        with mock.patch.object(helper, "START_SECONDS", 2), self.assertRaisesRegex(RuntimeError, "did not start"):
            start_swtpm(dummy, state, sock)
        pid = pathlib.Path(state, "started").read_text()
        os.kill(int(pid), 0)                                  # it still runs, and the test has no handle on it
        self.assertTrue(dummy.doCleanups())
        self.assert_gone(pid)
        self.assertEqual([os.path.exists(d) for d in (state, os.path.dirname(sock))], [False, False])

    def test_an_unrelated_process_naming_the_same_socket_survives(self):
        self.stand_in()
        dummy = unittest.TestCase()
        state, sock = self.set_up(dummy)
        own = start_swtpm(dummy, state, sock)
        other = subprocess.Popen([sys.executable, "-c", "import time\nwhile True: time.sleep(1)", "socket", "--server", "type=unixio,path=" + sock])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.assertTrue(dummy.doCleanups())
        self.assertEqual(own.proc.returncode, 0)
        with self.assertRaises(subprocess.TimeoutExpired):
            other.wait(0.3)

    def test_a_simulator_that_ignores_sigterm_is_killed_and_reported(self):
        self.stand_in(DEAF)
        dummy = unittest.TestCase()
        state, sock = self.set_up(dummy)
        swtpm = start_swtpm(dummy, state, sock)
        with mock.patch.object(helper, "STOP_SECONDS", 0.5):
            with self.assertRaisesRegex(RuntimeError, "did not end"):
                swtpm.stop()
            self.assertEqual(swtpm.proc.returncode, -signal.SIGKILL)
            self.assertTrue(dummy.doCleanups())               # its exit was seen, so its directories go
            self.assertFalse(os.path.exists(state))
            state, sock = self.set_up(dummy)
            start_swtpm(dummy, state, sock)
            self.assertFalse(dummy.doCleanups())              # a test's cleanup reports it too

    def test_an_exit_that_was_not_seen_keeps_every_directory_and_is_reported(self):
        self.stand_in(DEAF)
        survives = mock.patch.object(subprocess.Popen, "kill", lambda proc: None)
        unreadable = mock.patch.object(subprocess.Popen, "wait", side_effect=PermissionError("its state cannot be read"))
        for what, patch in (("it survived SIGKILL", survives), ("its state is unknown", unreadable)):
            with self.subTest(what), mock.patch.object(helper, "STOP_SECONDS", 0.3):
                dummy = unittest.TestCase()
                state, sock = self.set_up(dummy)
                swtpm = start_swtpm(dummy, state, sock)
                try:
                    with patch:
                        with self.assertRaisesRegex((RuntimeError, OSError), "still running after SIGKILL|cannot be read"):
                            swtpm.stop()
                        for d in (os.path.dirname(sock), state):
                            with self.assertRaisesRegex(RuntimeError, "kept"):
                                remove_dir(d)
                        self.assertFalse(dummy.doCleanups())
                    self.assertEqual([os.path.isdir(d) for d in (os.path.dirname(sock), state)], [True, True])
                    self.assertIsNone(swtpm.proc.poll())      # it does still run
                finally:
                    self.forget(swtpm)

    def test_a_directory_that_holds_the_state_is_kept_and_another_is_not(self):
        self.stand_in()
        dummy = unittest.TestCase()
        outer, sock = self.set_up(dummy)                      # a test's own directory, with the state below it
        os.mkdir(outer + "/tpm")
        start_swtpm(dummy, outer + "/tpm", sock)
        with self.assertRaisesRegex(RuntimeError, "kept"):
            remove_dir(outer)
        elsewhere = tempfile.mkdtemp()
        remove_dir(elsewhere)
        self.assertFalse(os.path.exists(elsewhere))
        self.assertTrue(dummy.doCleanups())
        self.assertFalse(os.path.exists(outer))

    @unittest.skipUnless(helper.shutil.which("swtpm") and helper.shutil.which("tpm2_policyauthorize"), "needs swtpm and tpm2-tools")
    def test_a_state_below_an_inherited_directory_is_kept_too(self):
        """Enrolment's own directory, and its removal, come from a base class that knows nothing of swtpm."""
        from tests.test_baremetal_policy_writes import Enrolment
        survives = mock.patch.object(subprocess.Popen, "kill", lambda proc: None)
        unreadable = mock.patch.object(subprocess.Popen, "wait", side_effect=PermissionError("its state cannot be read"))
        for what, patch in (("it survived SIGKILL", survives), ("its state is unknown", unreadable)):
            with self.subTest(what), mock.patch.object(helper, "STOP_SECONDS", 0.3), \
                    mock.patch.object(subprocess.Popen, "terminate", lambda proc: None):
                case, dirs = Enrolment(), []
                self.clean_up_after(case, dirs)
                case.setUp()
                swtpm = helper._not_ended[-1]
                dirs.extend(swtpm.dirs)
                try:
                    with patch:
                        self.assertFalse(case.doCleanups())
                    self.assertEqual([os.path.isdir(d) for d in swtpm.dirs], [True, True])
                finally:
                    self.forget(swtpm)

    def test_a_state_whose_removal_is_not_guarded_is_refused_before_the_start(self):
        self.stand_in()
        rmtree = helper.shutil.rmtree
        for what, removals in (("removed by rmtree", [rmtree]), ("not removed", []), ("by both", [rmtree, remove_dir])):
            with self.subTest(what):
                dummy, outer = unittest.TestCase(), tempfile.mkdtemp()
                self.clean_up_after(dummy, [outer])
                for removal in removals:
                    dummy.addCleanup(removal, outer)
                os.mkdir(outer + "/tpm")
                sock = swtpm_socket(dummy)
                try:
                    with self.assertRaisesRegex(AssertionError, "remove_dir"):
                        start_swtpm(dummy, outer + "/tpm", sock)
                    self.assertFalse(os.path.exists(outer + "/tpm/started"))
                finally:
                    dummy.doCleanups()

    def test_the_privileged_setups_start_and_restart_their_simulators(self):
        """They need root, so few runs reach them: here up to the first TPM command, then a reboot. The owner's borrows
        the peers' start and reboot."""
        from tests import test_baremetal_owner_unlock, test_baremetal_p11sign, test_baremetal_unlock

        class Reached(Exception):
            pass

        self.stand_in()
        for module in (test_baremetal_unlock, test_baremetal_owner_unlock):
            with self.subTest(module.__name__):
                case = module.OnSwtpm()
                self.addCleanup(case.doCleanups)
                with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(module.shutil, "which", return_value="/found"), \
                        mock.patch.multiple(test_baremetal_p11sign, PyKCS11=True, SOFTHSM="/found"), \
                        mock.patch.object(case, "on", side_effect=Reached), self.assertRaises(Reached):
                    case.setUp()
                first = case.tpms["a"]
                with mock.patch.object(case, "on"), mock.patch.object(case, "measure"):
                    case.reboot("a", "an image")
                self.assertEqual((first.proc.returncode, case.tpms["a"].proc.poll()), (0, None))
                self.assertTrue(case.doCleanups())
                self.assertEqual((case.tpms["a"].proc.returncode, os.path.exists(case.d)), (0, False))

    def test_a_helper_test_that_fails_removes_nothing_under_a_running_simulator(self):
        """This file's own set_up: a failure before the stop, and an exit that is not seen."""
        outer = self

        class Failing(SwtpmSocketTests):
            def runTest(self):
                self.stand_in()
                self.dirs = self.set_up(dummy := unittest.TestCase())
                self.swtpm = start_swtpm(dummy, *self.dirs)
                self.dirs = self.swtpm.dirs
                if self.unseen:
                    patch = mock.patch.object(self.swtpm.proc, "wait", side_effect=PermissionError("its state cannot be read"))
                    patch.start()
                    outer.addCleanup(patch.stop)
                self.fail("before the stop")

        real = helper.shutil.rmtree
        for unseen in (False, True):
            with self.subTest(unseen=unseen):
                case, result, early = Failing(), unittest.TestResult(), []
                case.unseen = unseen

                def rmtree(d, *a, case=case, early=early):
                    if d in getattr(case, "dirs", ()) and case.swtpm.proc.returncode is None:
                        early.append(d)
                    real(d, *a)

                with mock.patch.object(helper.shutil, "rmtree", rmtree):
                    case.run(result)
                mock.patch.stopall()
                try:
                    self.assertIn("before the stop", result.failures[0][1])
                    self.assertEqual(early, [])
                    self.assertEqual([os.path.isdir(d) for d in case.dirs], [unseen, unseen])
                    self.assertEqual(bool(result.errors), unseen)     # what was kept is reported
                finally:
                    self.forget(case.swtpm)
                    for d in case.dirs:
                        real(d, True)

    def test_a_directory_that_cannot_be_removed_is_reported(self):
        def busy(path, ignore_errors=False, **_):
            if not ignore_errors:
                raise OSError("busy: %s" % path)

        dummy = unittest.TestCase()
        self.addCleanup(helper.shutil.rmtree, os.path.dirname(swtpm_socket(dummy)), True)
        with mock.patch.object(helper.shutil, "rmtree", busy):
            self.assertFalse(dummy.doCleanups())

    def test_a_failed_start_says_why(self):
        self.stand_in()
        dummy = unittest.TestCase()
        state, sock = self.set_up(dummy)
        with self.assertRaisesRegex(RuntimeError, r"(?s)did not start \(exit status 1\).*No such file"):
            start_swtpm(dummy, state + "/missing", sock)
        self.assertTrue(dummy.doCleanups())

    def test_the_vector_makers_leave_no_simulator_or_state_after_a_failure(self):
        self.stand_in()
        for name in ("make-pcr-key-policy-v1.py", "make-pcr-values-v2.py"):
            with self.subTest(name):
                real, started = helper.Swtpm.__init__, []

                def track(swtpm, *args, real=real, started=started):
                    real(swtpm, *args)
                    started.append(swtpm)

                spec = importlib.util.spec_from_file_location(name[:-3].replace("-", "_"), VECTORS / name)
                maker = importlib.util.module_from_spec(spec)
                with mock.patch.object(helper.Swtpm, "__init__", track), mock.patch.object(subprocess, "run", side_effect=OSError("no tpm2-tools")), \
                        contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(OSError, "no tpm2-tools"):
                    spec.loader.exec_module(maker)
                    with mock.patch.object(maker, "KEYS", pathlib.Path(self.keys())):
                        maker.main()
                self.assertEqual([s.proc.returncode for s in started], [0])
                self.assertEqual([os.path.exists(d) for d in started[0].dirs], [False, False])

    def keys(self):
        """A directory with the public keys of the committed vector: the fixtures themselves are not in every copy."""
        d = tempfile.mkdtemp()
        self.addCleanup(helper.shutil.rmtree, d, True)
        for case in json.loads((VECTORS / "pcr-key-policy-v1.json").read_text())["cases"]:
            pathlib.Path(d, case["name"]).write_text(case["pem"])
        return d

    @unittest.skipUnless(helper.shutil.which("swtpm") and helper.shutil.which("tpm2_policyauthorize"), "needs swtpm and tpm2-tools")
    def test_the_key_policy_maker_still_writes_the_committed_vector(self):
        spec = importlib.util.spec_from_file_location("make_pcr_key_policy_v1", VECTORS / "make-pcr-key-policy-v1.py")
        maker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(maker)
        out = io.StringIO()
        with mock.patch.object(maker, "KEYS", pathlib.Path(self.keys())), contextlib.redirect_stdout(out):
            maker.main()
        self.assertEqual(out.getvalue(), (VECTORS / "pcr-key-policy-v1.json").read_text())

    @unittest.skipUnless(helper.shutil.which("swtpm"), "needs swtpm")
    def test_a_real_swtpm_listens_when_ready_and_is_gone_after_cleanup(self):
        dummy = unittest.TestCase()
        state, sock = self.set_up(dummy)
        for _ in range(2):                                    # a restart on the same socket and state, as a reboot
            swtpm = start_swtpm(dummy, state, sock)
            self.assertEqual([os.path.exists(p) for p in (sock, sock + ".ctrl")], [True, True])
            swtpm.stop()
            self.assert_gone(swtpm.proc.pid)
        swtpm = start_swtpm(dummy, state, sock)
        self.assertTrue(dummy.doCleanups())
        self.assert_gone(swtpm.proc.pid)
        self.assertEqual([os.path.exists(d) for d in (state, os.path.dirname(sock))], [False, False])


if __name__ == "__main__":
    unittest.main()
