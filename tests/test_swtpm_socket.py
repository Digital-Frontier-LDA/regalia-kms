"""Tests for tests/swtpm_socket.py: the short socket path, and a cleanup that waits for the simulator (regalia-kms-0jav)."""
import contextlib
import importlib.util
import io
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tests import swtpm_socket as helper
from tests.swtpm_socket import MAX_CTRL_BYTES, swtpm_socket, swtpm_socket_ctx

MAKER = pathlib.Path(__file__).resolve().parent / "vectors" / "make-pcr-key-policy-v1.py"
# A stand-in for swtpm: the same socket arguments, and a chosen answer to SIGTERM.
SLOW = "signal.signal(signal.SIGTERM, lambda *a: (time.sleep(1), sys.exit(0)))"
DEAF = "signal.signal(signal.SIGTERM, signal.SIG_IGN)"


def ended(p):
    """The exit code of `p`, or None while it runs. A moment's grace, well under SLOW's: an exiting process loses its
    arguments just before its parent can reap it."""
    try:
        return p.wait(0.3)
    except subprocess.TimeoutExpired:
        return None


class SwtpmSocketTests(unittest.TestCase):
    def simulator(self, sock, on_term=SLOW):
        """A process started as swtpm is, with `sock` in its arguments; ready for SIGTERM when this returns."""
        code = "import signal, sys, time\n%s\nprint('ready', flush=True)\nwhile True: time.sleep(0.05)" % on_term
        p = subprocess.Popen([sys.executable, "-c", code, "--server", "type=unixio,path=" + sock,
                              "--ctrl", "type=unixio,path=" + sock + ".ctrl"], stdout=subprocess.PIPE)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertEqual(p.stdout.readline(), b"ready\n")
        return p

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

    def test_context_manager_removes_dir_on_exit_and_error(self):
        with swtpm_socket_ctx("a.sock") as sock:
            sock_dir = os.path.dirname(sock)
            self.assertTrue(sock_dir.startswith("/tmp/sw"), sock_dir)
            self.assertTrue(os.path.isdir(sock_dir))
            self.assertLess(len((sock + ".ctrl").encode("utf-8")), MAX_CTRL_BYTES)
        self.assertFalse(os.path.exists(sock_dir))

        sock_dir_err = None
        with self.assertRaises(RuntimeError):
            with swtpm_socket_ctx("b.sock") as sock:
                sock_dir_err = os.path.dirname(sock)
                self.assertTrue(os.path.isdir(sock_dir_err))
                raise RuntimeError("boom")
        self.assertFalse(os.path.exists(sock_dir_err))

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
        dummy, at_state_removal = unittest.TestCase(), []
        # as the swtpm tests register them: the state's removal, the socket, then SIGTERM; they run in reverse
        dummy.addCleanup(lambda: at_state_removal.append((ended(p), os.path.exists(os.path.dirname(sock)))))
        sock = swtpm_socket(dummy)
        p = self.simulator(sock)
        dummy.addCleanup(os.kill, p.pid, signal.SIGTERM)
        self.assertTrue(dummy.doCleanups())
        self.assertEqual(at_state_removal, [(0, False)])      # it ended by itself, then its socket's directory went

    def test_a_half_finished_setup_leaves_no_simulator(self):
        dummy = unittest.TestCase()
        sock = swtpm_socket(dummy)
        p = self.simulator(sock)                              # started, then setUp failed before it registered a stop
        self.assertTrue(dummy.doCleanups())
        self.assertEqual(ended(p), 0)
        self.assertFalse(os.path.exists(os.path.dirname(sock)))

    def test_only_the_simulator_on_this_socket_is_stopped(self):
        with swtpm_socket_ctx() as other:
            bystander = self.simulator(other)
            with swtpm_socket_ctx() as sock:
                p = self.simulator(sock)
            self.assertEqual(ended(p), 0)
            self.assertIsNone(ended(bystander))

    def test_a_simulator_that_ignores_sigterm_is_killed_and_reported(self):
        with mock.patch.object(helper, "STOP_SECONDS", 0.5, create=True):
            with self.assertRaisesRegex(RuntimeError, "did not end"):
                with swtpm_socket_ctx() as sock:
                    p = self.simulator(sock, DEAF)
            self.assertEqual(ended(p), -signal.SIGKILL)
            self.assertFalse(os.path.exists(os.path.dirname(sock)))
            dummy = unittest.TestCase()
            p = self.simulator(swtpm_socket(dummy), DEAF)
            self.assertFalse(dummy.doCleanups())              # a test's cleanup reports it too
            self.assertEqual(ended(p), -signal.SIGKILL)

    def test_an_unrelated_process_naming_the_same_socket_survives(self):
        dummy = unittest.TestCase()
        sock = swtpm_socket(dummy)
        bystander = self.simulator(sock)                      # nothing tells the helper that this test started it as its swtpm
        dummy.doCleanups()
        self.assertIsNone(ended(bystander))

    def test_a_simulator_that_survives_sigkill_keeps_its_directory(self):
        with mock.patch.object(helper, "STOP_SECONDS", 0.3), mock.patch.object(helper.os, "kill", lambda pid, signum: None):
            with self.assertRaisesRegex(RuntimeError, "still running"):
                with swtpm_socket_ctx() as sock:
                    self.addCleanup(helper.shutil.rmtree, os.path.dirname(sock), True)
                    p = self.simulator(sock, DEAF)
            self.assertIsNone(ended(p))
        self.assertTrue(os.path.isdir(os.path.dirname(sock)))

    def test_a_process_state_that_cannot_be_read_is_not_taken_for_an_exit(self):
        real = open

        def unreadable(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                raise PermissionError(13, "unreadable", path)
            return real(path, *args, **kwargs)

        with mock.patch("builtins.open", unreadable):
            with self.assertRaises((RuntimeError, OSError)):
                with swtpm_socket_ctx() as sock:
                    self.addCleanup(helper.shutil.rmtree, os.path.dirname(sock), True)
                    self.simulator(sock)
        self.assertTrue(os.path.isdir(os.path.dirname(sock)))

    def test_a_directory_that_cannot_be_removed_is_reported(self):
        real = helper.shutil.rmtree

        def busy(path, ignore_errors=False, **_):
            if not ignore_errors:
                raise OSError("busy: %s" % path)

        with self.assertRaisesRegex(OSError, "busy"):
            with swtpm_socket_ctx() as sock:
                self.addCleanup(real, os.path.dirname(sock), True)
                patch = mock.patch.object(helper.shutil, "rmtree", busy)
                patch.start()
                self.addCleanup(patch.stop)

    def test_the_vector_maker_leaves_no_simulator_or_state_after_a_half_finished_setup(self):
        spec = importlib.util.spec_from_file_location("make_pcr_key_policy_v1", MAKER)
        maker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(maker)
        seen = {}

        def started_then_failed(argv, **_):                   # swtpm is up, and its pid file was never written
            seen["work"] = next(a for a in argv if a.startswith("dir="))[len("dir="):]
            seen["p"] = self.simulator(next(a for a in argv if a.startswith("type=unixio,path="))[len("type=unixio,path="):])
            raise subprocess.CalledProcessError(1, argv)

        with mock.patch.object(maker.shutil, "which", return_value="/usr/bin/swtpm"), \
                mock.patch.object(maker.subprocess, "run", started_then_failed), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(subprocess.CalledProcessError):
            maker.main()
        self.assertEqual(ended(seen["p"]), 0)
        self.assertFalse(os.path.exists(seen["work"]))

    @unittest.skipUnless(helper.shutil.which("swtpm"), "needs swtpm")
    def test_a_real_swtpm_daemon_is_gone_after_cleanup(self):
        dummy, state = unittest.TestCase(), tempfile.mkdtemp()
        self.addCleanup(helper.shutil.rmtree, state, True)
        sock = swtpm_socket(dummy)
        subprocess.run(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=" + state, "--server", "type=unixio,path=" + sock,
                        "--ctrl", "type=unixio,path=" + sock + ".ctrl", "--flags", "not-need-init,startup-clear", "--daemon",
                        "--pid", "file=%s/pid" % state], check=True, capture_output=True)
        deadline, pid = time.monotonic() + 10, ""
        while not pid and time.monotonic() < deadline:
            with contextlib.suppress(FileNotFoundError):
                pid = pathlib.Path(state, "pid").read_text().strip()
            time.sleep(0.05)
        cmdline = pathlib.Path("/proc", pid, "cmdline")
        self.addCleanup(lambda: cmdline.exists() and sock.encode() in cmdline.read_bytes() and os.kill(int(pid), signal.SIGKILL))
        self.assertIn(sock.encode(), cmdline.read_bytes())    # it runs
        self.assertTrue(dummy.doCleanups())
        # gone, or a zombie nobody has reaped yet, which has no arguments
        self.assertEqual(cmdline.read_bytes() if cmdline.exists() else b"", b"")


if __name__ == "__main__":
    unittest.main()
