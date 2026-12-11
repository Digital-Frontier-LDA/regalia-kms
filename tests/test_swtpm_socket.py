"""Tests for tests/swtpm_socket.py: short socket path bound and directory cleanup (regalia-kms-0jav)."""
import os
import tempfile
import unittest
from unittest import mock

from tests.swtpm_socket import MAX_CTRL_BYTES, swtpm_socket, swtpm_socket_ctx


class _DummyTest(unittest.TestCase):
    def runTest(self):
        pass


class SwtpmSocketTests(unittest.TestCase):
    def test_short_path_bound_and_removed_on_cleanup(self):
        dummy = _DummyTest()
        self.addCleanup(dummy.doCleanups)
        long_tmpdir = "/tmp/" + "x" * 120
        with mock.patch.dict(os.environ, {"TMPDIR": long_tmpdir}):
            sock = swtpm_socket(dummy)
        sock_dir = os.path.dirname(sock)
        self.assertTrue(sock_dir.startswith("/tmp/sw"), sock_dir)
        self.assertTrue(os.path.isdir(sock_dir))
        self.assertLess(len((sock + ".ctrl").encode("utf-8")), MAX_CTRL_BYTES)
        dummy.doCleanups()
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

        dummy = _DummyTest()
        with mock.patch("tests.swtpm_socket.tempfile.mkdtemp", side_effect=track):
            with self.assertRaises(AssertionError):
                swtpm_socket(dummy, "a" * MAX_CTRL_BYTES)
        self.assertEqual(len(allocated), 1)
        self.assertFalse(os.path.exists(allocated[0]))


if __name__ == "__main__":
    unittest.main()
