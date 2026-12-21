"""e2e/lib/tpmdiag.py (regalia-zga): what a software-TPM run keeps. The log level each harness passes to swtpm, and
the versions line, which says what is absent rather than failing where a tool is not installed.
regalia-kms-257p: the evidence writes walk the path one component at a time from a trusted root, holding each level
by fd, so a pre-planted symlink anywhere in the chain — base, intermediate or leaf — is refused, a taken name is
refused as well (the per-run directory is fresh; the CI scans keep the exact names, so a suffix would be kept
nowhere), and close() keeps both the logs and the deaths, saying "evidence not kept" on stderr and finishing the
teardown when it cannot."""
import errno
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import tpmdiag  # noqa: E402
import threenode  # noqa: E402  regalia-kms-257p: close() keeps the logs and the deaths


class BoundedSource:
    """An opened log that refuses to be read whole, and can fail once `fail_at` bytes were read."""
    def __init__(self, data, fail_at=None, failure=None):
        self.data, self.fail_at, self.at, self.sizes, self.closed = data, fail_at, 0, [], False
        self.failure = failure or OSError("injected read failure")

    def __enter__(self):
        return self

    def __exit__(self, *failure):
        self.closed = True

    def read(self, size=-1):
        if size is None or size < 0 or size > 1 << 20:
            raise AssertionError("the log is read whole, not in bounded pieces (size %s)" % size)
        self.sizes.append(size)
        if self.fail_at is not None and self.at >= self.fail_at:
            raise self.failure
        piece = self.data[self.at:self.at + size]
        self.at += len(piece)
        return piece


class FullDisk:
    """A file on a disk with `room` bytes left: what fits is really written, then the write fails."""
    def __init__(self, file, room):
        self.file, self.room = file, room

    def __enter__(self):
        return self

    def __exit__(self, *failure):
        self.file.close()

    def write(self, data):
        fits = data[:self.room]
        self.file.write(fits)
        self.room -= len(fits)
        if len(fits) < len(data):
            raise OSError(errno.ENOSPC, "No space left on device")
        return len(data)


class TpmDiag(unittest.TestCase):
    def test_swtpm_logs_every_command(self):
        self.assertEqual(tpmdiag.log_arg("/tmp/x/tpm.log"), "file=/tmp/x/tpm.log,level=20")

    def test_the_versions_line_names_each_part_and_says_what_is_absent(self):
        with mock.patch.object(tpmdiag.shutil, "which", lambda name: None):
            line = tpmdiag.versions()
        for part in ("swtpm absent", "tpm2-tools absent", "tpm2-abrmd ?", "glib ?", "qemu absent", "libtpms ?", "kernel "):
            self.assertIn(part, line)
        self.assertTrue(line.startswith("TPM stack: "))

    def test_any_package_takes_the_first_installed_and_says_absent_with_none_named(self):
        versions = {"libglib2.0-0t64": "absent", "libglib2.0-0": "2.80.0-6"}
        with mock.patch.object(tpmdiag, "_package", versions.get):
            self.assertEqual(tpmdiag._any_package("libglib2.0-0t64", "libglib2.0-0"), "2.80.0-6")
            self.assertEqual(tpmdiag._any_package("libglib2.0-0t64"), "absent")
        self.assertEqual(tpmdiag._any_package(), "absent")         # regalia-89s: no UnboundLocalError

    def test_keep_copies_the_logs_in_ci_only(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        log = os.path.join(d, "tpm.log")
        with open(log, "w") as f:
            f.write("swtpm level 20\n")
        files = {"a/tpm.log": log, "b/tpm.log": os.path.join(d, "missing.log")}
        self.assertEqual(tpmdiag.keep(files, "run1", root=d + "/kept", environ={}), [])                     # a laptop: nothing
        kept = tpmdiag.keep(files, "run1", root=d + "/kept", environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertEqual(kept, [d + "/kept/run1/a/tpm.log"])                                               # a missing one skipped
        with open(kept[0]) as f:
            self.assertEqual(f.read(), "swtpm level 20\n")

    def test_keep_refuses_a_planted_symlink_at_the_evidence_path(self):
        """regalia-kms-257p: a pre-planted symlink at the evidence path is refused, never followed or written
        through; the planted target is left exactly as it was (on Linux the O_NOFOLLOW open reports it as a taken
        name — EEXIST — and a taken name is refused, never suffixed)."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        outside = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, outside, True)
        log = os.path.join(d, "tpm.log")
        with open(log, "w") as f:
            f.write("swtpm level 20\n")
        root = d + "/kept"
        planted = os.path.join(root, "run1", "tpm.log")
        os.makedirs(os.path.dirname(planted))
        os.chmod(os.path.dirname(planted), 0o700)                                                          # not the mode under test
        os.symlink(os.path.join(outside, "served.log"), planted)
        with self.assertRaises(RuntimeError):
            tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertFalse(os.path.exists(os.path.join(outside, "served.log")), "the write went through the planted symlink")
        self.assertTrue(os.path.islink(planted), "the planted symlink was replaced instead of refused")
        self.assertEqual(os.listdir(os.path.dirname(planted)), ["tpm.log"])                                # nothing beside it, either

    def test_keep_refuses_a_planted_symlinked_evidence_directory(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        outside = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, outside, True)
        log = os.path.join(d, "tpm.log")
        with open(log, "w") as f:
            f.write("swtpm level 20\n")
        root = d + "/kept"
        os.makedirs(root)
        os.symlink(outside, os.path.join(root, "run1"))                                                    # the evidence directory is planted
        with self.assertRaises(RuntimeError):
            tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertEqual(os.listdir(outside), [])                                                          # nothing created through the link
        self.assertTrue(os.path.islink(os.path.join(root, "run1")))                                        # the plant is refused, not replaced

    def test_keep_refuses_a_planted_symlinked_base_directory(self):
        """regalia-kms-257p: the walk is one component at a time from a trusted root, so a symlink at the BASE — an
        ancestor component, not the evidence directory itself — is refused before anything is created or written
        under it (an O_NOFOLLOW check of the leaf alone would open the target and create the rest in it)."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        outside = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, outside, True)
        log = os.path.join(d, "tpm.log")
        with open(log, "w") as f:
            f.write("swtpm level 20\n")
        root = d + "/kept-link"
        os.symlink(outside, root)                                                                          # the base itself is planted
        with self.assertRaises(RuntimeError):
            tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertEqual(os.listdir(outside), [])                                                          # nothing created through the link
        self.assertTrue(os.path.islink(root))                                                              # the plant is refused, not replaced

    def test_keep_refuses_a_group_writable_or_foreign_owned_intermediate_directory(self):
        """regalia-kms-257p: the refusal walks EVERY component, so an untrusted INTERMEDIATE — group-writable, or
        owned by someone other than us — is refused before anything is created under it (an fstat of the evidence
        directory alone would see only the last, fresh level)."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        log = os.path.join(d, "tpm.log")
        with open(log, "w") as f:
            f.write("swtpm level 20\n")
        intermediate = d + "/kept"
        os.makedirs(intermediate)
        os.chmod(intermediate, 0o702)                                                                      # group-writable: not proven ours
        with self.assertRaises(RuntimeError):
            tpmdiag.keep({"tpm.log": log}, "run1", root=intermediate, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertFalse(os.path.exists(os.path.join(intermediate, "run1")))                               # nothing created past the refusal
        if os.geteuid() != 0:
            return                                                                                         # an external uid is unprovable without root
        os.chmod(intermediate, 0o700)
        os.chown(intermediate, 1, 1)                                                                       # foreign-owned: not us, not root
        with self.assertRaises(RuntimeError):
            tpmdiag.keep({"tpm.log": log}, "run1", root=intermediate, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertFalse(os.path.exists(os.path.join(intermediate, "run1")))

    def test_keep_refuses_a_directory_that_group_or_other_could_write(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        log = os.path.join(d, "tpm.log")
        with open(log, "w") as f:
            f.write("swtpm level 20\n")
        directory = d + "/kept/run1"
        os.makedirs(directory)
        os.chmod(directory, 0o702)                                                                         # group-writable: not proven ours
        with self.assertRaises(RuntimeError):
            tpmdiag.keep({"tpm.log": log}, "run1", root=d + "/kept", environ={"RUNNER_ENVIRONMENT": "github-hosted"})

    def test_keep_refuses_a_taken_name_and_leaves_the_existing_target_untouched(self):
        """regalia-kms-257p: the evidence directory is per-run and fresh, so a taken name — any, symlink or not —
        is REFUSED, never a .1/.2 suffix: a reused or tampered directory must not be written into, and the CI
        scans keep the exact names (tpm.log, abrmd-deaths.json), so a suffixed file would be kept nowhere."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        root = d + "/kept"
        ci = {"RUNNER_ENVIRONMENT": "github-hosted"}
        first, second = os.path.join(d, "first.log"), os.path.join(d, "second.log")
        with open(first, "w") as f:
            f.write("first\n")
        with open(second, "w") as f:
            f.write("second\n")
        kept1 = tpmdiag.keep({"tpm.log": first}, "run1", root=root, environ=ci)
        self.assertEqual(kept1, [root + "/run1/tpm.log"])
        with self.assertRaises(RuntimeError):                                                              # the name is taken: refused, no fresh suffix
            tpmdiag.keep({"tpm.log": second}, "run1", root=root, environ=ci)
        with open(root + "/run1/tpm.log") as f:
            self.assertEqual(f.read(), "first\n")                                                          # the existing target is untouched
        self.assertEqual(os.listdir(root + "/run1"), ["tpm.log"])

    LOG = (bytes(range(256)) * 782)[:200_003]                          # every byte value, several pieces and a short tail

    def a_run(self):
        """One real, empty log in a fresh directory: (the directory, the log's path, the kept root, CI's environment)."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        log = os.path.join(d, "tpm.log")
        with open(log, "wb"):
            pass
        return d, log, d + "/kept", {"RUNNER_ENVIRONMENT": "github-hosted"}

    def test_keep_copies_a_long_log_in_bounded_pieces(self):
        """regalia-kms-257p: a level-20 log grows with the run, so it is never held in memory whole."""
        _, log, root, ci = self.a_run()
        source = BoundedSource(self.LOG)
        with mock.patch.object(tpmdiag, "open", lambda path, mode: source, create=True):
            kept = tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ=ci)
        self.assertEqual(kept, [root + "/run1/tpm.log"])
        with open(kept[0], "rb") as f:
            self.assertEqual(f.read(), self.LOG)
        self.assertGreater(len(source.sizes), 3, "the log was not read in several pieces: this checks nothing")
        self.assertTrue(source.closed)

    def test_keep_keeps_an_empty_log(self):
        _, log, root, ci = self.a_run()
        kept = tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ=ci)
        self.assertEqual(kept, [root + "/run1/tpm.log"])
        self.assertEqual(os.path.getsize(kept[0]), 0)

    def test_a_read_that_fails_part_way_leaves_no_incomplete_log(self):
        """The CI action uploads what it finds by name: half a log there would read as the whole one."""
        _, log, root, ci = self.a_run()
        source = BoundedSource(self.LOG, fail_at=100_000)
        with mock.patch.object(tpmdiag, "open", lambda path, mode: source, create=True):
            with self.assertRaisesRegex(OSError, "injected read failure"):
                tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ=ci)
        self.assertGreater(len(source.sizes), 1, "the first read failed: no piece was written before it")
        self.assertEqual(os.listdir(root + "/run1"), [])
        self.assertTrue(source.closed)

    def test_a_write_that_fails_leaves_no_incomplete_log_and_the_earlier_ones_whole(self):
        d, log, root, ci = self.a_run()
        with open(log, "wb") as f:
            f.write(self.LOG)
        first = os.path.join(d, "first.log")
        with open(first, "wb") as f:
            f.write(b"first\n")
        fdopen = os.fdopen
        with mock.patch.object(tpmdiag.os, "fdopen", lambda fd, mode: FullDisk(fdopen(fd, mode), 100_000)):
            with self.assertRaisesRegex(OSError, "No space left"):
                tpmdiag.keep({"a/tpm.log": first, "b/tpm.log": log}, "run1", root=root, environ=ci)
        with open(root + "/run1/a/tpm.log", "rb") as f:
            self.assertEqual(f.read(), b"first\n")
        self.assertEqual(os.listdir(root + "/run1/b"), [])

    def test_an_incomplete_log_that_cannot_be_removed_is_named(self):
        _, log, root, ci = self.a_run()
        with open(log, "wb") as f:
            f.write(self.LOG)
        fdopen = os.fdopen
        with mock.patch.object(tpmdiag.os, "fdopen", lambda fd, mode: FullDisk(fdopen(fd, mode), 100_000)), \
                mock.patch.object(tpmdiag.os, "unlink", side_effect=PermissionError("injected removal failure")):
            with self.assertRaises((OSError, RuntimeError)) as caught:
                tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ=ci)
        for words in (root + "/run1/tpm.log", "incomplete", "No space left", "injected removal failure"):
            self.assertIn(words, str(caught.exception))

    def test_an_interrupted_copy_leaves_no_incomplete_log(self):
        """regalia-kms-257p: half a log is as misleading after Ctrl-C as after a failed read, and the interrupt goes on."""
        _, log, root, ci = self.a_run()
        interrupt = KeyboardInterrupt("injected interrupt")
        source = BoundedSource(self.LOG, fail_at=100_000, failure=interrupt)
        with mock.patch.object(tpmdiag, "open", lambda path, mode: source, create=True):
            with self.assertRaises(KeyboardInterrupt) as caught:
                tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ=ci)
        self.assertIs(caught.exception, interrupt)
        self.assertGreater(len(source.sizes), 1, "the first read failed: no piece was written before it")
        self.assertEqual(os.listdir(root + "/run1"), [])

    def test_an_interrupted_copy_that_cannot_be_removed_is_named_and_stays_an_interrupt(self):
        """close() goes on after a RuntimeError: an interrupt turned into one would be lost there."""
        import contextlib
        import io
        _, log, root, ci = self.a_run()
        interrupt = KeyboardInterrupt("injected interrupt")
        source = BoundedSource(self.LOG, fail_at=100_000, failure=interrupt)
        err = io.StringIO()
        with mock.patch.object(tpmdiag, "open", lambda path, mode: source, create=True), \
                mock.patch.object(tpmdiag.os, "unlink", side_effect=PermissionError("injected removal failure")), \
                contextlib.redirect_stderr(err):
            with self.assertRaises(KeyboardInterrupt) as caught:
                tpmdiag.keep({"tpm.log": log}, "run1", root=root, environ=ci)
        self.assertIs(caught.exception, interrupt)
        for words in (root + "/run1/tpm.log", "incomplete", "injected removal failure"):
            self.assertIn(words, err.getvalue())

    def in_a_working_directory(self):
        """Work in a fresh directory, where a relative root belongs. The walk starts at "/", so a relative path that
        reaches it is refused here, before anything could be created there. Returns the directory."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d)
        walk = tpmdiag._evidence_dir

        def absolute_only(path):
            self.assertTrue(os.path.isabs(path), "%s would be created under /" % path)
            return walk(path)

        patched = mock.patch.object(tpmdiag, "_evidence_dir", absolute_only)
        patched.start()
        self.addCleanup(patched.stop)
        return os.getcwd()

    def test_keep_takes_a_relative_root_from_the_working_directory(self):
        _, log, _, ci = self.a_run()
        with open(log, "wb") as f:
            f.write(b"swtpm level 20\n")
        d = self.in_a_working_directory()
        self.assertEqual(tpmdiag.keep({"tpm.log": log}, "run1", root="kept", environ=ci), [d + "/kept/run1/tpm.log"])
        with open(d + "/kept/run1/tpm.log", "rb") as f:
            self.assertEqual(f.read(), b"swtpm level 20\n")

    def test_keep_deaths_takes_a_relative_root_from_the_working_directory(self):
        d = self.in_a_working_directory()
        path = tpmdiag.keep_deaths([{"node": "c"}], "run1", root="kept", environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertEqual(path, d + "/kept/run1/" + tpmdiag.DEATHS)
        self.assertTrue(os.path.isfile(path))

    def test_keep_deaths_refuses_a_planted_symlink_at_the_deaths_path(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        outside = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, outside, True)
        root = d + "/kept"
        planted = os.path.join(root, "run1", tpmdiag.DEATHS)
        os.makedirs(os.path.dirname(planted))
        os.chmod(os.path.dirname(planted), 0o700)
        os.symlink(os.path.join(outside, "deaths.json"), planted)
        evidence = [{"node": "c", "death": "c's tpm2-abrmd died while its TPM ran", "tpm_log_bytes": 1234}]
        with self.assertRaises(RuntimeError):
            tpmdiag.keep_deaths(evidence, "run1", root=root, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertEqual(os.listdir(outside), [])
        self.assertEqual(os.listdir(os.path.dirname(planted)), [tpmdiag.DEATHS])                           # no fresh-name fallback past a symlink

    def test_an_error_in_the_fstat_of_a_new_level_leaves_no_fd_open(self):
        """regalia-kms-257p: when the fstat of a level fails just after it was opened, _evidence_dir must still close
        every fd it opened — a closing spy counts them: the fds opened are exactly the fds closed (the portable form
        of comparing /proc/self/fd before and after, which not every platform has)."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        opens, closes, fstats = [], [], []
        real_open, real_close, real_fstat = os.open, os.close, os.fstat

        def spy_open(name, *args, **kwargs):
            fd = real_open(name, *args, **kwargs)
            opens.append(fd)
            return fd

        def spy_close(fd, *args, **kwargs):
            closes.append(fd)
            return real_close(fd, *args, **kwargs)

        def spy_fstat(fd, *args, **kwargs):
            fstats.append(fd)
            if len(fstats) == 1:
                raise OSError("injected failure in the fstat of a newly opened level")
            return real_fstat(fd, *args, **kwargs)

        with mock.patch.object(os, "open", spy_open), \
                mock.patch.object(os, "close", spy_close), \
                mock.patch.object(os, "fstat", spy_fstat):
            with self.assertRaisesRegex(OSError, "injected failure in the fstat"):
                tpmdiag._evidence_dir(d + "/kept/run1")
        self.assertEqual(fstats, opens[1:], "fstat was called on the opened levels only, the child first")
        self.assertEqual(sorted(opens), sorted(closes), "an fd _evidence_dir opened was left open")

    def test_every_harness_that_starts_swtpm_logs_it(self):
        """The three harnesses this covers pass tpmdiag.log_arg to each swtpm they start, never a bare --log."""
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        for path in ("e2e/lib/threenode.py", "e2e/node-units-systemd.py", "tests/test_baremetal_unlock_boot.py"):
            with self.subTest(path), open(os.path.join(root, path)) as f:
                source = f.read()
            launches = source.count('"swtpm", "socket"') + source.count('"swtpm", "chardev"') + source.count('"swtpm", "cuse"')
            self.assertGreater(launches, 0, "no swtpm started in %s: this check reads nothing" % path)
            self.assertEqual(source.count("tpmdiag.log_arg("), launches, "%s starts a swtpm without its level-20 log" % path)


class CloseKeepsBoth(unittest.TestCase):
    """regalia-kms-257p: every close() test here patches keep_deaths as well as keep, so none can ever let a real
    evidence write through it; test_threenode_abrmd.py's close tests hold both now, too."""

    def test_close_keeps_the_logs_and_the_deaths_before_it_fails(self):
        import contextlib
        import io
        import types
        c = types.SimpleNamespace(
            members=lambda: [],
            audit=False,
            single=False,
            loops={},
            work=types.SimpleNamespace(name="three-node-close"),
            stop_threads=False,
            nodes={},
            abrmd_evidence=[{"node": "b", "death": "b's tpm2-abrmd died while its TPM ran", "pid": 42,
                             "returncode": -6, "seen_utc": "2026-12-11T00:00:00Z", "tpm_log_bytes": 1234}],
            abrmd_given_up=[("b", None, "death 3 is past the bound of 2 restarts per node per scenario: not restarted")],
        )
        c.abrmd_report = types.MethodType(threenode.Cluster.abrmd_report, c)
        c._abrmd_deaths_of = types.MethodType(threenode.Cluster._abrmd_deaths_of, c)
        out = io.StringIO()
        with mock.patch.object(threenode, "sh"), \
                mock.patch.object(threenode.tpmdiag, "keep") as keep, \
                mock.patch.object(threenode.tpmdiag, "keep_deaths") as deaths, \
                contextlib.redirect_stdout(out):
            with self.assertRaisesRegex(RuntimeError, "fixture tpm2-abrmd supervision failed .*b: death 3 is past the bound"):
                threenode.Cluster.close(c)
        keep.assert_called_once()
        deaths.assert_called_once_with(c.abrmd_evidence, "three-node-close")
        self.assertIn("fixture tpm2-abrmd deaths in this scenario", out.getvalue())

    def test_close_lets_the_teardown_continue_when_the_evidence_cannot_be_kept(self):
        """regalia-kms-257p: an evidence refusal is said on stderr as "evidence not kept: ..." and never fails the run:
        the namespace and loop cleanup still runs, and the abrmd failure report still raises exactly as before."""
        import contextlib
        import io
        import types
        c = types.SimpleNamespace(
            members=lambda: [],
            audit=False,
            single=False,
            loops={"tpm0": "/dev/loop7"},
            work=types.SimpleNamespace(name="three-node-evidence"),
            stop_threads=False,
            nodes={},
            abrmd_evidence=[],
            abrmd_given_up=[("b", None, "death 3 is past the bound of 2 restarts per node per scenario: not restarted")],
        )
        c.abrmd_report = types.MethodType(threenode.Cluster.abrmd_report, c)
        c._abrmd_deaths_of = types.MethodType(threenode.Cluster._abrmd_deaths_of, c)
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(threenode, "sh") as sh, \
                mock.patch.object(threenode.tpmdiag, "keep", side_effect=RuntimeError(
                    "refusing the evidence directory /tmp/regalia-tpm-diagnostics/three-node-evidence: owned by uid 1, mode 0o775")), \
                mock.patch.object(threenode.tpmdiag, "keep_deaths") as deaths, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaisesRegex(RuntimeError, "fixture tpm2-abrmd supervision failed .*b: death 3 is past the bound"):
                threenode.Cluster.close(c)
        self.assertIn("evidence not kept: refusing the evidence directory /tmp/regalia-tpm-diagnostics/three-node-evidence",
                      err.getvalue())
        sh.assert_any_call("ip", "netns", "del", threenode.SWITCH, check=False)                              # the teardown did not stop
        sh.assert_any_call("losetup", "-d", "/dev/loop7", check=False)
        deaths.assert_not_called()
        self.assertIn("fixture tpm2-abrmd deaths in this scenario", out.getvalue())                        # the report still ran, last

    def test_close_writes_the_deaths_marker_when_a_log_read_fails(self):
        """regalia-kms-257p: a log that cannot be read (a keep failure) must not skip keep_deaths: the marker is
        written on its own path and still lands — a recovered death is not left green and marker-less — and the
        failed keep is said on stderr exactly as before."""
        import contextlib
        import io
        import types
        c = types.SimpleNamespace(
            members=lambda: [],
            audit=False,
            single=False,
            loops={},
            work=types.SimpleNamespace(name="three-node-keepfail"),
            stop_threads=False,
            nodes={},
            abrmd_evidence=[{"node": "b", "death": "b's tpm2-abrmd died while its TPM ran", "pid": 42,
                             "returncode": -6, "seen_utc": "2026-12-11T00:00:00Z", "tpm_log_bytes": 1234}],
            abrmd_given_up=[],
        )
        c.abrmd_report = types.MethodType(threenode.Cluster.abrmd_report, c)
        c._abrmd_deaths_of = types.MethodType(threenode.Cluster._abrmd_deaths_of, c)
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(threenode, "sh"), \
                mock.patch.object(threenode.tpmdiag, "keep", side_effect=OSError("cannot read b/swtpm.log: input/output error")), \
                mock.patch.object(threenode.tpmdiag, "keep_deaths") as deaths, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            threenode.Cluster.close(c)
        deaths.assert_called_once_with(c.abrmd_evidence, "three-node-keepfail")                            # the marker was written
        self.assertIn("evidence not kept: cannot read b/swtpm.log: input/output error", err.getvalue())
        self.assertIn("fixture tpm2-abrmd deaths in this scenario", out.getvalue())                        # the report still ran, last


if __name__ == "__main__":
    unittest.main()
