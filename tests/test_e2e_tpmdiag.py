"""e2e/lib/tpmdiag.py (regalia-zga): what a software-TPM run keeps. The log level each harness passes to swtpm, and
the versions line, which says what is absent rather than failing where a tool is not installed.
regalia-kms-257p: the evidence writes go through a held, fstat-proven directory and O_EXCL | O_NOFOLLOW files, so a
pre-planted symlink in the shared /tmp is refused, a taken name a fresh suffix, and close() keeps both the logs and
the deaths."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import tpmdiag  # noqa: E402
import threenode  # noqa: E402  regalia-kms-257p: close() keeps the logs and the deaths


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
        """regalia-kms-257p: a pre-planted symlink at the evidence path is refused, never followed or written through."""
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

    def test_keep_with_the_same_name_picks_a_fresh_name_rather_than_overwriting(self):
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
        kept2 = tpmdiag.keep({"tpm.log": second}, "run1", root=root, environ=ci)
        self.assertEqual(kept2, [root + "/run1/tpm.log.1"])                                                # a fresh name, never an overwrite
        with open(kept1[0]) as f:
            self.assertEqual(f.read(), "first\n")                                                          # the first is untouched
        with open(kept2[0]) as f:
            self.assertEqual(f.read(), "second\n")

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
    """regalia-kms-257p: the close() test patches keep_deaths as well as keep, so a test can never let a real
    keep_deaths write through it. (test_threenode_abrmd.py's close test patches keep only; this one holds both.)"""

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


if __name__ == "__main__":
    unittest.main()
