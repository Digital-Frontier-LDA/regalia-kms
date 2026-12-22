"""e2e/lib/drill_lab.py: the lab's partition over SSH, which must never reach a production host (regalia-kms-fvg)."""
import contextlib
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

from deploy.baremetal import drill, imagevariant, membership as m
from tests.test_baremetal_drill import FakeServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import drill_lab  # noqa: E402


class Host:
    """subprocess.run as the workstation has it: what a host behind ssh answers, its VARIANT file (None: it has none)."""

    def __init__(self, variant="staging\n"):
        self.variant, self.server, self.argvs = variant, FakeServer(), []

    def __call__(self, argv, input=None, **_):
        self.argvs.append(argv)
        words = shlex.split(argv[-1])
        if words == ["cat", drill_lab.VARIANT]:
            return subprocess.CompletedProcess(argv, 1 if self.variant is None else 0, self.variant or "", "")
        return self.server("b", words, input)


class Lab(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.path = os.path.join(self.d, "faults.jsonl")
        self.said = io.StringIO()

    def main(self, host, *argv):
        with contextlib.redirect_stdout(self.said), contextlib.redirect_stderr(self.said):
            return drill_lab.main(list(argv), run=host)

    def test_a_host_that_does_not_show_it_is_staging_gets_no_command(self):
        for variant in (None, "", "production\n", "staging", "staging\nproduction\n"):
            with self.subTest(variant=variant):
                host = Host(variant)
                with self.assertRaisesRegex(m.Refused, "does not show that it is a staging host"):
                    drill.Partition(drill_lab.ssh_runner(lambda node: node, run=host)).install("b", 600)
                self.assertEqual((len(host.argvs), host.server.calls), (1, []))              # the question, and nothing else

    def test_the_file_it_asks_for_is_one_a_production_image_may_not_hold(self):
        self.assertIn("." + drill_lab.VARIANT, imagevariant.STAGING_PATHS)

    def test_the_command_has_no_way_around_it(self):
        self.assertEqual(self.main(Host(None), "partition", "--node", "b", "--journal", self.path), 1)
        self.assertIn("nothing was done to it", self.said.getvalue())

    def test_the_fault_is_on_disk_before_the_cut_and_restore_undoes_it(self):
        host, seen = Host(), []
        answer = host.server.__call__

        def server(node, argv, input=None):
            if not seen:
                seen.append([e["kind"] for e in drill.Journal(self.path).entries()])
            return answer(node, argv, input)
        host.server, state = server, host.server
        self.assertEqual(self.main(host, "partition", "--node", "b", "--host", "192.0.2.12", "--journal", self.path), 0)
        self.assertEqual((seen, state.table), ([["fault"]], True))
        self.assertIn("root@192.0.2.12", host.argvs[-1])
        self.assertEqual(self.main(host, "restore", "--journal", self.path, "--host", "b=192.0.2.12"), 0)
        self.assertEqual((state.table, state.timer, drill.Journal(self.path).pending()), (False, False, []))


if __name__ == "__main__":
    unittest.main()
