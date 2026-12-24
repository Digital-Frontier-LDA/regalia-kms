"""tools/no_ssh_guard.py: no production runbook or tool reaches a host over SSH (regalia-kms-fvg (d)).

The guard's rule on trees made here (a new use fails, an allow-listed one passes, what is not production is not read, an
entry that no longer matches fails), then on this checkout, where every allow-list entry must still be earned."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from tools import no_ssh_guard as guard

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
TOOL = "deploy/baremetal/newtool.py"
RUNBOOK = "deploy/baremetal/RUNBOOK.md"
# each way a production file could name it, one per line
USES = ("ssh root@node-a systemctl reboot", 'subprocess.run(["ssh", host])', "scp chain.json node-a:/run/", "sftp node-a",
        "ssh://root@node-a", "rsync -e ssh out/ node-a:/var/", "rsync out/ node-a:/var/", "import paramiko", "ansible_connection=ssh",
        "/usr/bin/ssh node-a", "def ssh_runner(host):", "restart it over SSH", "Log in with SSH.", "systemctl start sshd", "apt install openssh-server",
        "pip install fabric", "import ssh2", "#include <libssh/libssh.h>", "import jsch",
        "sshj.ClientSession.open", "plink -l root node-a", "pscp node-a:/var/ /run/", "mosh root@node-a",
        # the other SSH servers a production image refuses (imagevariant.py), and dropbear's client
        "apt install dropbear", "dropbearmulti dropbear -F", "dbclient root@node-a", "tinysshd -v /etc/tinyssh/keys", "apt install tinyssh",
        "systemctl start lshd", "apt install lsh-server",
        # and lsh's clients
        "lsh root@node-a", "/usr/bin/lsh -l root node-a", "lshg node-a", "lsftp node-a", "apt install lsh-client")
# what the guard says it does not see: (the name its NOT SEEN list gives, a line that holds it)
NOT_SEEN = (("libssh2", "#include <libssh2.h>"), ("sshClient", "c := sshClient(host)"), ("NewSSHClient", "c := NewSSHClient(host)"),
            ("telnet", "telnet node-a"), ("rsh", "rsh node-a"), ("rlogin", "rlogin node-a"))
# what is not a way in: the format of a public key, a host's identity in the manifest, the site file's port field
IDENTITY = ("ssh-ed25519 AAAA", "sk-ssh-ed25519@example", '"ssh_host_pub": "00"', "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-keygen -t ed25519",
            '"ssh_port": 22', "the SSH host key the manifest names", "ApprovalsSHA256", "libssh2.so.1", "crosshatch", "new(big.Int).Lsh(one, 256)", "x.Lsh(x, 8)")
SHEET = "deploy/baremetal/STAGING-RUN.md"


class Tree(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = d.name

    def problems(self, files, allowed=None):
        for name, text in files.items():
            path = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        return guard.problems(self.root, sorted(files), allowed or {})


class TheRule(Tree):
    def test_each_use_in_a_production_file_fails_and_names_the_line(self):
        for name in (TOOL, RUNBOOK, "OPERATOR.md", "tools/new.sh", "cmd/regalia-kms/main.go", "a-new-directory/runbook.md"):
            for use in USES:
                with self.subTest(name=name, use=use):
                    found = self.problems({name: "clean\n%s\n" % use})
                    self.assertEqual(len(found), 1, found)
                    self.assertTrue(found[0].startswith("%s:2: " % name), found[0])

    def test_a_key_format_or_a_host_identity_is_not_a_use(self):
        self.assertEqual(self.problems({TOOL: "\n".join(IDENTITY) + "\n"}), [])

    def test_an_identity_on_the_line_does_not_hide_a_use(self):
        self.assertEqual(len(self.problems({TOOL: "ssh-keygen -F node-a && ssh node-a\n"})), 1)

    def test_what_it_does_not_see_is_what_it_says_it_does_not_see(self):
        says = guard.__doc__.split("NOT SEEN:", 1)[1]
        for name, line in NOT_SEEN:
            with self.subTest(name=name):
                self.assertEqual(self.problems({TOOL: line + "\n"}), [], "it is seen: take it off the list")
                self.assertRegex(says, r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % name)

    def test_what_is_not_production_is_not_read(self):
        for name in ("tests/test_x.py", "tests/fixtures/x.md", "e2e/three-node.sh", "lab/recovery/run.sh", ".github/workflows/ci.yml",
                     "docs/design/old.md", "docs/reviews/2026-01-01-x.md", "deploy/baremetal/image/staging/sshd_config",
                     "deploy/baremetal/testgenesis.py", "TESTING.md", "internal/audit/x_test.go", "internal/policy/testdata/x.txt"):
            with self.subTest(name=name):
                self.assertEqual(self.problems({name: "ssh root@node-a\n", TOOL: "clean\n"}), [])

    def test_a_name_that_only_resembles_an_excluded_one_is_production(self):
        for name in ("testsuite/x.md", "deploy/tests/x.md", "docs/designs.md", "deploy/baremetal/image/staging.md", "deploy/TESTING.md",
                     "deploy/STAGING-RUN.md", "deploy/baremetal/STAGING-RUN-2.md", "deploy/baremetal/PRODUCTION-RUN.md"):
            with self.subTest(name=name):
                found = self.problems({name: "ssh root@node-a\n"})
                self.assertEqual(len(found), 1, found)
                # the finding must say WHICH line: a message that only says the file failed cannot satisfy this
                self.assertTrue(found[0].startswith("%s:1: " % name), found[0])


class TheStagingRunSheet(Tree):
    """The one runbook left out of the scan. It is left out for what it says, so all of it has to stay under that: its opening, and
    every section after it."""

    def setUp(self):
        super().setUp()
        self.text = (ROOT / SHEET).read_text(encoding="utf-8").rstrip("\n") + "\n"

    def sheet(self, text):
        return self.problems({SHEET: text, TOOL: "clean\n"})

    def test_as_it_is_it_passes_with_the_ssh_it_names(self):
        self.assertRegex(self.text, r"\bssh\b")
        self.assertEqual(self.sheet(self.text), [])

    def test_a_section_added_below_the_opening_fails_and_is_named(self):
        line = self.text.count("\n") + 2
        for heading in ("## 5. The production hosts", "## 5. The three hosts", "# Production run", "### 4.1 On each host", "  ## Every host",
                        "Production run\n==============", "Production run\n---", "## 2. Day 1 (at the machine)"):
            with self.subTest(heading=heading):
                found = self.sheet("%s\n%s\n\nssh root@node-a\n" % (self.text, heading))
                self.assertEqual(len(found), 1, found)
                self.assertTrue(found[0].startswith("%s:%d: " % (SHEET, line)), found[0])

    def test_a_section_put_between_two_others_fails(self):
        self.assertEqual(self.text.count("\n## 3. "), 1)
        found = self.sheet(self.text.replace("\n## 3. ", "\n## The production hosts\n\nssh root@node-a\n\n## 3. "))
        self.assertEqual(len(found), 1, found)
        self.assertIn("The production hosts", found[0])

    def test_a_section_renamed_or_gone_fails(self):
        self.assertEqual(self.text.count("\n## 2. Day 1 (at the machine)\n"), 1)
        self.assertEqual(len(self.sheet(self.text.replace("\n## 2. Day 1 (at the machine)\n", "\n"))), 1)
        # the new name is not one it knows, and the one it knows is gone
        self.assertEqual(len(self.sheet(self.text.replace("\n## 2. Day 1 (at the machine)\n", "\n## 2. Production, day 1\n"))), 2)

    def test_an_opening_that_does_not_say_never_production_fails(self):
        says = "**TEST keys and bench tokens only, never production.**"
        self.assertEqual(self.text.count(says), 1)
        for label, text in (("the statement is gone", self.text.replace(says, "")),
                            ("it is said below the opening only", self.text.replace(says, "") + "\n" + says + "\n"),
                            ("it is another run's sheet", self.text.replace("# Staging run: ", "# Production run: ", 1))):
            with self.subTest(label):
                found = self.sheet(text)
                self.assertEqual(len(found), 1, found)
                self.assertTrue(found[0].startswith(SHEET + ":1: "), found[0])


class TheAllowList(Tree):
    ALLOWED = {TOOL: (2, "regalia-kms-fvg (c)")}

    def test_an_allow_listed_file_passes(self):
        self.assertEqual(self.problems({TOOL: "ssh a\nclean\nscp b\n"}, self.ALLOWED), [])

    def test_one_more_line_in_an_allow_listed_file_fails(self):
        found = self.problems({TOOL: "ssh a\nscp b\nssh c\n"}, self.ALLOWED)
        self.assertEqual(len(found), 1, found)
        self.assertIn("3 lines", found[0])
        self.assertIn("allows 2", found[0])

    def test_an_entry_covers_its_own_file_only(self):
        found = self.problems({TOOL: "ssh a\nscp b\n", RUNBOOK: "ssh a\n"}, self.ALLOWED)
        self.assertEqual([f.split(":")[0] for f in found], [RUNBOOK])

    def test_a_stale_entry_fails(self):
        for label, files in (("the file no longer names it", {TOOL: "clean\n"}), ("the file names it less", {TOOL: "ssh a\n"}),
                             ("the file is gone", {RUNBOOK: "clean\n"})):
            with self.subTest(label):
                found = self.problems(files, self.ALLOWED)
                self.assertEqual(len(found), 1, found)
                self.assertIn("stale", found[0])
                self.assertIn(TOOL, found[0])

    def test_an_entry_for_a_file_that_is_not_production_is_stale(self):
        found = self.problems({"tests/x.py": "ssh a\n", TOOL: "clean\n"}, {"tests/x.py": (1, "why")})
        self.assertEqual(len(found), 1, found)
        self.assertIn("stale", found[0])


class FailClosed(Tree):
    def test_no_production_file_is_a_failure(self):
        for files in ({}, {"tests/x.py": "clean\n"}):
            with self.subTest(files=files):
                self.assertEqual(len(self.problems(files)), 1)

    def test_a_listed_file_that_cannot_be_read_is_a_failure(self):
        found = guard.problems(self.root, [TOOL], {})
        self.assertEqual(len(found), 1, found)
        self.assertIn("cannot read", found[0])

    def test_bytes_that_are_not_utf8_do_not_hide_a_line(self):
        path = os.path.join(self.root, "notes.md")
        with open(path, "wb") as f:
            f.write(b"\xff\xfe\nssh node-a\n")
        self.assertEqual(len(guard.problems(self.root, ["notes.md"], {})), 1)

    def test_the_command_reads_the_tracked_files_and_its_exit_status_says_so(self):
        subprocess.run(["git", "init", "-q", self.root], check=True)
        self.problems({TOOL: "clean\n"})
        with mock.patch.object(guard, "ALLOWED", {}), mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            subprocess.run(["git", "-C", self.root, "add", "-A"], check=True)
            self.assertEqual(guard.main(["--root", self.root]), 0)
            self.problems({TOOL: "ssh node-a\n"})
            self.assertEqual(guard.main(["--root", self.root]), 1)


class ThisCheckout(unittest.TestCase):
    def test_it_passes(self):
        names = guard.tracked(ROOT)
        self.assertGreater(len(names), 100, "git ls-files listed almost nothing: the scan would prove nothing")
        self.assertEqual(guard.problems(ROOT, names, guard.ALLOWED), [])

    def test_an_added_line_in_a_real_runbook_or_tool_fails(self):
        names = guard.tracked(ROOT)
        for name in ("deploy/baremetal/MEMBERSHIP-RECOVERY.md", "KERNEL-UPDATE.md", "deploy/baremetal/drill.py"):
            with self.subTest(name=name):
                real = guard.uses
                with mock.patch.object(guard, "uses", lambda root, n: real(root, n) + ([(9999, "ssh node-a")] if n == name else [])):
                    self.assertTrue(guard.problems(ROOT, names, guard.ALLOWED))

    def test_the_staging_run_sheet_is_left_out_because_it_says_it_is_never_for_production(self):
        """It is a runbook that logs in to a host over SSH: the staging host, whose image is the one variant with an sshd.
        The day it stops saying so, or no longer names SSH, it is read like any other runbook."""
        name = "deploy/baremetal/STAGING-RUN.md"
        opening = (ROOT / name).read_text(encoding="utf-8").split("\n## ", 1)[0]
        self.assertTrue(opening.startswith("# Staging run: "), opening[:80])
        self.assertIn("**TEST keys and bench tokens only, never production.**", " ".join(opening.split()))
        self.assertIn(name, guard.NOT_PRODUCTION)
        read = tuple(p for p in guard.NOT_PRODUCTION if p != name)
        with mock.patch.object(guard, "NOT_PRODUCTION", read):
            self.assertTrue(guard.problems(ROOT, [name], {}), "it names no SSH: it needs no exemption")

    def test_the_texts_about_it_say_what_is_true_of_a_production_host(self):
        """The sentences an operator reads next to the allow-listed names: each said, or left open, SSH on a production host."""
        for name, lines in (("deploy/baremetal/redfish.py", None), ("deploy/baremetal/image/packages.txt", "drill | ")):
            with self.subTest(name=name):
                found = [line for _, line in guard.uses(ROOT, name) if lines is None or line.startswith(lines)]
                self.assertEqual(len(found), 1, found)
                self.assertIn("staging host", found[0])
        ssh_md = " ".join((ROOT / "deploy/baremetal/SSH.md").read_text(encoding="utf-8").split())
        self.assertNotIn("USB", ssh_md)                        # the recovery runbook names none, and no SSH: it takes signed bundles
        self.assertNotIn("chain copy", ssh_md)
        self.assertEqual(guard.uses(ROOT, "deploy/baremetal/MEMBERSHIP-RECOVERY.md"), [])
        self.assertNotIn("is an owner decision (q-20)", (ROOT / "deploy/baremetal/image/build-rootfs.sh").read_text(encoding="utf-8"))
        self.assertNotIn("admin SSH key", " ".join((ROOT / "LIMITATIONS.md").read_text(encoding="utf-8").split()))

    def test_every_entry_gives_a_count_and_a_reason_that_names_its_bead_or_says_it_is_no_way_in(self):
        self.assertEqual(set(guard.DRILLS) & set(guard.KEPT_DESIGN) | set(guard.DRILLS) & set(guard.NOT_ACCESS)
                         | set(guard.KEPT_DESIGN) & set(guard.NOT_ACCESS), set(), "a file in two lists")
        for entries, says in ((guard.DRILLS, r"regalia-kms-fvg \(c\)"), (guard.KEPT_DESIGN, r"deployed on no production host"), (guard.NOT_ACCESS, r"\S")):
            for name, (count, reason) in entries.items():
                with self.subTest(name=name):
                    self.assertGreater(count, 0)
                    self.assertRegex(reason, says)

    def test_ci_runs_it(self):
        text = WORKFLOW.read_text()
        self.assertRegex(text, re.compile(r"^ +run: python3 -Es -m tools\.no_ssh_guard$", re.M))
        # read the workflow as YAML (as tests/test_workflow_concurrency.py does): the guard must sit in a job that
        # pull requests run, and a step that may be skipped is no guard at all
        doc = yaml.safe_load(text)
        triggers = doc.get(True, doc.get("on"))          # YAML 1.1 reads the `on` key as True
        running = []
        for name, job in (doc.get("jobs") or {}).items():
            for step in (job or {}).get("steps") or []:
                if (step or {}).get("run") == "python3 -Es -m tools.no_ssh_guard":
                    running.append((name, step))
        self.assertEqual(len(running), 1, [step.get("run") for _name, step in running] or "the step is gone")
        name, step = running[0]
        self.assertIn("pull_request", triggers or {}, name)
        # and the job around it: no condition that could skip it on a pull request, no failure it may continue past,
        # and the merge gate waits for it
        job = doc["jobs"][name]
        for where, what in (("step", step), ("job", job)):
            with self.subTest(where=where):
                self.assertNotIn("if", what, name)
                self.assertNotIn("continue-on-error", what, name)
        gate = doc["jobs"].get("ci-gate") or {}
        needs = gate.get("needs") or []
        self.assertIn(name, [needs] if isinstance(needs, str) else needs, "the merge gate does not wait for %s" % name)


if __name__ == "__main__":
    unittest.main()
