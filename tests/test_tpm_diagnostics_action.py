""".github/actions/tpm-diagnostics finds what the fixtures keep (regalia-afi, #605). threenode's close() keeps each node's
KEPT_LOGS through tpmdiag.keep; the action uploads only what its `find` matches. Run 40456967936 kept abrmd.log and
dbus.log on disk and uploaded none of them: the action named tpm.log only. So the action's own find expression, read
from its YAML, is run here against a tree tpmdiag.keep itself built, and every kept log must be found: its names and
its -maxdepth both."""
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "e2e", "lib"))
import threenode  # noqa: E402
import tpmdiag  # noqa: E402

ACTION = os.path.join(ROOT, ".github", "actions", "tpm-diagnostics", "action.yml")


def find_expression():
    """The action's `sudo find /tmp …` up to its -exec, its line continuations joined: (start, the rest as argv)."""
    text = open(ACTION).read()
    match = re.search(r"sudo find (/tmp)(.*?)-exec", text.replace("\\\n", " "), re.S)
    if match is None:
        raise AssertionError("the action has no `sudo find /tmp … -exec`: this test no longer reads what it uploads")
    return match.group(1), shlex.split(match.group(2))


def found(top, argv):
    """What the expression matches under `top`, NUL-separated (-print0): a path with a space is one path (CodeRabbit on
    #605; the tree below has one in it)."""
    done = subprocess.run(["find", top] + argv + ["-print0"], capture_output=True, check=True)
    return sorted(os.path.relpath(os.fsdecode(path), top) for path in done.stdout.split(b"\0") if path)


class Action(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.join(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")), "a tmp with spaces")   # found() splits by NUL
        os.mkdir(self.tmp)
        self.addCleanup(subprocess.run, ["rm", "-rf", os.path.dirname(self.tmp)])
        work = os.path.join(self.tmp, "work")
        files = {}
        for node in ("a", "b", "c"):
            os.makedirs(os.path.join(work, node))
            for log in threenode.KEPT_LOGS:
                path = os.path.join(work, node, log)
                open(path, "w").write(log)
                files["%s/%s" % (node, log)] = path
        # as close() calls it, under the action's /tmp (KEEP_DIR's place in it kept), with the label a work dir has
        keep_root = os.path.join(self.tmp, os.path.relpath(tpmdiag.KEEP_DIR, "/tmp"))
        self.kept = tpmdiag.keep(files, "three-node-k1f53hwg", root=keep_root, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        subprocess.run(["rm", "-rf", work], check=True)        # as the scripts remove theirs after close()

    def test_every_log_the_fixture_keeps_is_found(self):
        top, argv = find_expression()
        self.assertEqual(top, "/tmp")
        self.assertEqual(len(self.kept), 3 * len(threenode.KEPT_LOGS))
        self.assertEqual(found(self.tmp, argv), sorted(os.path.relpath(path, self.tmp) for path in self.kept))

    def test_the_abrmd_route_logs_are_among_them(self):
        self.assertIn("abrmd.log", threenode.KEPT_LOGS)
        self.assertIn("dbus.log", threenode.KEPT_LOGS)

    def test_the_control_an_expression_naming_tpm_log_only_misses_them(self):
        """The test's power: the expression as it was before #605's fix finds 3 of the 9."""
        hits = found(self.tmp, ["-maxdepth", "4", "-type", "f", "-name", "tpm.log"])
        self.assertEqual(len(hits), 3)
        self.assertTrue(all(hit.endswith("/tpm.log") for hit in hits))


ROOT_PATH = os.path.abspath(ROOT)
DEATH_STEP_IF = "failure() || steps.abrmd-deaths.outputs.recorded == 'true'"


def fixture_jobs(path):
    """{job: its steps} for each job of a workflow whose scripts run an e2e scenario that imports the three-node fixture."""
    import yaml
    doc = yaml.safe_load(open(path))
    out = {}
    for name, job in doc["jobs"].items():
        scripts = "\n".join(step.get("run", "") for step in job.get("steps", []))
        ran = re.findall(r"python3 -Es (e2e/[\w-]+\.py)", scripts)
        if any("import threenode" in open(os.path.join(ROOT_PATH, script)).read() for script in ran):
            out[name] = job["steps"]
    return out


class RecordedDeath(unittest.TestCase):
    """regalia-q84 (review F2 on #800): a fixture tpm2-abrmd death that recovered leaves a green run, and the scripts then
    remove their work directory. close() has already kept the logs under KEEP_DIR (keep); keep_deaths adds DEATHS beside
    them, and each fixture job's step before the diagnostics finds it, so the diagnostics run on that green run too."""

    def setUp(self):
        self.root = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
        self.addCleanup(subprocess.run, ["rm", "-rf", self.root])

    def test_a_recorded_death_is_written_where_the_step_finds_it_in_ci_only(self):
        evidence = [{"node": "c", "death": "c's tpm2-abrmd died while its TPM ran (killed by SIGABRT)", "tpm_log_bytes": 1234}]
        self.assertIsNone(tpmdiag.keep_deaths(evidence, "three-node-x", root=self.root, environ={}))
        self.assertIsNone(tpmdiag.keep_deaths([], "three-node-x", root=self.root, environ={"RUNNER_ENVIRONMENT": "github-hosted"}))
        path = tpmdiag.keep_deaths(evidence, "three-node-x", root=self.root, environ={"RUNNER_ENVIRONMENT": "github-hosted"})
        self.assertEqual(path, os.path.join(self.root, "three-node-x", tpmdiag.DEATHS))
        import json
        self.assertEqual(json.load(open(path)), evidence)
        # -print0, as found() above: a TMPDIR with a space in it is still one path (CodeRabbit on #800)
        done = subprocess.run(["find", self.root, "-maxdepth", "2", "-name", tpmdiag.DEATHS, "-print0"], capture_output=True, check=True)
        self.assertEqual([os.fsdecode(p) for p in done.stdout.split(b"\0") if p], [path])

    def test_every_fixture_job_runs_its_diagnostics_on_a_recorded_death(self):
        workflows = [os.path.join(ROOT_PATH, ".github", "workflows", w) for w in ("node-units.yml", "e2e-repro.yml")]
        seen = []
        for workflow in workflows:
            for job, steps in fixture_jobs(workflow).items():
                with self.subTest(workflow=os.path.basename(workflow), job=job):
                    seen.append(job)
                    detect, diag = steps[-2], steps[-1]
                    self.assertIn("tpm-diagnostics", diag["uses"])
                    self.assertEqual(diag["if"], DEATH_STEP_IF)
                    self.assertEqual((detect["id"], detect["if"]), ("abrmd-deaths", "always()"))
                    for words in ("sudo find %s -maxdepth 2 -name %s" % (tpmdiag.KEEP_DIR, tpmdiag.DEATHS), 'echo "recorded=true" >> "$GITHUB_OUTPUT"'):
                        self.assertIn(words, detect["run"])
        self.assertGreaterEqual(len(seen), 11 + 2, seen)              # node-units' 11 fixture jobs and e2e-repro's two

    def test_every_fixture_job_gives_its_scenario_the_job_summary(self):
        """CodeRabbit on #800: sudo's env_reset drops GITHUB_STEP_SUMMARY, so the fixture's summary lines (a tpm2-abrmd
        death, #592's absorbed flake) never reached the job's summary. Every fixture job's sudo keeps it."""
        seen = 0
        for workflow in ("node-units.yml", "e2e-repro.yml"):
            for job, steps in fixture_jobs(os.path.join(ROOT_PATH, ".github", "workflows", workflow)).items():
                for step in steps:
                    for keep in re.findall(r"sudo --preserve-env=(\S+)", step.get("run", "")):
                        seen += 1
                        with self.subTest(workflow=workflow, job=job):
                            self.assertIn("GITHUB_STEP_SUMMARY", keep.split(","))
        self.assertGreaterEqual(seen, 11 + 2)

    def test_jobs_without_the_fixture_keep_their_diagnostics_on_failure_only(self):
        import yaml
        doc = yaml.safe_load(open(os.path.join(ROOT_PATH, ".github", "workflows", "node-units.yml")))
        fixture = fixture_jobs(os.path.join(ROOT_PATH, ".github", "workflows", "node-units.yml"))
        others = [name for name in doc["jobs"] if name not in fixture]
        self.assertTrue(others)
        for name in others:
            for step in doc["jobs"][name]["steps"]:
                if "tpm-diagnostics" in step.get("uses", ""):
                    self.assertEqual(step["if"], "failure()", name)


if __name__ == "__main__":
    unittest.main()
