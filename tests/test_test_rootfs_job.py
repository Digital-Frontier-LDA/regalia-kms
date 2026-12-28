"""Contract tests for the TEST rootfs CI job (test-rootfs-image) in .github/workflows/ci.yml.

Pins the job's reproducibility, snapshot alignment, verification ordering, upload hygiene,
non-production warning, and ci-gate count line."""
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
REPRO_SH = ROOT / "e2e" / "rootfs-reproducible.sh"
JOB = "test-rootfs-image"
GATE = "ci-gate"
PUSH_TO_MAIN_IF = (
    "github.repository == 'Digital-Frontier-LDA/regalia-kms' "
    "&& github.event_name == 'push' && github.ref == 'refs/heads/main'"
)


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


def repro_snapshot():
    text = REPRO_SH.read_text()
    matches = re.findall(r'^SNAPSHOT="\$\{REGALIA_SNAPSHOT:-([^}"]+)\}"$', text, re.MULTILINE)
    if len(matches) != 1:
        raise AssertionError(
            "expected exactly one SNAPSHOT default in %s (found %r)" % (REPRO_SH.name, matches)
        )
    return matches[0]


def _step_compares_rootfs_sha256(step):
    run = str(step.get("run", ""))
    if "rootfs_sha256" not in run:
        return False
    if "test-rootfs/rootfs-build.json" not in run or "ref-rootfs/build-1/rootfs-build.json" not in run:
        return False
    got_checked = bool(
        re.search(
            r'''if\s+(?:got\[["']rootfs_sha256["']\]\s*!=[^\n]*|[^\n]*!=\s*got\[["']rootfs_sha256["']\])[^\n]*:\s*\n'''
            r"(?:[ \t]+[^\n]+\n)*?"
            r"[ \t]+sys\.exit\(\s*[1-9]\d*\s*\)",
            run,
        )
    )
    ref_checked = bool(
        re.search(
            r'''if\s+(?:ref\[["']rootfs_sha256["']\]\s*!=[^\n]*|[^\n]*!=\s*ref\[["']rootfs_sha256["']\])[^\n]*:\s*\n'''
            r"(?:[ \t]+[^\n]+\n)*?"
            r"[ \t]+sys\.exit\(\s*[1-9]\d*\s*\)",
            run,
        )
    )
    return got_checked and ref_checked


class TestRootfsImageJob(unittest.TestCase):
    def setUp(self):
        self.text = CI.read_text()
        self.doc = load(CI)

    def job(self):
        jobs = self.doc.get("jobs") or {}
        job = jobs.get(JOB)
        self.assertIsInstance(job, dict, "ci.yml has no job %s" % JOB)
        return job

    def test_job_exists_and_needs_rootfs_reproducible(self):
        job = self.job()
        needs = job.get("needs")
        if isinstance(needs, str):
            needs = [needs]
        self.assertIsInstance(needs, list, "%s.needs must name rootfs-reproducible (got %r)" % (JOB, needs))
        self.assertIn("rootfs-reproducible", needs, "%s must need rootfs-reproducible (got %r)" % (JOB, needs))

    def test_container_image_is_pinned_by_digest(self):
        job = self.job()
        container = job.get("container")
        self.assertIsInstance(container, dict, "%s must define a container mapping (got %r)" % (JOB, container))
        image = container.get("image")
        self.assertIsInstance(image, str, "%s.container.image must be a string (got %r)" % (JOB, image))
        self.assertIsNotNone(
            re.fullmatch(r"debian:trixie@sha256:[0-9a-f]{64}", image),
            "%s.container.image must match ^debian:trixie@sha256:[0-9a-f]{64}$ (got %r)" % (JOB, image),
        )

    def test_snapshot_matches_rootfs_reproducible(self):
        job = self.job()
        expected = repro_snapshot()
        env = job.get("env") or {}
        self.assertIsInstance(env, dict, "%s.env must be a mapping (got %r)" % (JOB, env))
        actual = env.get("REGALIA_SNAPSHOT")
        self.assertEqual(
            actual,
            expected,
            "%s.env.REGALIA_SNAPSHOT (%r) does not match SNAPSHOT default in %s (%r)"
            % (JOB, actual, REPRO_SH.name, expected),
        )

    def test_apt_sources_point_at_pinned_snapshot(self):
        job = self.job()
        expected = repro_snapshot()
        job_snapshot = (job.get("env") or {}).get("REGALIA_SNAPSHOT")
        uri_re = re.compile(
            r"https?://snapshot\.debian\.org/archive/[a-z0-9-]+/" + re.escape(expected) + r"/?"
        )
        sources = []
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            for raw in str(step.get("run", "")).splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r"^deb(?:-src)?\s+", line):
                    m = re.match(r"^deb(?:-src)?\s+(?:\[[^\]]*\]\s+)?(\S+)", line)
                    self.assertIsNotNone(m, "could not parse apt source line in %s: %r" % (JOB, line))
                    sources.append((line, m.group(1)))
                elif re.match(r"^URIs:\s*", line):
                    uris = line.split(":", 1)[1].split()
                    self.assertTrue(uris, "empty URIs apt source line in %s: %r" % (JOB, line))
                    for uri in uris:
                        sources.append((line, uri))
        self.assertTrue(sources, "%s defines no apt source lines" % JOB)
        for line, uri in sources:
            expanded = (
                re.sub(r"\$\{REGALIA_SNAPSHOT\}|\$REGALIA_SNAPSHOT(?=/|$)", lambda _m: job_snapshot, uri)
                if isinstance(job_snapshot, str)
                else uri
            )
            self.assertIsNotNone(
                uri_re.fullmatch(expanded),
                "apt source line in %s does not point at snapshot.debian.org/archive/.../%s: %r (resolved URI: %r)"
                % (JOB, expected, line, expanded),
            )

    def _verify_step(self):
        steps = self.job().get("steps") or []
        matches = [
            (i, step) for i, step in enumerate(steps)
            if isinstance(step, dict) and step.get("id") == "verify"
        ]
        self.assertEqual(
            len(matches),
            1,
            "%s must have exactly one step with id: verify (found %d)" % (JOB, len(matches)),
        )
        return matches[0]

    def test_verify_step_cannot_be_skipped(self):
        job = self.job()
        steps = job.get("steps") or []
        upload_indices = [
            i for i, step in enumerate(steps)
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/upload-artifact")
        ]
        self.assertEqual(len(upload_indices), 1)
        verify_idx, verify_step = self._verify_step()
        self.assertNotIn(
            "if",
            verify_step,
            "%s verify step must not carry an if: condition that could skip it before upload (got %r)"
            % (JOB, verify_step.get("if")),
        )
        self.assertFalse(
            verify_step.get("continue-on-error"),
            "%s verify step must not set continue-on-error" % JOB,
        )
        self.assertLess(
            verify_idx,
            upload_indices[0],
            "%s verify step (index %d) must run before upload step (index %d)"
            % (JOB, verify_idx, upload_indices[0]),
        )

    def test_verify_step_executes_against_matching_and_mismatching_fixtures(self):
        _idx, verify_step = self._verify_step()
        run_script = verify_step.get("run")
        self.assertIsInstance(run_script, str, "%s verify step must define a run script" % JOB)

        def run_verify(tar_bytes, got_record, ref_record):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                test_dir = tmp / "test-rootfs"
                ref_dir = tmp / "ref-rootfs" / "build-1"
                test_dir.mkdir(parents=True)
                ref_dir.mkdir(parents=True)
                (test_dir / "rootfs.tar").write_bytes(tar_bytes)
                (test_dir / "rootfs-build.json").write_text(json.dumps(got_record))
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_record))
                github_output = tmp / "github_output"
                github_output.write_text("")
                env = dict(os.environ, RUNNER_TEMP=str(tmp), GITHUB_OUTPUT=str(github_output))
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", run_script],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                return proc, github_output.read_text()

        commit = "a" * 40
        other_commit = "b" * 40
        good_bytes = b"fake-rootfs-tar-bytes\n"
        good_sha = hashlib.sha256(good_bytes).hexdigest()
        bad_sha = hashlib.sha256(b"different-rootfs-bytes\n").hexdigest()

        with self.subTest(case="matching"):
            proc, out = run_verify(
                good_bytes,
                {"commit": commit, "rootfs_sha256": good_sha},
                {"commit": commit, "rootfs_sha256": good_sha},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("rootfs_sha256 verified identical", proc.stdout)
            self.assertEqual(out, "short_sha=%s\n" % commit[:12])

        with self.subTest(case="file_vs_own_record_mismatch"):
            proc, out = run_verify(
                good_bytes,
                {"commit": commit, "rootfs_sha256": bad_sha},
                {"commit": commit, "rootfs_sha256": good_sha},
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("::error::", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="commit_mismatch"):
            proc, out = run_verify(
                good_bytes,
                {"commit": commit, "rootfs_sha256": good_sha},
                {"commit": other_commit, "rootfs_sha256": good_sha},
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("commit mismatch", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="rootfs_sha256_mismatch_vs_ref"):
            proc, out = run_verify(
                good_bytes,
                {"commit": commit, "rootfs_sha256": good_sha},
                {"commit": commit, "rootfs_sha256": bad_sha},
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("rootfs_sha256 mismatch", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

    def test_verify_step_compares_rootfs_sha256_before_upload(self):
        job = self.job()
        steps = job.get("steps") or []
        upload_indices = [
            i for i, step in enumerate(steps)
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/upload-artifact")
        ]
        self.assertEqual(
            len(upload_indices),
            1,
            "%s must have exactly one upload-artifact step (found %d)" % (JOB, len(upload_indices)),
        )
        upload_idx = upload_indices[0]
        upload_step = steps[upload_idx]
        self.assertNotIn(
            "always()",
            str(upload_step.get("if", "")),
            "%s upload step must not run with always() after a failed verification" % JOB,
        )
        self.assertNotIn(
            "failure()",
            str(upload_step.get("if", "")),
            "%s upload step must not run on failure()" % JOB,
        )
        verify_indices = [
            i for i, step in enumerate(steps)
            if isinstance(step, dict) and _step_compares_rootfs_sha256(step)
        ]
        self.assertTrue(
            verify_indices,
            "%s has no step comparing built rootfs_sha256 with rootfs-reproducible's record and exiting non-zero on mismatch"
            % JOB,
        )
        for idx in verify_indices:
            self.assertFalse(
                steps[idx].get("continue-on-error"),
                "%s verification step must not set continue-on-error" % JOB,
            )
        self.assertTrue(
            any(idx < upload_idx for idx in verify_indices),
            "%s rootfs_sha256 verification step (indices %r) must come before upload step (index %d)"
            % (JOB, verify_indices, upload_idx),
        )

    def test_upload_artifact_name_retention_and_pin(self):
        job = self.job()
        uploads = [
            step for step in job.get("steps") or []
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/upload-artifact")
        ]
        self.assertEqual(
            len(uploads),
            1,
            "%s must have exactly one upload-artifact step (found %d)" % (JOB, len(uploads)),
        )
        upload = uploads[0]
        params = upload.get("with") or {}
        self.assertIsInstance(params, dict, "%s upload step must define 'with'" % JOB)
        name = params.get("name")
        self.assertIsInstance(name, str, "%s upload artifact name must be a string (got %r)" % (JOB, name))
        self.assertTrue(
            name.startswith("TEST-"),
            "%s upload artifact name must start with 'TEST-' (got %r)" % (JOB, name),
        )
        retention = params.get("retention-days")
        self.assertIs(
            type(retention),
            int,
            "%s upload retention-days must be an integer (got %r)" % (JOB, retention),
        )
        self.assertEqual(
            retention,
            3,
            "%s upload retention-days must be 3 (got %r)" % (JOB, retention),
        )
        uses = str(upload.get("uses", ""))
        m = re.fullmatch(r"actions/upload-artifact@([0-9a-f]{40})", uses)
        self.assertIsNotNone(
            m,
            "%s upload step must pin actions/upload-artifact by a 40-hex commit (got %r)" % (JOB, uses),
        )
        pin = m.group(1)
        other_uses = {
            str(step.get("uses", ""))
            for job_name, other_job in (self.doc.get("jobs") or {}).items()
            if job_name != JOB and isinstance(other_job, dict)
            for step in other_job.get("steps") or []
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/upload-artifact")
        }
        self.assertTrue(other_uses, "ci.yml has no other actions/upload-artifact step to compare pins against")
        self.assertEqual(
            other_uses,
            {"actions/upload-artifact@" + pin},
            "%s upload-artifact pin (%s) does not match the pin used elsewhere in ci.yml (%r)"
            % (JOB, uses, sorted(other_uses)),
        )

    def _rename_step(self):
        steps = self.job().get("steps") or []
        matches = [
            (i, step) for i, step in enumerate(steps)
            if isinstance(step, dict) and "sha256sum -c" in str(step.get("run", ""))
        ]
        self.assertEqual(
            len(matches),
            1,
            "%s must have exactly one rename/checksum step running sha256sum -c (found %d)"
            % (JOB, len(matches)),
        )
        return matches[0]

    def test_upload_step_runs_only_on_push_to_main(self):
        job = self.job()
        _rename_idx, rename_step = self._rename_step()
        uploads = [
            step for step in job.get("steps") or []
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/upload-artifact")
        ]
        self.assertEqual(
            len(uploads),
            1,
            "%s must have exactly one upload-artifact step (found %d)" % (JOB, len(uploads)),
        )
        rename_if = rename_step.get("if")
        self.assertNotIn(
            "always()",
            str(rename_if or ""),
            "%s rename step must not use always()" % JOB,
        )
        self.assertNotIn(
            "failure()",
            str(rename_if or ""),
            "%s rename step must not use failure()" % JOB,
        )
        self.assertEqual(
            rename_if,
            PUSH_TO_MAIN_IF,
            "%s rename step must carry if: %s (got %r)" % (JOB, PUSH_TO_MAIN_IF, rename_if),
        )
        self.assertEqual(
            uploads[0].get("if"),
            PUSH_TO_MAIN_IF,
            "%s upload step must carry if: %s (got %r)" % (JOB, PUSH_TO_MAIN_IF, uploads[0].get("if")),
        )

    def test_checkout_disables_persist_credentials(self):
        job = self.job()
        checkouts = [
            step for step in job.get("steps") or []
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/checkout")
        ]
        self.assertEqual(
            len(checkouts),
            1,
            "%s must have exactly one checkout step (found %d)" % (JOB, len(checkouts)),
        )
        params = checkouts[0].get("with") or {}
        self.assertIsInstance(params, dict, "%s checkout step must define 'with'" % JOB)
        self.assertIs(
            params.get("persist-credentials"),
            False,
            "%s checkout step must set persist-credentials: false (got %r)"
            % (JOB, params.get("persist-credentials")),
        )

    def test_uploaded_paths_all_start_with_test_prefix(self):
        job = self.job()
        uploads = [
            step for step in job.get("steps") or []
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/upload-artifact")
        ]
        self.assertEqual(
            len(uploads),
            1,
            "%s must have exactly one upload-artifact step (found %d)" % (JOB, len(uploads)),
        )
        params = uploads[0].get("with") or {}
        self.assertIsInstance(params, dict, "%s upload step must define 'with'" % JOB)
        raw_path = params.get("path")
        self.assertIsInstance(raw_path, str, "%s upload path must be a string (got %r)" % (JOB, raw_path))
        entries = [line.strip() for line in raw_path.splitlines() if line.strip()]
        self.assertTrue(entries, "%s upload path must list at least one file" % JOB)
        for entry in entries:
            self.assertFalse(
                entry.endswith("/"),
                "%s upload path entry must name a file, not a directory: %r" % (JOB, entry),
            )
            basename = entry.rsplit("/", 1)[-1]
            self.assertTrue(
                basename.startswith("TEST-"),
                "%s uploaded file basename must start with 'TEST-' (got %r from %r)"
                % (JOB, basename, entry),
            )

    def test_setup_go_disables_cache(self):
        job = self.job()
        setups = [
            step for step in job.get("steps") or []
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/setup-go")
        ]
        self.assertEqual(
            len(setups),
            1,
            "%s must have exactly one setup-go step (found %d)" % (JOB, len(setups)),
        )
        params = setups[0].get("with") or {}
        self.assertIsInstance(params, dict, "%s setup-go step must define 'with'" % JOB)
        self.assertIs(
            params.get("cache"),
            False,
            "%s setup-go step must set cache: false (got %r)" % (JOB, params.get("cache")),
        )

    def test_comment_block_marks_job_as_test_material_never_for_production(self):
        lines = self.text.splitlines()
        job_re = re.compile(r"^  " + re.escape(JOB) + r":\s*(?:#.*)?$")
        job_line = None
        for idx, line in enumerate(lines):
            if job_re.match(line):
                job_line = idx
                break
        self.assertIsNotNone(job_line, "ci.yml has no job %s" % JOB)
        comment_lines = []
        idx = job_line - 1
        while idx >= 0 and lines[idx].lstrip().startswith("#"):
            comment_lines.append(lines[idx].lstrip()[1:].strip())
            idx -= 1
        comment_lines.reverse()
        comment = " ".join(comment_lines)
        self.assertTrue(comment, "%s has no comment block above it" % JOB)
        lowered = comment.lower()
        self.assertRegex(
            lowered,
            r"\btest material only\b",
            "the comment block above %s must state that it is test material only (got %r)" % (JOB, comment),
        )
        self.assertRegex(
            lowered,
            r"\bnever\b[^.\n]*\bfor production\b",
            "the comment block above %s must state that it is never for production (got %r)" % (JOB, comment),
        )

    def test_ci_gate_count_matches_number_of_needs(self):
        gate = (self.doc.get("jobs") or {}).get(GATE)
        self.assertIsInstance(gate, dict, "ci.yml has no job %s" % GATE)
        needs = gate.get("needs") or []
        if isinstance(needs, str):
            needs = [needs]
        self.assertIsInstance(needs, list, "%s.needs must be a list (got %r)" % (GATE, needs))
        runs = "\n".join(str(step.get("run", "")) for step in gate.get("steps") or [] if isinstance(step, dict))
        counts = re.findall(r'\[ "\$n" -eq (\d+) \]', runs)
        self.assertEqual(
            len(counts),
            1,
            "%s must check its job count exactly once (found %r)" % (GATE, counts),
        )
        self.assertEqual(
            int(counts[0]),
            len(needs),
            "%s count check expects %s jobs but %s.needs has %d" % (GATE, counts[0], GATE, len(needs)),
        )


if __name__ == "__main__":
    unittest.main()
