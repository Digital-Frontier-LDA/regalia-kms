"""Contract tests for the TEST rootfs CI job (test-rootfs-image) in .github/workflows/ci.yml.

Pins the job's reproducibility, snapshot alignment, verification ordering, upload hygiene,
non-production warning, and ci-gate count line."""
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
REPRO_SH = ROOT / "e2e" / "rootfs-reproducible.sh"
JOB = "test-rootfs-image"
GATE = "ci-gate"
PUSH_TO_MAIN_IF = "github.event_name == 'push' && github.ref == 'refs/heads/main'"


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

    def test_upload_step_runs_only_on_push_to_main(self):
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
