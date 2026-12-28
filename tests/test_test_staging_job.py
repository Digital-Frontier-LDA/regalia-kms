"""Contract and execution tests for the TEST staging image CI job (test-staging-image) in .github/workflows/ci.yml.

Pins dual isolated builds of the staging variant, exact hash equality, package-diff allowlist enforcement,
main-only TEST-prefixed upload with checksum verification, absence of signing keys/manifests, non-production
warning, and ci-gate wiring."""
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
REPRO_SH = ROOT / "e2e" / "rootfs-reproducible.sh"
ALLOWLIST = ROOT / "deploy" / "baremetal" / "image" / "staging" / "package-diffs.txt"
STAGING_DIR = ROOT / "deploy" / "baremetal" / "image" / "staging"
STAGING_PACKAGES = STAGING_DIR / "packages.txt"
STAGING_SSHD_CONFIG = STAGING_DIR / "sshd_config"
STAGING_SSHD_SERVICE = STAGING_DIR / "regalia-staging-sshd.service"
STAGING_HOSTKEY_CHECK = STAGING_DIR / "sshd-hostkey-check.sh"
STAGING_DROPINS_CHECK = STAGING_DIR / "sshd-dropins-check.sh"
JOB = "test-staging-image"
ROOTFS_JOB = "test-rootfs-image"
GATE = "ci-gate"
PUSH_TO_MAIN_IF = (
    "github.repository == 'Digital-Frontier-LDA/regalia-kms' "
    "&& github.event_name == 'push' && github.ref == 'refs/heads/main'"
)
EXPECTED_UPLOAD_FILES = {
    "TEST-usr.erofs",
    "TEST-usr.verity",
    "TEST-rootfs-build.json",
    "TEST-staging-images.sha256",
}
FORBIDDEN_TOKENS = (
    "TEST-manifest.json",
    "openssl",
    "sbsign",
    "sbverify",
    "systemd-measure",
    "ukify",
    "deploy.baremetal.uki",
    "build-staging-artifacts",
    "ssh-keygen",
    "softhsm",
    "TEST-checksums.txt",
    ".efi",
    ".signed.json",
    ".key",
    ".crt",
)
VALID_DIFF_KINDS = ("added", "removed", "changed")
DEBIAN_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")


def load(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def repro_snapshot():
    text = REPRO_SH.read_text(encoding="utf-8")
    matches = re.findall(r'^SNAPSHOT="\$\{REGALIA_SNAPSHOT:-([^}"]+)\}"$', text, re.MULTILINE)
    if len(matches) != 1:
        raise AssertionError(
            "expected exactly one SNAPSHOT default in %s (found %r)" % (REPRO_SH.name, matches)
        )
    return matches[0]


def parse_staging_packages(path=STAGING_PACKAGES):
    names = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = [part.strip() for part in line.split("|")]
        if len(fields) != 3 or not all(fields):
            raise AssertionError("%s:%d: malformed staging packages entry: %r" % (path.name, lineno, line))
        names.append(fields[0])
    return names


def is_valid_debian_version(ver):
    if not isinstance(ver, str) or not ver:
        return False
    has_epoch = ":" in ver
    rest = ver
    if has_epoch:
        epoch, rest = rest.split(":", 1)
        if not re.fullmatch(r"[0-9]+", epoch):
            return False
    has_revision = "-" in rest
    if has_revision:
        upstream, revision = rest.rsplit("-", 1)
        if not re.fullmatch(r"[A-Za-z0-9.+~]+", revision):
            return False
    else:
        upstream = rest
    upstream_chars = "A-Za-z0-9.+~" + (":" if has_epoch else "") + ("-" if has_revision else "")
    return bool(re.fullmatch(r"[0-9][" + upstream_chars + r"]*", upstream))


def parse_allowlist(path=ALLOWLIST):
    entries = {}
    seen_pkg_kinds = set()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = [part.strip() for part in line.split("|")]
        if not fields or fields[0] not in VALID_DIFF_KINDS:
            raise AssertionError("%s:%d: invalid diff entry %r" % (path.name, lineno, line))
        kind = fields[0]
        if kind == "changed":
            if len(fields) != 4:
                raise AssertionError(
                    "%s:%d: expected 'changed | package | old -> new | reason', got %r"
                    % (path.name, lineno, line)
                )
            pkg, ver_spec, reason = fields[1], fields[2], fields[3]
            ver_parts = [part.strip() for part in ver_spec.split("->")]
            if (
                len(ver_parts) != 2
                or not is_valid_debian_version(ver_parts[0])
                or not is_valid_debian_version(ver_parts[1])
                or ver_parts[0] == ver_parts[1]
            ):
                raise AssertionError("%s:%d: invalid version spec %r" % (path.name, lineno, ver_spec))
            key = (kind, pkg, "%s -> %s" % (ver_parts[0], ver_parts[1]))
        else:
            if len(fields) != 3:
                raise AssertionError("%s:%d: expected 'kind | package | reason', got %r" % (path.name, lineno, line))
            pkg, reason = fields[1], fields[2]
            key = (kind, pkg, "")
        if not DEBIAN_PKG_RE.fullmatch(pkg):
            raise AssertionError("%s:%d: invalid Debian package name %r" % (path.name, lineno, pkg))
        if not reason:
            raise AssertionError("%s:%d: empty reason for %s %s" % (path.name, lineno, kind, pkg))
        if (kind, pkg) in seen_pkg_kinds:
            raise AssertionError("%s:%d: duplicate entry (%s, %s)" % (path.name, lineno, kind, pkg))
        seen_pkg_kinds.add((kind, pkg))
        entries[key] = reason
    return entries


def _packages_sha256(pkgs):
    return hashlib.sha256(("".join("%s\n" % p for p in pkgs)).encode("utf-8")).hexdigest()


def _add_tar_dir(tf, name, mode=0o755):
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE
    info.mode = mode
    info.size = 0
    tf.addfile(info)


def _add_tar_file(tf, name, data, mode=0o644):
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.REGTYPE
    info.mode = mode
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _add_tar_symlink(tf, name, target):
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.SYMTYPE
    info.mode = 0o777
    info.size = 0
    info.linkname = target
    tf.addfile(info)


def _add_tar_hardlink(tf, name, target):
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.LNKTYPE
    info.mode = 0o644
    info.size = 0
    info.linkname = target
    tf.addfile(info)


def _make_staging_rootfs_tar(
    *,
    include_etc_ssh_dir=True,
    include_ssh_dir=True,
    sshd_config_bytes=None,
    sshd_service_bytes=None,
    hostkey_check_bytes=None,
    dropins_check_bytes=None,
    hostkey_check_mode=0o755,
    dropins_check_mode=0o755,
    omit_sshd_config=False,
    omit_sshd_service=False,
    omit_hostkey_check=False,
    omit_dropins_check=False,
    extra_entries=(),
    extra_symlinks=(),
    extra_hardlinks=(),
):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        if include_etc_ssh_dir:
            _add_tar_dir(tf, "./etc/ssh/", mode=0o755)
        if include_ssh_dir:
            _add_tar_dir(tf, "./var/lib/regalia-staging/ssh/", mode=0o700)
        if not omit_sshd_config:
            cfg = STAGING_SSHD_CONFIG.read_bytes() if sshd_config_bytes is None else sshd_config_bytes
            _add_tar_file(tf, "./usr/lib/regalia-staging/sshd_config", cfg, mode=0o644)
        if not omit_sshd_service:
            svc = STAGING_SSHD_SERVICE.read_bytes() if sshd_service_bytes is None else sshd_service_bytes
            _add_tar_file(tf, "./usr/lib/systemd/system/regalia-staging-sshd.service", svc, mode=0o644)
        if not omit_hostkey_check:
            chk = STAGING_HOSTKEY_CHECK.read_bytes() if hostkey_check_bytes is None else hostkey_check_bytes
            _add_tar_file(tf, "./usr/lib/regalia-staging/sshd-hostkey-check.sh", chk, mode=hostkey_check_mode)
        if not omit_dropins_check:
            dchk = STAGING_DROPINS_CHECK.read_bytes() if dropins_check_bytes is None else dropins_check_bytes
            _add_tar_file(tf, "./usr/lib/regalia-staging/sshd-dropins-check.sh", dchk, mode=dropins_check_mode)
        for entry_name, payload in extra_entries:
            if payload is None:
                _add_tar_dir(tf, entry_name, mode=0o755)
            else:
                _add_tar_file(tf, entry_name, payload, mode=0o600)
        for link_name, target in extra_symlinks:
            _add_tar_symlink(tf, link_name, target)
        for link_name, target in extra_hardlinks:
            _add_tar_hardlink(tf, link_name, target)
    return buf.getvalue()


def _step_text(step):
    parts = []
    for field in ("name", "uses", "run"):
        val = step.get(field)
        if val is not None:
            parts.append(str(val))
    params = step.get("with")
    if isinstance(params, dict):
        for v in params.values():
            parts.append(str(v))
    return "\n".join(parts)


class TestStagingImageJob(unittest.TestCase):
    def setUp(self):
        self.text = CI.read_text(encoding="utf-8")
        self.doc = load(CI)

    def job(self, name=JOB):
        jobs = self.doc.get("jobs") or {}
        job = jobs.get(name)
        self.assertIsInstance(job, dict, "ci.yml has no job %s" % name)
        return job

    def _step_by_id(self, step_id):
        steps = self.job().get("steps") or []
        matches = [
            (i, step) for i, step in enumerate(steps)
            if isinstance(step, dict) and step.get("id") == step_id
        ]
        self.assertEqual(
            len(matches),
            1,
            "%s must have exactly one step with id: %s (found %d)" % (JOB, step_id, len(matches)),
        )
        return matches[0]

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

    def _upload_step(self):
        steps = self.job().get("steps") or []
        matches = [
            (i, step) for i, step in enumerate(steps)
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/upload-artifact")
        ]
        self.assertEqual(
            len(matches),
            1,
            "%s must have exactly one upload-artifact step (found %d)" % (JOB, len(matches)),
        )
        return matches[0]

    def _parse_github_output(self, text):
        parsed = {}
        for raw in text.splitlines():
            self.assertIn("=", raw, "malformed GITHUB_OUTPUT line: %r" % raw)
            key, val = raw.split("=", 1)
            self.assertNotIn(key, parsed, "duplicate GITHUB_OUTPUT key: %r" % key)
            parsed[key] = val
        return parsed

    def _prereq_step(self, job_name):
        steps = self.job(job_name).get("steps") or []
        matches = [
            step for step in steps
            if isinstance(step, dict) and step.get("name") == "Install build prerequisites from snapshot.debian.org"
        ]
        self.assertEqual(
            len(matches),
            1,
            "%s must have exactly one 'Install build prerequisites from snapshot.debian.org' step (found %d)"
            % (job_name, len(matches)),
        )
        return matches[0]

    def test_job_exists_needs_rootfs_reproducible_and_is_in_ci_gate(self):
        job = self.job()
        needs = job.get("needs")
        if isinstance(needs, str):
            needs = [needs]
        self.assertIsInstance(needs, list, "%s.needs must name rootfs-reproducible (got %r)" % (JOB, needs))
        self.assertIn("rootfs-reproducible", needs, "%s must need rootfs-reproducible (got %r)" % (JOB, needs))

        gate = self.job(GATE)
        gate_needs = gate.get("needs") or []
        if isinstance(gate_needs, str):
            gate_needs = [gate_needs]
        self.assertIsInstance(gate_needs, list)
        self.assertIn(JOB, gate_needs, "%s.needs must include %s" % (GATE, JOB))
        runs = "\n".join(str(step.get("run", "")) for step in gate.get("steps") or [] if isinstance(step, dict))
        counts = re.findall(r'\[ "\$n" -eq (\d+) \]', runs)
        self.assertEqual(len(counts), 1, "%s must check its job count exactly once (found %r)" % (GATE, counts))
        self.assertEqual(int(counts[0]), len(gate_needs))

    def test_container_snapshot_and_apt_prereqs_match_test_rootfs_image_nothing_wider(self):
        job = self.job()
        rootfs_job = self.job(ROOTFS_JOB)
        expected = repro_snapshot()

        container = job.get("container")
        self.assertIsInstance(container, dict)
        image = container.get("image")
        self.assertIsInstance(image, str)
        self.assertIsNotNone(re.fullmatch(r"debian:trixie@sha256:[0-9a-f]{64}", image))
        self.assertEqual(container.get("options"), "--privileged")
        self.assertEqual(container, rootfs_job.get("container"))

        env = job.get("env") or {}
        rootfs_env = rootfs_job.get("env") or {}
        self.assertEqual(env.get("REGALIA_SNAPSHOT"), expected)
        self.assertEqual(env.get("REGALIA_SNAPSHOT"), rootfs_env.get("REGALIA_SNAPSHOT"))

        job_snapshot = env.get("REGALIA_SNAPSHOT")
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
                    self.assertIn(
                        "signed-by=/usr/share/keyrings/debian-archive-keyring.gpg",
                        line,
                        "apt source line in %s must carry signed-by keyring: %r" % (JOB, line),
                    )
                    m = re.match(r"^deb(?:-src)?\s+(?:\[[^\]]*\]\s+)?(\S+)", line)
                    self.assertIsNotNone(m, "could not parse apt source line in %s: %r" % (JOB, line))
                    sources.append((line, m.group(1)))
        self.assertTrue(sources, "%s defines no apt source lines" % JOB)
        for line, uri in sources:
            expanded = re.sub(
                r"\$\{REGALIA_SNAPSHOT\}|\$REGALIA_SNAPSHOT(?=/|$)",
                lambda _m: job_snapshot,
                uri,
            )
            self.assertIsNotNone(
                uri_re.fullmatch(expanded),
                "apt source line in %s does not point at snapshot.debian.org/archive/.../%s: %r"
                % (JOB, expected, line),
            )

        self.assertEqual(
            self._prereq_step(JOB).get("run"),
            self._prereq_step(ROOTFS_JOB).get("run"),
            "%s prerequisite install step must match %s (nothing wider)" % (JOB, ROOTFS_JOB),
        )

        steps = job.get("steps") or []
        checkouts = [s for s in steps if isinstance(s, dict) and str(s.get("uses", "")).startswith("actions/checkout")]
        self.assertEqual(len(checkouts), 1)
        self.assertIs((checkouts[0].get("with") or {}).get("persist-credentials"), False)

        setup_gos = [s for s in steps if isinstance(s, dict) and str(s.get("uses", "")).startswith("actions/setup-go")]
        self.assertEqual(len(setup_gos), 1)
        self.assertIs((setup_gos[0].get("with") or {}).get("cache"), False)

        for action in ("actions/download-artifact", "actions/upload-artifact"):
            used = [s for s in steps if isinstance(s, dict) and str(s.get("uses", "")).startswith(action)]
            self.assertEqual(len(used), 1, "%s must have exactly one %s step" % (JOB, action))
            uses = str(used[0].get("uses", ""))
            m = re.fullmatch(re.escape(action) + r"@([0-9a-f]{40})", uses)
            self.assertIsNotNone(m, "%s must pin %s by 40-hex commit (got %r)" % (JOB, action, uses))
            others = {
                str(step.get("uses", ""))
                for other_name, other_job in (self.doc.get("jobs") or {}).items()
                if other_name != JOB and isinstance(other_job, dict)
                for step in other_job.get("steps") or []
                if isinstance(step, dict) and str(step.get("uses", "")).startswith(action)
            }
            self.assertTrue(others, "ci.yml has no other %s step to compare pins against" % action)
            self.assertEqual(others, {uses}, "%s pin (%s) differs from elsewhere in ci.yml (%r)" % (JOB, uses, sorted(others)))

    def test_builds_staging_variant_twice_in_two_distinct_mktemp_trees_under_runner_temp(self):
        _idx, build_step = self._step_by_id("build")
        self.assertNotIn("if", build_step, "%s build step must not carry an if: condition" % JOB)
        self.assertFalse(build_step.get("continue-on-error"))
        run = str(build_step.get("run", ""))
        self.assertIn("e2e/rootfs-reproducible.sh", run)
        self.assertIn(r'SNAPSHOT=\"\${REGALIA_SNAPSHOT:-$REGALIA_SNAPSHOT}\"', run)

        mktemps = re.findall(r'^\s*([A-Z0-9_]+)="\$\(mktemp -d "\$RUNNER_TEMP/[^"]+"\)"$', run, re.MULTILINE)
        self.assertEqual(len(mktemps), 2, "%s must create two mktemp -d trees under $RUNNER_TEMP (found %r)" % (JOB, mktemps))
        self.assertNotEqual(mktemps[0], mktemps[1], "%s must use two distinct mktemp tree variables" % JOB)

        build_invocations = re.findall(r"build-rootfs\.sh", run)
        self.assertEqual(len(build_invocations), 2, "%s must invoke build-rootfs.sh twice (found %d)" % (JOB, len(build_invocations)))
        self.assertEqual(len(re.findall(r"--variant\s+staging\b", run)), 2)

        for var in mktemps:
            self.assertIn('TMPDIR="$%s/tmp"' % var, run)
            self.assertIn('--out "$%s/out"' % var, run)
        self.assertIn("build1_dir=$%s/out" % mktemps[0], run)
        self.assertIn("build2_dir=$%s/out" % mktemps[1], run)
        self.assertIn("$GITHUB_OUTPUT", run)

    def test_verify_step_has_no_if_and_runs_before_rename_and_upload(self):
        build_idx, _build_step = self._step_by_id("build")
        verify_idx, verify_step = self._step_by_id("verify")
        rename_idx, rename_step = self._rename_step()
        upload_idx, upload_step = self._upload_step()

        self.assertNotIn("if", verify_step, "%s verify step must not carry an if: condition" % JOB)
        self.assertFalse(verify_step.get("continue-on-error"))
        for label, step in (("rename", rename_step), ("upload", upload_step)):
            cond = str(step.get("if", ""))
            self.assertNotIn("always()", cond, "%s %s step must not use always()" % (JOB, label))
            self.assertNotIn("failure()", cond, "%s %s step must not use failure()" % (JOB, label))

        self.assertLess(build_idx, verify_idx)
        self.assertLess(verify_idx, rename_idx)
        self.assertLess(rename_idx, upload_idx)

        env = verify_step.get("env") or {}
        for var in ("BUILD1_DIR", "BUILD2_DIR", "REF_RECORD", "ALLOWLIST", "STAGING_DIR"):
            self.assertIn(var, env, "%s verify step must set env.%s" % (JOB, var))
        self.assertEqual(env.get("ALLOWLIST"), "deploy/baremetal/image/staging/package-diffs.txt")
        self.assertEqual(env.get("STAGING_DIR"), "deploy/baremetal/image/staging")

    def test_upload_only_on_push_to_main_with_expected_test_files_and_retention(self):
        _rename_idx, rename_step = self._rename_step()
        _upload_idx, upload_step = self._upload_step()

        self.assertEqual(rename_step.get("if"), PUSH_TO_MAIN_IF)
        self.assertEqual(upload_step.get("if"), PUSH_TO_MAIN_IF)
        rename_env = rename_step.get("env") or {}
        self.assertEqual(
            rename_env.get("USR_EROFS_SHA256"),
            "${{ steps.verify.outputs.usr_erofs_sha256 }}",
        )
        self.assertEqual(
            rename_env.get("USR_VERITY_SHA256"),
            "${{ steps.verify.outputs.usr_verity_sha256 }}",
        )
        self.assertEqual(
            rename_env.get("ROOTFS_BUILD_JSON_SHA256"),
            "${{ steps.verify.outputs.rootfs_build_json_sha256 }}",
        )
        rename_run = str(rename_step.get("run", ""))
        self.assertIn("sha256sum -c TEST-staging-images.sha256", rename_run)
        self.assertNotRegex(rename_run, r"sha256sum\b[^\n]*>")

        params = upload_step.get("with") or {}
        name = params.get("name")
        self.assertIsInstance(name, str)
        self.assertTrue(name.startswith("TEST-"), "%s artifact name must start with TEST- (got %r)" % (JOB, name))
        self.assertIs(type(params.get("retention-days")), int)
        self.assertEqual(params.get("retention-days"), 3)
        self.assertEqual(params.get("if-no-files-found"), "error")

        raw_path = params.get("path")
        self.assertIsInstance(raw_path, str)
        entries = [line.strip() for line in raw_path.splitlines() if line.strip()]
        basenames = set()
        for entry in entries:
            self.assertFalse(entry.endswith("/"), "upload path must name a file, not a directory: %r" % entry)
            base = entry.rsplit("/", 1)[-1]
            self.assertTrue(base.startswith("TEST-"), "uploaded file must start with TEST-: %r" % entry)
            basenames.add(base)
        self.assertEqual(basenames, EXPECTED_UPLOAD_FILES)

    def test_no_signing_key_no_signing_tools_and_no_test_manifest(self):
        job = self.job()
        combined = "\n".join(_step_text(step) for step in job.get("steps") or [] if isinstance(step, dict))
        for token in FORBIDDEN_TOKENS:
            self.assertNotIn(token, combined, "%s steps must not reference %r" % (JOB, token))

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
        self.assertRegex(lowered, r"\btest material only\b")
        self.assertRegex(lowered, r"\bnever\b[^.\n]*\bfor production\b")
        hostkey_lines = [
            line for line in comment_lines
            if "openssh-server" in line
            and "temporary SSH host keys" in line
            and "deploy/baremetal/image/build-rootfs.sh" in line
            and "368" in line
            and "420" in line
            and "this job holds no signing key of any kind" in line
        ]
        self.assertEqual(
            len(hostkey_lines),
            1,
            "%s comment block must state on one line that openssh-server creates temporary SSH host keys "
            "deleted by build-rootfs.sh (lines 368 and 420) and that this job holds no signing key of any kind (got %r)"
            % (JOB, comment_lines),
        )
        builder_lines = (ROOT / "deploy" / "baremetal" / "image" / "build-rootfs.sh").read_text(encoding="utf-8").splitlines()
        for lineno in (368, 420):
            self.assertIn(
                'rm -f -- "$ROOT"/etc/ssh/ssh_host_*_key',
                builder_lines[lineno - 1],
                "deploy/baremetal/image/build-rootfs.sh:%d must delete temporary SSH host keys" % lineno,
            )
        verify_ssh_lines = [
            line for line in comment_lines
            if "rootfs.tar" in line
            and "tar -tf" in line
            and "tar -xOf" in line
            and "etc/ssh/ssh_host_*" in line
            and "var/lib/regalia-staging/ssh/*" in line
            and "/var/lib/regalia-staging/ssh/ssh_host_ed25519_key" in line
            and "sshd-hostkey-check.sh" in line
            and "sshd-dropins-check.sh" in line
            and "regalia-staging-sshd.service" in line
            and "deploy/baremetal/image/staging/" in line
        ]
        self.assertEqual(
            len(verify_ssh_lines),
            1,
            "%s comment block must state on one line what the verify step checks in rootfs.tar (got %r)"
            % (JOB, comment_lines),
        )

    def test_package_diff_allowlist_file_format_and_coverage(self):
        self.assertTrue(ALLOWLIST.is_file(), "missing allowlist file: %s" % ALLOWLIST)
        entries = parse_allowlist(ALLOWLIST)
        self.assertTrue(entries, "%s must list at least one allowed difference" % ALLOWLIST)
        staging_pkgs = parse_staging_packages()
        self.assertTrue(staging_pkgs)
        for pkg in staging_pkgs:
            self.assertIn(
                ("added", pkg, ""),
                entries,
                "staging package %s must be listed as 'added' in %s" % (pkg, ALLOWLIST.name),
            )

    def test_all_run_steps_explicitly_set_shell_bash(self):
        run_steps = [
            step for step in self.job().get("steps") or []
            if isinstance(step, dict) and "run" in step
        ]
        self.assertGreaterEqual(len(run_steps), 4)
        for step in run_steps:
            self.assertEqual(
                step.get("shell"),
                "bash",
                "%s step %r must set shell: bash explicitly (got %r)"
                % (JOB, step.get("name"), step.get("shell")),
            )

    def test_verify_step_executes_against_matching_and_mismatching_fixtures(self):
        _idx, verify_step = self._step_by_id("verify")
        self.assertEqual(verify_step.get("shell"), "bash")
        run_script = verify_step.get("run")
        self.assertIsInstance(run_script, str)
        allowlist = parse_allowlist(ALLOWLIST)
        base_pkgs = ["base-files=13.8", "libc6=2.41-12", "python3=3.13.5-1"]
        added_pkgs = sorted("%s=1.0-1" % pkg for (kind, pkg, _ver) in allowlist if kind == "added")
        removed_set = {pkg for (kind, pkg, _ver) in allowlist if kind == "removed"}
        staging_pkgs = sorted(
            [p for p in base_pkgs if p.split("=", 1)[0] not in removed_set] + added_pkgs
        )

        commit = "a" * 40
        other_commit = "b" * 40
        roothash = "c" * 64

        clean_rootfs_tar = _make_staging_rootfs_tar()

        def make_build(dirpath, variant, pkgs, rec_commit=commit, contents=None, record_overrides=None):
            data = contents or {
                "rootfs.tar": clean_rootfs_tar,
                "usr.erofs": b"fake-usr-erofs\n",
                "usr.verity": b"fake-usr-verity\n",
            }
            digests = {}
            for name, payload in data.items():
                (dirpath / name).write_bytes(payload)
                digests[name] = hashlib.sha256(payload).hexdigest()
            rec = {
                "commit": rec_commit,
                "variant": variant,
                "packages_sha256": _packages_sha256(pkgs),
                "rootfs_sha256": digests["rootfs.tar"],
                "usr": {
                    "roothash": roothash,
                    "erofs_sha256": digests["usr.erofs"],
                    "verity_sha256": digests["usr.verity"],
                },
                "packages": list(pkgs),
            }
            if record_overrides:
                for k, v in record_overrides.items():
                    if k == "usr":
                        rec["usr"].update(v)
                    else:
                        rec[k] = v
            (dirpath / "rootfs-build.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
            return rec

        def run_verify(mutate_fn=None, same_dir=False, allowlist_text=None):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                b1 = tmp / "build-1"
                b2 = tmp / "build-2"
                ref_dir = tmp / "ref"
                b1.mkdir()
                b2.mkdir()
                ref_dir.mkdir()
                make_build(b1, "staging", staging_pkgs)
                make_build(b2, "staging", staging_pkgs)
                ref_rec = {
                    "commit": commit,
                    "variant": "production",
                    "packages_sha256": _packages_sha256(base_pkgs),
                    "rootfs_sha256": "d" * 64,
                    "packages": list(base_pkgs),
                }
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec, indent=1, sort_keys=True) + "\n")
                if mutate_fn is not None:
                    mutate_fn(b1, b2, ref_dir, ref_rec)
                allowlist_path = ALLOWLIST
                if allowlist_text is not None:
                    allowlist_path = tmp / "allowlist.txt"
                    allowlist_path.write_text(allowlist_text, encoding="utf-8")
                github_output = tmp / "github_output"
                github_output.write_text("")
                env = dict(
                    os.environ,
                    BUILD1_DIR=str(b1),
                    BUILD2_DIR=str(b1 if same_dir else b2),
                    REF_RECORD=str(ref_dir / "rootfs-build.json"),
                    ALLOWLIST=str(allowlist_path),
                    STAGING_DIR=str(STAGING_DIR),
                    GITHUB_OUTPUT=str(github_output),
                )
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", run_script],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                return proc, github_output.read_text()

        with self.subTest(case="matching_builds_and_exact_allowlist"):
            expected_digests = {}

            def capture_digests(b1, _b2, _ref_dir, _ref_rec):
                for name in ("usr.erofs", "usr.verity", "rootfs-build.json"):
                    expected_digests[name] = hashlib.sha256((b1 / name).read_bytes()).hexdigest()

            proc, out = run_verify(capture_digests)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            for pkg_entry in added_pkgs:
                self.assertIn("+ " + pkg_entry, proc.stdout)
            self.assertIn("All package differences match the allowlist exactly.", proc.stdout)
            self.assertEqual(
                self._parse_github_output(out),
                {
                    "short_sha": commit[:12],
                    "usr_erofs_sha256": expected_digests["usr.erofs"],
                    "usr_verity_sha256": expected_digests["usr.verity"],
                    "rootfs_build_json_sha256": expected_digests["rootfs-build.json"],
                },
            )

        for artifact in ("rootfs.tar", "usr.erofs", "usr.verity"):
            def plant_diff(_b1, b2, _ref_dir, _ref_rec, name=artifact):
                contents = {
                    "rootfs.tar": clean_rootfs_tar,
                    "usr.erofs": b"fake-usr-erofs\n",
                    "usr.verity": b"fake-usr-verity\n",
                }
                contents[name] = b"tampered-%s\n" % name.encode()
                make_build(b2, "staging", staging_pkgs, contents=contents)

            with self.subTest(case="planted_diff_" + artifact):
                proc, out = run_verify(plant_diff)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("%s sha256 mismatch" % artifact, proc.stdout + proc.stderr)
                self.assertEqual(out, "")

        with self.subTest(case="disk_disagrees_with_own_record"):
            def corrupt_erofs(b1, _b2, _ref_dir, _ref_rec):
                (b1 / "usr.erofs").write_bytes(b"corrupted-on-disk\n")

            proc, out = run_verify(corrupt_erofs)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("::error::", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="commit_mismatch_between_builds"):
            def bad_commit_b2(_b1, b2, _ref_dir, _ref_rec):
                make_build(b2, "staging", staging_pkgs, rec_commit=other_commit)

            proc, out = run_verify(bad_commit_b2)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("commit mismatch", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="commit_mismatch_vs_ref"):
            def bad_commit_ref(_b1, _b2, ref_dir, ref_rec):
                ref_rec["commit"] = other_commit
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec) + "\n")

            proc, out = run_verify(bad_commit_ref)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("commit mismatch", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="same_directory"):
            proc, out = run_verify(same_dir=True)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("same directory", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        for artifact in ("rootfs.tar", "usr.erofs", "usr.verity"):
            def make_hardlink(b1, b2, _ref_dir, _ref_rec, name=artifact):
                target = b2 / name
                target.unlink()
                os.link(b1 / name, target)

            with self.subTest(case="hardlink_" + artifact):
                proc, out = run_verify(make_hardlink)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("same file", proc.stdout + proc.stderr)
                self.assertEqual(out, "")

            def make_symlink(b1, b2, _ref_dir, _ref_rec, name=artifact):
                target = b2 / name
                target.unlink()
                os.symlink(b1 / name, target)

            with self.subTest(case="symlink_" + artifact):
                proc, out = run_verify(make_symlink)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("regular file", proc.stdout + proc.stderr)
                self.assertEqual(out, "")

        with self.subTest(case="symlink_distinct_target"):
            def symlink_copy(b1, _b2, ref_dir, _ref_rec):
                src = b1 / "usr.erofs"
                copy_path = ref_dir.parent / "usr-erofs-copy"
                copy_path.write_bytes(src.read_bytes())
                src.unlink()
                os.symlink(copy_path, src)

            proc, out = run_verify(symlink_copy)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("regular file", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="wrong_staging_variant"):
            def wrong_variant(b1, b2, _ref_dir, _ref_rec):
                make_build(b1, "production", staging_pkgs)
                make_build(b2, "production", staging_pkgs)

            proc, out = run_verify(wrong_variant)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("::error::", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="wrong_ref_variant"):
            def wrong_ref_variant(_b1, _b2, ref_dir, ref_rec):
                ref_rec["variant"] = "staging"
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec) + "\n")

            proc, out = run_verify(wrong_ref_variant)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("::error::", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="unexpected_added_package"):
            def add_rogue(b1, b2, _ref_dir, _ref_rec):
                pkgs = sorted(staging_pkgs + ["rogue-pkg=1.0-1"])
                make_build(b1, "staging", pkgs)
                make_build(b2, "staging", pkgs)

            proc, out = run_verify(add_rogue)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("+ rogue-pkg=1.0-1", proc.stdout + proc.stderr)
            self.assertIn("unexpected package difference (added)", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="unexpected_removed_package"):
            def remove_base(b1, b2, _ref_dir, _ref_rec):
                pkgs = [p for p in staging_pkgs if p != base_pkgs[0]]
                make_build(b1, "staging", pkgs)
                make_build(b2, "staging", pkgs)

            proc, out = run_verify(remove_base)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("- " + base_pkgs[0], proc.stdout + proc.stderr)
            self.assertIn("unexpected package difference (removed)", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="unexpected_changed_package_version"):
            def change_version(b1, b2, _ref_dir, _ref_rec):
                name, _ver = base_pkgs[1].split("=", 1)
                pkgs = [p if p != base_pkgs[1] else "%s=9.99-1" % name for p in staging_pkgs]
                make_build(b1, "staging", pkgs)
                make_build(b2, "staging", pkgs)

            proc, out = run_verify(change_version)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("~ " + base_pkgs[1].split("=", 1)[0], proc.stdout + proc.stderr)
            self.assertIn("unexpected package difference (changed)", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="unobserved_allowlist_entry"):
            def omit_allowlisted(b1, b2, _ref_dir, _ref_rec):
                pkgs = [p for p in staging_pkgs if p != added_pkgs[0]]
                make_build(b1, "staging", pkgs)
                make_build(b2, "staging", pkgs)

            proc, out = run_verify(omit_allowlisted)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("allowlisted package difference not observed", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        for bad_ver in ("not-a-version", "1.0 2.0", "1.0-", "2.3:4", "1.0_2"):
            def bad_staging_ver(b1, b2, _ref_dir, _ref_rec, ver=bad_ver):
                pkgs = ["base-files=%s" % ver if p == base_pkgs[0] else p for p in staging_pkgs]
                make_build(b1, "staging", pkgs)
                make_build(b2, "staging", pkgs)

            with self.subTest(case="malformed_staging_version_" + bad_ver):
                proc, out = run_verify(bad_staging_ver)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("::error::", proc.stdout + proc.stderr)
                self.assertEqual(out, "")

            def bad_ref_ver(_b1, _b2, ref_dir, ref_rec, ver=bad_ver):
                pkgs = ["base-files=%s" % ver if p == base_pkgs[0] else p for p in base_pkgs]
                ref_rec["packages"] = pkgs
                ref_rec["packages_sha256"] = _packages_sha256(pkgs)
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec) + "\n")

            with self.subTest(case="malformed_ref_version_" + bad_ver):
                proc, out = run_verify(bad_ref_ver)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("::error::", proc.stdout + proc.stderr)
                self.assertEqual(out, "")

        with self.subTest(case="extra_equals_in_staging_package"):
            def extra_eq_staging(b1, b2, _ref_dir, _ref_rec):
                pkgs = ["libc6=2.41-12=extra" if p == base_pkgs[1] else p for p in staging_pkgs]
                make_build(b1, "staging", pkgs)
                make_build(b2, "staging", pkgs)

            proc, out = run_verify(extra_eq_staging)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("::error::", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="extra_equals_in_ref_package"):
            def extra_eq_ref(_b1, _b2, ref_dir, ref_rec):
                pkgs = ["libc6=2.41-12=extra" if p == base_pkgs[1] else p for p in base_pkgs]
                ref_rec["packages"] = pkgs
                ref_rec["packages_sha256"] = _packages_sha256(pkgs)
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec) + "\n")

            proc, out = run_verify(extra_eq_ref)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("::error::", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="packages_sha256_mismatch_staging"):
            def bad_pkg_sha_staging(b1, b2, _ref_dir, _ref_rec):
                make_build(b1, "staging", staging_pkgs, record_overrides={"packages_sha256": "e" * 64})
                make_build(b2, "staging", staging_pkgs, record_overrides={"packages_sha256": "e" * 64})

            proc, out = run_verify(bad_pkg_sha_staging)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("packages_sha256 mismatch", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="packages_sha256_mismatch_ref"):
            def bad_pkg_sha_ref(_b1, _b2, ref_dir, ref_rec):
                ref_rec["packages_sha256"] = "e" * 64
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec) + "\n")

            proc, out = run_verify(bad_pkg_sha_ref)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("packages_sha256 mismatch", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="missing_packages_sha256_staging"):
            def drop_pkg_sha_staging(b1, b2, _ref_dir, _ref_rec):
                for d in (b1, b2):
                    rec = json.loads((d / "rootfs-build.json").read_text())
                    rec.pop("packages_sha256")
                    (d / "rootfs-build.json").write_text(json.dumps(rec) + "\n")

            proc, out = run_verify(drop_pkg_sha_staging)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("packages_sha256", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="missing_packages_sha256_ref"):
            def drop_pkg_sha_ref(_b1, _b2, ref_dir, ref_rec):
                ref_rec.pop("packages_sha256")
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec) + "\n")

            proc, out = run_verify(drop_pkg_sha_ref)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("packages_sha256", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        for target_label in ("b1", "b2", "ref"):
            def remove_record(b1, b2, ref_dir, _ref_rec, which=target_label):
                target_dir = {"b1": b1, "b2": b2, "ref": ref_dir}[which]
                (target_dir / "rootfs-build.json").unlink()

            with self.subTest(case="missing_record_" + target_label):
                proc, out = run_verify(remove_record)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("::error::", proc.stdout + proc.stderr)
                self.assertEqual(out, "")

        for field_name in ("rootfs_sha256", "usr.erofs_sha256", "usr.verity_sha256", "usr.roothash", "usr"):
            def drop_hash_field(b1, b2, _ref_dir, _ref_rec, field=field_name):
                for d in (b1, b2):
                    rec = json.loads((d / "rootfs-build.json").read_text())
                    if "." in field:
                        parent, child = field.split(".", 1)
                        rec[parent].pop(child)
                    else:
                        rec.pop(field)
                    (d / "rootfs-build.json").write_text(json.dumps(rec) + "\n")

            with self.subTest(case="missing_field_" + field_name):
                proc, out = run_verify(drop_hash_field)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("::error::", proc.stdout + proc.stderr)
                self.assertEqual(out, "")

        with self.subTest(case="empty_packages_list_staging"):
            def empty_staging_pkgs(b1, b2, _ref_dir, _ref_rec):
                make_build(b1, "staging", [])
                make_build(b2, "staging", [])

            proc, out = run_verify(empty_staging_pkgs)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("has no packages list", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="empty_packages_list_ref"):
            def empty_ref_pkgs(_b1, _b2, ref_dir, ref_rec):
                ref_rec["packages"] = []
                ref_rec["packages_sha256"] = _packages_sha256([])
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec) + "\n")

            proc, out = run_verify(empty_ref_pkgs)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("has no packages list", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="empty_allowlist"):
            proc, out = run_verify(allowlist_text="# comments only\n\n")
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("contains no allowlist entries", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        malformed_allowlists = (
            ("wrong_field_count", "added | foo\n"),
            ("unknown_kind", "upgraded | foo | reason\n"),
            ("invalid_pkg_name", "added | Bad_Pkg | reason\n"),
            ("empty_reason", "added | foo | \n"),
            ("duplicate_entry", "added | foo | first\nadded | foo | second\n"),
            ("changed_missing_versions", "changed | libc6 | staging bump\n"),
            ("changed_malformed_version", "changed | libc6 | 2.41-12 -> not-a-ver | staging bump\n"),
            ("changed_equal_versions", "changed | libc6 | 2.41-12 -> 2.41-12 | staging bump\n"),
        )
        for label, bad_text in malformed_allowlists:
            with self.subTest(case="allowlist_" + label):
                proc, out = run_verify(allowlist_text=bad_text)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("::error::", proc.stdout + proc.stderr)
                self.assertEqual(out, "")

        base_allowlist_text = ALLOWLIST.read_text(encoding="utf-8")

        def bump_libc6(b1, b2, _ref_dir, _ref_rec):
            pkgs = ["libc6=2.41-13" if p == base_pkgs[1] else p for p in staging_pkgs]
            make_build(b1, "staging", pkgs)
            make_build(b2, "staging", pkgs)

        with self.subTest(case="changed_allowlist_exact_versions_match"):
            proc, _out = run_verify(
                bump_libc6,
                allowlist_text=base_allowlist_text + "changed | libc6 | 2.41-12 -> 2.41-13 | staging bump\n",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        with self.subTest(case="changed_allowlist_wrong_staging_version"):
            proc, out = run_verify(
                bump_libc6,
                allowlist_text=base_allowlist_text + "changed | libc6 | 2.41-12 -> 2.41-14 | staging bump\n",
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("unexpected package difference (changed)", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

        with self.subTest(case="changed_allowlist_wrong_production_version"):
            proc, out = run_verify(
                bump_libc6,
                allowlist_text=base_allowlist_text + "changed | libc6 | 2.41-11 -> 2.41-13 | staging bump\n",
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("unexpected package difference (changed)", proc.stdout + proc.stderr)
            self.assertEqual(out, "")

    def test_verify_step_checks_finished_rootfs_tar_ssh_host_keys_and_sshd_config(self):
        _idx, verify_step = self._step_by_id("verify")
        self.assertEqual(verify_step.get("shell"), "bash")
        run_script = verify_step.get("run")
        self.assertIsInstance(run_script, str)
        self.assertIn('"tar", "-tf"', run_script)
        self.assertIn('"tar", "-xOf"', run_script)
        self.assertIn('("build-1", build1_dir), ("build-2", build2_dir)', run_script)

        allowlist = parse_allowlist(ALLOWLIST)
        base_pkgs = ["base-files=13.8", "libc6=2.41-12", "python3=3.13.5-1"]
        added_pkgs = sorted("%s=1.0-1" % pkg for (kind, pkg, _ver) in allowlist if kind == "added")
        removed_set = {pkg for (kind, pkg, _ver) in allowlist if kind == "removed"}
        staging_pkgs = sorted(
            [p for p in base_pkgs if p.split("=", 1)[0] not in removed_set] + added_pkgs
        )
        commit = "a" * 40
        roothash = "c" * 64
        base_cfg = STAGING_SSHD_CONFIG.read_bytes()
        base_svc = STAGING_SSHD_SERVICE.read_bytes()

        def run_with_tar(tar_bytes, staging_dir=None):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                b1 = tmp / "build-1"
                b2 = tmp / "build-2"
                ref_dir = tmp / "ref"
                b1.mkdir()
                b2.mkdir()
                ref_dir.mkdir()
                data = {
                    "rootfs.tar": tar_bytes,
                    "usr.erofs": b"fake-usr-erofs\n",
                    "usr.verity": b"fake-usr-verity\n",
                }
                digests = {}
                for name, payload in data.items():
                    for d in (b1, b2):
                        (d / name).write_bytes(payload)
                    digests[name] = hashlib.sha256(payload).hexdigest()
                rec = {
                    "commit": commit,
                    "variant": "staging",
                    "packages_sha256": _packages_sha256(staging_pkgs),
                    "rootfs_sha256": digests["rootfs.tar"],
                    "usr": {
                        "roothash": roothash,
                        "erofs_sha256": digests["usr.erofs"],
                        "verity_sha256": digests["usr.verity"],
                    },
                    "packages": list(staging_pkgs),
                }
                for d in (b1, b2):
                    (d / "rootfs-build.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
                ref_rec = {
                    "commit": commit,
                    "variant": "production",
                    "packages_sha256": _packages_sha256(base_pkgs),
                    "rootfs_sha256": "d" * 64,
                    "packages": list(base_pkgs),
                }
                (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec, indent=1, sort_keys=True) + "\n")
                github_output = tmp / "github_output"
                github_output.write_text("")
                env = dict(
                    os.environ,
                    BUILD1_DIR=str(b1),
                    BUILD2_DIR=str(b2),
                    REF_RECORD=str(ref_dir / "rootfs-build.json"),
                    ALLOWLIST=str(ALLOWLIST),
                    STAGING_DIR=str(staging_dir or STAGING_DIR),
                    GITHUB_OUTPUT=str(github_output),
                )
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", run_script],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                return proc, github_output.read_text()

        with self.subTest(case="clean_tar_with_empty_staging_ssh_dir"):
            proc, out = run_with_tar(_make_staging_rootfs_tar(include_ssh_dir=True))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("build-1 rootfs.tar SSH host-key absence and sshd configuration verified.", proc.stdout)
            self.assertIn("build-2 rootfs.tar SSH host-key absence and sshd configuration verified.", proc.stdout)
            self.assertEqual(
                set(self._parse_github_output(out)),
                {"short_sha", "usr_erofs_sha256", "usr_verity_sha256", "rootfs_build_json_sha256"},
            )

        with self.subTest(case="clean_tar_without_staging_ssh_dir"):
            proc, _out = run_with_tar(_make_staging_rootfs_tar(include_ssh_dir=False))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        with self.subTest(case="clean_tar_with_realistic_debian_links_and_empty_include_dir"):
            proc, _out = run_with_tar(
                _make_staging_rootfs_tar(
                    extra_entries=[
                        ("./var/lib/regalia-staging/sshd_config.d/", None),
                        ("./etc/systemd/system/", None),
                        ("./usr/share/factory/etc/systemd/system/", None),
                        ("./usr/lib/systemd/system/regalia-kms.service.d/hardening.conf", b"[Service]\n"),
                    ],
                    extra_symlinks=[
                        ("./lib", "usr/lib"),
                        (
                            "./usr/lib/systemd/system/multi-user.target.wants/regalia-staging-sshd.service",
                            "../regalia-staging-sshd.service",
                        ),
                    ],
                )
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        no_hostkey_cfg = b"\n".join(
            line for line in base_cfg.splitlines()
            if not line.lstrip().lower().startswith(b"hostkey")
        ) + b"\n"
        failure_cases = (
            (
                "planted_etc_ssh_host_key_dot_slash",
                _make_staging_rootfs_tar(extra_entries=[("./etc/ssh/ssh_host_ed25519_key", b"planted-key\n")]),
                "forbidden SSH host-key entry",
            ),
            (
                "planted_etc_ssh_host_key_no_prefix",
                _make_staging_rootfs_tar(extra_entries=[("etc/ssh/ssh_host_ed25519_key", b"planted-key\n")]),
                "forbidden SSH host-key entry",
            ),
            (
                "planted_factory_etc_ssh_host_key",
                _make_staging_rootfs_tar(extra_entries=[("./usr/share/factory/etc/ssh/ssh_host_ed25519_key", b"planted-key\n")]),
                "forbidden SSH host-key entry",
            ),
            (
                "planted_staging_ssh_key",
                _make_staging_rootfs_tar(extra_entries=[("./var/lib/regalia-staging/ssh/ssh_host_ed25519_key", b"planted-key\n")]),
                "forbidden SSH host-key entry",
            ),
            (
                "planted_staging_ssh_pub",
                _make_staging_rootfs_tar(extra_entries=[("./var/lib/regalia-staging/ssh/ssh_host_ed25519_key.pub", b"ssh-ed25519 AAAA\n")]),
                "forbidden SSH host-key entry",
            ),
            (
                "staging_ssh_path_is_regular_file",
                _make_staging_rootfs_tar(include_ssh_dir=False, extra_entries=[("./var/lib/regalia-staging/ssh", b"not-a-dir\n")]),
                "must be a directory",
            ),
            (
                "extra_include_dropin_baked_in",
                _make_staging_rootfs_tar(
                    extra_entries=[("./var/lib/regalia-staging/sshd_config.d/99-extra.conf", b"HostKey /etc/ssh/ssh_host_rsa_key\n")]
                ),
                "Include directory",
            ),
            (
                "include_dir_is_regular_file",
                _make_staging_rootfs_tar(extra_entries=[("./var/lib/regalia-staging/sshd_config.d", b"not-a-dir\n")]),
                "must be a directory",
            ),
            (
                "unit_dropin_usr_lib",
                _make_staging_rootfs_tar(
                    extra_entries=[("./usr/lib/systemd/system/regalia-staging-sshd.service.d/override.conf", b"[Service]\nExecStartPre=\n")]
                ),
                "forbidden drop-in",
            ),
            (
                "unit_dropin_etc",
                _make_staging_rootfs_tar(
                    extra_entries=[("./etc/systemd/system/regalia-staging-sshd.service.d/override.conf", b"[Service]\nExecStartPre=\n")]
                ),
                "forbidden drop-in",
            ),
            (
                "unit_dropin_factory_etc",
                _make_staging_rootfs_tar(
                    extra_entries=[("./usr/share/factory/etc/systemd/system/regalia-staging-sshd.service.d/override.conf", b"[Service]\nExecStartPre=\n")]
                ),
                "forbidden drop-in",
            ),
            (
                "unit_dropin_run",
                _make_staging_rootfs_tar(
                    extra_entries=[("./run/systemd/system/regalia-staging-sshd.service.d/override.conf", b"[Service]\nExecStartPre=\n")]
                ),
                "forbidden drop-in",
            ),
            (
                "unit_dropin_service_d",
                _make_staging_rootfs_tar(
                    extra_entries=[("./usr/lib/systemd/system/service.d/override.conf", b"[Service]\nExecStartPre=\n")]
                ),
                "forbidden drop-in",
            ),
            (
                "unit_dropin_prefix_d",
                _make_staging_rootfs_tar(
                    extra_entries=[("./etc/systemd/system/regalia-.service.d/override.conf", b"[Service]\nExecStartPre=\n")]
                ),
                "forbidden drop-in",
            ),
            (
                "unit_override_etc",
                _make_staging_rootfs_tar(
                    extra_entries=[("./etc/systemd/system/regalia-staging-sshd.service", base_svc)]
                ),
                "forbidden override",
            ),
            (
                "unit_override_factory_etc",
                _make_staging_rootfs_tar(
                    extra_entries=[("./usr/share/factory/etc/systemd/system/regalia-staging-sshd.service", base_svc)]
                ),
                "forbidden override",
            ),
            (
                "unit_override_run",
                _make_staging_rootfs_tar(
                    extra_entries=[("./run/systemd/system/regalia-staging-sshd.service", base_svc)]
                ),
                "forbidden override",
            ),
            (
                "sshd_config_extra_hostkey",
                _make_staging_rootfs_tar(sshd_config_bytes=base_cfg + b"\nHostKey /etc/ssh/ssh_host_rsa_key\n"),
                "sha256 mismatch",
            ),
            (
                "sshd_config_wrong_hostkey",
                _make_staging_rootfs_tar(
                    sshd_config_bytes=base_cfg.replace(
                        b"/var/lib/regalia-staging/ssh/ssh_host_ed25519_key",
                        b"/etc/ssh/ssh_host_ed25519_key",
                    )
                ),
                "sha256 mismatch",
            ),
            (
                "sshd_config_missing_hostkey",
                _make_staging_rootfs_tar(sshd_config_bytes=no_hostkey_cfg),
                "sha256 mismatch",
            ),
            (
                "missing_sshd_config",
                _make_staging_rootfs_tar(omit_sshd_config=True),
                "missing required file",
            ),
            (
                "unit_missing_execstartpre_hostkey_check",
                _make_staging_rootfs_tar(
                    sshd_service_bytes=base_svc.replace(
                        b"ExecStartPre=/usr/lib/regalia-staging/sshd-hostkey-check.sh\n",
                        b"",
                    )
                ),
                "sha256 mismatch",
            ),
            (
                "unit_dash_prefixed_execstartpre",
                _make_staging_rootfs_tar(
                    sshd_service_bytes=base_svc.replace(
                        b"ExecStartPre=/usr/lib/regalia-staging/sshd-hostkey-check.sh",
                        b"ExecStartPre=-/usr/lib/regalia-staging/sshd-hostkey-check.sh",
                    )
                ),
                "sha256 mismatch",
            ),
            (
                "unit_execstart_wrong_config",
                _make_staging_rootfs_tar(
                    sshd_service_bytes=base_svc.replace(
                        b"ExecStart=/usr/sbin/sshd -D -e -f /usr/lib/regalia-staging/sshd_config",
                        b"ExecStart=/usr/sbin/sshd -D -e -f /etc/ssh/sshd_config",
                    )
                ),
                "sha256 mismatch",
            ),
            (
                "unit_execstart_clustered_h_flag",
                _make_staging_rootfs_tar(
                    sshd_service_bytes=base_svc.replace(
                        b"ExecStart=/usr/sbin/sshd -D -e -f /usr/lib/regalia-staging/sshd_config",
                        b"ExecStart=/usr/sbin/sshd -Dh /etc/ssh/ssh_host_rsa_key -e -f /usr/lib/regalia-staging/sshd_config",
                    )
                ),
                "sha256 mismatch",
            ),
            (
                "missing_sshd_unit",
                _make_staging_rootfs_tar(omit_sshd_service=True),
                "missing required file",
            ),
            (
                "hostkey_check_replaced_with_exit_0",
                _make_staging_rootfs_tar(hostkey_check_bytes=b"#!/bin/sh\nexit 0\n"),
                "sha256 mismatch",
            ),
            (
                "dropins_check_replaced_with_exit_0",
                _make_staging_rootfs_tar(dropins_check_bytes=b"#!/bin/sh\nexit 0\n"),
                "sha256 mismatch",
            ),
            (
                "missing_hostkey_check_script",
                _make_staging_rootfs_tar(omit_hostkey_check=True),
                "missing required executable",
            ),
            (
                "missing_dropins_check_script",
                _make_staging_rootfs_tar(omit_dropins_check=True),
                "missing required executable",
            ),
            (
                "non_executable_hostkey_check_script",
                _make_staging_rootfs_tar(hostkey_check_mode=0o644),
                "must be an executable regular file",
            ),
            (
                "non_executable_dropins_check_script",
                _make_staging_rootfs_tar(dropins_check_mode=0o644),
                "must be an executable regular file",
            ),
            (
                "symlinked_required_member",
                _make_staging_rootfs_tar(
                    omit_sshd_config=True,
                    extra_entries=[("./usr/share/other-sshd_config", base_cfg)],
                    extra_symlinks=[("./usr/lib/regalia-staging/sshd_config", "/usr/share/other-sshd_config")],
                ),
                "not a symlink",
            ),
            (
                "hardlinked_required_member",
                _make_staging_rootfs_tar(
                    omit_sshd_config=True,
                    extra_entries=[("./usr/share/other-sshd_config", base_cfg)],
                    extra_hardlinks=[("./usr/lib/regalia-staging/sshd_config", "./usr/share/other-sshd_config")],
                ),
                "not a hardlink",
            ),
            (
                "duplicate_required_member",
                _make_staging_rootfs_tar(extra_entries=[("usr/lib/regalia-staging/sshd_config", base_cfg)]),
                "duplicate entry",
            ),
            (
                "symlinked_parent_archive_member",
                _make_staging_rootfs_tar(
                    extra_symlinks=[("./opt/link", "target")],
                    extra_entries=[("./opt/link/file", b"x\n")],
                ),
                "symlinked parent",
            ),
            (
                "symlinked_parent_var_lib_regalia_staging",
                _make_staging_rootfs_tar(
                    include_ssh_dir=False,
                    extra_symlinks=[("./var/lib/regalia-staging", "/tmp/evil")],
                ),
                "must be a directory",
            ),
            (
                "symlinked_parent_etc_ssh",
                _make_staging_rootfs_tar(
                    include_etc_ssh_dir=False,
                    extra_symlinks=[("./etc/ssh", "/tmp/evil")],
                ),
                "must be a directory",
            ),
            (
                "corrupt_rootfs_tar_fails_closed",
                b"not-a-valid-tar\n",
                "tar -tf exited",
            ),
        )
        for case, tar_bytes, expected_err in failure_cases:
            with self.subTest(case=case):
                proc, out = run_with_tar(tar_bytes)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn(expected_err, proc.stdout + proc.stderr)
                self.assertEqual(out, "")

        checkout_hostkey_cases = (
            ("checkout_sshd_config_extra_hostkey", base_cfg + b"\nHostKey /etc/ssh/ssh_host_rsa_key\n"),
            (
                "checkout_sshd_config_wrong_hostkey",
                base_cfg.replace(
                    b"/var/lib/regalia-staging/ssh/ssh_host_ed25519_key",
                    b"/etc/ssh/ssh_host_ed25519_key",
                ),
            ),
            ("checkout_sshd_config_missing_hostkey", no_hostkey_cfg),
        )
        for case, mutated_cfg in checkout_hostkey_cases:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as sdir:
                    custom_dir = Path(sdir)
                    for fname in (
                        "sshd_config",
                        "regalia-staging-sshd.service",
                        "sshd-hostkey-check.sh",
                        "sshd-dropins-check.sh",
                    ):
                        (custom_dir / fname).write_bytes((STAGING_DIR / fname).read_bytes())
                    (custom_dir / "sshd_config").write_bytes(mutated_cfg)
                    proc, out = run_with_tar(
                        _make_staging_rootfs_tar(sshd_config_bytes=mutated_cfg),
                        staging_dir=custom_dir,
                    )
                    self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn("must name only HostKey", proc.stdout + proc.stderr)
                    self.assertEqual(out, "")

    def test_rename_step_executes_and_checks_sha256sum(self):
        _vidx, verify_step = self._step_by_id("verify")
        _ridx, rename_step = self._rename_step()
        self.assertEqual(verify_step.get("shell"), "bash")
        self.assertEqual(rename_step.get("shell"), "bash")
        verify_script = verify_step.get("run")
        run_script = rename_step.get("run")
        self.assertIsInstance(verify_script, str)
        self.assertIsInstance(run_script, str)

        allowlist = parse_allowlist(ALLOWLIST)
        base_pkgs = ["base-files=13.8", "libc6=2.41-12", "python3=3.13.5-1"]
        added_pkgs = sorted("%s=1.0-1" % pkg for (kind, pkg, _ver) in allowlist if kind == "added")
        removed_set = {pkg for (kind, pkg, _ver) in allowlist if kind == "removed"}
        staging_pkgs = sorted(
            [p for p in base_pkgs if p.split("=", 1)[0] not in removed_set] + added_pkgs
        )
        commit = "a" * 40
        roothash = "c" * 64

        def setup_and_verify(tmp):
            b1 = tmp / "build-1"
            b2 = tmp / "build-2"
            ref_dir = tmp / "ref"
            b1.mkdir()
            b2.mkdir()
            ref_dir.mkdir()
            data = {
                "rootfs.tar": _make_staging_rootfs_tar(),
                "usr.erofs": b"content-usr.erofs\n",
                "usr.verity": b"content-usr.verity\n",
            }
            digests = {}
            for name, payload in data.items():
                for d in (b1, b2):
                    (d / name).write_bytes(payload)
                digests[name] = hashlib.sha256(payload).hexdigest()
            rec = {
                "commit": commit,
                "variant": "staging",
                "packages_sha256": _packages_sha256(staging_pkgs),
                "rootfs_sha256": digests["rootfs.tar"],
                "usr": {
                    "roothash": roothash,
                    "erofs_sha256": digests["usr.erofs"],
                    "verity_sha256": digests["usr.verity"],
                },
                "packages": list(staging_pkgs),
            }
            for d in (b1, b2):
                (d / "rootfs-build.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
            ref_rec = {
                "commit": commit,
                "variant": "production",
                "packages_sha256": _packages_sha256(base_pkgs),
                "rootfs_sha256": "d" * 64,
                "packages": list(base_pkgs),
            }
            (ref_dir / "rootfs-build.json").write_text(json.dumps(ref_rec, indent=1, sort_keys=True) + "\n")
            github_output = tmp / "github_output"
            github_output.write_text("")
            env = dict(
                os.environ,
                BUILD1_DIR=str(b1),
                BUILD2_DIR=str(b2),
                REF_RECORD=str(ref_dir / "rootfs-build.json"),
                ALLOWLIST=str(ALLOWLIST),
                STAGING_DIR=str(STAGING_DIR),
                GITHUB_OUTPUT=str(github_output),
            )
            vproc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", verify_script],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(vproc.returncode, 0, vproc.stdout + vproc.stderr)
            outputs = self._parse_github_output(github_output.read_text())
            return b1, outputs

        with self.subTest(case="verified_handoff_succeeds"):
            with tempfile.TemporaryDirectory() as tmpdir:
                b1, outputs = setup_and_verify(Path(tmpdir))
                env = dict(
                    os.environ,
                    BUILD1_DIR=str(b1),
                    USR_EROFS_SHA256=outputs["usr_erofs_sha256"],
                    USR_VERITY_SHA256=outputs["usr_verity_sha256"],
                    ROOTFS_BUILD_JSON_SHA256=outputs["rootfs_build_json_sha256"],
                )
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", run_script],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                for old in ("usr.erofs", "usr.verity", "rootfs-build.json"):
                    self.assertFalse((b1 / old).exists(), "original file %s should be renamed" % old)
                for new in sorted(EXPECTED_UPLOAD_FILES):
                    self.assertTrue((b1 / new).is_file(), "expected file %s missing" % new)
                sums = (b1 / "TEST-staging-images.sha256").read_text(encoding="utf-8")
                expected_sums = (
                    "%s  TEST-usr.erofs\n%s  TEST-usr.verity\n%s  TEST-rootfs-build.json\n"
                    % (
                        outputs["usr_erofs_sha256"],
                        outputs["usr_verity_sha256"],
                        outputs["rootfs_build_json_sha256"],
                    )
                )
                self.assertEqual(sums, expected_sums)

        for target in ("usr.erofs", "usr.verity", "rootfs-build.json"):
            with self.subTest(case="tampered_after_verify_" + target):
                with tempfile.TemporaryDirectory() as tmpdir:
                    b1, outputs = setup_and_verify(Path(tmpdir))
                    (b1 / target).write_bytes(b"tampered-after-verify\n")
                    env = dict(
                        os.environ,
                        BUILD1_DIR=str(b1),
                        USR_EROFS_SHA256=outputs["usr_erofs_sha256"],
                        USR_VERITY_SHA256=outputs["usr_verity_sha256"],
                        ROOTFS_BUILD_JSON_SHA256=outputs["rootfs_build_json_sha256"],
                    )
                    proc = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", run_script],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        for bad_sha in ("", "not-a-sha", "A" * 64, "a" * 63):
            with self.subTest(case="invalid_sha_output_%r" % (bad_sha,)):
                with tempfile.TemporaryDirectory() as tmpdir:
                    b1, outputs = setup_and_verify(Path(tmpdir))
                    env = dict(
                        os.environ,
                        BUILD1_DIR=str(b1),
                        USR_EROFS_SHA256=bad_sha,
                        USR_VERITY_SHA256=outputs["usr_verity_sha256"],
                        ROOTFS_BUILD_JSON_SHA256=outputs["rootfs_build_json_sha256"],
                    )
                    proc = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", run_script],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
