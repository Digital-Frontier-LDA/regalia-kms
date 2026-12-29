"""Dispatch, upload and key checks for the unsigned TEST candidate."""
import base64
import gzip
import hashlib
import io
import json
import lzma
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml

from deploy.baremetal import uki
from tests import test_baremetal_uki as uki_fixture
from tools.check_staging_candidate import check_candidate, check_uki

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


class CandidateWorkflow(unittest.TestCase):
    def setUp(self):
        self.text = (WORKFLOWS / "staging-candidate.yml").read_text()
        self.doc = yaml.safe_load(self.text)
        self.job, = self.doc["jobs"].values()
        self.steps = self.job["steps"]

    def test_only_manual_dispatch_with_read_only_contents(self):
        self.assertEqual(self.doc.get(True, self.doc.get("on")), {"workflow_dispatch": None})
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", self.job)
        self.assertNotIn("environment", self.job)
        self.assertNotRegex(self.text, r"(?i)\bsecrets\b")
        self.assertEqual(self.job["runs-on"], "ubuntu-24.04")
        self.assertEqual(self.job["timeout-minutes"], 60)

    def test_only_ci_pins_and_no_persisted_credentials(self):
        ci = yaml.safe_load((WORKFLOWS / "ci.yml").read_text())
        self.assertEqual(self.job["container"], ci["jobs"]["test-staging-image"]["container"])
        reference = ci["jobs"]["rootfs-reproducible"]["steps"]
        actions = [step for step in self.steps if "uses" in step]
        self.assertEqual([step["uses"] for step in actions], [step["uses"] for step in reference if "uses" in step])
        for step in actions:
            self.assertRegex(step["uses"], r"^actions/[a-z-]+@[0-9a-f]{40}$")
        checkout, setup, upload = actions
        self.assertEqual(checkout["with"], {"persist-credentials": False})
        self.assertIs(setup["with"]["cache"], False)
        self.assertEqual(upload["with"]["retention-days"], 7)
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/candidate")
        self.assertEqual(upload["with"]["name"], "staging-candidate-TEST-NOT-FOR-PRODUCTION-${{ steps.source.outputs.short_sha }}")

    def test_one_unsigned_build_at_the_reproducibility_snapshot(self):
        for component in ("rootfs", "initrd"):
            script = WORKFLOWS.parents[1] / "e2e" / f"{component}-reproducible.sh"
            command = f"build-{component}.sh --snapshot "
            self.assertEqual(self.text.count(command), 1)
            snapshot = self.text.split(command)[1].split()[0]
            self.assertRegex(snapshot, r"^[0-9]{8}T[0-9]{6}Z$")
            self.assertIn('SNAPSHOT="${REGALIA_SNAPSHOT:-' + snapshot + '}"', script.read_text())
        self.assertEqual(self.text.count("deploy.baremetal.uki build"), 1)
        self.assertNotIn("deploy.baremetal.uki sign", self.text)
        self.assertIn('--usr-record "$work/rootfs/rootfs-build.json"', self.text)
        self.assertIn("--variant staging", self.text)
        self.assertIn('.variant == "staging"', self.text)
        self.assertNotIn("--e2e", self.text)
        self.assertIn('regalia.staging=1\' > "$work/cmdline"', self.text)
        self.assertNotIn(">/dev/null 2>&1", self.text)

    def test_run_scripts_have_no_expression_interpolation(self):
        for step in self.steps:
            self.assertNotIn("${{", step.get("run", ""))

    def test_seed_only_written_scanned_and_removed_without_tracing(self):
        runs = [step["run"] for step in self.steps if "run" in step]
        generate, = (run for run in runs if "Ed25519PrivateKey.generate()" in run)
        self.assertIn("seed.write(key.private_bytes_raw())", generate)
        self.assertIn("key.public_key().public_bytes_raw().hex()", generate)
        self.assertNotRegex(generate, r"\b(?:print|cat|echo|printf|cp|mv|tee)\b")
        for run in runs:
            self.assertNotRegex(run, r"\bset\s+-(?:\w*x\w*|o\s+xtrace)\b")
            self.assertNotRegex(run, r"\b(?:cat|echo|printf|cp|mv|tee)\b[^\n]*/dev/shm/test-root")
        self.assertEqual([line.strip() for run in runs for line in run.splitlines() if "/dev/shm/test-root" in line], [
            "mkdir -m 700 /dev/shm/test-root",
            'with open("/dev/shm/test-root/seed", "xb") as seed:',
            'python3 -BEs -m tools.check_staging_candidate "$RUNNER_TEMP/candidate" /dev/shm/test-root/seed',
            "rm -f -- /dev/shm/test-root/seed",
        ])

    def test_retained_pair_verified_against_one_uki_usrhash(self):
        verify, = (step for step in self.steps if "veritysetup verify" in step.get("run", ""))
        self.assertNotIn("continue-on-error", verify)
        run = verify["run"]
        self.assertIn("rootfs/{rootfs.tar,rootfs-build.json,rootfs-listing.txt,usr.erofs,usr.verity}", run)
        self.assertIn("initrd/{initrd.img,initrd-build.json}", run)
        self.assertIn("uki/{TEST-staging.unsigned.efi,TEST-staging.record.json} root-key.json candidate/", run)
        self.assertIn("cd candidate", run)
        self.assertIn("rootfs-build.json | sha256sum --check -", run)
        self.assertIn(".usr.roothash", run)
        self.assertIn('veritysetup verify usr.erofs usr.verity "$hash"', run)
        self.assertIn('jq -e --arg hash "$hash"', run)
        self.assertIn(".usr_roothash == $hash", run)
        self.assertIn('map(select(startswith("usrhash="))) == ["usrhash=" + $hash]', run)
        self.assertTrue(run.rstrip().endswith("TEST-staging.record.json"))

    def test_readme_covered_by_checksums_before_scan(self):
        assemble = self.steps[-4]["run"]
        self.assertIn('cd "$RUNNER_TEMP/candidate"', assemble)
        self.assertIn("TEST candidate, unsigned, test keys only, NOT FOR PRODUCTION", assemble)
        self.assertIn("Commit $GITHUB_SHA", assemble)
        self.assertIn("staging rootfs", assemble)
        self.assertLess(assemble.index("> README-TEST.txt"), assemble.index("sha256sum -- * > SHA256SUMS"))

    def test_scan_and_cleanup_precede_success_only_upload(self):
        scan, cleanup, upload = self.steps[-3:]
        self.assertIn('tools.check_staging_candidate "$RUNNER_TEMP/candidate" /dev/shm/test-root/seed', scan["run"])
        self.assertNotIn("if", scan)
        self.assertNotIn("continue-on-error", scan)
        self.assertEqual(cleanup["if"], "always()")
        self.assertIn("rm -f -- /dev/shm/test-root/seed", cleanup["run"])
        self.assertNotIn("if", upload)
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))


class CandidateImage(uki_fixture.Case):
    def test_embedded_initrd_and_usrhash_must_match_the_retained_files(self):
        record = self.build(name="TEST-staging")
        directory = Path(self.out)
        initrd = directory / "initrd.img"
        original = Path(self.inputs["initrd"]).read_bytes()
        initrd.write_bytes(original)
        check_uki(directory)
        initrd.write_bytes(b"different archive")
        with self.assertRaisesRegex(ValueError, "different initrd"):
            check_uki(directory)
        initrd.write_bytes(original)

        image = directory / "TEST-staging.unsigned.efi"
        changed = image.read_bytes().replace(record["usr_roothash"].encode(), b"0" * 64)
        image.write_bytes(changed)
        record["unsigned_sha256"] = uki.sha256(changed)
        (directory / "TEST-staging.record.json").write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "command line differs"):
            check_uki(directory)


class CandidateScan(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.seed = bytes(range(32))
        self.archive = self.directory / "usr.erofs"

    def test_bare_literal_in_a_program_passes(self):
        self.archive.write_bytes(b"\x7fELF\0unsafe audit metadata\0PRIVATE KEY\0")
        check_candidate(self.directory, self.seed)

    def test_pem_payload_in_a_binary_fails(self):
        payload = base64.b64encode(b"fixture data only" * 6)
        for label in (b"PRIVATE KEY", b"RSA PRIVATE KEY", b"OPENSSH PRIVATE KEY"):
            with self.subTest(label=label):
                self.archive.write_bytes(b"\0-----BEGIN " + label + b"-----\r\n" + payload[:64] + b"\r\n"
                                         + payload[64:] + b"\r\n-----END " + label + b"-----\n")
                with self.assertRaisesRegex(ValueError, "private key material"):
                    check_candidate(self.directory, self.seed)

    def test_private_bytes_and_fingerprint_in_any_file_fail(self):
        self.archive.write_bytes(b"clean")
        for raw in (self.seed, hashlib.sha256(self.seed).digest()):
            for value in (raw, raw.hex().encode(), base64.b64encode(raw)):
                (self.directory / "SHA256SUMS").write_bytes(b"x" * 4095 + value + b"\0")
                with self.assertRaisesRegex(ValueError, "private key material"):
                    check_candidate(self.directory, self.seed)

    def test_escaped_pem_and_armored_blocks_fail(self):
        for header in (b"RSA PRIVATE KEY", b"PGP PRIVATE KEY BLOCK"):
            for newline in (br"\n", br"\r\n", b"\n"):
                with self.subTest(header=header, newline=newline):
                    self.archive.write_bytes(b"-----BEGIN " + header + b"-----" + newline * 2 + b"YWJjZA==" + newline)
                    with self.assertRaisesRegex(ValueError, "private key material"):
                        check_candidate(self.directory, self.seed)

    def test_compressed_initrd_after_early_cpio(self):
        path = self.directory / "initrd.img"
        prefix = uki.cmdline_initrd_prefix(b"quiet") + bytes(8)
        for compress in (gzip.compress, lzma.compress):
            with self.subTest(compress=compress):
                path.write_bytes(prefix + compress(uki.cmdline_initrd_prefix(b"clean")))
                check_candidate(self.directory, self.seed)
                for raw in (self.seed, hashlib.sha256(self.seed).digest()):
                    path.write_bytes(prefix + compress(uki.cmdline_initrd_prefix(raw)))
                    with self.assertRaisesRegex(ValueError, "private key material"):
                        check_candidate(self.directory, self.seed)

    def test_compressed_rootfs_member(self):
        for suffix, compress in (("gz", gzip.compress), ("xz", lzma.compress)):
            with self.subTest(suffix=suffix):
                member = tarfile.TarInfo("usr/share/example." + suffix)
                contents = compress(base64.b64encode(self.seed))
                member.size = len(contents)
                with tarfile.open(self.directory / "rootfs.tar", "w") as archive:
                    archive.addfile(member, io.BytesIO(contents))
                with self.assertRaisesRegex(ValueError, "private key material"):
                    check_candidate(self.directory, self.seed)
