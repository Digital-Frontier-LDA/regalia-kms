"""Dispatch, upload and key checks for the unsigned TEST candidate."""
import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

import yaml

from tools.check_staging_candidate import check_candidate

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

    def test_scan_and_cleanup_precede_success_only_upload(self):
        scan, cleanup, upload = self.steps[-3:]
        self.assertIn('tools/check_staging_candidate.py "$RUNNER_TEMP/candidate" /dev/shm/test-root/seed', scan["run"])
        self.assertNotIn("if", scan)
        self.assertNotIn("continue-on-error", scan)
        self.assertEqual(cleanup["if"], "always()")
        self.assertIn("rm -f -- /dev/shm/test-root/seed", cleanup["run"])
        self.assertNotIn("if", upload)
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))


class CandidateScan(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.seed = bytes(range(32))
        self.archive = self.directory / "rootfs.tar"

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
