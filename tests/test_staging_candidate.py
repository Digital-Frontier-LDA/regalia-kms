"""Dispatch, signing, installation inputs and key checks for the TEST candidate."""
import base64
import bz2
import gzip
import hashlib
import io
import json
import lzma
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from deploy.baremetal import uki
from tests import test_baremetal_uki as uki_fixture
from tests.test_baremetal_install_host import run_installer_step1
from tools.check_staging_candidate import check_candidate, check_uki, private_needles, scan_rootfs
from tools.staging_manifest import INSTALL_INPUTS, ROLES, write_manifest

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

    def test_one_rootfs_and_initrd_at_the_reproducibility_snapshot(self):
        for component in ("rootfs", "initrd"):
            script = WORKFLOWS.parents[1] / "e2e" / f"{component}-reproducible.sh"
            command = f"build-{component}.sh --snapshot "
            self.assertEqual(self.text.count(command), 1)
            snapshot = self.text.split(command)[1].split()[0]
            self.assertRegex(snapshot, r"^[0-9]{8}T[0-9]{6}Z$")
            self.assertIn('SNAPSHOT="${REGALIA_SNAPSHOT:-' + snapshot + '}"', script.read_text())
        self.assertEqual(self.text.count("deploy.baremetal.uki build"), 1)
        self.assertIn('--usr-record "$work/rootfs/rootfs-build.json"', self.text)
        self.assertIn("--variant staging", self.text)
        self.assertIn('.variant == "staging"', self.text)
        self.assertNotIn("--e2e", self.text)
        self.assertIn('regalia.staging=1\' > "$work/cmdline"', self.text)
        self.assertNotIn(">/dev/null 2>&1", self.text)

    def test_run_scripts_have_no_expression_interpolation(self):
        for step in self.steps:
            self.assertNotIn("${{", step.get("run", ""))

    def test_two_build_records_then_sign_and_verify_with_separate_test_keys(self):
        keys, build, assemble, verify = self.steps[-8:-4]
        self.assertIn("sbsigntool", self.text)
        # tpm2-tools provides the tpm2-tss libraries systemd-measure needs to calculate the PCR 11 policy digest
        self.assertIn("sbsigntool tpm2-tools", self.text)
        self.assertIn("umask 077", keys["run"])
        self.assertIn("for role in initrd system secure-boot; do", keys["run"])
        self.assertIn('key="/dev/shm/test-root/TEST-$role.key"', keys["run"])
        self.assertIn('openssl genrsa -out "$key" 2048', keys["run"])
        self.assertIn('openssl pkey -in "$key" -pubout', keys["run"])
        self.assertIn('/CN=TEST $role key, not for production/', keys["run"])
        self.assertIn("for out in uki uki-second; do", build["run"])
        before, sign = build["run"].split("deploy.baremetal.uki sign ")
        self.assertIn('deploy.baremetal.uki build "${inputs[@]}" --name TEST-staging --out "$work/$out"', before)
        self.assertIn('--pcrpkey "$work/TEST-system.pub"', before)
        self.assertTrue(sign.startswith('"${inputs[@]}"'))
        self.assertIn('--record "$work/uki/TEST-staging.record.json"', sign)
        self.assertIn('--second-record "$work/uki-second/TEST-staging.record.json"', sign)
        for flag in ("--linux-package", "--stub-package", "--unlock-client", "--usr ", "--usr-verity"):
            self.assertNotIn(flag, sign)
        for role in ("initrd", "system", "secure-boot"):
            self.assertIn(f"--{role}-key /dev/shm/test-root/TEST-{role}.key", sign)
            self.assertIn(f'--{role}-cert "$work/TEST-{role}.crt"', sign)
        self.assertIn("TEST-{initrd,system,secure-boot}.{pub,crt} root-key.json candidate/", assemble["run"])
        self.assertNotIn(".key", assemble["run"])
        self.assertLess(verify["run"].index("deploy.baremetal.uki verify"), verify["run"].index("tools.staging_manifest"))
        for step in (keys, build, assemble, verify):
            self.assertNotIn("continue-on-error", step)
            self.assertNotIn("if", step)

    def test_private_keys_never_printed_or_copied(self):
        runs = [step["run"] for step in self.steps if "run" in step]
        generate, = (run for run in runs if "Ed25519PrivateKey.generate()" in run)
        self.assertIn("seed.write(key.private_bytes_raw())", generate)
        self.assertIn("key.public_key().public_bytes_raw().hex()", generate)
        self.assertNotRegex(generate, r"\b(?:print|cat|echo|printf|cp|mv|tee)\b")
        for run in runs:
            self.assertNotRegex(run, r"\bset\s+-(?:\w*x\w*|o\s+xtrace)\b")
            self.assertNotRegex(run, r"\b(?:cat|echo|printf|cp|mv|tee)\b[^\n]*(?:/dev/shm/test-root|\$key\b|\.key\b)")
        self.assertIn('with open("/dev/shm/test-root/seed", "xb") as seed:', generate)
        self.assertEqual(self.text.count("/dev/shm/test-root/seed"), 2)

    def test_retained_pair_verified_against_one_uki_usrhash(self):
        verify, = (step for step in self.steps if "veritysetup verify" in step.get("run", ""))
        self.assertNotIn("continue-on-error", verify)
        run = verify["run"]
        self.assertIn("rootfs/{rootfs.tar,rootfs-build.json,rootfs-listing.txt,usr.erofs,usr.verity}", run)
        self.assertIn("initrd/{initrd.img,initrd-build.json}", run)
        self.assertIn("uki/{TEST-staging.unsigned.efi,TEST-staging.record.json}", run)
        self.assertIn("uki/{TEST-staging.efi,TEST-staging.signed.json}", run)
        self.assertIn("cd candidate", run)
        self.assertIn("rootfs-build.json | sha256sum --check -", run)
        self.assertIn(".usr.roothash", run)
        self.assertIn('veritysetup verify usr.erofs usr.verity "$hash"', run)
        self.assertIn('jq -e --arg hash "$hash"', run)
        self.assertIn(".usr_roothash == $hash", run)
        self.assertIn('map(select(startswith("usrhash="))) == ["usrhash=" + $hash]', run)
        self.assertTrue(run.rstrip().endswith("TEST-staging.signed.json"))

    def test_readme_covered_by_checksums_before_scan(self):
        assemble = self.steps[-4]["run"]
        self.assertIn('cd "$RUNNER_TEMP/candidate"', assemble)
        self.assertIn("TEST-signed staging candidate, test keys only, NOT FOR PRODUCTION", assemble)
        self.assertIn("Neither image can boot under a production trust anchor", assemble)
        self.assertIn("--manifest TEST-manifest.json", assemble)
        self.assertIn("Commit $GITHUB_SHA", assemble)
        self.assertIn("staging rootfs", assemble)
        self.assertLess(assemble.index("> README-TEST.txt"), assemble.index("sha256sum -- * > SHA256SUMS"))

    def test_scan_and_cleanup_precede_success_only_upload(self):
        scan, cleanup, upload = self.steps[-3:]
        self.assertTrue(scan["run"].endswith('tools.check_staging_candidate "$RUNNER_TEMP/candidate" /dev/shm/test-root'))
        self.assertNotIn("if", scan)
        self.assertNotIn("continue-on-error", scan)
        self.assertEqual(cleanup["if"], "always()")
        self.assertEqual(cleanup["run"], "rm -f -- /dev/shm/test-root/seed /dev/shm/test-root/TEST-{initrd,system,secure-boot}.key")
        self.assertNotIn("if", upload)
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))


@unittest.skipUnless(shutil.which("openssl"), "requires openssl")
class CandidateImage(uki_fixture.ProductionSet):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        uki_fixture.setUpModule()

    def test_signed_set_passes_installer_preflight_only_with_staging(self):
        inputs = self.staging_inputs()
        root = Path(inputs["usr_record"])
        root.write_text(json.dumps(dict(json.loads(root.read_bytes()), snapshot="20261023T210712Z")))
        code, shown = self.sign_command(keys=self.staging_subject_keys(), inputs=inputs, name="TEST-staging")
        self.assertEqual(code, 0, shown)
        directory = Path(self.out)
        for src, dst in ((root, "rootfs-build.json"), (self.usr, "usr.erofs"), (self.usr_verity, "usr.verity"),
                         (inputs["initrd"], "initrd.img"), (inputs["root_key"], "root-key.json")):
            shutil.copyfile(src, directory / dst)
        for role in ROLES:
            key = role.replace("-", "_")
            shutil.copyfile(self.key(key, "test.crt"), directory / f"TEST-{role}.crt")
            shutil.copyfile(self.key(key, "pub"), directory / f"TEST-{role}.pub")
        signed = check_uki(directory, signed=True)
        uki.verify(directory / "TEST-staging.efi", signed, self.public(), directory / "TEST-secure-boot.crt",
                   run=self.tools)
        signed.pop("signed")
        self.assertEqual(signed, check_uki(directory, signed=False))
        write_manifest(directory)
        marker = directory / "TEST-manifest.json"
        manifest = json.loads(marker.read_bytes())
        self.assertIs(manifest["test_only"], True)
        self.assertEqual(manifest["variant"], "staging")
        self.assertEqual(set(manifest["test_certificates"]), {f"TEST-{role}.crt" for role in ROLES})
        self.assertFalse(any(name.endswith(".key") for name in manifest["files"]))
        paths = [str(directory / name) for name in INSTALL_INPUTS]
        accepted, _ = run_installer_step1(self.d, uki_fixture.USRHASH, str(marker), "1", paths)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        refused, _ = run_installer_step1(self.d, uki_fixture.USRHASH, str(marker), "0", paths)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("--staging", refused.stderr)
        marker.unlink()
        shutil.copyfile(self.key("system", "crt"), directory / "TEST-system.crt")
        with self.assertRaisesRegex(ValueError, "requires three TEST certificates"):
            write_manifest(directory)
        self.assertFalse(marker.exists())

    def test_embedded_initrd_and_usrhash_must_match_the_retained_files(self):
        record = self.build(name="TEST-staging")
        directory = Path(self.out)
        initrd = directory / "initrd.img"
        original = Path(self.inputs["initrd"]).read_bytes()
        initrd.write_bytes(original)
        check_uki(directory, signed=False)
        initrd.write_bytes(b"different archive")
        with self.assertRaisesRegex(ValueError, "different initrd"):
            check_uki(directory, signed=False)
        initrd.write_bytes(original)

        image = directory / "TEST-staging.unsigned.efi"
        changed = image.read_bytes().replace(record["usr_roothash"].encode(), b"0" * 64)
        image.write_bytes(changed)
        record["unsigned_sha256"] = uki.sha256(changed)
        (directory / "TEST-staging.record.json").write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "command line differs"):
            check_uki(directory, signed=False)


class CandidateScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private = tempfile.TemporaryDirectory()
        cls.addClassCleanup(private.cleanup)
        cls.seed = bytes(range(32))
        cls.private = Path(private.name)
        (cls.private / "seed").write_bytes(cls.seed)
        for role in ("initrd", "system", "secure-boot"):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            (cls.private / f"TEST-{role}.key").write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cls.needles = private_needles(cls.private)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.archive = self.directory / "usr.erofs"

    def test_each_signing_key_and_private_fingerprint_block_upload(self):
        initrd = self.directory / "initrd.img"
        for role in ("initrd", "system", "secure-boot"):
            with self.subTest(role=role):
                pem = (self.private / f"TEST-{role}.key").read_bytes()
                der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
                for value in (pem, der, base64.b64encode(der), hashlib.sha256(pem).digest(),
                              hashlib.sha256(der).hexdigest().encode()):
                    initrd.write_bytes(gzip.compress(uki.cmdline_initrd_prefix(value)))
                    with self.assertRaisesRegex(ValueError, "private key material"):
                        check_candidate(self.directory, self.needles)

    def test_public_signing_keys_pass(self):
        for role in ROLES:
            pem = (self.private / f"TEST-{role}.key").read_bytes()
            public = serialization.load_pem_private_key(pem, password=None).public_key()
            (self.directory / f"TEST-{role}.pub").write_bytes(public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        check_candidate(self.directory, self.needles)

    def test_bare_literal_in_a_program_passes(self):
        self.archive.write_bytes(b"\x7fELF\0unsafe audit metadata\0PRIVATE KEY\0")
        check_candidate(self.directory, self.needles)

    def test_pem_payload_in_a_binary_fails(self):
        payload = base64.b64encode(b"fixture data only" * 6)
        for label in (b"PRIVATE KEY", b"RSA PRIVATE KEY", b"OPENSSH PRIVATE KEY"):
            with self.subTest(label=label):
                self.archive.write_bytes(b"\0-----BEGIN " + label + b"-----\r\n" + payload[:64] + b"\r\n"
                                         + payload[64:] + b"\r\n-----END " + label + b"-----\n")
                with self.assertRaisesRegex(ValueError, "private key material"):
                    check_candidate(self.directory, self.needles)

    def test_private_bytes_and_fingerprint_in_any_file_fail(self):
        self.archive.write_bytes(b"clean")
        for raw in (self.seed, hashlib.sha256(self.seed).digest()):
            for value in (raw, raw.hex().encode(), base64.b64encode(raw)):
                (self.directory / "SHA256SUMS").write_bytes(b"x" * 4095 + value + b"\0")
                with self.assertRaisesRegex(ValueError, "private key material"):
                    check_candidate(self.directory, self.needles)

    def test_escaped_pem_and_armored_blocks_fail(self):
        for header in (b"RSA PRIVATE KEY", b"PGP PRIVATE KEY BLOCK"):
            for newline in (br"\n", br"\r\n", b"\n"):
                with self.subTest(header=header, newline=newline):
                    self.archive.write_bytes(b"-----BEGIN " + header + b"-----" + newline * 2 + b"YWJjZA==" + newline)
                    with self.assertRaisesRegex(ValueError, "private key material"):
                        check_candidate(self.directory, self.needles)

    def test_compressed_initrd_after_early_cpio(self):
        path = self.directory / "initrd.img"
        prefix = uki.cmdline_initrd_prefix(b"quiet") + bytes(8)
        for compress in (gzip.compress, lzma.compress):
            with self.subTest(compress=compress):
                path.write_bytes(prefix + compress(uki.cmdline_initrd_prefix(b"clean")))
                check_candidate(self.directory, self.needles)
                for raw in (self.seed, hashlib.sha256(self.seed).digest()):
                    path.write_bytes(prefix + compress(uki.cmdline_initrd_prefix(raw)))
                    with self.assertRaisesRegex(ValueError, "private key material"):
                        check_candidate(self.directory, self.needles)

    def rootfs_with_member(self, name, contents):
        path = self.directory / "rootfs.tar"
        member = tarfile.TarInfo("usr/share/" + name)
        member.size = len(contents)
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(contents))
        return path

    def test_compressed_rootfs_member(self):
        payload = base64.b64encode(self.seed)
        cases = [
            ("example.gz", gzip.compress(payload), "private key material"),
            ("example.xz", lzma.compress(payload), "private key material"),
            ("example.bz2", bz2.compress(payload), "private key material"),
            ("example.bin", gzip.compress(payload), "private key material"),
        ]
        try:
            from compression import zstd
        except ImportError:
            # Even a valid empty frame must be refused without a decoder.
            empty_frame = b"\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00"
            cases.append(("example", empty_frame, "cannot scan zstd rootfs member"))
        else:
            cases.append(("example", zstd.compress(payload), "private key material"))
        for name, contents, error in cases:
            with self.subTest(name=name):
                path = self.rootfs_with_member(name, contents)
                # Small compressed frames can contain the literal payload. Exercise
                # the member scan independently of the raw tar scan.
                with self.assertRaisesRegex(ValueError, error):
                    scan_rootfs(path, self.needles)

    def test_rootfs_member_unpack_limit(self):
        with mock.patch.object(uki, "MAX_UNPACKED", 64):
            self.rootfs_with_member("example", bz2.compress(bytes(64)))
            check_candidate(self.directory, self.needles)
            self.rootfs_with_member("example", bz2.compress(bytes(65)))
            with self.assertRaisesRegex(ValueError, "compressed rootfs member too large"):
                check_candidate(self.directory, self.needles)
