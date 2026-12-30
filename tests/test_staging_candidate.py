"""Dispatch, signing, installation inputs and key checks for the TEST candidate."""
import base64
import bz2
import contextlib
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

import tools.check_staging_candidate as checker

from deploy.baremetal import uki
from tests import test_baremetal_uki as uki_fixture
from tests.test_baremetal_install_host import run_installer_step1
from tools.check_staging_candidate import HIT_LIMIT, Hits, _dpkg_pass, check_candidate, check_uki, private_needles, rootfs_package_notes, scan_rootfs
from tools.staging_manifest import INSTALL_INPUTS, ROLES, write_manifest

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"

# Base64 filler for the DER-shaped fixtures: all base64 characters, a digit among the
# first 40, and long enough that each prefix below plus the filler gives 64 characters.
DER_FILLER = b"9aB2cD3eF4gH5iJ6kL7mN8oP0qR1sT2uV3wX4yZ5A6b7C8d9E0f1G2h3I4j5K6l7M8n9"


def der_line(prefix):
    """A 64-character DER-shaped line: a real key-format prefix, then base64 filler."""
    return (prefix + DER_FILLER)[:64]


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
        expected = ("TEST-{role} key PEM (raw)", "TEST-{role} key DER PKCS8 (raw)",
                    "TEST-{role} key DER PKCS8 (base64)", "sha256 of TEST-{role} key PEM (raw)",
                    "sha256 of TEST-{role} key DER PKCS8 (hex)")
        for role in ("initrd", "system", "secure-boot"):
            with self.subTest(role=role):
                pem = (self.private / f"TEST-{role}.key").read_bytes()
                der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
                for what, value in zip(expected, (pem, der, base64.b64encode(der),
                                                  hashlib.sha256(pem).digest(),
                                                  hashlib.sha256(der).hexdigest().encode())):
                    initrd.write_bytes(gzip.compress(uki.cmdline_initrd_prefix(value)))
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    message = str(caught.exception)
                    # WHERE: the compressed stream index; WHAT: which key and in which form.
                    self.assertIn("initrd.img stream 1", message)
                    self.assertNotIn("cpio entry", message)
                    self.assertIn(what.format(role=role), message)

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
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                if label == b"OPENSSH PRIVATE KEY":
                    # Not in the fixed vocabulary: the block is still refused, reported with
                    # the fixed fallback.
                    expected = "other PRIVATE KEY label"
                else:
                    expected = label.decode("ascii")
                self.assertIn("usr.erofs: PEM private key block (%s)" % expected,
                              str(caught.exception))

    def test_private_bytes_and_fingerprint_in_any_file_fail(self):
        self.archive.write_bytes(b"clean")
        for label, raw in (("seed", self.seed), ("sha256 of seed", hashlib.sha256(self.seed).digest())):
            for value, form in ((raw, "raw"), (raw.hex().encode(), "hex"), (base64.b64encode(raw), "base64")):
                (self.directory / "SHA256SUMS").write_bytes(b"x" * 4095 + value + b"\0")
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                self.assertIn("SHA256SUMS: %s (%s)" % (label, form), str(caught.exception))

    def test_escaped_pem_and_armored_blocks_fail(self):
        shown = {b"RSA PRIVATE KEY": "RSA PRIVATE KEY",
                 b"PGP PRIVATE KEY BLOCK": "PGP PRIVATE KEY BLOCK"}
        for header in (b"RSA PRIVATE KEY", b"PGP PRIVATE KEY BLOCK"):
            for newline in (br"\n", br"\r\n", b"\n"):
                with self.subTest(header=header, newline=newline):
                    self.archive.write_bytes(b"-----BEGIN " + header + b"-----" + newline * 2 + b"YWJjZA==" + newline)
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    self.assertIn("usr.erofs: PEM private key block (%s)" % shown[header], str(caught.exception))

    def test_pem_header_without_a_line_break_after_it_fails(self):
        # A compiled program may store a key as concatenated C strings: the header is
        # directly followed by base64, or separated from it by spaces or tabs, and the
        # block's lines may end in CR LF. The run is DER-shaped. Each is refused and named
        # with the fixed label.
        for header, line, linebreak, expected in (
                (b"EC PRIVATE KEY", der_line(b"MHcCAQEEI"), b"\n", "EC PRIVATE KEY"),
                (b"PRIVATE KEY", der_line(b"MIIEvQIBADAN"), b"\r\n", "PRIVATE KEY"),
                (b"RSA PRIVATE KEY", der_line(b"MIIEowIBAAKC"), b"\n", "RSA PRIVATE KEY"),
                (b"PRIVATE KEY", der_line(b"MC4CAQAwBQYDK2Vw"), b"\n", "PRIVATE KEY")):
            for separator in (b"", b" ", b"\t"):
                with self.subTest(header=header, separator=separator, linebreak=linebreak):
                    self.archive.write_bytes(b"-----BEGIN " + header + b"-----" + separator + line
                                             + linebreak + DER_FILLER[:64] + linebreak + b"-----END " + header
                                             + b"-----" + linebreak)
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    self.assertIn("usr.erofs: PEM private key block (%s)" % expected, str(caught.exception))

    def test_base64_of_plain_data_glued_to_the_header_is_not_a_hit(self):
        # A long run that starts with M but decodes to plain data is not key-shaped:
        # base64 of ordinary bytes after a header is not refused, with any ending.
        payload = base64.b64encode(b"0123456789abcdef" * 3)  # 64 base64 chars, no padding
        for tail in (b"\n", b"\x00", b'"', b",", b")", b"\\",
                     b"-----END EC PRIVATE KEY-----", b""):
            with self.subTest(tail=tail):
                self.archive.write_bytes(b"-----BEGIN EC PRIVATE KEY-----" + payload + tail)
                check_candidate(self.directory, self.needles)

    def test_harmless_candidates_cannot_fill_the_cap(self):
        # A long stretch of candidates that are not key-shaped counts nothing and does
        # not truncate the scan: a real key as a glued key-shaped block in a later tar
        # member is still refused and named, and the run is not marked truncated.
        harmless = b"".join(b"-----BEGIN PRIVATE KEY-----\x00harmlessidentifier%03d\x00" % i
                            for i in range(300))
        glued = (b"-----BEGIN RSA PRIVATE KEY-----"
                 + base64.b64encode(b"\x30\x82\x04\xa4\x02\x01\x00" + bytes(range(41))) + b"\x00")
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for name, contents in (("usr/share/one/notes.bin", harmless),
                                   ("usr/share/two/notes.bin", glued)):
                member = tarfile.TarInfo(name)
                member.size = len(contents)
                archive.addfile(member, io.BytesIO(contents))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("PEM private key block (RSA PRIVATE KEY)", message)
        self.assertNotIn("more hits not listed", message)

    def test_one_line_pem_block_glued_to_realistic_key_lines_fails(self):
        # Real key formats, glued to the header: EC, PKCS8, RSA and Ed25519 PKCS8, each a
        # 64-character DER-shaped line, ended by every terminator the glued rule admits --
        # a line break, a NUL byte, a double quote, a comma, a closing parenthesis, a
        # backslash, the closing header, or end of data.
        for header, line in (
                (b"EC PRIVATE KEY", der_line(b"MHcCAQEEI")),
                (b"PRIVATE KEY", der_line(b"MIIEvQIBADAN")),
                (b"RSA PRIVATE KEY", der_line(b"MIIEowIBAAKC")),
                (b"PRIVATE KEY", der_line(b"MC4CAQAwBQYDK2Vw"))):
            for tail in (b"\n", b"\x00", b'"', b",", b")", b"\\",
                         b"-----END EC PRIVATE KEY-----", b""):
                with self.subTest(line=line[:9], tail=tail):
                    self.archive.write_bytes(b"-----BEGIN " + header + b"-----" + line + tail)
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    self.assertIn("usr.erofs: PEM private key block (%s)" % header.decode("ascii"),
                                  str(caught.exception))

    def test_glued_der_shaped_line_fails(self):
        # A compiled program may store the whole key on one line: the header glued to the
        # start of a PKCS8 SEQUENCE (0x30 0x82 0x04 0xa4 0x02 0x01 0x00) in base64, ended
        # by every terminator the candidate admits -- a line break, a NUL byte, a double
        # quote, a comma, a closing parenthesis, a backslash, the closing header, or end
        # of data.
        line = base64.b64encode(b"\x30\x82\x04\xa4\x02\x01\x00" + bytes(range(41)))
        for tail in (b"\n", b"\x00", b'"', b",", b")", b"\\",
                     b"-----END EC PRIVATE KEY-----", b""):
            with self.subTest(tail=tail):
                self.archive.write_bytes(b"-----BEGIN EC PRIVATE KEY-----" + line + tail)
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                self.assertIn("usr.erofs: PEM private key block (EC PRIVATE KEY)", str(caught.exception))

    def test_short_glued_first_line_of_a_key_fails(self):
        # The first line of a key may be only 16 characters: the Ed25519 PKCS8 prefix
        # "MC4CAQAwBQYDK2Vw" decodes to a SEQUENCE starting with an INTEGER, so the glued
        # key is refused even with such a short first line.
        self.archive.write_bytes(b"-----BEGIN PRIVATE KEY-----MC4CAQAwBQYDK2Vw\n"
                                 b"BgNVHREEODAEgYEA\x00")
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        self.assertIn("usr.erofs: PEM private key block (PRIVATE KEY)", str(caught.exception))

    def test_thirty_two_char_glued_first_line_fails(self):
        # A first line of 32 base64 characters (24 decoded bytes) still shows the DER
        # shape, so the glued key is refused.
        line = base64.b64encode(b"\x30\x82\x04\xa4\x02\x01\x00" + bytes(range(17)))
        self.archive.write_bytes(b"-----BEGIN PRIVATE KEY-----" + line + b"\nrest of key here\x00")
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        self.assertIn("usr.erofs: PEM private key block (PRIVATE KEY)", str(caught.exception))

    def test_glued_openssh_key_fails(self):
        # An OpenSSH key is not DER: its base64 body starts with the openssh-key-v1
        # magic. The glued block is refused, named with the fixed fallback label.
        body = b"openssh-key-v1\x00" + b"\x00" * 16
        self.archive.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----" + base64.b64encode(body) + b"\x00")
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        self.assertIn("usr.erofs: PEM private key block (other PRIVATE KEY label)", str(caught.exception))

    def test_implausible_pgp_packet_length_is_not_a_hit(self):
        # A run that decodes to a PGP packet tag carrying an implausible length (far
        # outside 20-65535 bytes) is not a secret-key packet, not a hit.
        self.archive.write_bytes(b"-----BEGIN PGP PRIVATE KEY BLOCK-----\x00loggingEnabledByDefault\x00")
        check_candidate(self.directory, self.needles)

    def test_glued_pgp_new_format_lengths_fail_under_a_pgp_header(self):
        # The new-format 0xC5 secret-key packet: a two-octet length (192-223 plus the
        # next byte, plus 192 -- here encoding 210) and a five-octet length (a 0xFF
        # followed by a four-octet big-endian length), then version 4. Each is
        # refused under a PGP header, glued or after one NUL.
        two_octet = base64.b64encode(b"\xc5\xc0\x12\x04\x65\x00\x00\x00\x13\x05\x2b\x81" + bytes(36))
        five_octet = base64.b64encode(b"\xc5\xff\x00\x00\x00\x3e\x04\x65\x00\x00\x00\x13\x05" + bytes(35))
        for line in (two_octet, five_octet):
            for separator in (b"", b"\x00"):
                with self.subTest(line=line[:4], separator=separator):
                    self.archive.write_bytes(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"
                                             + separator + line + b"\x00")
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    self.assertIn("usr.erofs: PEM private key block (PGP PRIVATE KEY BLOCK)",
                                  str(caught.exception))

    def test_later_header_does_not_flag_an_earlier_candidate(self):
        # The PGP decision reads only the header the candidate itself matched, up to the
        # start of its run: a PGP header later in the file does not flag a run under a
        # non-PGP header, even if that run decodes to a PGP-like byte.
        self.archive.write_bytes(b"-----BEGIN PRIVATE KEY-----\x00lastBlockChecksum\x00"
                                 b"-----BEGIN PGP PUBLIC KEY BLOCK-----\x00")
        check_candidate(self.directory, self.needles)

    def test_pgp_tag_bytes_after_a_non_pgp_header_are_not_hits(self):
        # The packet-tag test applies only under a PGP header: runs that decode to a
        # PGP-like first byte after any other header are not key data.
        for run in (b"loadPrivateKeyFromFile", b"lib/ssl/private/keys", b"lowercaseletters"):
            with self.subTest(run=run):
                self.archive.write_bytes(b"-----BEGIN PRIVATE KEY-----\x00" + run + b"\x00")
                check_candidate(self.directory, self.needles)

    def test_glued_encrypted_pkcs8_fails(self):
        # The real start of an encrypted PKCS8 block, whose first element is the
        # algorithm SEQUENCE holding the OID directly (30 82 05 2d 30 57 06 09 2a 86
        # 48 86 ..), under an ENCRYPTED PRIVATE KEY header: glued, or after a NUL,
        # and ended by each terminator the candidate admits, it is refused and named
        # with the fixed label.
        line = base64.b64encode(b"\x30\x82\x05\x2d\x30\x57\x06\x09\x2a\x86\x48\x86" + bytes(range(12, 48)))
        for separator in (b"", b"\x00"):
            for tail in (b"\n", b"\x00", b'"', b",", b")", b"\\",
                         b"-----END ENCRYPTED PRIVATE KEY-----", b""):
                with self.subTest(separator=separator, tail=tail):
                    self.archive.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
                                             + separator + line + tail)
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    self.assertIn("usr.erofs: PEM private key block (ENCRYPTED PRIVATE KEY)",
                                  str(caught.exception))

    def test_glued_encrypted_pkcs8_long_form_inner_sequence_fails(self):
        # An encrypted PKCS8 block whose algorithm SEQUENCE carries a long-form
        # length (30 81 91 06 09 ..), the real start 30 82 05 68 30 81 91 06 09 2a
        # 86 48 86 f7 0d 01 05 0d: under an ENCRYPTED PRIVATE KEY header, glued or
        # after one NUL, and ended by each terminator the candidate admits, it is
        # refused and named with the fixed label.
        line = base64.b64encode(b"\x30\x82\x05\x68\x30\x81\x91\x06\x09\x2a\x86\x48\x86"
                                b"\xf7\x0d\x01\x05\x0d" + bytes(range(18, 48)))
        for separator in (b"", b"\x00"):
            for tail in (b"\n", b"\x00", b'"', b",", b")", b"\\",
                         b"-----END ENCRYPTED PRIVATE KEY-----", b""):
                with self.subTest(separator=separator, tail=tail):
                    self.archive.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
                                             + separator + line + tail)
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    self.assertIn("usr.erofs: PEM private key block (ENCRYPTED PRIVATE KEY)",
                                  str(caught.exception))

    def test_encrypted_pkcs8_without_an_oid_is_not_a_hit(self):
        # The same long-form bytes with the OID tag replaced by a NULL tag (no OID
        # inside the algorithm SEQUENCE) is not key-shaped, not a hit.
        line = base64.b64encode(b"\x30\x82\x05\x68\x30\x81\x91\x05" + bytes(range(11, 48)))
        self.archive.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\x00" + line + b"\x00")
        check_candidate(self.directory, self.needles)

    def test_glued_pbes1_encrypted_pkcs8_fails(self):
        # Older encrypted PKCS8 (PBES1) carries a 28-byte algorithm SEQUENCE
        # (30 1c 06 0a ..): the inner short-form floor is 0x0a, so the real start
        # 30 82 01 a6 30 1c 06 0a 2a 86 48 86 f7 0d 01 0c 01 03 (base64
        # MIIBpjAcBgoqhkiG9w0BDAED) is refused under an ENCRYPTED PRIVATE KEY
        # header, glued or after one NUL.
        line = base64.b64encode(b"\x30\x82\x01\xa6\x30\x1c\x06\x0a\x2a\x86\x48\x86"
                                b"\xf7\x0d\x01\x0c\x01\x03" + bytes(range(18, 48)))
        for separator in (b"", b"\x00"):
            with self.subTest(separator=separator):
                self.archive.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
                                         + separator + line + b"\x00")
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                self.assertIn("usr.erofs: PEM private key block (ENCRYPTED PRIVATE KEY)",
                              str(caught.exception))

    def test_glued_pgp_secret_key_packet_fails_only_under_a_pgp_header(self):
        # A real-shaped OpenPGP secret-key packet (tag 0x95, its two-octet length,
        # version 4) is refused under a PGP header and not refused, the same bytes,
        # under any other: the packet-tag test applies only where such a packet lives.
        body = base64.b64encode(b"\x95\x03\xbe\x04" + bytes(range(20)))
        for header, refused in ((b"PGP PRIVATE KEY BLOCK", True), (b"PRIVATE KEY", False)):
            with self.subTest(header=header):
                self.archive.write_bytes(b"-----BEGIN " + header + b"-----" + body + b"\n")
                if refused:
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    self.assertIn("usr.erofs: PEM private key block (PGP PRIVATE KEY BLOCK)", str(caught.exception))
                else:
                    check_candidate(self.directory, self.needles)

    def test_all_zero_der_is_not_a_key_start(self):
        # "MDAwMDAwMDAwMDAw" is twelve ASCII zeros: a SEQUENCE whose first element is
        # another all-zero SEQUENCE, no INTEGER version, no OID -- not a plausible key
        # start, not a hit.
        self.archive.write_bytes(b"-----BEGIN EC PRIVATE KEY-----MDAwMDAwMDAwMDAw\x00")
        check_candidate(self.directory, self.needles)

    def test_real_key_starts_are_key_shaped(self):
        # The DER starts of the key formats the scan must catch: RSA and PKCS8
        # (30 82 .. 02 01 00), EC (30 77 02 01 01), Ed25519 PKCS8 (30 2e 02 01 00),
        # and encrypted PKCS8 (30 82 .. 30 .. 06 ..: the OID directly inside the
        # algorithm SEQUENCE). Each glued to the header is refused and named.
        starts = (b"\x30\x82\x04\xa4\x02\x01\x00", b"\x30\x77\x02\x01\x01",
                  b"\x30\x2e\x02\x01\x00", b"\x30\x82\x05\x2d\x30\x57\x06\x09\x2a\x86\x48\x86")
        for start in starts:
            with self.subTest(start=start[:4].hex()):
                line = base64.b64encode(start + bytes(range(len(start), 48)))
                self.archive.write_bytes(b"-----BEGIN PRIVATE KEY-----" + line + b"\x00")
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                self.assertIn("usr.erofs: PEM private key block (PRIVATE KEY)", str(caught.exception))

    def test_non_key_shaped_glued_runs_are_not_hits(self):
        # A run that starts like key data on the surface but decodes to other things is
        # not refused: "M" + "A"s decodes to a SEQUENCE header without an INTEGER or
        # SEQUENCE first element, and identifiers glued to the header either carry no
        # 16-character base64 run or do not decode to key data.
        for content in (b"-----BEGIN PRIVATE KEY-----M" + b"A" * 39 + b"0AAA\x00",
                        b"-----BEGIN PRIVATE KEY-----MyKeyHandlerFunc\x00",
                        b"-----BEGIN PGP PRIVATE KEY BLOCK-----b3Base64LikeName\x00",
                        b"-----BEGIN EC PRIVATE KEY-----lQpg_keyid_thing\x00"):
            with self.subTest(content=content):
                self.archive.write_bytes(content)
                check_candidate(self.directory, self.needles)

    def test_one_line_pem_block_glued_with_separators_fails(self):
        # The key may sit in the C string after the header's own NUL terminator, and spaces
        # may separate the header from the key; a line break before the key is the other
        # spelling. Each is refused and named with the fixed label.
        der = base64.b64encode(b"\x30\x82\x04\xa4\x02\x01\x00" + bytes(range(41)))
        for content in (b"-----BEGIN EC PRIVATE KEY-----\x00" + der + b"\x00",
                        b"-----BEGIN EC PRIVATE KEY----- " + der + b"\n",
                        b"-----BEGIN EC PRIVATE KEY-----\n" + der + b"\x00"):
            with self.subTest(content=content):
                self.archive.write_bytes(content)
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                self.assertIn("usr.erofs: PEM private key block (EC PRIVATE KEY)", str(caught.exception))

    def test_glued_branch_refuses_short_runs_and_prose(self):
        # Ordinary text over a header is not key data: none of these is a hit -- prose or a
        # symbol glued to the header, a run that is too short, digitless, or not starting
        # with M, and a short line after a line break.
        for content in (b"Expected -----BEGIN PRIVATE KEY----- header\x00",
                        b"Missing -----BEGIN PRIVATE KEY----- marker\n",
                        b"-----BEGIN PRIVATE KEY----- see RFC 5958\x00",
                        b"-----BEGIN PRIVATE KEY-----ABCDEFGHIJKLMNO\x00",
                        b"Insert -----BEGIN PRIVATE KEY----- programmatically.\x00",
                        b"-----BEGIN PRIVATE KEY-----\x00InvalidPasswordException\x00",
                        b"-----BEGIN PRIVATE KEY----- Misconfiguration\x00",
                        b"-----BEGIN PRIVATE KEY-----\x00/usr/lib/ssl/private\x00",
                        b"-----BEGIN PRIVATE KEY-----\nREDACTED\x00"):
            with self.subTest(content=content):
                self.archive.write_bytes(content)
                check_candidate(self.directory, self.needles)

    def test_long_whitespace_run_after_the_header_is_bounded(self):
        # A huge run of spaces after the header must not slow the scan down: the whitespace
        # runs in the new branch are bounded (the old line-break rule keeps its own), and
        # this is not a hit. The scan completing is the assertion.
        self.archive.write_bytes(b"-----BEGIN PRIVATE KEY-----" + b" " * 200000 + b"x")
        check_candidate(self.directory, self.needles)

    def test_pem_label_of_a_header_without_a_line_break(self):
        # Base64 glued to the closing dashes: the label is still the fixed header name and
        # never carries base64.
        for raw, expected in (
                (b"-----BEGIN EC PRIVATE KEY-----MHcCAQEEIAfixturebase64data\n", "EC PRIVATE KEY"),
                (b"-----BEGIN PRIVATE KEY----- MIIBIGEDCAfixturedata\n", "PRIVATE KEY"),
                (b"-----BEGIN RSA PRIVATE KEY-----\tMIIBIGEDCAfixturedata\n", "RSA PRIVATE KEY"),
                (b"-----BEGIN PGP PRIVATE KEY BLOCK-----MHcCAQEEIAfixturedata\n", "PGP PRIVATE KEY BLOCK")):
            with self.subTest(expected=expected):
                self.assertEqual(checker.pem_label(raw, 0), expected)

    def test_header_followed_by_non_base64_is_not_a_hit(self):
        # The bare words, a header over "!!", and a header over plain English words are not
        # PEM blocks: the base64 start and end rule still applies, so none is a hit.
        for content in (b"\x7fELF\0unsafe audit metadata\0PRIVATE KEY\0",
                        b"-----BEGIN PRIVATE KEY-----!!\n",
                        b"-----BEGIN PRIVATE KEY----- the quick brown fox\n"):
            with self.subTest(content=content):
                self.archive.write_bytes(content)
                check_candidate(self.directory, self.needles)

    def test_compressed_initrd_after_early_cpio(self):
        path = self.directory / "initrd.img"
        prefix = uki.cmdline_initrd_prefix(b"quiet") + bytes(8)
        for compress in (gzip.compress, lzma.compress):
            with self.subTest(compress=compress):
                path.write_bytes(prefix + compress(uki.cmdline_initrd_prefix(b"clean")))
                check_candidate(self.directory, self.needles)
                for label, raw in (("seed (raw)", self.seed),
                                   ("sha256 of seed (raw)", hashlib.sha256(self.seed).digest())):
                    path.write_bytes(prefix + compress(uki.cmdline_initrd_prefix(raw)))
                    with self.assertRaises(ValueError) as caught:
                        check_candidate(self.directory, self.needles)
                    message = str(caught.exception)
                    self.assertIn("initrd.img stream 1", message)
                    self.assertNotIn("cpio entry", message)
                    self.assertIn(label, message)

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
            ("example.gz", gzip.compress(payload), "gzip"),
            ("example.xz", lzma.compress(payload), "xz"),
            ("example.bz2", bz2.compress(payload), "bzip2"),
            ("example.bin", gzip.compress(payload), "gzip"),
        ]
        try:
            from compression import zstd
        except ImportError:
            # Even a valid empty frame must be refused without a decoder.
            empty_frame = b"\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00"
            cases.append(("example", empty_frame, None))
        else:
            cases.append(("example", zstd.compress(payload), "zstd"))
        for name, contents, kind in cases:
            with self.subTest(name=name):
                path = self.rootfs_with_member(name, contents)
                # Small compressed frames can contain the literal payload. Exercise
                # the member scan independently of the raw tar scan.
                hits = Hits()
                if kind is None:
                    with self.assertRaisesRegex(ValueError, "cannot scan zstd rootfs member"):
                        scan_rootfs(path, self.needles, hits)
                else:
                    # WHERE: the member path and how it was compressed; WHAT: which form of
                    # which key matched inside it. The stored frame may itself hold the
                    # payload, so a (raw) line for the same member is expected too.
                    scan_rootfs(path, self.needles, hits)
                    self.assertIn(("rootfs.tar member usr/share/%s (%s)" % (name, kind),
                                   "seed (base64)", "usr/share/%s" % name), hits.entries)
                    for place, _what, _member in hits.entries:
                        self.assertTrue(place.startswith("rootfs.tar member usr/share/%s (" % name), place)

    def test_rootfs_member_unpack_limit(self):
        with mock.patch.object(uki, "MAX_UNPACKED", 64):
            self.rootfs_with_member("example", bz2.compress(bytes(64)))
            check_candidate(self.directory, self.needles)
            self.rootfs_with_member("example", bz2.compress(bytes(65)))
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
            # The error is refused fail-closed, named by its type only.
            self.assertIn("scan error (type only): ValueError", str(caught.exception))

    def test_refusal_names_where_and_what(self):
        # A planted hit: the member path, how it was compressed, which key form matched,
        # and no owning package (this tar carries no dpkg data).
        self.rootfs_with_member("leak.gz", gzip.compress(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member usr/share/leak.gz (gzip): seed (raw)", message)
        self.assertIn("; no owning package", message)

    def test_refusal_message_carries_no_needle_bytes_or_encodings(self):
        # The refusal may name WHERE and WHAT; never the matched bytes, their hex, or their
        # base64.
        self.rootfs_with_member("leak.gz", gzip.compress(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        # The needles are value -> label; the needle values are the keys (bytes).
        for needle in self.needles:
            self.assertNotIn(needle, message.encode("utf-8"))
            self.assertNotIn(needle.hex(), message.lower())
            self.assertNotIn(base64.b64encode(needle).rstrip(b"="), message.encode("utf-8"))

    def rootfs_with_package(self, info_prefix, stored, altered=False):
        # A hit member owned by a fake package, with the package's dpkg records under the
        # given info directory: the image's /usr/lib/sysimage, or the older /var/lib.
        member_name = "usr/share/doc/fakepkg/README.gz"
        member = tarfile.TarInfo(member_name)
        member.size = len(stored)
        md5 = hashlib.md5(stored, usedforsecurity=False).hexdigest()
        if altered:
            md5 = ("0" if md5[0] != "0" else "1") + md5[1:]
        listing = b"/usr/share/doc/fakepkg/README.gz\n"
        md5sums = md5.encode("ascii") + b"  usr/share/doc/fakepkg/README.gz\n"
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(stored))
            for name, content in ((info_prefix + "fakepkg.list", listing),
                                  (info_prefix + "fakepkg.md5sums", md5sums)):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        return path

    def test_rootfs_hit_names_owning_package_and_md5sums_verdict(self):
        # The dpkg database lives under /usr in the image and under /var in older trees;
        # both locations must be read from the tar itself.
        stored = gzip.compress(self.seed)
        for prefix in ("./usr/lib/sysimage/dpkg/info/", "./var/lib/dpkg/info/"):
            with self.subTest(prefix=prefix):
                self.rootfs_with_package(prefix, stored)
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                message = str(caught.exception)
                self.assertIn("rootfs.tar member usr/share/doc/fakepkg/README.gz (gzip): seed (raw)", message)
                self.assertIn("; package fakepkg, matches its md5sums", message)
        # An altered copy no longer matches the package's record.
        self.rootfs_with_package("./usr/lib/sysimage/dpkg/info/", stored, altered=True)
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member usr/share/doc/fakepkg/README.gz (gzip): seed (raw)", message)
        self.assertIn("; package fakepkg, differs from its md5sums", message)

    def test_refusal_lists_every_hit_in_one_run(self):
        members = [
            ("usr/share/one/leak.gz", gzip.compress(b"-----BEGIN RSA PRIVATE KEY-----\r\nYWJjZA==\r\n")),
            ("usr/share/two/leak.gz", gzip.compress(self.seed)),
        ]
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for name, content in members:
                member = tarfile.TarInfo(name)
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member usr/share/one/leak.gz (gzip): PEM private key block (RSA PRIVATE KEY)",
                      message)
        self.assertIn("rootfs.tar member usr/share/two/leak.gz (gzip): seed (raw)", message)

    def test_needles_name_every_material_and_form(self):
        # Each material (sampled on one role) and each form, raw and sha256 of it, is named.
        labels = set(self.needles.values())
        materials = ("seed", "TEST-initrd key PEM", "TEST-initrd key DER PKCS8",
                     "TEST-initrd key DER traditional", "TEST-initrd key private number d",
                     "TEST-initrd key private number p", "TEST-initrd key private number q")
        for material in materials:
            for form in ("raw", "hex", "HEX", "base64"):
                self.assertIn("%s (%s)" % (material, form), labels)
                self.assertIn("sha256 of %s (%s)" % (material, form), labels)

    def raw_member_with_package(self, stored, info_prefix="./usr/lib/sysimage/dpkg/info/"):
        # A plain (uncompressed) member owned by a fake package, with the package's dpkg
        # records under the given info directory.
        member_name = "usr/share/doc/fakepkg/plain.bin"
        member = tarfile.TarInfo(member_name)
        member.size = len(stored)
        md5 = hashlib.md5(stored, usedforsecurity=False).hexdigest()
        listing = b"/usr/share/doc/fakepkg/plain.bin\n"
        md5sums = md5.encode("ascii") + b"  usr/share/doc/fakepkg/plain.bin\n"
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(stored))
            for name, content in ((info_prefix + "fakepkg.list", listing),
                                  (info_prefix + "fakepkg.md5sums", md5sums)):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        return path

    def test_raw_member_hit_reports_member_owner_and_md5(self):
        # A plain file reports its member path, "raw", its owner and the md5 verdict, and
        # is not listed twice for the whole-file hit that holds the same bytes.
        self.raw_member_with_package(self.seed)
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        line = ("rootfs.tar member usr/share/doc/fakepkg/plain.bin (raw): seed (raw); "
                "package fakepkg, matches its md5sums")
        self.assertEqual(message.count(line), 1)
        # No de-duplication: the whole-file hit that holds the same bytes is listed too.
        self.assertIn("rootfs.tar (whole file): seed (raw)", message)

    def test_names_are_escaped(self):
        # A member name carrying non-printable bytes is not printed in escaped form: the
        # whole name is withheld. A fully printable name is printed, its ':' escaped so it
        # can never start with "::".
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for name in ("bad\nname::error::\u00e9", "ok::name"):
                member = tarfile.TarInfo(name)
                member.size = len(self.seed)
                archive.addfile(member, io.BytesIO(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member <name withheld: non-printable bytes> (raw): seed (raw)",
                      message)
        self.assertIn("rootfs.tar member ok\\x3a\\x3aname (raw): seed (raw)", message)
        self.assertNotIn("bad\nname", message)

    def test_non_printable_name_is_not_printed_escaped(self):
        # A member name carrying non-printable, non-NUL, non-'/' bytes (the seed is the
        # member CONTENT, never the name): no escaped form of the name is printed at all --
        # the whole name is withheld. A NUL in a tar member name cannot be relied on to
        # survive the archive, so the name is fixed.
        member = tarfile.TarInfo("usr/\u00e9\u0001\u007fkey.bin")
        member.size = len(self.seed)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member <name withheld: non-printable bytes> (raw): seed (raw)",
                      message)
        self.assertNotIn("\\x", message)

        # Second case: the name carries the seed's raw bytes with every NUL and '/' replaced,
        # so it is deterministic through the archive and the needle-form comparison runs
        # against a name built from the seed itself.
        raw = self.seed.replace(b"\x00", b"X").replace(b"/", b"X")
        member = tarfile.TarInfo("usr/" + raw.decode("latin-1") + ".bin")
        member.size = len(self.seed)
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member <name withheld: non-printable bytes> (raw): seed (raw)",
                      message)
        self.assertNotIn("\\x", message)

    def test_package_lookup_indexes_only_hit_paths(self):
        # A .list full of unrelated entries: the dpkg pass reads the data to answer the hit
        # paths only -- the hit's record is kept, nothing else is indexed.
        member = tarfile.TarInfo("usr/share/doc/fakepkg/plain.bin")
        member.size = len(self.seed)
        lines = ["/usr/share/doc/fakepkg/plain.bin"]
        lines += ["/usr/lib/python3/dist-packages/pkg%d/mod%d.py" % (i, i)
                  for i in range(2000)]
        list_data = ("\n".join(lines) + "\n").encode("ascii")
        list_member = tarfile.TarInfo("var/lib/dpkg/info/fakepkg.list")
        list_member.size = len(list_data)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            archive.addfile(list_member, io.BytesIO(list_data))
        data = _dpkg_pass(path, {"usr/share/doc/fakepkg/plain.bin"})
        self.assertEqual(data["seen"]["var"], {"usr/share/doc/fakepkg/plain.bin": [("fakepkg", True)]})
        self.assertEqual(data["seen"]["sysimage"], {})
        self.assertEqual(len(data["path_count"]), 1)
        self.assertEqual(data["md5_digests"],
                         {"usr/share/doc/fakepkg/plain.bin":
                          hashlib.md5(self.seed, usedforsecurity=False).hexdigest()})

    def test_many_owners_keep_at_most_8_records(self):
        # 500 distinct stems all list the hit path: at most 8 owner records are kept, and
        # the rest are reported as "and N more packages list this path".
        hit_path = "usr/share/doc/fakepkg/plain.bin"
        member = tarfile.TarInfo(hit_path)
        member.size = len(self.seed)
        line = ("/%s\n" % hit_path).encode("ascii")
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            for i in range(500):
                list_member = tarfile.TarInfo("var/lib/dpkg/info/pkg%d.list" % i)
                list_member.size = len(line)
                archive.addfile(list_member, io.BytesIO(line))
        data = _dpkg_pass(path, {hit_path})
        entries = data["seen"]["var"][hit_path]
        self.assertEqual(entries, [("pkg%d" % i, True) for i in range(8)])
        # 492 omitted stems are more than the per-path memory: the count is the lower
        # bound of what was remembered.
        self.assertEqual(len(data["omitted"]["var"][hit_path]), 64)
        self.assertTrue(data["omitted_capped"]["var"][hit_path])
        notes, unkept = rootfs_package_notes(path, [hit_path])
        note = notes[hit_path]
        for i in range(8):
            self.assertIn("pkg%d" % i, note)
        self.assertIn("and at least 64 more packages list this path", note)
        self.assertEqual(unkept, 0)

    def test_md5sums_records_capped_with_owners(self):
        # 500 distinct nonempty .md5sums files naming one hit, placed BEFORE the owning
        # .list: the kept stems stay at most 8 (from both kinds together), and the right
        # owner's verdict is shown.
        hit_path = "usr/share/doc/fakepkg/plain.bin"
        hit_md5 = hashlib.md5(self.seed, usedforsecurity=False).hexdigest()
        zero_md5 = "0" * 32
        member = tarfile.TarInfo(hit_path)
        member.size = len(self.seed)
        owner_record = ("%s  %s\n" % (hit_md5, hit_path)).encode("ascii")
        owner_record_member = tarfile.TarInfo("var/lib/dpkg/info/fakepkg.md5sums")
        owner_record_member.size = len(owner_record)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            archive.addfile(owner_record_member, io.BytesIO(owner_record))
            for i in range(1, 500):
                other = ("%s  %s\n" % (zero_md5, hit_path)).encode("ascii")
                other_member = tarfile.TarInfo("var/lib/dpkg/info/pkg%d.md5sums" % i)
                other_member.size = len(other)
                archive.addfile(other_member, io.BytesIO(other))
            listing = ("/%s\n" % hit_path).encode("ascii")
            list_member = tarfile.TarInfo("var/lib/dpkg/info/fakepkg.list")
            list_member.size = len(listing)
            archive.addfile(list_member, io.BytesIO(listing))
        data = _dpkg_pass(path, {hit_path})
        # The owner's stem is kept (seen in both a .md5sums and the .list, counted once)
        # and upgraded to the owner; 7 of the other packages fill the rest of the cap.
        self.assertEqual(data["seen"]["var"][hit_path],
                         [("fakepkg", True)] + [("pkg%d" % i, False) for i in range(1, 8)])
        self.assertEqual(len(data["omitted"]["var"][hit_path]), 64)
        self.assertTrue(data["omitted_capped"]["var"][hit_path])
        recorded = [stem for stem, package in data["records"]["var"].items()
                    if hit_path in package]
        self.assertEqual(len(recorded), 8)
        self.assertIn("fakepkg", recorded)
        notes, unkept = rootfs_package_notes(path, [hit_path])
        note = notes[hit_path]
        self.assertIn("package fakepkg, matches its md5sums", note)
        self.assertIn("also listed by pkg1, pkg2, pkg3, pkg4, pkg5, pkg6, pkg7", note)
        self.assertIn("and at least 64 more packages list this path", note)
        self.assertEqual(unkept, 0)

    def test_package_lookup_global_budget(self):
        # More distinct records than the global budget, across .list and .md5sums for hit
        # paths: at most Dpkg_BUDGET are stored, the rest are only counted, and the report
        # says so -- the refusal itself is unchanged.
        from tools.check_staging_candidate import Dpkg_BUDGET
        sets = 60  # 60 hit paths x (1 count + 1 digest + 8 stems + 8 records) = 1080 attempts
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for i in range(sets):
                hit_path = "usr/share/doc/sets/thing%d.bin" % i
                member = tarfile.TarInfo(hit_path)
                member.size = len(self.seed)
                archive.addfile(member, io.BytesIO(self.seed))
                for suffix in "abcdefgh":
                    stem = "set%d-%s" % (i, suffix)
                    listing = ("/%s\n" % hit_path).encode("ascii")
                    list_member = tarfile.TarInfo("var/lib/dpkg/info/%s.list" % stem)
                    list_member.size = len(listing)
                    archive.addfile(list_member, io.BytesIO(listing))
                    record = ("0" * 32 + "  %s\n" % hit_path).encode("ascii")
                    record_member = tarfile.TarInfo("var/lib/dpkg/info/%s.md5sums" % stem)
                    record_member.size = len(record)
                    archive.addfile(record_member, io.BytesIO(record))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("package details incomplete: 80 more records not kept", message)
        data = _dpkg_pass(path, {"usr/share/doc/sets/thing%d.bin" % i for i in range(sets)})
        stored = 0
        for per_location in data["seen"].values():
            for entries in per_location.values():
                stored += len(entries)
        for per_location in data["records"].values():
            for package in per_location.values():
                stored += len(package)
        stored += len(data["path_count"]) + len(data["md5_digests"])
        self.assertEqual(stored, Dpkg_BUDGET)
        self.assertEqual(data["unkept"], sets * 18 - Dpkg_BUDGET)

    def test_omitted_stem_seen_in_both_files_counts_once(self):
        # Nine packages, each with a .list and a .md5sums naming the hit: the 9th is
        # omitted, and -- seen in both its .list and its .md5sums -- it counts once.
        hit_path = "usr/share/doc/fakepkg/plain.bin"
        zero_md5 = "0" * 32
        member = tarfile.TarInfo(hit_path)
        member.size = len(self.seed)
        listing = ("/%s\n" % hit_path).encode("ascii")
        record = ("%s  %s\n" % (zero_md5, hit_path)).encode("ascii")
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            for i in range(9):
                stem = "pkg%d" % i
                list_member = tarfile.TarInfo("var/lib/dpkg/info/%s.list" % stem)
                list_member.size = len(listing)
                archive.addfile(list_member, io.BytesIO(listing))
                record_member = tarfile.TarInfo("var/lib/dpkg/info/%s.md5sums" % stem)
                record_member.size = len(record)
                archive.addfile(record_member, io.BytesIO(record))
        data = _dpkg_pass(path, {hit_path})
        self.assertEqual(len(data["omitted"]["var"][hit_path]), 1)
        self.assertNotIn(hit_path, data["omitted_capped"]["var"])
        notes, _ = rootfs_package_notes(path, [hit_path])
        note = notes[hit_path]
        self.assertIn("and 1 more packages list this path", note)
        self.assertNotIn("at least", note)

    def test_lookup_budget_over_many_paths(self):
        # 200 hit paths x 4 packages each: more stored records than the global budget.
        # At most the budget is stored, and the refusal carries the incomplete line.
        from tools.check_staging_candidate import Dpkg_BUDGET
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for i in range(200):
                hit_path = "usr/s%03d.bin" % i
                member = tarfile.TarInfo(hit_path)
                member.size = len(self.seed)
                archive.addfile(member, io.BytesIO(self.seed))
                for suffix in "abcd":
                    stem = "p%03d-%s" % (i, suffix)
                    listing = ("/%s\n" % hit_path).encode("ascii")
                    list_member = tarfile.TarInfo("var/lib/dpkg/info/%s.list" % stem)
                    list_member.size = len(listing)
                    archive.addfile(list_member, io.BytesIO(listing))
                    record = ("0" * 32 + "  %s\n" % hit_path).encode("ascii")
                    record_member = tarfile.TarInfo("var/lib/dpkg/info/%s.md5sums" % stem)
                    record_member.size = len(record)
                    archive.addfile(record_member, io.BytesIO(record))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("package details incomplete: 1000 more records not kept", message)
        data = _dpkg_pass(path, {"usr/s%03d.bin" % i for i in range(200)})
        stored = 0
        for per_location in data["seen"].values():
            for entries in per_location.values():
                stored += len(entries)
        for per_location in data["records"].values():
            for package in per_location.values():
                stored += len(package)
        for per_location in data["omitted"].values():
            for stems in per_location.values():
                stored += len(stems)
        stored += len(data["path_count"]) + len(data["md5_digests"])
        self.assertLessEqual(stored, Dpkg_BUDGET)
        self.assertEqual(data["unkept"], 200 * 10 - Dpkg_BUDGET)

    def test_dropped_owner_reports_lookup_incomplete(self):
        # Eight checksum-only stems fill the per-path cap before the owning .list arrives:
        # the owner is omitted, so the note says the lookup is incomplete, not that no
        # package owns the path.
        hit_path = "usr/share/doc/fakepkg/plain.bin"
        zero_md5 = "0" * 32
        member = tarfile.TarInfo(hit_path)
        member.size = len(self.seed)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            for i in range(8):
                record = ("%s  %s\n" % (zero_md5, hit_path)).encode("ascii")
                record_member = tarfile.TarInfo("var/lib/dpkg/info/pkg%d.md5sums" % i)
                record_member.size = len(record)
                archive.addfile(record_member, io.BytesIO(record))
            listing = ("/%s\n" % hit_path).encode("ascii")
            list_member = tarfile.TarInfo("var/lib/dpkg/info/fakepkg.list")
            list_member.size = len(listing)
            archive.addfile(list_member, io.BytesIO(listing))
        notes, _ = rootfs_package_notes(path, [hit_path])
        self.assertEqual(notes[hit_path], "ownership unknown (lookup incomplete)")

    def test_record_without_digest_reports_unavailable(self):
        # The checksum record is kept, but the member's digest was skipped by the budget:
        # the note says the comparison is unavailable, not that there is no record.
        zero_md5 = "0" * 32
        paths = ("usr/a.bin", "usr/b.bin", "usr/c.bin")
        listing = ("/%s\n" % paths[2]).encode("ascii")
        record = ("%s  %s\n" % (zero_md5, paths[2])).encode("ascii")
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for name in paths[:2]:
                member = tarfile.TarInfo(name)
                member.size = len(self.seed)
                archive.addfile(member, io.BytesIO(self.seed))
            list_member = tarfile.TarInfo("var/lib/dpkg/info/fakepkg.list")
            list_member.size = len(listing)
            archive.addfile(list_member, io.BytesIO(listing))
            record_member = tarfile.TarInfo("var/lib/dpkg/info/fakepkg.md5sums")
            record_member.size = len(record)
            archive.addfile(record_member, io.BytesIO(record))
            member = tarfile.TarInfo(paths[2])
            member.size = len(self.seed)
            archive.addfile(member, io.BytesIO(self.seed))
        with mock.patch.object(checker, "Dpkg_BUDGET", 6):
            notes, unkept = rootfs_package_notes(path, list(paths))
        self.assertEqual(notes[paths[2]], "package fakepkg, checksum comparison unavailable")
        self.assertEqual(notes[paths[0]], "no owning package")
        self.assertEqual(notes[paths[1]], "no owning package")
        self.assertEqual(unkept, 2)

    def test_unusable_files_keep_no_per_stem_storage(self):
        # 500 unusable dpkg files (oversized under a small cap): no per-stem storage is
        # kept at all -- only the per-location counter.
        hit_path = "usr/share/doc/fakepkg/plain.bin"
        member = tarfile.TarInfo(hit_path)
        member.size = len(self.seed)
        line = ("/%s\n" % hit_path).encode("ascii")
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            for i in range(500):
                list_member = tarfile.TarInfo("var/lib/dpkg/info/pkg%d.list" % i)
                list_member.size = len(line)
                archive.addfile(list_member, io.BytesIO(line))
        with mock.patch.object(checker, "Dpkg_MAX", 10):
            data = _dpkg_pass(path, {hit_path})
        self.assertEqual(data["unknown_count"]["var"], 500)
        self.assertEqual(data["unknown_count"]["sysimage"], 0)
        self.assertNotIn("unknown", data)

    def test_package_lookup_keeps_only_hit_package_records(self):
        # One hit plus 500 unrelated empty .md5sums files: the records map holds only the
        # hit's package -- a record is created lazily on the first wanted row, so a package
        # with no hit path leaves no record at all.
        hit_path = "usr/share/doc/fakepkg/plain.bin"
        hit_md5 = hashlib.md5(self.seed, usedforsecurity=False).hexdigest()
        record = ("%s  %s\n" % (hit_md5, hit_path)).encode("ascii")
        member = tarfile.TarInfo(hit_path)
        member.size = len(self.seed)
        record_member = tarfile.TarInfo("var/lib/dpkg/info/fakepkg.md5sums")
        record_member.size = len(record)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            for i in range(500):
                empty = tarfile.TarInfo("var/lib/dpkg/info/pkg%d.md5sums" % i)
                empty.size = 0
                archive.addfile(empty, io.BytesIO(b""))
            archive.addfile(record_member, io.BytesIO(record))
        data = _dpkg_pass(path, {hit_path})
        self.assertEqual(data["records"]["var"], {"fakepkg": {hit_path: hit_md5}})
        self.assertEqual(data["records"]["sysimage"], {})

    def test_pem_label_containing_a_needle_is_reported_fixed(self):
        # The BEGIN label carries the seed in uppercase hex: the block is reported with the
        # fixed "other" label, and the needle's bytes never reach the message.
        header = "-----BEGIN " + self.seed.hex().upper() + " PRIVATE KEY-----\n"
        self.archive.write_bytes((header + "YWJjZA==\n").encode("ascii"))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("usr.erofs: PEM private key block (other PRIVATE KEY label)", message)
        self.assertNotIn(self.seed.hex().upper(), message)
        self.assertNotIn(self.seed.hex(), message)

    def test_hit_collection_caps_at_limit(self):
        (self.directory / "many.bin").write_bytes((b"x" * 16 + self.seed) * 500)
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertEqual(message.count("\n  many.bin: seed (raw)"), HIT_LIMIT)
        self.assertIn("more hits not listed", message)
        self.assertLessEqual(len(message.splitlines()), HIT_LIMIT + 2)

    def test_later_oversize_member_keeps_earlier_hits(self):
        with mock.patch.object(uki, "MAX_UNPACKED", 64):
            path = self.directory / "rootfs.tar"
            with tarfile.open(path, "w") as archive:
                for name, content in (("a/leak.gz", gzip.compress(self.seed)),
                                      ("b/big.bz2", bz2.compress(bytes(65)))):
                    member = tarfile.TarInfo(name)
                    member.size = len(content)
                    archive.addfile(member, io.BytesIO(content))
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
            message = str(caught.exception)
            self.assertIn("rootfs.tar member a/leak.gz (gzip): seed (raw)", message)
            self.assertIn("scan error (type only): ValueError", message)

    def test_dpkg_data_larger_than_8_mib_is_not_used(self):
        path = self.directory / "rootfs.tar"
        member = tarfile.TarInfo("usr/share/doc/fakepkg/plain.bin")
        member.size = len(self.seed)
        listing = b"/usr/share/doc/fakepkg/plain.bin\n"
        too_big = b"0" * (8 * 1024 * 1024 + 1)
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
            info = tarfile.TarInfo("./usr/lib/sysimage/dpkg/info/fakepkg.list")
            info.size = len(listing)
            archive.addfile(info, io.BytesIO(listing))
            md5s = tarfile.TarInfo("./usr/lib/sysimage/dpkg/info/fakepkg.md5sums")
            md5s.size = len(too_big)
            archive.addfile(md5s, io.BytesIO(too_big))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member usr/share/doc/fakepkg/plain.bin (raw): seed (raw)", message)
        self.assertIn("package fakepkg, no md5sums record", message)

    def test_duplicate_member_gets_no_md5_verdict(self):
        path = self.directory / "rootfs.tar"
        member_name = "usr/share/doc/fakepkg/README.gz"
        md5 = hashlib.md5(self.seed, usedforsecurity=False).hexdigest()
        listing = b"/usr/share/doc/fakepkg/README.gz\n"
        md5sums = md5.encode("ascii") + b"  usr/share/doc/fakepkg/README.gz\n"
        with tarfile.open(path, "w") as archive:
            for content in (self.seed, b"clean"):
                member = tarfile.TarInfo(member_name)
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
            info = tarfile.TarInfo("./usr/lib/sysimage/dpkg/info/fakepkg.list")
            info.size = len(listing)
            archive.addfile(info, io.BytesIO(listing))
            md5s = tarfile.TarInfo("./usr/lib/sysimage/dpkg/info/fakepkg.md5sums")
            md5s.size = len(md5sums)
            archive.addfile(md5s, io.BytesIO(md5sums))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        line = ("rootfs.tar member usr/share/doc/fakepkg/README.gz (raw): seed (raw); "
                "duplicate member, md5 verdict not given")
        self.assertEqual(message.count(line), 1)

    def test_scan_error_with_empty_message_refuses(self):
        # Fail closed: a scan that dies with an empty message (MemoryError) must still
        # refuse, named by its type only.
        initrd = self.directory / "initrd.img"
        initrd.write_bytes(gzip.compress(uki.cmdline_initrd_prefix(b"clean")))
        with mock.patch.object(uki, "read", side_effect=MemoryError()):
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertNotIn("private key material", message)
        self.assertIn("scan error (type only): MemoryError", message)

    def test_member_name_carrying_a_needle_is_withheld(self):
        # A member name carrying the seed in hex and a 40-char hex run: the message prints
        # the withheld marker and no needle form at all.
        run = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        name = "usr/leak-%s-%s.bin" % (self.seed.hex(), run)
        member = tarfile.TarInfo(name)
        member.size = len(self.seed)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member usr/leak-<withheld>-<long run withheld>.bin (raw): seed (raw)",
                      message)
        for needle in self.needles:
            for form in (needle.hex(), needle.hex().upper(),
                         base64.b64encode(needle).decode("ascii")):
                self.assertNotIn(form, message)
            if needle.isascii():
                self.assertNotIn(needle.decode("ascii"), message)

    def test_each_planted_form_is_detected_and_named(self):
        # Detection is by the planted bytes, not by the label: each form of the seed, planted
        # exactly, is refused and named as that form.
        for value, form in ((self.seed, "seed (raw)"),
                            (self.seed.hex().encode("ascii"), "seed (hex)"),
                            (self.seed.hex().upper().encode("ascii"), "seed (HEX)"),
                            (base64.b64encode(self.seed), "seed (base64)")):
            with self.subTest(form=form):
                self.archive.write_bytes(value)
                with self.assertRaises(ValueError) as caught:
                    check_candidate(self.directory, self.needles)
                self.assertIn("usr.erofs: %s" % form, str(caught.exception))

    def test_base64_run_withheld_per_path_component(self):
        # A 24-character base64 run in one component is withheld; an ordinary path of short
        # components is shown in full, separators and all.
        component = "a1b2c3d4e5f6g7h8i9j0kLmN"
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for name in ("usr/" + component + ".bin", "usr/share/doc/fakepkg/README.gz"):
                member = tarfile.TarInfo(name)
                member.size = len(self.seed)
                archive.addfile(member, io.BytesIO(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member usr/<long run withheld>.bin (raw): seed (raw)", message)
        self.assertIn("rootfs.tar member usr/share/doc/fakepkg/README.gz (raw): seed (raw)", message)
        self.assertNotIn(component, message)

    def test_raw_ascii_needle_with_colon_in_name_is_withheld(self):
        # A raw ASCII needle with a colon in a member name is withheld against the ORIGINAL
        # name, before escaping, so its escaped form is never printed.
        needle = b"AB:CD"
        needles = dict(self.needles)
        needles[needle] = "planted needle (raw)"
        member = tarfile.TarInfo("usr/%s.txt" % needle.decode("ascii"))
        member.size = len(self.seed)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
        with self.assertRaises(ValueError) as caught:
            check_candidate(self.directory, needles)
        message = str(caught.exception)
        self.assertIn("rootfs.tar member usr/<withheld>.txt (raw): seed (raw)", message)
        self.assertNotIn("AB:CD", message)
        self.assertNotIn("AB\\x3aCD", message)

    def test_sparse_member_gets_no_raw_member_place(self):
        # A sparse member (TarInfo.issparse()) stores fewer blocks than its size, so its raw
        # member place is not attributed; the whole-file scan still covers its stored bytes.
        member = tarfile.TarInfo("usr/holey.bin")
        member.size = len(self.seed)
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            archive.addfile(member, io.BytesIO(self.seed))
        with mock.patch.object(tarfile.TarInfo, "issparse", return_value=True):
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertNotIn("rootfs.tar member", message)
        self.assertIn("rootfs.tar (whole file): seed (raw)", message)


class ExceptedSelfTestBlocks(unittest.TestCase):
    # The one narrow exception, with a fake path and digest patched over the
    # constants: no real library is needed.

    FAKE_PATH = "usr/lib/fake/libexcepted.so.1"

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
        # A line-break PEM block shaped like a real RSA key start.
        self.block = (b"-----BEGIN RSA PRIVATE KEY-----\r\n"
                      + base64.b64encode(b"\x30\x82\x04\xa4\x02\x01\x00" + bytes(range(41))) + b"\r\n"
                      + b"-----END RSA PRIVATE KEY-----\r\n")

    def tar_with_members(self, members):
        path = self.directory / "rootfs.tar"
        with tarfile.open(path, "w") as archive:
            for name, contents in members:
                member = tarfile.TarInfo(name)
                member.size = len(contents)
                archive.addfile(member, io.BytesIO(contents))
        return path

    def patched(self, content, path=None, digest=None):
        # The fake path, and the content's own digest unless a digest is given:
        # the digest constant is what the scanner compares against.
        return mock.patch.multiple(checker, EXCEPTED_PATH=path or self.FAKE_PATH,
                                   EXCEPTED_SHA256=digest or hashlib.sha256(content).hexdigest())

    def test_excepted_member_passes_and_is_reported(self):
        # A member at the excepted path with the pinned digest, holding two PEM
        # blocks, passes, and one excepted line per excepted file is printed.
        content = self.block + self.block
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content)])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                check_candidate(self.directory, self.needles)
        line = ("excepted: %s sha256 %s: 2 self-test PEM blocks (published library test keys)"
                % (self.FAKE_PATH, hashlib.sha256(content).hexdigest()))
        self.assertIn(line, out.getvalue())

    def test_same_path_different_digest_is_refused(self):
        content = self.block + self.block
        with self.patched(content, digest="f" * 64):
            self.tar_with_members([(self.FAKE_PATH, content)])
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        self.assertIn("rootfs.tar member %s (raw): PEM private key block (RSA PRIVATE KEY)" % self.FAKE_PATH,
                      str(caught.exception))

    def test_same_digest_other_path_is_refused(self):
        content = self.block + self.block
        with self.patched(content):
            self.tar_with_members([("usr/lib/fake/libother.so.1", content)])
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        self.assertIn("rootfs.tar member usr/lib/fake/libother.so.1 (raw): PEM private key block (RSA PRIVATE KEY)",
                      str(caught.exception))

    def test_more_blocks_than_the_max_is_refused(self):
        # More than EXCEPTED_MAX_BLOCKS PEM blocks in the excepted member: not
        # excepted, refused.
        content = self.block * 13
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content)])
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        self.assertIn("rootfs.tar member %s (raw): PEM private key block (RSA PRIVATE KEY)" % self.FAKE_PATH,
                      str(caught.exception))

    def test_same_block_bytes_in_another_member_is_refused(self):
        # The excepted member is excepted, but the same block bytes in another
        # member are not: refused.
        content = self.block + self.block
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content),
                                   ("usr/lib/fake/libcopy.so.1", self.block)])
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        self.assertIn("rootfs.tar member usr/lib/fake/libcopy.so.1 (raw): PEM private key block (RSA PRIVATE KEY)",
                      str(caught.exception))

    def test_raw_copy_of_an_excepted_block(self):
        content = self.block + self.block
        digest = hashlib.sha256(content).hexdigest()
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content)])
            # A raw file holding the exact bytes of one excepted block: its PEM
            # hit is excepted, and the run passes with the excepted line printed.
            (self.directory / "copy.bin").write_bytes(self.block)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                check_candidate(self.directory, self.needles)
            self.assertIn("excepted: copy.bin sha256 %s: 1 self-test PEM blocks (published library test keys)"
                          % digest, out.getvalue())
        # One changed byte in the block: not an excepted span, refused as today.
        changed = self.block.replace(b"MII", b"XII", 1)
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content)])
            (self.directory / "copy.bin").write_bytes(changed)
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        self.assertIn("copy.bin: PEM private key block (RSA PRIVATE KEY)", str(caught.exception))

    def test_needle_in_the_excepted_member_is_refused(self):
        # Our key material inside the excepted member is never excepted, even
        # though its PEM blocks are: refused, naming the needle.
        content = self.block + self.block + self.seed
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content)])
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        self.assertIn("rootfs.tar member %s (raw): seed (raw)" % self.FAKE_PATH, str(caught.exception))

    def test_excepted_copies_cannot_hide_a_foreign_block(self):
        # 250 raw copies of an excepted block followed by one foreign PEM block:
        # the copies count nowhere (no cap, no truncation), and the foreign block
        # is still found, named, and refused.
        content = self.block + self.block
        foreign = (b"-----BEGIN EC PRIVATE KEY-----\r\n"
                   + base64.b64encode(b"\x30\x77\x02\x01\x01" + bytes(range(4, 48))) + b"\r\n"
                   + b"-----END EC PRIVATE KEY-----\r\n")
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content)])
            (self.directory / "copies.bin").write_bytes(self.block * 250 + foreign)
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        message = str(caught.exception)
        self.assertIn("copies.bin: PEM private key block (EC PRIVATE KEY)", message)
        self.assertNotIn("more hits not listed", message)

    def test_foreign_block_sharing_the_first_line_is_refused(self):
        # A foreign block that shares the header and first base64 line of an
        # excepted block but differs later: the recorded span runs through the
        # END line, so the copy does not match: refused.
        content = self.block + self.block
        first_line = self.block.split(b"\r\n")[1]
        foreign = (b"-----BEGIN RSA PRIVATE KEY-----\r\n"
                   + first_line + b"\r\n"
                   + base64.b64encode(b"\x30\x82\x04\xa5\x02\x01\x01" + bytes(range(41, 85))) + b"\r\n"
                   + b"-----END RSA PRIVATE KEY-----\r\n")
        with self.patched(content):
            self.tar_with_members([(self.FAKE_PATH, content)])
            (self.directory / "foreign.bin").write_bytes(foreign)
            with self.assertRaises(ValueError) as caught:
                check_candidate(self.directory, self.needles)
        self.assertIn("foreign.bin: PEM private key block (RSA PRIVATE KEY)", str(caught.exception))
