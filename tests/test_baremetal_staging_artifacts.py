"""regalia-kms-dx7.15: deploy/baremetal/image/build-staging-artifacts.sh, the repeatable TEST build of the
staging host's artifacts. Nothing here builds an image (that is the builders' job, and it needs root and the
network): the test holds the SCRIPT'S STRUCTURE. It calls the same builders e2e/unlock-boot-qemu.sh calls
(build-rootfs.sh for the /usr image and the rootfs record, build-initrd.sh for the initrd, uki.py build and sign
for the UKI); it refuses, by its own extracted check, a UKI whose usrhash is not the rootfs record's root hash;
and it writes the manifest its extracted writer writes, with the sha256 of every file and the usrhash. Nothing it
makes may be mistaken for a production image or key: every file carries TEST in its name, the manifest is marked
test_only and names the TEST certificates, and no option builds another variant. The staging run sheet's own
pinned steps are held the same way, against their text: the day-1 install command, which passes the set's marker
and the staging word, the TEST lockout authorization made and escrowed before the day, the TPM lockout policy
set and verified before any further reboot, and the hand-run recount, which gives its lock back itself and whose
lock the operator checks before the sync starts again."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "deploy", "baremetal", "image", "build-staging-artifacts.sh")
QEMU = os.path.join(REPO, "e2e", "unlock-boot-qemu.sh")
SHEET = os.path.join(REPO, "deploy", "baremetal", "STAGING-RUN.md")
LOCKOUT = os.path.join(REPO, "deploy", "baremetal", "tpm-lockout.sh")


def text(path):
    with open(path) as f:
        return f.read()


def block(text, begin, end):
    """The lines strictly between the two marker comment lines, as one bash snippet."""
    lines = text.splitlines(keepends=True)
    out, on = [], False
    for line in lines:
        if line.strip() == begin:
            on = True
            continue
        if line.strip() == end:
            on = False
            continue
        if on:
            out.append(line)
    snippet = "".join(out)
    assertTrue(snippet.strip(), "no block between %s and %s" % (begin, end))
    return snippet


def array(script, name):
    """The bash array named NAME, from its NAME=( line to the line that closes it."""
    lines = script.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith(name + "="):
            start = i
            break
    assertTrue(start is not None, "no array named %s in the script" % name)
    body = []
    for line in lines[start:]:
        body.append(line)
        if line.rstrip().endswith(")"):
            break
    return "\n".join(body)


def run_block(snippet, *args):
    """Run an extracted block as bash with the given $1..$n (never the whole script: no build, no root)."""
    return subprocess.run(["bash", "-c", snippet, "__", *args], capture_output=True, text=True)


def assertTrue(cond, msg):
    assert cond, msg


class TheScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = text(SCRIPT)
        cls.qemu = text(QEMU)

    def test_it_is_bash_the_builder_environment_expects(self):
        self.assertTrue(self.script.startswith("#!/usr/bin/env bash"), "no bash shebang")
        for want in ("set -euo pipefail", "export LC_ALL=C TZ=UTC"):
            self.assertIn(want, self.script, "missing %r" % want)

    def test_it_passes_a_syntax_check(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("no bash on this machine")
        proc = subprocess.run([bash, "-n", SCRIPT], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, "bash -n: %s" % proc.stderr)

    def test_it_calls_the_same_builders_as_the_qemu_job(self):
        # the /usr image and the rootfs record: build-rootfs.sh (the QEMU job's verity case boots its output)
        self.assertIn("deploy/baremetal/image/build-rootfs.sh", self.script)
        self.assertIn("build-rootfs.sh", self.qemu)
        # the initrd: the same builder, and the QEMU job's --e2e recorder never reaches a host's initrd
        self.assertIn("deploy/baremetal/initrd/build-initrd.sh", self.script)
        self.assertIn("build-initrd.sh --e2e", self.qemu)
        for line in self.script.splitlines():
            if "deploy/baremetal/initrd/build-initrd.sh" in line and "=" in line:
                self.assertNotIn("--e2e", line, "the host's initrd is the production one, not the e2e recorder's")
        # the UKI: uki.py build and sign, as the QEMU job's uki_image runs them
        for want in ("deploy.baremetal.uki build", "deploy.baremetal.uki sign"):
            self.assertIn(want, self.script, "missing %r" % want)
            self.assertIn(want, self.qemu, "the QEMU job runs %r" % want)
        # the same inputs the QEMU job gives uki.py, so the same checks apply to the same files
        for flag in ("--usr-record", "--initrd-build", "--root-key", "--unlock-client",
                     "--pcrpkey", "--second-record", "--initrd-inventory", "--linux-package", "--stub-package"):
            self.assertIn(flag, self.script, "missing %r" % flag)
            self.assertIn(flag, self.qemu, "the QEMU job gives %r" % flag)
        # the TEST keys, made the way the QEMU job makes its own
        self.assertIn("openssl genrsa", self.script)
        self.assertIn("openssl genrsa", self.qemu)

    def test_the_sign_gets_no_build_only_input(self):
        # uki.py's sign parser has no --linux-package, --stub-package or --unlock-client (they are on build
        # alone: the verified package archives, the client build compiled into the initrd): a sign given them
        # is refused by argparse before it signs, after the long builds. build takes them; sign takes the
        # shared inputs only.
        shared = array(self.script, "UKI_IN")
        build_only = array(self.script, "UKI_BUILD_ONLY")
        for flag in ("--linux-package", "--stub-package", "--unlock-client"):
            self.assertIn(flag, build_only, "the build-only inputs hold no %r" % flag)
            self.assertNotIn(flag, shared, "%s is build-only: uki.py's sign has none of them" % flag)
        # the real command lines only: the script's usage comment also names "build" and "sign", and letting
        # it match would assert about a comment, not a command
        builds = [line for line in self.script.splitlines()
                  if "deploy.baremetal.uki build" in line and not line.lstrip().startswith("#")]
        signs = [line for line in self.script.splitlines()
                 if "deploy.baremetal.uki sign" in line and not line.lstrip().startswith("#")]
        self.assertEqual(len(builds), 2, "the UKI is built twice (the two slots): two build command lines expected")
        self.assertEqual(len(signs), 1, "the UKI is signed once: one sign command line expected")
        for line in builds:
            self.assertIn("UKI_BUILD_ONLY", line, "the build must take the build-only inputs")
        for line in signs:
            self.assertNotIn("UKI_BUILD_ONLY", line, "the sign must not take the build-only inputs")

    def test_it_records_the_commit_the_builders_check(self):
        self.assertIn("repo_git_check", self.script)
        self.assertIn("rev-parse --verify HEAD", self.script)

    def test_the_usrhash_check_runs_before_the_manifest(self):
        order = [self.script.find("# USRHASH-CHECK-BEGIN"), self.script.find("# MANIFEST-BEGIN")]
        self.assertTrue(all(n >= 0 for n in order), "the markers are missing: %r" % order)
        self.assertTrue(order[0] < order[1], "a refused usrhash must not get a manifest")

    def test_it_runs_the_check_and_the_writer(self):
        # the extracted blocks passing is not the point: the script must RUN them. A dropped call leaves a set
        # with no usrhash check and no manifest, and the blocks would still pass on their own.
        check_call = 'usrhash_check "$OUT/uki/$NAME.signed.json" "$OUT/rootfs/TEST-rootfs-build.json"'
        manifest_call = 'write_manifest "$OUT" "$NAME"'
        self.assertIn(check_call, self.script, "the script never runs the usrhash check")
        self.assertIn(manifest_call, self.script, "the script never runs the manifest writer")
        self.assertTrue(self.script.find(check_call) < self.script.find(manifest_call),
                        "a refused usrhash must not get a manifest: the check call is after the writer call")

    def code(self):
        """The script's lines that run: no comment lines (its header names what it does not do)."""
        return [line for line in self.script.splitlines() if not line.lstrip().startswith("#")]

    def test_it_builds_the_staging_variant_only(self):
        # a production-variant UKI signed with TEST keys is the confusable thing: no option may ask for one
        self.assertFalse([line for line in self.code() if "VARIANT" in line], "the variant is not a choice")
        self.assertFalse([line for line in self.code() if re.search(r"\bproduction\)|--variant\)", line)],
                         "the script still parses a variant")
        rootfs = [line for line in self.code() if "image/build-rootfs.sh" in line]
        self.assertEqual(len(rootfs), 1, "one build-rootfs.sh command line expected")
        self.assertIn("--variant staging", rootfs[0])

    def test_it_refuses_a_variant_option(self):
        # refused while the arguments are read, before the root check: nothing is built, whoever runs this
        for value in ("production", "staging"):
            proc = subprocess.run(["bash", SCRIPT, "--variant", value], capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("unknown argument --variant", proc.stderr)

    def test_the_staging_kernel_word_is_always_on_the_command_line(self):
        assigned = [line for line in self.code() if re.search(r"\bCMDLINE=", line)]
        self.assertEqual(len(assigned), 1, "the command line is set once, with no condition: %r" % assigned)
        self.assertTrue(assigned[0].startswith("CMDLINE="), "the command line is set under a condition")
        self.assertIn(" regalia.staging=1", assigned[0])
        self.assertIn("ConditionKernelCommandLine=regalia.staging=1", text(os.path.join(
            REPO, "deploy", "baremetal", "image", "staging", "regalia-staging-sshd.service")))

    def test_the_builders_outputs_are_renamed_before_they_are_used(self):
        for directory, first_use in (("rootfs", "$OUT/rootfs/TEST-rootfs.tar"), ("initrd", "$OUT/initrd/TEST-initrd.img")):
            call = 'mark_test "$OUT/%s"' % directory
            self.assertIn(call, self.script, "the %s builder's files keep their production names" % directory)
            self.assertIn(first_use, self.script)
            self.assertTrue(self.script.find(call) < self.script.find(first_use))


class TheTestName(unittest.TestCase):
    """The UKI's name and the builders' files, by the script's own extracted blocks: always TEST-, whatever --name says."""

    def test_the_script_takes_the_name_from_the_block(self):
        self.assertIn('NAME="$(test_name "$NAME")"', text(SCRIPT))

    def test_every_name_gets_the_prefix(self):
        snippet = block(text(SCRIPT), "# NAME-BEGIN", "# NAME-END")
        for given in ("staging", "production", "regalia-kms", "test", "TEST", "a" * 43):
            proc = run_block(snippet, given)
            self.assertEqual(proc.returncode, 0, "%r refused: %s" % (given, proc.stderr))
            self.assertEqual(proc.stdout, "TEST-%s\n" % given)

    def test_a_name_that_could_drop_the_prefix_is_refused(self):
        snippet = block(text(SCRIPT), "# NAME-BEGIN", "# NAME-END")
        # a path would leave TEST- on a directory; 44 characters is over uki.py's 48 with the prefix
        for given in ("", "../staging", "x/../staging", "/staging", "..", "-staging", "a b", "a\nb", "a" * 44):
            proc = run_block(snippet, given)
            self.assertNotEqual(proc.returncode, 0, "%r must be refused" % given)
            self.assertEqual(proc.stdout, "")

    def test_the_builders_files_get_the_prefix(self):
        snippet = block(text(SCRIPT), "# MARK-BEGIN", "# MARK-END")
        with tempfile.TemporaryDirectory() as out:
            for name in ("usr.erofs", "rootfs-build.json"):
                with open(os.path.join(out, name), "w") as f:
                    f.write(name)
            proc = run_block(snippet, out)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(sorted(os.listdir(out)), ["TEST-rootfs-build.json", "TEST-usr.erofs"])
            self.assertEqual(text(os.path.join(out, "TEST-usr.erofs")), "usr.erofs")


USRHASH_BEGIN, USRHASH_END = "# USRHASH-CHECK-BEGIN", "# USRHASH-CHECK-END"
MANIFEST_BEGIN, MANIFEST_END = "# MANIFEST-BEGIN", "# MANIFEST-END"
ROOTHASH = "818f19df2e16917a9a05f54eb356a77a324ba0029a772d45e5bca8fd87a5cfd3"
OTHER = ROOTHASH[:-1] + ("0" if ROOTHASH[-1] != "0" else "1")


class TheUsrhashCheck(unittest.TestCase):
    """The check the script runs before the manifest, extracted and run on made-up records: no build."""

    @classmethod
    def setUpClass(cls):
        cls.check = block(text(SCRIPT), USRHASH_BEGIN, USRHASH_END)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def records(self, uki_roothash, cmdline_roothash):
        uki = os.path.join(self.dir.name, "signed.json")
        rootfs = os.path.join(self.dir.name, "rootfs-build.json")
        with open(uki, "w") as f:
            json.dump({"usr_roothash": uki_roothash,
                       "cmdline": "quiet rootflags=x-systemd.device-timeout=0 usrhash=%s" % cmdline_roothash}, f)
        with open(rootfs, "w") as f:
            json.dump({"schema": "regalia.rootfs-build/v1", "commit": "a" * 40, "usr": {"roothash": ROOTHASH}}, f)
        return uki, rootfs

    def test_it_passes_the_matching_set(self):
        uki, rootfs = self.records(ROOTHASH, ROOTHASH)
        proc = run_block(self.check, uki, rootfs)
        self.assertEqual(proc.returncode, 0, "matching usrhash refused: %s%s" % (proc.stdout, proc.stderr))
        self.assertIn(ROOTHASH, proc.stdout)

    def test_it_refuses_a_usrhash_one_digit_away(self):
        uki, rootfs = self.records(OTHER, OTHER)
        proc = run_block(self.check, uki, rootfs)
        self.assertNotEqual(proc.returncode, 0, "a UKI that opens another /usr must be refused")
        self.assertIn("does not match", proc.stdout + proc.stderr)

    def test_it_refuses_a_command_line_that_names_another_usr(self):
        uki, rootfs = self.records(ROOTHASH, OTHER)
        proc = run_block(self.check, uki, rootfs)
        self.assertNotEqual(proc.returncode, 0, "a command line naming another usrhash= must be refused")
        self.assertIn("does not carry exactly", proc.stdout + proc.stderr)

    def test_it_refuses_a_record_without_a_roothash(self):
        uki = os.path.join(self.dir.name, "signed.json")
        rootfs = os.path.join(self.dir.name, "rootfs-build.json")
        with open(uki, "w") as f:
            json.dump({"cmdline": "quiet"}, f)
        with open(rootfs, "w") as f:
            json.dump({"usr": {}}, f)
        proc = run_block(self.check, uki, rootfs)
        self.assertNotEqual(proc.returncode, 0, "a record that names no /usr must be refused")


class TheManifest(unittest.TestCase):
    """The manifest the script writes, extracted and run on a made-up OUT: the sha256 of every file, the usrhash."""

    @classmethod
    def setUpClass(cls):
        cls.manifest = block(text(SCRIPT), MANIFEST_BEGIN, MANIFEST_END)

    FILES = (
        "rootfs/TEST-rootfs.tar", "rootfs/TEST-rootfs-listing.txt", "rootfs/TEST-usr.erofs", "rootfs/TEST-usr.verity",
        "rootfs/TEST-rootfs-build.json",
        "initrd/TEST-initrd.img", "initrd/TEST-regalia-unlock", "initrd/TEST-initrd-build.json",
        "uki/TEST-staging.efi", "uki/TEST-staging.signed.json",
        "keys/TEST-initrd.key", "keys/TEST-initrd.pub", "keys/TEST-initrd.crt",
        "keys/TEST-system.key", "keys/TEST-system.pub", "keys/TEST-system.crt",
        "keys/TEST-secure-boot.key", "keys/TEST-secure-boot.pub", "keys/TEST-secure-boot.crt",
        "linux.deb", "stub.deb", "TEST-cmdline", "TEST-os-release",
    )
    # Debian's own packages, pinned and fetched, not made by the build: they keep their names
    DEBIAN = ("linux.deb", "stub.deb")
    INSTALL_INPUTS = ("rootfs/TEST-usr.erofs", "rootfs/TEST-usr.verity", "rootfs/TEST-rootfs-build.json",
                      "uki/TEST-staging.efi", "uki/TEST-staging.signed.json", "keys/TEST-secure-boot.crt")
    ROLES = ("initrd", "system", "secure-boot")

    def setUp(self):
        if shutil.which("openssl") is None:
            self.skipTest("no openssl on this machine")
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.out = self.dir.name

    def fill(self, variant="staging", subject="/CN=TEST %s key, not for production/"):
        """A made-up OUT: different content per file (a mix-up would change a digest), a rootfs record, and real
        certificates, whose subjects the writer reads."""
        for rel in self.FILES:
            path = os.path.join(self.out, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(("/%s" % rel).encode())
        with open(os.path.join(self.out, "rootfs", "TEST-rootfs-build.json"), "w") as f:
            json.dump({"commit": "b" * 40, "snapshot": "20261023T210712Z", "variant": variant, "usr": {"roothash": ROOTHASH}}, f)
        for role in self.ROLES:
            base = os.path.join(self.out, "keys", "TEST-" + role)
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", base + ".key",
                            "-out", base + ".crt", "-days", "1", "-subj", subject % role if "%s" in subject else subject],
                           check=True, capture_output=True)

    def write(self):
        return run_block(self.manifest, self.out, "TEST-staging")

    def manifest_of(self):
        proc = self.write()
        self.assertEqual(proc.returncode, 0, "the manifest writer failed: %s%s" % (proc.stdout, proc.stderr))
        with open(os.path.join(self.out, "TEST-manifest.json")) as f:
            return json.load(f)

    def test_it_writes_the_digests_and_the_usrhash(self):
        self.fill()
        manifest = self.manifest_of()
        self.assertEqual(manifest["commit"], "b" * 40)
        self.assertEqual(manifest["snapshot"], "20261023T210712Z")
        self.assertEqual(manifest["variant"], "staging")
        self.assertEqual(manifest["name"], "TEST-staging")
        self.assertEqual(manifest["usrhash"], ROOTHASH)
        self.assertEqual(sorted(manifest["files"]), sorted(self.FILES))
        for rel in self.FILES:
            with open(os.path.join(self.out, rel), "rb") as f:
                self.assertEqual(manifest["files"][rel], hashlib.sha256(f.read()).hexdigest(), "the digest of %s is wrong" % rel)
        # the install inputs, as sha256sum -c lines, with the manifest's digests
        with open(os.path.join(self.out, "TEST-checksums.txt")) as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), len(self.INSTALL_INPUTS))
        for line, rel in zip(lines, self.INSTALL_INPUTS):
            digest, _, name = line.partition("  ")
            self.assertEqual(name, rel)
            self.assertEqual(digest, manifest["files"][rel])

    def test_every_file_it_names_or_writes_carries_test(self):
        self.fill()
        manifest = self.manifest_of()
        for rel in manifest["files"]:
            if rel not in self.DEBIAN:
                self.assertTrue(os.path.basename(rel).startswith("TEST-"), "%s has no TEST in its file name" % rel)
        written = {name for name in os.listdir(self.out) if os.path.isfile(os.path.join(self.out, name))} - set(self.FILES)
        self.assertEqual(written, {"TEST-manifest.json", "TEST-checksums.txt"})

    def test_it_marks_the_set_test_only_and_names_the_certificates(self):
        self.fill()
        manifest = self.manifest_of()
        self.assertIs(manifest["test_only"], True)
        self.assertEqual(sorted(manifest["test_certificates"]), sorted("keys/TEST-%s.crt" % role for role in self.ROLES))
        for role in self.ROLES:
            subject = manifest["test_certificates"]["keys/TEST-%s.crt" % role]
            self.assertTrue(subject.startswith("CN=TEST %s key" % role), subject)
            self.assertIn("not for production", subject)

    def test_it_refuses_a_set_that_is_not_the_staging_variant(self):
        self.fill(variant="production")
        proc = self.write()
        self.assertNotEqual(proc.returncode, 0, "a production /usr must not get a TEST manifest")
        self.assertIn("not the staging variant", proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.out, "TEST-manifest.json")))

    def test_it_refuses_a_certificate_that_does_not_say_test(self):
        self.fill(subject="/CN=regalia secure boot/")
        proc = self.write()
        self.assertNotEqual(proc.returncode, 0, "a certificate not named TEST must not get a TEST manifest")
        self.assertIn("is not a TEST certificate", proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.out, "TEST-manifest.json")))

    def test_it_accepts_a_test_cn_after_an_escaped_backslash(self):
        self.fill(subject="/CN=TEST %s key/O=staging\\\\/")
        manifest = self.manifest_of()
        for role in self.ROLES:
            subject = manifest["test_certificates"]["keys/TEST-%s.crt" % role]
            self.assertTrue(subject.startswith("O=staging\\\\,CN=TEST %s key" % role), subject)
        self.fill(subject="/CN=TEST %s key, not for production/O=staging\\\\/")
        manifest = self.manifest_of()
        for role in self.ROLES:
            subject = manifest["test_certificates"]["keys/TEST-%s.crt" % role]
            self.assertEqual(subject, "O=staging\\\\,CN=TEST %s key\\, not for production" % role)

    def test_it_refuses_a_test_cn_hidden_behind_an_escaped_comma(self):
        for subject in ("/CN=regalia-kms %s key/O=regalia,CN=TEST key/",
                        "/CN=regalia-kms %s key/O=staging\\\\,CN=TEST key/"):
            with self.subTest(subject=subject):
                if os.path.exists(os.path.join(self.out, "TEST-manifest.json")):
                    os.unlink(os.path.join(self.out, "TEST-manifest.json"))
                self.fill(subject=subject)
                proc = self.write()
                self.assertNotEqual(proc.returncode, 0, "a non-TEST CN with an escaped comma inside O= got a TEST manifest")
                self.assertIn("is not a TEST certificate", proc.stderr)
                self.assertFalse(os.path.exists(os.path.join(self.out, "TEST-manifest.json")))

    def test_it_judges_every_cn_of_a_subject_that_carries_two(self):
        # the RFC 2253 subject shows the CNs in the reverse of -subj's order: the one given first here is the second one
        # read. The two are kept apart: as one literal, the subject reads as a credential to the secret scanner
        # (.gitleaks.toml: compose, never allowlist)
        production, second = "/CN=regalia-kms %s key", ",CN=TEST key"
        for ends, shown in (("/", ""), ("\\\\/", "\\\\")):     # ... and an escaped backslash before the comma still separates them
            with self.subTest(ends=ends):
                self.fill(subject="/CN=TEST key" + production + ends)
                manifest = self.manifest_of()
                for role in self.ROLES:
                    self.assertEqual(manifest["test_certificates"]["keys/TEST-%s.crt" % role], production[1:] % role + shown + second)
                os.unlink(os.path.join(self.out, "TEST-manifest.json"))
        # the word rule is the same for each CN: TESTNET is not TEST, and a comma escaped into a value starts no second CN
        for subject in ("/CN=TESTNET key" + production + "/", production + second + "/"):
            with self.subTest(subject=subject):
                self.fill(subject=subject)
                proc = self.write()
                self.assertNotEqual(proc.returncode, 0, "a certificate with no CN that says TEST got a TEST manifest")
                self.assertIn("is not a TEST certificate", proc.stderr)
                self.assertFalse(os.path.exists(os.path.join(self.out, "TEST-manifest.json")))


class TheOutCheck(unittest.TestCase):
    """The script's --out check, extracted and run on made-up paths: a missing directory is accepted (the
    script makes it), an occupied one is refused, and one inside the checkout is refused before anything
    is built."""

    @classmethod
    def setUpClass(cls):
        if shutil.which("python3") is None:
            raise unittest.SkipTest("no python3 on this machine")
        cls.check = block(text(SCRIPT), "# OUT-CHECK-BEGIN", "# OUT-CHECK-END")

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.repo = os.path.join(self.dir.name, "checkout")
        os.mkdir(self.repo)

    def out_check(self, out, repo):
        # a helper, never `run`: TestCase.run(result) is the method unittest itself calls to execute a test, and
        # a same-named helper with other arguments breaks the whole run, not one test
        return subprocess.run(["bash", "-c", self.check, "out_check", out, repo], capture_output=True, text=True)

    def test_it_accepts_a_missing_out_outside_the_checkout(self):
        proc = self.out_check(os.path.join(self.dir.name, "staging-artifacts"), self.repo)
        self.assertEqual(proc.returncode, 0, "a missing --out must be accepted (the script makes it): %s" % proc.stderr)

    def test_it_accepts_an_empty_out(self):
        out = os.path.join(self.dir.name, "staging-artifacts")
        os.mkdir(out)
        proc = self.out_check(out, self.repo)
        self.assertEqual(proc.returncode, 0, "an empty --out must be accepted: %s" % proc.stderr)

    def test_it_refuses_a_non_empty_out(self):
        out = os.path.join(self.dir.name, "staging-artifacts")
        os.mkdir(out)
        with open(os.path.join(out, "leftover"), "w") as f:
            f.write("x")
        proc = self.out_check(out, self.repo)
        self.assertNotEqual(proc.returncode, 0, "a non-empty --out must be refused")
        self.assertIn("empty", proc.stderr)

    def test_it_refuses_an_out_inside_the_checkout(self):
        # a set inside the checkout would leave the tree the builders refuse dirty: refused, missing or not
        for make in (False, True):
            out = os.path.join(self.repo, "staging-artifacts")
            if make:
                os.mkdir(out)
            proc = self.out_check(out, self.repo)
            self.assertNotEqual(proc.returncode, 0, "an --out inside the checkout must be refused (made=%s)" % make)
            self.assertIn("inside the checkout", proc.stderr)


def flat(passage):
    """The passage on one line, single-spaced: a pinned sentence may be wrapped anywhere."""
    return " ".join(passage.split())


class TheRunSheet(unittest.TestCase):
    """deploy/baremetal/STAGING-RUN.md's pinned steps (regalia-kms-dx7.15): the day-1 install command, which
    passes the set's marker and the staging word (regalia-kms-kk0p), the TEST lockout authorization made and
    escrowed before the day, the TPM lockout policy set and verified before any further reboot (dx7.15.1), and the
    hand-run recount, which gives its lock back and whose lock the operator checks before the sync starts (dx7.15.2).
    Each is pinned to its section, its commands, its values and its STOP; the values and the refusals are compared
    with tpm-lockout.sh itself."""

    @classmethod
    def setUpClass(cls):
        cls.sheet = text(SHEET)
        cls.script = text(LOCKOUT)

    def section(self, name, *stops):
        """The sheet's section headed NAME: from its ** line to the next of STOPS."""
        start = self.sheet.find("\n" + name)
        self.assertNotEqual(start, -1, "no section headed %r" % name)
        ends = [self.sheet.find(stop, start + 1) for stop in stops]
        ends = [end for end in ends if end > start]
        return self.sheet[start:min(ends) if ends else len(self.sheet)]

    def escrow_step(self):
        return self.section("**1.8 The TEST lockout authorization", "\n## 2.")

    def lockout_step(self):
        return self.section("**2.7a The TPM lockout", "**2.8 The TEST config", "\n## 3.")

    def commands(self, step):
        """The lines of the step's sh blocks."""
        return "".join(re.findall(r"(?ms)^`{3}sh\n(.*?)^`{3}$", step)).splitlines()

    def stop_case(self, title):
        """One bullet of 2.7a's STOP, by its bold title, on one line."""
        step = self.lockout_step()
        self.assertIn("*STOP:*", step, "the step lost its STOP gate")
        cases = [flat(case) for case in step[step.index("*STOP:*"):].split("\n- ")[1:]]
        found = [case for case in cases if case.startswith("**" + title)]
        self.assertEqual(len(found), 1, "the STOP has %d cases titled %r" % (len(found), title))
        return found[0]

    def policy(self):
        """tpm-lockout.sh's own constants: (tries, heal seconds, recovery seconds)."""
        found = re.search(r"(?m)^MAX_TRIES=(\d+); HEAL_SECONDS=(\d+); LOCKOUT_RECOVERY=(\d+)$", self.script)
        self.assertIsNotNone(found, "tpm-lockout.sh's policy constants moved")
        return found.groups()

    def assertQuotes(self, case, message, line):
        """The case quotes the script's message, cites its line, and the script says it on that line."""
        self.assertIn(message, case, "the STOP no longer quotes the script")
        self.assertIn("tpm-lockout.sh:%d" % line, case, "the STOP lost its citation")
        self.assertIn('fail "%s"' % message, self.script.splitlines()[line - 1], "tpm-lockout.sh:%d says something else" % line)

    def test_the_sections_keep_their_order(self):
        # the value is escrowed before day 1; the lockout step stands on the booted host, before 2.8
        order = []
        for heading in ("**1.7 Name", "**1.8 The TEST lockout authorization", "## 2. Day 1", "**2.4 Install",
                        "**2.5 Stage", "**2.6 First boot", "**2.7 Staging sshd", "**2.7a The TPM lockout",
                        "**2.8 The TEST config"):
            order.append(self.sheet.find("\n" + heading))
            self.assertNotEqual(order[-1], -1, "the sheet lost %r" % heading)
        self.assertEqual(order, sorted(order), "the sections moved out of order")

    def test_the_install_command_passes_the_staging_word_and_the_sets_marker(self):
        # the TEST set installs only with --staging, and the set's marker (--manifest) is a required input:
        # the sheet's day-1 command must carry both, or the installer refuses the set before anything is
        # written and the staging day stops there
        step = self.section("**2.4 Install", "**2.5 Stage")
        snippets = [snippet for snippet in re.findall(r"(?ms)^`{3}sh\n(.*?)^`{3}$", step) if "install-host.sh" in snippet]
        self.assertEqual(len(snippets), 1, "the sheet's 2.4 must hold the one install command, and only it")
        command = flat(" ".join(snippets))
        self.assertIn("--staging", command, "the sheet's install command has no --staging: the marker would refuse the TEST set")
        self.assertIn("--manifest", command, "the sheet's install command has no --manifest: a required input")
        self.assertIn("TEST-manifest.json", command, "the sheet's --manifest does not name the set's own marker")

    def test_the_authorization_is_generated_in_the_form_the_script_takes(self):
        step = self.escrow_step()
        makes = [line for line in self.commands(step) if "secrets.choice" in line]
        self.assertEqual(len(makes), 1, "section 1.8 must generate the value, once")
        made = re.search(r'a="([^"]+)".*range\((\d+)\).* > ~/staging-build/TEST-lockout\.value \)$', makes[0])
        self.assertIsNotNone(made, "the value must go to its file, not to the terminal")
        self.assertIn("umask 077; set -C;", makes[0], "the file must be the owner's alone, and never written over")
        bounds = re.search(r"\[\[:graph:\]\]\{(\d+),(\d+)\}", self.script)
        self.assertIsNotNone(bounds, "tpm-lockout.sh's length rule moved")
        low, high = map(int, bounds.groups())
        self.assertTrue(low <= int(made.group(2)) <= high, "tpm-lockout.sh would refuse the generated length")
        self.assertRegex(made.group(1), r"\A[!-~]{50,}\Z", "tpm-lockout.sh would refuse a character of the alphabet")
        self.assertIn("%d-%d printable characters with no space" % (low, high), flat(step), "the rule is not stated")

    def test_the_authorization_is_escrowed_and_read_back_before_the_day(self):
        step = flat(self.escrow_step())
        self.assertIn("The owner copies the value into the escrow, with this run's other TEST secrets", step)
        self.assertIn("by typing it from the escrow, not from the file", step, "the read-back is gone")
        self.assertIn("getpass.getpass(", step, "the read-back must be hidden")
        self.assertIn("The value is never printed on a terminal, given as an argument, pasted into a tool or an agent, "
                      "or written in the run record", step)
        stop = step[step.index("*STOP:*"):]
        self.assertIn("missing from the escrow, cannot be read back, or does not match", stop)
        self.assertIn("do not start the day without it", stop)

    def test_the_copy_into_the_escrow_shows_nothing_on_a_terminal(self):
        step = flat(self.escrow_step())
        self.assertIn("It is not shown on a terminal for this (no `cat`) and does not go through the clipboard", step)
        self.assertIn("A mismatch keeps the file: correct the escrow copy from it", step)
        for line in self.commands(self.escrow_step()):
            self.assertNotRegex(line, r"\b(cat|less|more|pbcopy|xclip|wl-copy)\b", "a command of 1.8 shows or copies the value")

    def test_an_empty_file_of_a_failed_generation_has_a_way_out(self):
        step = flat(self.escrow_step())
        self.assertIn("Empty (0 bytes): a failed run left it, and it blocks the next one; remove it "
                      "(`rm ~/staging-build/TEST-lockout.value`) and run the command again.", step)
        self.assertIn("Not empty: it already holds a value; do not remove it or make another", step)

    def test_the_values_file_is_never_carried_to_the_machine(self):
        step = flat(self.escrow_step())
        self.assertIn("**The value's file is never carried to the machine**, whichever way it was made.", step)
        self.assertIn("It sits at the top of the directory `testgenesis.py` wrote (its `--out`)", step)
        self.assertIn("Leave a `testgenesis.py` one where it was made, out of whatever is copied from that directory", step)
        self.assertIn("never the whole directory", step)
        readme = text(os.path.join(REPO, "deploy", "baremetal", "README.md")).splitlines()
        for line, says in ((1897, "`TEST-lockout.value`"), (1910, '--set < "$TEST_INPUTS/TEST-lockout.value"')):
            self.assertIn("README:%d" % line, step, "1.8 no longer says how the README's procedure differs")
            self.assertIn(says, readme[line - 1], "README:%d says something else" % line)
        # no other step may name the file: it is in neither the set, nor the per-host inputs, nor a host command
        self.assertNotIn("TEST-lockout.value", self.sheet.replace(self.escrow_step(), ""), "a step outside 1.8 names the file")
        brings = self.section("**The owner brings", "**What the owner does, at the machine, in order:**")
        self.assertIn("The value's own file is not brought (1.8).", flat(brings))

    def test_the_owner_brings_the_escrow_copy(self):
        brings = self.section("**The owner brings", "**What the owner does, at the machine, in order:**")
        self.assertIn("**The escrow copy of the TEST TPM lockout authorization**, made, escrowed and read back at "
                      "section 1.8", flat(brings))

    def test_the_lockout_step_records_status_then_sets_then_verifies(self):
        runs = [re.search(r"tpm-lockout\.sh (--\w+)", line) for line in self.commands(self.lockout_step())]
        self.assertEqual([run.group(1) for run in runs if run], ["--status", "--set", "--status"])

    def test_the_set_is_guarded_by_the_before_status_no_line(self):
        # one paste must not be able to reach --set while an authorization is already set: an unguarded block
        # runs --set straight after the BEFORE --status, before the STOP below the block can be applied, and a
        # drifted policy then spends one attempt on the existing authorization (its recovery time). The block
        # captures the first --status, runs --set only under its exact NO line, and stops on anything else.
        step = self.lockout_step()
        blocks = re.findall(r"(?ms)^`{3}sh\n(.*?)^`{3}$", step)
        set_blocks = [b for b in blocks if "tpm-lockout.sh --set" in b]
        self.assertEqual(len(set_blocks), 1, "exactly one sh block of 2.7a may run --set")
        lines = set_blocks[0].splitlines()
        status = [i for i, line in enumerate(lines) if "tpm-lockout.sh --status" in line]
        seti = [i for i, line in enumerate(lines) if "tpm-lockout.sh --set" in line]
        self.assertEqual(len(status), 2, "the block runs --status twice: BEFORE and AFTER")
        self.assertEqual(len(seti), 1, "the block runs --set once")
        self.assertTrue(status[0] < seti[0] < status[1],
                        "--set must run after the BEFORE --status and before the AFTER --status")
        capture = [line for line in lines
                   if re.match(r"\s*\w+=\$\(deploy/baremetal/tpm-lockout\.sh --status\b", line)]
        self.assertEqual(len(capture), 1, "the BEFORE --status must be captured into a variable, exactly once")
        var = re.match(r"\s*(\w+)=", capture[0]).group(1)
        guard = [i for i, line in enumerate(lines) if re.match(r'\s*case "\$(%s)" in\b' % var, line)]
        self.assertEqual(len(guard), 1, "--set must be guarded by a case on the captured output")
        no = [i for i, line in enumerate(lines) if "lockout authorization set   : NO" in line]
        self.assertTrue(any(guard[0] < i < seti[0] for i in no),
                        "the NO line must be the branch --set stands under")
        # The arm --set stands under is the NO pattern and nothing else: an alternative added to it (a "|*yes*", a
        # "|*") would let --set run on another first status while every assertion above still held.
        # The case line holds nothing after "in" but a comment, the NO arm is the very next line, --set the line
        # after it, and no line of the block is continued with a backslash: so no alternative can be joined to
        # the arm from the case line, from a line before it, or from a continued line.
        self.assertRegex(lines[guard[0]], r'^\s*case "\$%s" in(\s+#.*)?$' % var,
                         "the case line may hold nothing after 'in' but a comment")
        self.assertFalse([line for line in lines if line.rstrip().endswith("\\")],
                         "no line of the --set block may be continued with a backslash")
        self.assertEqual(lines[guard[0] + 1].strip(), '*"lockout authorization set   : NO"*)',
                         "the first arm must be the NO pattern alone, with no other alternative")
        self.assertEqual(seti[0], guard[0] + 2, "--set must be the first line under the NO arm")
        stop = [line for line in lines[guard[0]:] if "STOP" in line and "1.8" in line]
        self.assertTrue(stop, "the branch that does not say NO must stop, and name why no value of 1.8 is run")

    def test_the_lockout_step_comes_before_any_further_reboot(self):
        step = flat(self.lockout_step())
        self.assertIn("before any further reboot (owner).**", step)
        self.assertIn("before anything reboots the host and before a PIN is sealed on it", step)
        self.assertNotIn("first unattended boot", self.sheet, "every boot of this host needs the passphrase typed")

    def test_the_limits_after_the_clear_are_not_claimed(self):
        self.assertIn("The limits a DL360's TPM holds after that clear are **not measured**", flat(self.lockout_step()))

    def test_the_expected_block_is_the_scripts_policy(self):
        tries, heal, recovery = self.policy()
        step = self.lockout_step()
        expected = step[step.index("*Expected:*"):step.index("*Duration:*")]
        for line in ("  failed tries before lockout : %s   (policy %s)" % (tries, tries),
                     "  seconds for a try to heal   : %s   (policy %s)" % (heal, heal),
                     "  lockout-hierarchy recovery  : %s s   (policy %s)" % (recovery, recovery),
                     "  lockout authorization set   : yes",
                     "  in lockout                  : no"):
            self.assertIn(line, expected.splitlines(), "the Expected block and tpm-lockout.sh disagree")
            self.assertIn("\n" + line.split(":")[0] + ":", self.script, "tpm-lockout.sh prints no such line")

    def test_the_stop_names_the_exit_the_values_and_the_authorization(self):
        case = self.stop_case("Anything else:**")
        self.assertIn("a non-zero exit from the second --status", case)
        self.assertIn("any of the three values not %s / %s / %s" % self.policy(), case)
        self.assertIn("the authorization not set", case)
        self.assertIn("STOP: no further --set or --clear; bring the --status block and the message to the maintainers.", case)
        self.assertIn("Do not reboot the host and do not go on to 2.8", case)

    def test_an_existing_authorization_before_set_is_a_stop(self):
        self.assertIn("If it says `yes` and this step has not set one yet, 2.1's clear did not take, or somebody set "
                      "one since: STOP. Do NOT run --set or --clear with the value of 1.8: nothing says it is the one this "
                      "TPM holds, and a wrong attempt costs the recovery time. Record the block, and bring it to the "
                      "maintainers.", flat(self.lockout_step()))

    def test_an_entry_the_script_refused_is_retried(self):
        case = self.stop_case("The script refused the entry; the TPM heard nothing.**")
        self.assertQuotes(case, "the two entries differ; nothing was changed", 124)
        self.assertQuotes(case, "the lockout authorization must be 16-32 printable characters with no space; "
                                "nothing was changed", 127)
        self.assertQuotes(case, "the two entries differ; nothing was tried on the TPM", 98)
        self.assertQuotes(case, "no authorization given; nothing was tried on the TPM", 100)
        self.assertIn("tpm-lockout.sh:104", case, "the STOP lost its citation")
        for part in ("that value has a space, a tab or a character that is not printable ASCII", "Nothing was tried on the TPM"):
            self.assertIn(part, case, "the STOP no longer quotes the script")
            self.assertIn(part, self.script.splitlines()[103], "tpm-lockout.sh:104 says something else")
        self.assertIn("A retry is safe after any of these: no attempt was used. Fix the entry and run the same command "
                      "again.", case)

    def test_a_refused_existing_authorization_is_not_tried_again(self):
        case = self.stop_case("The TPM refused an EXISTING authorization.**")
        self.assertQuotes(case, "the TPM refused: a wrong lockout authorization (the lockout hierarchy is now blocked for "
                                "its recovery time), or it was already blocked. Nothing was changed", 117)
        self.assertIn("STOP: no second try, with --set or --clear, until the recovery time has passed.", case)
        self.assertIn("make no other: bring it to the maintainers", case)
        self.assertIn("%s s under this policy" % self.policy()[2], case)
        self.assertNotIn("run --set again", case.lower(), "an immediate second try is the unsafe advice")
        self.assertIn("In every case the value comes from the escrow, never a guess", flat(self.lockout_step()))

    def test_an_authorization_still_empty_is_set_at_once(self):
        case = self.stop_case("The settings were accepted, but the authorization is still EMPTY.**")
        self.assertQuotes(case, "the settings are in place but the TPM refused the new lockout authorization: it is still "
                                "EMPTY. Run --set again", 131)
        self.assertIn("Run --set again before anything else, and never leave the host so", case)
        self.assertIn("If the TPM refuses again, with this message or the next one, STOP, and bring the output to the "
                      "maintainers.", case)

    def test_settings_refused_with_no_authorization_are_a_stop(self):
        case = self.stop_case("The TPM refused the settings with no authorization set.**")
        self.assertQuotes(case, "the TPM refused the settings with an empty lockout authorization; nothing was changed", 129)
        self.assertIn("STOP: record --status and bring it to the maintainers.", case)
        self.assertIn("no policy either unless an earlier --set stopped at the case above", case)

    def test_the_way_out_of_lockout_is_named(self):
        case = self.stop_case("In lockout**")
        self.assertIn("`deploy/baremetal/tpm-lockout.sh --clear`, with the escrowed authorization", case)
        self.assertIn("`yes`, and this step did not set it: STOP, no --clear and no --set; bring it to the maintainers.", case)
        self.assertIn("`NO`: the script refuses --clear while the authorization is empty (`tpm-lockout.sh:139`). Run --set "
                      "first", case)
        self.assertIn("the lockout authorization is empty: run --set first", self.script.splitlines()[138])
        self.assertIn("there is no other way out here than the maintainers", case)
        self.assertIn("no second try until the recovery time has passed", case)

    def test_the_lockout_authorization_is_typed_from_the_escrow_never_recorded(self):
        step = flat(self.lockout_step())
        self.assertIn("typed from the escrow", step, "the authorization's source moved")
        self.assertIn("never typed into the run record", step, "the authorization may now be recorded")

    def test_the_new_steps_have_a_duration(self):
        for step in (self.escrow_step(), self.lockout_step()):
            self.assertIn("*Duration:*", step, "every step of the sheet gives a duration")

    def test_the_in_order_summary_names_both_steps(self):
        summary = self.section("**What the owner does, at the machine, in order:**", "**What this run cannot prove")
        self.assertIn("escrowing the TEST lockout authorization, also before the day (1.8)", flat(summary))
        self.assertIn("set and verified before any further reboot (2.7a", flat(summary))

    def test_the_recount_limit_allows_the_hand_run_and_checks_the_lock(self):
        limits = self.section("**What this run cannot prove", "**Commands this run sheet names")
        found = [flat(limit) for limit in limits.split("\n- ") if limit.startswith("**The hand-run recount")]
        self.assertEqual(len(found), 1, "section 4 lost the recount limit")
        limit = found[0]
        self.assertIn("MEMBERSHIP-RECOVERY.md", limit, "the limit no longer names the recovery guide")
        self.assertIn("gives it back itself", limit, "the lock hand-back is gone")
        self.assertNotIn("on every exit", limit, "the hand-back is claimed for exits that report they failed")
        self.assertIn("except when the give-back fails — it then says the lock could not be given back and prints what to do",
                      limit, "the give-back's failure is not named")
        steps = [limit.find(step) for step in ("the operator stops the sync, runs it", "before regalia-sync starts again",
                                               "checks the owner of `/var/lib/regalia-sync/heartbeat-counter.lock`")]
        self.assertNotIn(-1, steps, "the limit lost one of: stop the sync, run, check before the start")
        self.assertEqual(steps, sorted(steps), "stop the sync, run, then check before the start")
        self.assertIn("a regular file, not a link, with one name", limit, "the check reads the owner only")
        self.assertIn("an absent lock is acceptable", limit, "an absent lock is not said acceptable")
        self.assertIn("however the recount ended, a killed or abnormally ended run included", limit)
        self.assertIn("can still leave a root-owned lock", limit, "the hand-back's known limit is gone")
        self.assertIn("whatever the outcome of the replacement", limit,
                      "the second give-back is claimed for outcomes that never reach it")
        stop = limit[limit.index("*STOP*"):]
        for action in ("if the owner is not the sync's user", "do not start regalia-sync", "do not reboot",
                       "do not chown the lock by hand", "to the maintainers"):
            self.assertIn(action, stop, "the STOP lost an action")
        self.assertIn("or if the recount says the lock could not be given back", stop,
                      "the STOP has no give-back-failure trigger")
        self.assertIn("including the chown the recount itself prints", stop,
                      "the ban does not reach the chown the recount prints")
        self.assertIn("tells you to run on exit 4: this sheet's ban wins on this run", stop,
                      "the sheet does not say it wins over the recovery guide on this run")

    def test_the_recount_limits_citations_hold(self):
        limit = flat(self.section("- **The hand-run recount", "\n- **Behaviour the run does not exercise"))
        for path, line, says in (("node.py", 765, '"heartbeat-counter.lock"'),
                                 ("recount.py", 191, "counter.remains()"),
                                 ("heartbeat.py", 247, "membership._exclusive(self.lock_path)"),
                                 ("recount.py", 194, "given = _give_back(counter.lock_path)"),
                                 ("recount.py", 268, "given = _give_back(counter.lock_path)"),
                                 ("recount.py", 80, "the counter's lock could not be given back"),
                                 ("recount.py", 85, "chown -h --reference="),
                                 ("membership.py", 396, "os.O_CREAT"),
                                 ("MEMBERSHIP-RECOVERY.md", 345, "exit status 4 means the"),
                                 ("units/regalia-sync.service", 21, "User=regalia-sync"),
                                 ("units/regalia-sync.service", 29, "StateDirectory=regalia-sync"),
                                 ("units/regalia-sync.service", 57, "WantedBy=multi-user.target")):
            self.assertIn("%s:%d" % (os.path.basename(path), line), limit, "the limit lost a citation")
            source = text(os.path.join(REPO, "deploy", "baremetal", path)).splitlines()
            self.assertIn(says, source[line - 1], "%s:%d says something else" % (path, line))
        for gone in ("recount.py:156", "recount.py:213"):
            self.assertNotIn(gone, limit, "the pre-hand-back citation %s is back" % gone)
        membership = text(os.path.join(REPO, "deploy", "baremetal", "membership.py")).splitlines()
        self.assertIn("membership.py:368-373", limit, "the limit lost the give-back's own file check")
        self.assertIn("O_NOFOLLOW", membership[367], "membership.py:368 says something else")
        self.assertIn("stat.S_ISREG(held.st_mode) and held.st_nlink == 1", membership[372],
                      "membership.py:373 says something else")


if __name__ == "__main__":
    unittest.main()
