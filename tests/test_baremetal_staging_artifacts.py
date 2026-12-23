"""regalia-kms-dx7.15: deploy/baremetal/image/build-staging-artifacts.sh, the repeatable TEST build of the
staging host's artifacts. Nothing here builds an image (that is the builders' job, and it needs root and the
network): the test holds the SCRIPT'S STRUCTURE. It calls the same builders e2e/unlock-boot-qemu.sh calls
(build-rootfs.sh for the /usr image and the rootfs record, build-initrd.sh for the initrd, uki.py build and sign
for the UKI); it refuses, by its own extracted check, a UKI whose usrhash is not the rootfs record's root hash;
and it writes the manifest its extracted writer writes, with the sha256 of every file and the usrhash. Nothing it
makes may be mistaken for a production image or key: every file carries TEST in its name, the manifest is marked
test_only and names the TEST certificates, and no option builds another variant. The staging run sheet's own
two pinned steps are held the same way, against their text: the TPM lockout policy set and verified before
the first unattended boot, and the no-hand-run-recount limit until the recount lock fix merges."""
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


class TheRunSheet(unittest.TestCase):
    """deploy/baremetal/STAGING-RUN.md's two pinned steps (regalia-kms-dx7.15): the TPM lockout policy, set
    and verified before the first unattended boot (dx7.15.1), and the no-hand-run-recount limit until the
    recount lock fix merges (dx7.15.2). Each is pinned to its section, its commands, its values and its
    STOP: removing a step, moving a value, or losing a gate fails here."""

    @classmethod
    def setUpClass(cls):
        cls.sheet = text(SHEET)

    def section(self, name, *stops):
        """The sheet's section headed NAME: from its ** line to the next of STOPS."""
        start = self.sheet.find("\n" + name)
        self.assertNotEqual(start, -1, "no section headed %r" % name)
        ends = [self.sheet.find(stop, start + 1) for stop in stops]
        ends = [end for end in ends if end > start]
        return self.sheet[start:min(ends) if ends else len(self.sheet)]

    def lockout_step(self):
        return self.section("**2.7a The TPM lockout", "**2.8 The TEST config", "\n## 3.")

    def test_the_sections_keep_their_order(self):
        # the lockout step stands after the install and the /var staging, on the booted host, before 2.8
        for heading in ("**2.4 Install", "**2.5 Stage", "**2.6 First boot", "**2.7 Staging sshd",
                        "**2.7a The TPM lockout", "**2.8 The TEST config"):
            self.assertNotEqual(self.sheet.find(heading), -1, "the sheet lost %r" % heading)
        order = [self.sheet.find(heading) for heading in
                 ("**2.4 Install", "**2.5 Stage", "**2.6 First boot", "**2.7 Staging sshd",
                  "**2.7a The TPM lockout", "**2.8 The TEST config")]
        self.assertTrue(all(first < second for first, second in zip(order, order[1:])),
                        "the sections moved out of order: %r" % order)

    def test_the_lockout_step_runs_set_then_status(self):
        step = self.lockout_step()
        set_at = step.find("deploy/baremetal/tpm-lockout.sh --set")
        status_at = step.find("deploy/baremetal/tpm-lockout.sh --status")
        self.assertNotEqual(set_at, -1, "the step never runs --set")
        self.assertTrue(0 <= set_at < status_at, "the step must run --set, then --status")

    def test_the_lockout_step_stops_unless_the_policy_is_32_600_86400(self):
        step = self.lockout_step()
        self.assertIn("32 / 600 / 86400", step, "the policy's values moved")
        self.assertIn("*STOP:*", step, "the step lost its STOP gate")
        self.assertIn("--status", step, "the gate is --status's exit, not the operator's read")

    def test_the_lockout_authorization_is_typed_from_the_escrow_never_recorded(self):
        step = self.lockout_step()
        self.assertIn("typed from the escrow", step, "the authorization's source moved")
        self.assertIn("never typed into the run record", step, "the authorization may now be recorded")

    def test_the_lockout_step_has_a_duration(self):
        self.assertIn("*Duration:*", self.lockout_step(), "every step of the sheet gives a duration")

    def test_the_in_order_summary_names_the_lockout_step(self):
        start = self.sheet.find("**What the owner does, at the machine, in order:**")
        self.assertNotEqual(start, -1, "the owner's in-order summary is gone")
        self.assertIn("2.7a", self.sheet[start:start + 3000], "the summary never reaches the lockout step")

    def test_the_recount_limit_sits_in_the_limits_with_its_lock_path(self):
        start = self.sheet.find("What this run cannot prove")
        self.assertNotEqual(start, -1, "section 4's limits are gone")
        limits = self.sheet[start:]
        self.assertIn("regalia-kms-q6hy", limits, "the limit lost its issue")
        self.assertIn("recount", limits)
        self.assertIn("/var/lib/regalia-sync/heartbeat-counter.lock", limits, "the lock's path moved")
        self.assertIn("node.py:765", limits, "the lock's construction site moved")
        self.assertIn("not the sync's user", limits, "the STOP on the lock's owner is gone")


if __name__ == "__main__":
    unittest.main()
