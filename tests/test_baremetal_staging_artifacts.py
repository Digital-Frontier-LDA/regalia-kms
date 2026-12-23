"""regalia-kms-dx7.15: deploy/baremetal/image/build-staging-artifacts.sh, the repeatable TEST build of the
staging host's artifacts. Nothing here builds an image (that is the builders' job, and it needs root and the
network): the test holds the SCRIPT'S STRUCTURE. It calls the same builders e2e/unlock-boot-qemu.sh calls
(build-rootfs.sh for the /usr image and the rootfs record, build-initrd.sh for the initrd, uki.py build and sign
for the UKI); it refuses, by its own extracted check, a UKI whose usrhash is not the rootfs record's root hash;
and it writes the manifest its extracted writer writes, with the sha256 of every file and the usrhash."""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "deploy", "baremetal", "image", "build-staging-artifacts.sh")
QEMU = os.path.join(REPO, "e2e", "unlock-boot-qemu.sh")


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
        check_call = 'usrhash_check "$OUT/uki/$NAME.signed.json" "$OUT/rootfs/rootfs-build.json"'
        manifest_call = 'write_manifest "$OUT" "$NAME"'
        self.assertIn(check_call, self.script, "the script never runs the usrhash check")
        self.assertIn(manifest_call, self.script, "the script never runs the manifest writer")
        self.assertTrue(self.script.find(check_call) < self.script.find(manifest_call),
                        "a refused usrhash must not get a manifest: the check call is after the writer call")

    def test_it_names_the_staging_variant_and_its_kernel_word(self):
        self.assertIn("--variant", self.script)
        self.assertIn('VARIANT="staging"', self.script)
        self.assertIn("regalia.staging=1", self.script)
        self.assertIn("ConditionKernelCommandLine=regalia.staging=1", text(os.path.join(
            REPO, "deploy", "baremetal", "image", "staging", "regalia-staging-sshd.service")))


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
        "rootfs/rootfs.tar", "rootfs/rootfs-listing.txt", "rootfs/usr.erofs", "rootfs/usr.verity", "rootfs/rootfs-build.json",
        "initrd/initrd.img", "initrd/regalia-unlock", "initrd/initrd-build.json",
        "uki/staging.efi", "uki/staging.signed.json",
        "keys/TEST-initrd.key", "keys/TEST-initrd.pub", "keys/TEST-initrd.crt",
        "keys/TEST-system.key", "keys/TEST-system.pub", "keys/TEST-system.crt",
        "keys/TEST-secure-boot.key", "keys/TEST-secure-boot.pub", "keys/TEST-secure-boot.crt",
        "linux.deb", "stub.deb", "cmdline", "os-release",
    )
    INSTALL_INPUTS = ("rootfs/usr.erofs", "rootfs/usr.verity", "rootfs/rootfs-build.json",
                      "uki/staging.efi", "uki/staging.signed.json", "keys/TEST-secure-boot.crt")

    def test_the_writer_covers_every_file_of_the_set(self):
        for rel in self.FILES:
            if rel.startswith("uki/"):
                # the two UKI files are templated on the --name in the script: "uki/%s.efi" % name
                needle = '"%s" %% name' % rel.replace("staging", "%s")
            else:
                needle = json.dumps(rel)
            self.assertIn(needle, self.manifest, "the manifest's writer names no %r" % rel)

    def test_it_writes_the_digests_and_the_usrhash(self):
        out = tempfile.mkdtemp()
        try:
            # the record the set holds: its on-disk bytes are the JSON the fixture writes, not its path
            rootfs_json = json.dumps({"commit": "b" * 40, "snapshot": "20261023T210712Z", "variant": "staging",
                                      "usr": {"roothash": ROOTHASH}})
            rootfs = os.path.join(out, "rootfs", "rootfs-build.json")
            for rel in self.FILES:
                path = os.path.join(out, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:      # different content per file: a mix-up would change a digest
                    f.write(("/%s" % rel).encode())
            with open(rootfs, "w") as f:
                f.write(rootfs_json)
            proc = run_block(self.manifest, out, "staging")
            self.assertEqual(proc.returncode, 0, "the manifest writer failed: %s%s" % (proc.stdout, proc.stderr))
            with open(os.path.join(out, "manifest.json")) as f:
                manifest = json.load(f)
            self.assertEqual(manifest["commit"], "b" * 40)
            self.assertEqual(manifest["snapshot"], "20261023T210712Z")
            self.assertEqual(manifest["variant"], "staging")
            self.assertEqual(manifest["usrhash"], ROOTHASH)
            self.assertEqual(sorted(manifest["files"]), sorted(self.FILES))
            for rel in self.FILES:
                content = rootfs_json.encode() if rel == "rootfs/rootfs-build.json" else ("/%s" % rel).encode()
                want = hashlib.sha256(content).hexdigest()
                self.assertEqual(manifest["files"][rel], want, "the digest of %s is wrong" % rel)
            # the install inputs, as sha256sum -c lines, with the manifest's digests
            with open(os.path.join(out, "checksums.txt")) as f:
                lines = f.read().splitlines()
            self.assertEqual(len(lines), len(self.INSTALL_INPUTS))
            for line, rel in zip(lines, self.INSTALL_INPUTS):
                digest, _, name = line.partition("  ")
                self.assertEqual(name, rel)
                self.assertEqual(digest, manifest["files"][rel])
        finally:
            shutil.rmtree(out, ignore_errors=True)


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


if __name__ == "__main__":
    unittest.main()
