"""deploy/baremetal/image/install-host.sh: the set's marker — what the set is, said positively by the set itself,
judged before anything is read or written. The staging build's set (build-staging-artifacts.sh) says
"test_only": true and names the TEST certificates' subjects, and it installs only with --staging, the staging
run's explicit word on the installer's command line; a production set's marker says "test_only": false. A marker
that is missing, unreadable or malformed is refused, never read as production: the TEST set is the one thing a
production install must not take (regalia-kms-kk0p). The refusal rests on the marker's content, not on the
files' names. Nothing here needs root or a disk: the marker check is the installer's own block, extracted
between its markers and run on made-up manifests, the way test_baremetal_staging_artifacts.py runs
build-staging-artifacts.sh's own blocks."""
import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from deploy.baremetal import membership, uki

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(REPO, "deploy", "baremetal", "image", "install-host.sh")
BUILDER = os.path.join(REPO, "deploy", "baremetal", "image", "build-staging-artifacts.sh")
MARKER_BEGIN, MARKER_END = "# SET-MARKER-BEGIN", "# SET-MARKER-END"
MANIFEST_BEGIN, MANIFEST_END = "# MANIFEST-BEGIN", "# MANIFEST-END"
ROOTHASH = "818f19df2e16917a9a05f54eb356a77a324ba0029a772d45e5bca8fd87a5cfd3"


def text(path):
    with open(path) as f:
        return f.read()


def block(script, begin, end):
    """The lines strictly between the two marker comment lines, as one bash snippet."""
    lines = script.splitlines(keepends=True)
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
    assert snippet.strip(), "no block between %s and %s" % (begin, end)
    return snippet


def run_block(snippet, *args):
    """Run an extracted block as bash with the given $1..$n (never the whole script: no disk, no root)."""
    return subprocess.run(["bash", "-c", snippet, "__", *args], capture_output=True, text=True)


# the TEST certificates' subjects, as the staging build's manifest names them (RFC 2253, the comma escaped)
TEST_SUBJECTS = {
    "keys/TEST-initrd.crt": "CN=TEST initrd key\\, not for production",
    "keys/TEST-system.crt": "CN=TEST system key\\, not for production",
    "keys/TEST-secure-boot.crt": "CN=TEST secure-boot key\\, not for production",
}


def marker_doc(test_only, subjects=TEST_SUBJECTS):
    doc = {"schema": "regalia.staging-artifacts/v1", "test_only": test_only}
    if subjects is not None:
        doc["test_certificates"] = subjects
    return doc


class TheMarker(unittest.TestCase):
    """The installer's own marker check, extracted and run on made-up manifests: a TEST set (test_only true,
    the TEST certificates named) installs only with the staging flag; a production set (test_only false)
    installs without it; a marker that is missing, unreadable or malformed is refused, never read as production."""

    @classmethod
    def setUpClass(cls):
        cls.marker = block(text(INSTALLER), MARKER_BEGIN, MARKER_END)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def check(self, content, staging=0, name="manifest.json"):
        """The extracted check on `content` (a manifest's JSON text, or None for a missing file), as the
        installer runs it: $1 the manifest's path, $2 the --staging flag as 0 or 1."""
        path = os.path.join(self.dir.name, name)
        if content is not None:
            with open(path, "w") as f:
                f.write(content)
        return run_block(self.marker, path, str(staging))

    def test_the_test_set_is_refused_without_the_staging_flag(self):
        proc = self.check(json.dumps(marker_doc(True)))
        self.assertNotEqual(proc.returncode, 0, "the TEST set installed without the staging flag")
        shown = proc.stdout + proc.stderr
        self.assertIn("test_only", shown)
        self.assertIn("--staging", shown)

    def test_the_test_set_passes_with_the_staging_flag(self):
        proc = self.check(json.dumps(marker_doc(True)), staging=1)
        self.assertEqual(proc.returncode, 0, "the staging run's own set was refused: %s" % (proc.stdout + proc.stderr))

    def test_a_production_set_passes_without_the_flag(self):
        proc = self.check(json.dumps(marker_doc(False)))
        self.assertEqual(proc.returncode, 0, "a production set was refused: %s" % (proc.stdout + proc.stderr))

    def test_the_staging_flag_on_a_production_set_is_refused(self):
        # the flag says staging, the marker says production: they must agree, so the operator sees the mix-up
        proc = self.check(json.dumps(marker_doc(False)), staging=1)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("agree", proc.stdout + proc.stderr)

    def test_a_missing_marker_is_refused(self):
        proc = self.check(None)
        self.assertNotEqual(proc.returncode, 0, "a set with no marker installed")
        self.assertIn("never read as production", proc.stdout + proc.stderr)

    def test_an_unreadable_marker_is_refused(self):
        for content in ("", "not json at all"):
            with self.subTest(content=content):
                proc = self.check(content)
                self.assertNotEqual(proc.returncode, 0, "an unreadable marker was read as production")
                self.assertIn("never read as production", proc.stdout + proc.stderr)

    def test_a_malformed_marker_is_never_read_as_production(self):
        # no positive word of what the set is: missing, the wrong type, or the wrong shape
        for doc in ([1, 2, 3], {"test_only": "true"}, {"test_only": "false"}, {"test_only": 1}, {"test_only": 0},
                    {"test_only": None}, {}, {"test_only": True, "test_certificates": None}):
            with self.subTest(doc=doc):
                proc = self.check(json.dumps(doc))
                self.assertNotEqual(proc.returncode, 0, "a malformed marker was read as production: %r" % (doc,))
        # ... except the TEST set's own shape, which is refused by its flag, not as production
        proc = self.check(json.dumps({"test_only": True}))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--staging", proc.stdout + proc.stderr)

    def test_a_test_set_that_does_not_name_its_test_certificates_is_malformed(self):
        # even with the staging flag: a marker that says test_only must name the TEST certificates it says are in the set
        for subjects in (None, {}, {"keys/TEST-secure-boot.crt": "CN=regalia-kms secure-boot key"},
                         {"keys/TEST-secure-boot.crt": 5}, {"keys/TEST-secure-boot.crt": ""}):
            with self.subTest(subjects=subjects):
                proc = self.check(json.dumps(marker_doc(True, subjects=subjects)), staging=1)
                self.assertNotEqual(proc.returncode, 0, "a TEST set with no named TEST certificates passed: %r" % (subjects,))
                self.assertIn("TEST certificates", proc.stdout + proc.stderr)

    def test_the_refusal_rests_on_the_marker_not_the_file_name(self):
        # the TEST set's files renamed to production names: the marker's content still refuses
        proc = self.check(json.dumps(marker_doc(True)), name="manifest.json")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("test_only", proc.stdout + proc.stderr)
        # ... and a production marker under the TEST set's own file name passes: the content decides, not the name
        proc = self.check(json.dumps(marker_doc(False)), name="TEST-manifest.json")
        self.assertEqual(proc.returncode, 0, "a production marker was refused for its file name: %s" % (proc.stdout + proc.stderr))


class TheWiring(unittest.TestCase):
    """The check in the script: the manifest is a required input, --staging is the flag, and the check runs in
    step 1, before anything is read from or written to the disk."""

    @classmethod
    def setUpClass(cls):
        cls.script = text(INSTALLER)

    def test_the_marker_is_required_and_the_flag_is_parsed(self):
        required = [line for line in self.script.splitlines() if line.startswith("for v in")]
        self.assertEqual(len(required), 1, "the required-arguments loop moved: %r" % required)
        self.assertIn("MANIFEST", required[0], "--manifest is not a required input")
        self.assertIn("--staging) STAGING=1", self.script, "the --staging flag is not parsed")
        self.assertIn("MANIFEST=\"\"", self.script, "the manifest has no default to require it")

    def test_the_marker_check_runs_before_anything_is_written(self):
        call = self.script.find('set_marker "$MANIFEST" "$STAGING"')
        self.assertNotEqual(call, -1, "the script never runs the marker check")
        self.assertIn("|| die", self.script[call:call + 200], "a refused marker is not a refusal")
        for first_write in ('W="$(mktemp -d /run/regalia-install', 'mkdir -p "$OUT"', 'wipefs -aq "$DISK"',
                            'sfdisk -q "$DISK"'):
            at = self.script.find(first_write)
            self.assertNotEqual(at, -1, "the script no longer has %r: the test holds the check to the wrong line" % first_write)
            self.assertLess(call, at, "the marker is judged after %s: something was already done" % first_write)

    def test_the_script_still_passes_a_syntax_check(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("no bash on this machine")
        proc = subprocess.run([bash, "-n", INSTALLER], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, "bash -n: %s" % proc.stderr)


class TheStagingSetThroughTheProductionPath(unittest.TestCase):
    """The one test the bead asks for: the actual TEST set shape the staging build produces — as
    build-staging-artifacts.sh writes it (the TEST- names, the manifest's fields, the certificates' subjects,
    from the builder's own manifest writer and its own subject line) — fed through the production path, to show
    which layer refuses it and that nothing is written without the staging flag."""

    @classmethod
    def setUpClass(cls):
        cls.installer = text(INSTALLER)
        cls.builder = text(BUILDER)
        cls.marker = block(cls.installer, MARKER_BEGIN, MARKER_END)
        cls.manifest_writer = block(cls.builder, MANIFEST_BEGIN, MANIFEST_END)

    def setUp(self):
        if shutil.which("openssl") is None:
            self.skipTest("no openssl on this machine")
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.out = os.path.join(self.dir.name, "staging-artifacts")
        self.make_set()

    def make_set(self):
        """A made-up OUT with the builder's own file list and the builder's own TEST certificates' subject,
        then the builder's own manifest writer: the set's shape, as the build writes it."""
        start = self.manifest_writer.index("files = [")
        files = ast.literal_eval(self.manifest_writer[start + len("files = "):self.manifest_writer.index("]", start) + 1])
        for rel in files:
            path = os.path.join(self.out, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(("/%s" % rel).encode())
        with open(os.path.join(self.out, "rootfs", "TEST-rootfs-build.json"), "w") as f:
            json.dump({"commit": "c" * 40, "snapshot": "20261023T210712Z", "variant": "staging", "usr": {"roothash": ROOTHASH}}, f)
        # the builder's own subject line, for the three roles
        match = re.search(r'-subj "/CN=TEST \$k key, not for production/"', self.builder)
        self.assertTrue(match, "the builder no longer names its TEST certificates' subject the way the test holds it")
        for rel in ("keys/TEST-initrd.crt", "keys/TEST-system.crt", "keys/TEST-secure-boot.crt"):
            role = rel.removeprefix("keys/TEST-").removesuffix(".crt")
            base = os.path.join(self.out, "keys", "TEST-" + role)
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", base + ".key",
                            "-out", os.path.join(self.out, rel), "-days", "1", "-subj", "/CN=TEST %s key, not for production/" % role],
                           check=True, capture_output=True)
        proc = run_block(self.manifest_writer, self.out, "TEST-staging")
        self.assertEqual(proc.returncode, 0, "the builder's own manifest writer refused the made-up set: %s%s" % (proc.stdout, proc.stderr))
        self.manifest_path = os.path.join(self.out, "TEST-manifest.json")
        with open(self.manifest_path) as f:
            self.manifest = json.load(f)

    def snapshot(self):
        taken = []
        for root, dirs, names in os.walk(self.out):
            for name in dirs + names:
                path = os.path.join(root, name)
                if os.path.isfile(path):
                    taken.append((os.path.relpath(path, self.out), os.stat(path).st_size))
        return sorted(taken)

    def test_the_production_path_refuses_the_set_and_writes_nothing(self):
        self.assertIs(self.manifest["test_only"], True)
        self.assertTrue(all(s.startswith("CN=TEST ") for s in self.manifest["test_certificates"].values()))
        before = self.snapshot()
        # the production path: install-host.sh as a production host would run it — no --staging. The refusal is
        # the installer's own marker check: it says what the set is (test_only) and what is missing (--staging)
        refused = run_block(self.marker, self.manifest_path, "0")
        self.assertNotEqual(refused.returncode, 0, "the production path took the TEST set")
        shown = refused.stdout + refused.stderr
        self.assertIn("test_only", shown, "the refusal does not name the marker's word: %s" % shown)
        self.assertIn("--staging", shown, "the refusal does not name the missing flag: %s" % shown)
        # nothing was written: the check judged the set and said no, and the set is byte for byte what the build wrote
        self.assertEqual(self.snapshot(), before, "something was written without the staging flag")
        # and in the real installer the marker is judged before anything is written (the first write, the first
        # wipe, the first partition): a refused set leaves the disk as it was
        call = self.installer.find('set_marker "$MANIFEST" "$STAGING"')
        self.assertNotEqual(call, -1)
        for first_write in ('W="$(mktemp -d /run/regalia-install', 'mkdir -p "$OUT"', 'wipefs -aq "$DISK"'):
            self.assertLess(call, self.installer.find(first_write), "the marker is judged after %s" % first_write)
        # the signing layer already refused these keys on a production build (uki.py sign, regalia-kms-kk0p):
        # the set's own certificate subjects, a command line without the staging word, a /usr record that is not
        # the staging variant — the same names the set carries, judged by their content
        subjects = list(self.manifest["test_certificates"].values())
        production_cmdline = ("quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot "
                              "rootflags=x-systemd.device-timeout=0 root=tmpfs usrhash=%s systemd.verity_usr_options=panic-on-corruption" % ROOTHASH)
        production_usr = json.dumps({"schema": "regalia.rootfs-build/v1", "variant": "production", "usr": {"roothash": ROOTHASH}}).encode()
        with self.assertRaises(membership.Refused):
            uki.check_signing_keys(subjects, production_cmdline, production_usr)
        # ... while the staging build's own two markers admit the same keys: the gate is a variant check, not a ban
        uki.check_signing_keys(subjects, production_cmdline + " regalia.staging=1",
                               json.dumps({"schema": "regalia.rootfs-build/v1", "variant": "staging", "usr": {"roothash": ROOTHASH}}).encode())
        # and with the staging flag the installer's own marker admits the set: the flag is the staging run's word
        admitted = run_block(self.marker, self.manifest_path, "1")
        self.assertEqual(admitted.returncode, 0, "the staging run's own set was refused by its own flag: %s" % (admitted.stdout + admitted.stderr))


if __name__ == "__main__":
    unittest.main()
