"""deploy/baremetal/image/install-host.sh: the set's marker — what the set is, said positively by the set itself,
judged before anything is read or written. The staging build's set (build-staging-artifacts.sh) says
"test_only": true and names the TEST certificates' subjects, and it installs only with --staging, the staging
run's explicit word on the installer's command line; a production set's marker says "test_only": false. A marker
that is missing, unreadable or malformed is refused, never read as production: the TEST set is the one thing a
production install must not take (regalia-kms-kk0p). The marker is the set's own word on its files too: the five
install inputs are held to the sha256 digests the marker lists, a production install takes no set whose files
say staging, and a marker that says production beside a TEST certificate, or beside a non-production variant,
contradicts itself. The refusal rests on content — the marker's, and the files' — never on the files' names.
Nothing here needs root or a disk: the checks are the installer's own blocks, extracted between their markers
and run on made-up sets, the way test_baremetal_staging_artifacts.py runs build-staging-artifacts.sh's own
blocks."""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

from deploy.baremetal import membership, uki
from tests import test_baremetal_uki as uki_fixture

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(REPO, "deploy", "baremetal", "image", "install-host.sh")
BUILDER = os.path.join(REPO, "deploy", "baremetal", "image", "build-staging-artifacts.sh")
BOOT_JOB = os.path.join(REPO, "e2e", "unlock-boot-qemu.sh")
MARKER_BEGIN, MARKER_END = "# SET-MARKER-BEGIN", "# SET-MARKER-END"
BIND_BEGIN, BIND_END = "# SET-BIND-BEGIN", "# SET-BIND-END"
SNAPSHOT_BEGIN, SNAPSHOT_END = "# INPUT-SNAPSHOT-BEGIN", "# INPUT-SNAPSHOT-END"
RECORD_CHECKS_BEGIN, RECORD_CHECKS_END = "# RECORD-CHECKS-BEGIN", "# RECORD-CHECKS-END"
MANIFEST_BEGIN, MANIFEST_END = "# MANIFEST-BEGIN", "# MANIFEST-END"
ROOTHASH = "818f19df2e16917a9a05f54eb356a77a324ba0029a772d45e5bca8fd87a5cfd3"
# the production CN that follows a first CN=TEST in the escaping tests. Kept apart from it: written as one literal, the
# subject reads as a credential to the secret scanner (.gitleaks.toml: compose, never allowlist)
PRODUCTION_CN = ",CN=regalia-kms secure-boot key"
# ... and the TEST CN that follows a first, production CN, kept apart from it for the same reason
TEST_CN = ",CN=TEST secure-boot key"


def uuid_half(half):
    return "%s-%s-%s-%s-%s" % (half[:8], half[8:12], half[12:16], half[16:20], half[20:32])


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


def run_installer_step1(work, roothash, manifest, staging, inputs, mutate_after_snapshot=False):
    """Run the installer's own step 1 (snapshot, marker, record checks, binding), extracted, with a stand-in
    veritysetup that logs its arguments and accepts only `roothash` on existing files. `staging`: the --staging flag
    as "0" or "1"; `inputs`: the UKI, its signed record, the rootfs record, usr.erofs, usr.verity."""
    installer = text(INSTALLER)
    stub_bin = os.path.join(work, "stub-bin")
    os.makedirs(stub_bin, exist_ok=True)
    verity_log = os.path.join(work, "verity.log")
    if os.path.exists(verity_log):
        os.unlink(verity_log)
    stub = os.path.join(stub_bin, "veritysetup")
    with open(stub, "w") as f:
        f.write('#!/usr/bin/env bash\n'
                'printf "%%s\\n" "$*" >> %s\n'
                '[ "$1" = verify ] && [ -f "$2" ] && [ -f "$3" ] && [ "$4" = %s ]\n'
                % (shlex.quote(verity_log), shlex.quote(roothash)))
    os.chmod(stub, 0o755)
    snippet = (
        'set -euo pipefail\n'
        'umask 077\n'
        'export PATH=%s:"$PATH"\n'
        'die(){ echo "install-host: $*" >&2; exit 2; }\n'
        'MIB=$((1024 * 1024))\n'
        'USR_SIZE=$((4096 * MIB))\n'
        'USR_VERITY_SIZE=$((128 * MIB))\n'
        'MANIFEST="$1" STAGING="$2" UKI="$3" UKI_RECORD="$4" ROOTFS_RECORD="$5" USR="$6" USR_VERITY="$7"\n'
        'MUTATE="$8"\n'
        'MANIFEST_ORIG="$MANIFEST"\n'
        'set_marker(){\n%s\n}\n'
        'set_bind(){\n%s\n}\n'
        '%s\n'
        'printf "SNAP_DIR=%%s\\n" "$SNAP"\n'
        'printf "SNAP_MODE=%%s\\n" "$(stat -Lc %%a "$SNAP")"\n'
        'if [ "$MUTATE" = "1" ]; then\n'
        '  printf "changed\\n" > "$USR_ORIG"\n'
        '  printf "changed\\n" > "$USR_VERITY_ORIG"\n'
        '  printf "changed\\n" > "$ROOTFS_RECORD_ORIG"\n'
        '  printf "changed\\n" > "$UKI_ORIG"\n'
        '  printf "changed\\n" > "$UKI_RECORD_ORIG"\n'
        '  printf "changed\\n" > "$MANIFEST_ORIG"\n'
        'fi\n'
        'set_marker "$MANIFEST" "$STAGING" || die "the set\'s marker is refused (above): nothing was written"\n'
        '%s\n'
        'BIND_FIELDS="$(set_bind "$MANIFEST" "$STAGING" "$UKI" "$UKI_RECORD" "$ROOTFS_RECORD" "$USR" "$USR_VERITY" '
        '"$UKI_ORIG" "$UKI_RECORD_ORIG" "$ROOTFS_RECORD_ORIG" "$USR_ORIG" "$USR_VERITY_ORIG")" '
        '|| die "the set\'s files are refused (above): nothing was written"\n'
        'printf "%%s\\n" "$BIND_FIELDS"\n'
    ) % (shlex.quote(stub_bin), block(installer, MARKER_BEGIN, MARKER_END), block(installer, BIND_BEGIN, BIND_END),
         block(installer, SNAPSHOT_BEGIN, SNAPSHOT_END), block(installer, RECORD_CHECKS_BEGIN, RECORD_CHECKS_END))
    proc = run_block(snippet, manifest, staging, *inputs, "1" if mutate_after_snapshot else "0")
    return proc, verity_log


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
        proc = self.check(json.dumps(marker_doc(False, subjects=None)))
        self.assertEqual(proc.returncode, 0, "a production set was refused: %s" % (proc.stdout + proc.stderr))

    def test_the_staging_flag_on_a_production_set_is_refused(self):
        # the flag says staging, the marker says production: they must agree, so the operator sees the mix-up
        proc = self.check(json.dumps(marker_doc(False, subjects=None)), staging=1)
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
        proc = self.check(json.dumps(marker_doc(False, subjects=None)), name="TEST-manifest.json")
        self.assertEqual(proc.returncode, 0, "a production marker was refused for its file name: %s" % (proc.stdout + proc.stderr))

    def test_a_test_certificate_is_judged_by_its_cn_at_any_position(self):
        # the CN says TEST, but another attribute stands before it in the subject: it is still a TEST certificate
        proc = self.check(json.dumps(marker_doc(True, subjects={"keys/TEST-secure-boot.crt": "O=staging,CN=TEST secure-boot key"})), staging=1)
        self.assertEqual(proc.returncode, 0, "a TEST certificate whose CN is not first in its subject was not named: %s" % (proc.stdout + proc.stderr))

    def test_a_production_marker_with_test_outside_the_cn_is_not_refused(self):
        # TEST in another attribute is not the certificate's word: no refusal, no self-contradiction
        proc = self.check(json.dumps(marker_doc(False, subjects={"keys/TEST-secure-boot.crt": "O=regalia TEST site,CN=regalia-kms secure-boot key"})))
        self.assertEqual(proc.returncode, 0, "a production marker was refused for a TEST outside the CN: %s" % (proc.stdout + proc.stderr))

    def test_a_production_marker_that_names_a_test_certificate_is_refused(self):
        # the marker says production, but one of its certificates says TEST in its CN: the marker contradicts itself
        for subject in ("CN=TEST secure-boot key, not for production",
                        "O=staging,CN=TEST secure-boot key"):
            with self.subTest(subject=subject):
                doc = marker_doc(False, subjects=None)
                doc["test_certificates"] = {"keys/TEST-secure-boot.crt": subject}
                proc = self.check(json.dumps(doc))
                self.assertNotEqual(proc.returncode, 0, "a marker that says production beside a TEST certificate passed: %r" % (subject,))
                self.assertIn("contradicts itself", proc.stdout + proc.stderr)

    # test_certificates in a shape that is not a map of strings: the subjects in it cannot be judged. The first four
    # hold the TEST certificates' own subjects, so a check that skips the shape misses a TEST set
    NOT_A_MAP_OF_STRINGS = (
        list(TEST_SUBJECTS.values()),
        TEST_SUBJECTS["keys/TEST-secure-boot.crt"],
        {name: {"subject": subject} for name, subject in TEST_SUBJECTS.items()},
        {"keys/TEST-initrd.crt": "CN=regalia-kms initrd key", "keys/TEST-system.crt": [TEST_SUBJECTS["keys/TEST-system.crt"]]},
        {"keys/TEST-secure-boot.crt": None},
        {"keys/TEST-secure-boot.crt": 5},
        [], "", 0, False, True,
    )

    def test_a_production_marker_whose_test_certificates_is_not_a_map_of_strings_is_malformed(self):
        # present and not null, but a list, a string, a nested map, ...: never skipped, never read as production
        for subjects in self.NOT_A_MAP_OF_STRINGS:
            with self.subTest(subjects=subjects):
                proc = self.check(json.dumps({"test_only": False, "test_certificates": subjects}))
                shown = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, "a malformed test_certificates was read as production: %r" % (subjects,))
                self.assertIn("malformed", shown)
                self.assertIn("nothing was written", shown)

    def test_a_test_marker_whose_test_certificates_is_not_a_map_of_strings_is_malformed(self):
        # the same rule on the TEST set's side, with the staging flag given
        for subjects in self.NOT_A_MAP_OF_STRINGS:
            with self.subTest(subjects=subjects):
                proc = self.check(json.dumps({"test_only": True, "test_certificates": subjects}), staging=1)
                shown = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, "a TEST set with a malformed test_certificates passed: %r" % (subjects,))
                self.assertIn("malformed", shown)
                self.assertIn("nothing was written", shown)

    def test_a_production_marker_with_no_test_certificates_or_null_passes(self):
        # a production set has no TEST certificate to name: the key missing, or null, is not a malformed marker
        for doc in ({"test_only": False}, {"test_only": False, "test_certificates": None}):
            with self.subTest(doc=doc):
                proc = self.check(json.dumps(doc))
                self.assertEqual(proc.returncode, 0, "a production set was refused: %s" % (proc.stdout + proc.stderr))

    def test_escaped_backslashes_and_escaped_commas_in_subjects(self):
        # an even number of backslashes leaves the comma as an attribute separator (e.g. O=staging\\,CN=TEST ...);
        # an odd number escapes the comma so it stays inside the attribute value
        proc = self.check(json.dumps(marker_doc(True, subjects={"keys/TEST-secure-boot.crt": "O=staging\\\\,CN=TEST secure-boot key"})), staging=1)
        self.assertEqual(proc.returncode, 0, "CN=TEST after an escaped backslash was missed: %s" % (proc.stdout + proc.stderr))
        doc = marker_doc(False, subjects=None)
        doc["test_certificates"] = {"keys/TEST-secure-boot.crt": "O=staging\\\\,CN=TEST secure-boot key"}
        proc = self.check(json.dumps(doc))
        self.assertNotEqual(proc.returncode, 0, "a production marker with CN=TEST after an escaped backslash passed")
        self.assertIn("contradicts itself", proc.stdout + proc.stderr)
        doc["test_certificates"] = {"keys/TEST-secure-boot.crt": "O=regalia\\,CN=TEST secure-boot key" + PRODUCTION_CN}
        proc = self.check(json.dumps(doc))
        self.assertEqual(proc.returncode, 0, "an escaped comma inside O= triggered a TEST refusal: %s" % (proc.stdout + proc.stderr))
        proc = self.check(json.dumps(marker_doc(True, subjects={"keys/TEST-secure-boot.crt": "O=regalia\\,CN=TEST secure-boot key" + PRODUCTION_CN})), staging=1)
        self.assertNotEqual(proc.returncode, 0, "an escaped comma inside O= was treated as a CN=TEST attribute")
        self.assertIn("TEST certificates", proc.stdout + proc.stderr)
        proc = self.check(json.dumps(marker_doc(True, subjects={"keys/TEST-secure-boot.crt": "CN=TEST secure-boot key\\, not for production"})), staging=1)
        self.assertEqual(proc.returncode, 0, "CN=TEST with an escaped comma inside its value was refused: %s" % (proc.stdout + proc.stderr))
        doc["test_certificates"] = {"keys/TEST-secure-boot.crt": "O=staging\\\\\\,CN=TEST secure-boot key" + PRODUCTION_CN}
        proc = self.check(json.dumps(doc))
        self.assertEqual(proc.returncode, 0, "an escaped backslash followed by an escaped comma was split as a separator: %s" % (proc.stdout + proc.stderr))

    def test_any_cn_that_says_test_contradicts_a_production_marker_as_the_signer_judges_it(self):
        # a subject may carry more than one CN: the marker's check and uki.py's signer say TEST of the same subjects
        first = "CN=regalia-kms secure-boot key"
        for subject, says in ((first + TEST_CN, True),
                              ("CN=TEST secure-boot key" + PRODUCTION_CN, True),
                              (first + "+" + TEST_CN[1:], True),
                              (first + ",O=staging" + TEST_CN, True),
                              (first + PRODUCTION_CN + TEST_CN, True),
                              ("CN=" + TEST_CN, True),
                              (first + "\\\\" + TEST_CN, True),
                              (first + "\\" + TEST_CN, False),
                              (first + "\\\\\\" + TEST_CN, False),
                              (first + TEST_CN.replace("TEST", "TESTNET"), False),
                              (first + PRODUCTION_CN + ",O=TEST site", False)):
            with self.subTest(subject=subject):
                proc = self.check(json.dumps(marker_doc(False, subjects={"keys/TEST-secure-boot.crt": subject})))
                shown = proc.stdout + proc.stderr
                if says:
                    self.assertNotEqual(proc.returncode, 0, "a marker that says production beside a TEST certificate passed: %r" % (subject,))
                    self.assertIn("contradicts itself", shown)
                else:
                    self.assertEqual(proc.returncode, 0, "a production marker was refused for a subject that does not say TEST: %s" % shown)
                self.assertIs(uki.says_test(subject), says)

    def test_a_test_marker_may_name_a_certificate_whose_second_cn_says_test(self):
        # the same judgement on the TEST set's side: the certificate is a TEST one, so the marker is not malformed ...
        subjects = {"keys/TEST-secure-boot.crt": "CN=regalia-kms secure-boot key" + TEST_CN}
        proc = self.check(json.dumps(marker_doc(True, subjects=subjects)), staging=1)
        self.assertEqual(proc.returncode, 0, "a certificate whose second CN says TEST was not taken as a TEST one: %s" % (proc.stdout + proc.stderr))
        # ... and the set still installs only with --staging
        proc = self.check(json.dumps(marker_doc(True, subjects=subjects)))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--staging", proc.stdout + proc.stderr)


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

    def test_the_files_are_held_to_the_marker_before_anything_is_written(self):
        # the marker's word on the files (regalia-kms-kk0p): the five install inputs against the marker's digests,
        # and the files' own staging words, after the marker and after the per-file record checks, before any write
        call = self.script.find('set_bind "$MANIFEST" "$STAGING" "$UKI" "$UKI_RECORD" "$ROOTFS_RECORD" "$USR" "$USR_VERITY"')
        self.assertNotEqual(call, -1, "the script never holds the set's files to its marker")
        self.assertIn("|| die", self.script[call:call + 260], "a refused binding is not a refusal")
        marker = self.script.find('set_marker "$MANIFEST" "$STAGING"')
        self.assertLess(marker, call, "the files are held before the marker is judged")
        for first_write in ('W="$(mktemp -d /run/regalia-install', 'mkdir -p "$OUT"', 'wipefs -aq "$DISK"',
                            'sfdisk -q "$DISK"'):
            self.assertLess(call, self.script.find(first_write), "the files are held after %s: something was already done" % first_write)

    def test_the_inputs_are_snapshotted_once_and_readbacks_use_marker_digests(self):
        for tag in (SNAPSHOT_BEGIN, SNAPSHOT_END, RECORD_CHECKS_BEGIN, RECORD_CHECKS_END):
            self.assertIn(tag, self.script, "missing marker %s" % tag)
        snap = block(self.script, SNAPSHOT_BEGIN, SNAPSHOT_END)
        self.assertIn('SNAP="$(mktemp -d ', snap)
        self.assertIn('chmod 0700 "$SNAP"', snap)
        self.assertIn("trap cleanup EXIT", snap)
        self.assertIn('rm -rf --one-file-system -- "$SNAP"', snap)
        for line in snap.splitlines():
            if "rm -r" in line:
                self.assertIn(line.strip(), ('[ -n "$W" ] && rm -rf --one-file-system -- "$W"',
                                             '[ -n "$SNAP" ] && rm -rf --one-file-system -- "$SNAP"'),
                              "unexpected rm -r in snapshot cleanup: %r" % line)
        for var in ("USR", "USR_VERITY", "ROOTFS_RECORD", "UKI", "UKI_RECORD", "MANIFEST"):
            self.assertIn('cp -- "$%s" "$SNAP/' % var, snap, "%s is not copied into $SNAP" % var)
            self.assertRegex(snap, r'(?m)^%s="\$SNAP/[^"]+"$' % var, "%s is not reassigned to its $SNAP copy" % var)
        snap_begin = self.script.find(SNAPSHOT_BEGIN)
        snap_end = self.script.find(SNAPSHOT_END)
        marker_call = self.script.find('set_marker "$MANIFEST" "$STAGING"')
        rec_begin = self.script.find(RECORD_CHECKS_BEGIN)
        rec_end = self.script.find(RECORD_CHECKS_END)
        bind_call = self.script.find('set_bind "$MANIFEST" "$STAGING" "$UKI" "$UKI_RECORD" "$ROOTFS_RECORD" "$USR" "$USR_VERITY"')
        self.assertTrue(snap_begin < snap_end < marker_call < rec_begin < rec_end < bind_call,
                        "step 1 order violated: %r" % ((snap_begin, snap_end, marker_call, rec_begin, rec_end, bind_call),))
        for first_write in ('W="$(mktemp -d /run/regalia-install', 'mkdir -p "$OUT"', 'wipefs -aq "$DISK"', 'sfdisk -q "$DISK"'):
            self.assertLess(bind_call, self.script.find(first_write))
        bind_call_text = "\n".join(self.script[bind_call:].splitlines()[:2])
        for orig in ('"$UKI_ORIG"', '"$UKI_RECORD_ORIG"', '"$ROOTFS_RECORD_ORIG"', '"$USR_ORIG"', '"$USR_VERITY_ORIG"'):
            self.assertIn(orig, bind_call_text, "set_bind does not receive %s for manifest matching" % orig)
        after_bind = "\n".join(self.script[bind_call:].splitlines()[2:])
        for orig in ("USR_ORIG", "USR_VERITY_ORIG", "ROOTFS_RECORD_ORIG", "UKI_ORIG", "UKI_RECORD_ORIG"):
            self.assertNotIn(orig, after_bind, "%s is reopened after set_bind" % orig)
        self.assertIn('"$USR_A $USR_PARTUUID $EROFS_SIZE $MARKER_EROFS_SHA" "$USR_A_VERITY $USR_VERITY_PARTUUID $VERITY_SIZE $MARKER_VERITY_SHA"',
                      self.script, "step 4 readback does not compare against the marker's digests")
        self.assertIn('= "$MARKER_UKI_SHA"', self.script, "step 6 ESP readback does not compare against the marker's UKI digest")

    def test_the_script_still_passes_a_syntax_check(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("no bash on this machine")
        proc = subprocess.run([bash, "-n", INSTALLER], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, "bash -n: %s" % proc.stderr)


class TheRealStagingSet(unittest.TestCase):
    """The actual TEST set shape the staging build produces — as build-staging-artifacts.sh writes it (the
    TEST- names, the manifest's fields, the certificates' subjects, from the builder's own manifest writer and
    its own subject line), made in a temporary OUT with real certificates and real digests. Construction only,
    shared by the two paths that feed the set through the installer's own blocks: this class holds no tests of
    its own."""

    # the set's shape, as the builder's manifest writer lists it (its one formatting expression given its name):
    # held to the builder below, so neither can drift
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
        """A made-up OUT with the builder's own file list (its one formatting expression given its name, so the
        list is values, not an expression ast.literal_eval would refuse) and the builder's own TEST certificates'
        subject, then the builder's own manifest writer: the set's shape, as the build writes it."""
        start = self.manifest_writer.index("files = [")
        list_text = self.manifest_writer[start + len("files = "):self.manifest_writer.index("]", start) + 1]
        files = eval(compile(list_text, "<the builder's files>", "eval"), {"__builtins__": {}}, {"name": "TEST-staging"})
        self.assertEqual(sorted(files), sorted(self.FILES), "the builder's file list is not the set's shape the test holds it to")
        for rel in files:
            path = os.path.join(self.out, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(("/%s" % rel).encode())
        # valid 4096-byte aligned images and real JSON records so the installer's own record checks run
        erofs_data = b"E" * 4096
        verity_data = b"V" * 4096
        with open(os.path.join(self.out, "rootfs", "TEST-usr.erofs"), "wb") as f:
            f.write(erofs_data)
        with open(os.path.join(self.out, "rootfs", "TEST-usr.verity"), "wb") as f:
            f.write(verity_data)
        with open(os.path.join(self.out, "uki", "TEST-staging.efi"), "rb") as f:
            uki_sha = hashlib.sha256(f.read()).hexdigest()
        with open(os.path.join(self.out, "rootfs", "TEST-rootfs-build.json"), "w") as f:
            json.dump({
                "schema": "regalia.rootfs-build/v1",
                "commit": "c" * 40,
                "snapshot": "20261023T210712Z",
                "variant": "staging",
                "usr": {
                    "roothash": ROOTHASH,
                    "usr_partuuid": uuid_half(ROOTHASH[:32]),
                    "usr_verity_partuuid": uuid_half(ROOTHASH[32:]),
                    "erofs_sha256": hashlib.sha256(erofs_data).hexdigest(),
                    "verity_sha256": hashlib.sha256(verity_data).hexdigest(),
                    "erofs_size": len(erofs_data),
                    "verity_size": len(verity_data),
                    "verity_format": 1,
                    "verity_hash": "sha256",
                    "verity_data_block_size": 4096,
                    "verity_hash_block_size": 4096,
                },
            }, f)
        with open(os.path.join(self.out, "uki", "TEST-staging.signed.json"), "w") as f:
            json.dump({
                "signed": {"image_sha256": uki_sha},
                "usr_roothash": ROOTHASH,
                "cmdline": "quiet root=tmpfs usrhash=%s systemd.verity_usr_options=panic-on-corruption regalia.staging=1" % ROOTHASH,
            }, f)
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


class TheStagingSetThroughTheProductionPath(TheRealStagingSet):
    """The actual TEST set shape (made by its base class), fed through the production path: the marker's word
    on the set (test_only) refuses it without the staging flag, nothing is written, and the signing layer
    already refused these keys on a production build (the files' word is held by TheFilesHeldToTheMarker)."""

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


class TheStagingSetThroughTheStagingPath(TheRealStagingSet):
    """The actual TEST set shape (made by its base class), with the staging run's own word on the command line
    (--staging): the installer's snapshot, marker check, record checks (with a stand-in veritysetup verifying
    the snapshot copies against ROOTHASH), and digest-binding check — the pass side of
    TheStagingSetThroughTheProductionPath's refusal. All checks run on the private snapshot copies before
    anything is written, so the set reaches the point just before the first write byte for byte as built."""

    def inputs(self):
        """The set's five install inputs, in the order the installer's own call gives set_bind ($3..$7: the
        UKI, its signed record, the rootfs record, usr.erofs, usr.verity)."""
        return (os.path.join(self.out, "uki", "TEST-staging.efi"),
                os.path.join(self.out, "uki", "TEST-staging.signed.json"),
                os.path.join(self.out, "rootfs", "TEST-rootfs-build.json"),
                os.path.join(self.out, "rootfs", "TEST-usr.erofs"),
                os.path.join(self.out, "rootfs", "TEST-usr.verity"))

    def run_step1(self, mutate_after_snapshot=False):
        """The installer's step 1 on this set, with the staging run's own word."""
        return run_installer_step1(self.dir.name, ROOTHASH, self.manifest_path, "1", self.inputs(), mutate_after_snapshot)

    def test_the_staging_word_admits_the_set_and_binds_its_files_before_the_first_write(self):
        self.assertIs(self.manifest["test_only"], True)
        before = self.snapshot()
        proc, verity_log = self.run_step1()
        self.assertEqual(proc.returncode, 0,
                         "the staging run's own set was refused in step 1: %s%s" % (proc.stdout, proc.stderr))
        self.assertIn("marker: the set says a TEST (test_only True), as its manifest says", proc.stdout,
                      "the marker says no positive word of the set: %s" % proc.stdout)
        self.assertIn("binding: the set's five install inputs are the files its marker's digests name", proc.stdout,
                      "the binding says nothing of the set's files: %s" % proc.stdout)
        self.assertNotIn("and the files say production", proc.stdout,
                         "with the staging word the binding judges the files' variant: it must not")
        fields = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
        self.assertEqual(fields.get("SNAP_MODE"), "700", "snapshot directory is not mode 0700: %r" % fields.get("SNAP_MODE"))
        snap_dir = fields["SNAP_DIR"]
        self.assertFalse(os.path.exists(snap_dir), "snapshot directory %s was not cleaned up by trap" % snap_dir)
        self.assertEqual(fields.get("MARKER_EROFS_SHA"), self.manifest["files"]["rootfs/TEST-usr.erofs"])
        self.assertEqual(fields.get("MARKER_VERITY_SHA"), self.manifest["files"]["rootfs/TEST-usr.verity"])
        self.assertEqual(fields.get("MARKER_UKI_SHA"), self.manifest["files"]["uki/TEST-staging.efi"])
        with open(verity_log) as f:
            self.assertEqual(f.read().strip(),
                             "verify %s/usr.erofs %s/usr.verity %s" % (snap_dir, snap_dir, ROOTHASH))
        # the checks wrote nothing: the set is byte for byte what the build wrote
        self.assertEqual(self.snapshot(), before, "step 1 wrote something to the set")
        # and the installer runs the checks in this order, with the first write after them
        snap_call = self.installer.find(SNAPSHOT_BEGIN)
        marker_call = self.installer.find('set_marker "$MANIFEST" "$STAGING"')
        rec_call = self.installer.find(RECORD_CHECKS_BEGIN)
        bind_call = self.installer.find('set_bind "$MANIFEST" "$STAGING" "$UKI" "$UKI_RECORD" "$ROOTFS_RECORD" "$USR" "$USR_VERITY"')
        self.assertTrue(-1 < snap_call < marker_call < rec_call < bind_call,
                        "step 1 order violated in installer: %r" % ((snap_call, marker_call, rec_call, bind_call),))
        for first_write in ('W="$(mktemp -d /run/regalia-install', 'mkdir -p "$OUT"', 'wipefs -aq "$DISK"', 'sfdisk -q "$DISK"'):
            self.assertLess(bind_call, self.installer.find(first_write),
                            "the set is judged after %s: something was already done" % first_write)

    def test_mutating_inputs_after_snapshot_does_not_affect_checks_or_marker_digests(self):
        proc, _ = self.run_step1(mutate_after_snapshot=True)
        self.assertEqual(proc.returncode, 0,
                         "replacing the originals after the snapshot broke step 1: %s%s" % (proc.stdout, proc.stderr))
        fields = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
        self.assertEqual(fields.get("MARKER_EROFS_SHA"), self.manifest["files"]["rootfs/TEST-usr.erofs"])
        self.assertEqual(fields.get("MARKER_VERITY_SHA"), self.manifest["files"]["rootfs/TEST-usr.verity"])
        self.assertEqual(fields.get("MARKER_UKI_SHA"), self.manifest["files"]["uki/TEST-staging.efi"])
        self.assertFalse(os.path.exists(fields["SNAP_DIR"]), "snapshot directory was not cleaned up by trap")

    def test_record_checks_refuse_malformed_uki_or_rootfs_records(self):
        # non-JSON UKI signed record must fail the record check even when the manifest lists its digest
        with open(os.path.join(self.out, "uki", "TEST-staging.signed.json"), "wb") as f:
            f.write(b"not json")
        self.assertEqual(run_block(self.manifest_writer, self.out, "TEST-staging").returncode, 0)
        proc, _ = self.run_step1()
        self.assertNotEqual(proc.returncode, 0, "a non-JSON UKI signed record passed step 1")
        self.assertIn("the UKI is not the file its signed record names", proc.stdout + proc.stderr)
        # rootfs record missing usr_partuuid must fail the record check
        self.make_set()
        rootfs_path = os.path.join(self.out, "rootfs", "TEST-rootfs-build.json")
        with open(rootfs_path) as f:
            rootfs = json.load(f)
        del rootfs["usr"]["usr_partuuid"]
        with open(rootfs_path, "w") as f:
            json.dump(rootfs, f)
        self.assertEqual(run_block(self.manifest_writer, self.out, "TEST-staging").returncode, 0)
        proc, _ = self.run_step1()
        self.assertNotEqual(proc.returncode, 0, "a rootfs record missing usr_partuuid passed step 1")
        self.assertIn("usr_partuuid", proc.stdout + proc.stderr)


class TheFilesHeldToTheMarker(unittest.TestCase):
    """The marker is the set's own word on its files (regalia-kms-kk0p): the five install inputs are held to the
    sha256 digests the marker lists, whatever the marker says, so a marker that is not this set's installs
    nothing; and the files say what they are, whatever the marker says — a production install (no --staging)
    takes no set whose rootfs record is not the production variant or whose UKI's signed command line carries
    regalia.staging=1. A marker that says production beside a TEST certificate, or beside a non-production
    variant, contradicts itself. The set is a TEST set's shape (a staging-variant record, the staging word on
    the UKI's signed command line, TEST- named files), made up but with real files to digest."""

    @classmethod
    def setUpClass(cls):
        cls.installer = text(INSTALLER)
        cls.marker = block(cls.installer, MARKER_BEGIN, MARKER_END)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.out = os.path.join(self.dir.name, "staging-artifacts")
        self.make_set()

    def make_set(self):
        """A TEST set's shape: the five install inputs, a staging-variant rootfs record, and a UKI record whose
        command line carries the staging word — the set that says staging in its files."""
        for rel, content in (("rootfs/TEST-usr.erofs", b"the TEST /usr image"),
                             ("rootfs/TEST-usr.verity", b"the TEST /usr hash tree"),
                             ("uki/TEST-staging.efi", b"the TEST UKI")):
            path = os.path.join(self.out, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(content)
        with open(os.path.join(self.out, "rootfs", "TEST-rootfs-build.json"), "w") as f:
            json.dump({"commit": "c" * 40, "variant": "staging", "usr": {"roothash": ROOTHASH}}, f)
        with open(os.path.join(self.out, "uki", "TEST-staging.signed.json"), "w") as f:
            json.dump({"signed": {"image_sha256": "e" * 64}, "usr_roothash": ROOTHASH,
                       "cmdline": "quiet root=tmpfs usrhash=%s regalia.staging=1" % ROOTHASH}, f)
        self.paths = {
            "usr": os.path.join(self.out, "rootfs", "TEST-usr.erofs"),
            "usr_verity": os.path.join(self.out, "rootfs", "TEST-usr.verity"),
            "rootfs_record": os.path.join(self.out, "rootfs", "TEST-rootfs-build.json"),
            "uki": os.path.join(self.out, "uki", "TEST-staging.efi"),
            "uki_record": os.path.join(self.out, "uki", "TEST-staging.signed.json"),
        }

    def digest_of(self, rel):
        with open(os.path.join(self.out, rel), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def manifest_with_files(self, test_only, variant=None):
        """A marker that lists the set's own five files by their real digests (its own word on them)."""
        doc = {"test_only": test_only,
               "files": {"rootfs/TEST-usr.erofs": self.digest_of("rootfs/TEST-usr.erofs"),
                         "rootfs/TEST-usr.verity": self.digest_of("rootfs/TEST-usr.verity"),
                         "rootfs/TEST-rootfs-build.json": self.digest_of("rootfs/TEST-rootfs-build.json"),
                         "uki/TEST-staging.efi": self.digest_of("uki/TEST-staging.efi"),
                         "uki/TEST-staging.signed.json": self.digest_of("uki/TEST-staging.signed.json")}}
        if variant is not None:
            doc["variant"] = variant
        path = os.path.join(self.out, "marker.json")
        with open(path, "w") as f:
            json.dump(doc, f)
        return path

    def check_set(self, manifest_path, staging="0"):
        """The installer's own checks, in the order the installer runs them: the marker's content, then the set's
        files held to the marker (the per-file record checks between them have their own tests)."""
        marker = run_block(self.marker, manifest_path, staging)
        if marker.returncode != 0:
            return marker
        bind = block(self.installer, BIND_BEGIN, BIND_END)
        return run_block(bind, manifest_path, staging, self.paths["uki"], self.paths["uki_record"],
                         self.paths["rootfs_record"], self.paths["usr"], self.paths["usr_verity"])

    def test_the_test_set_with_a_one_line_production_marker_is_refused(self):
        # the stand-in production word ({"test_only": false}, no digests) beside the TEST set's own files:
        # the marker names none of those files, so the production path takes nothing
        path = os.path.join(self.out, "production-marker.json")
        with open(path, "w") as f:
            f.write('{"test_only": false}\n')
        proc = self.check_set(path, "0")
        self.assertNotEqual(proc.returncode, 0, "the production path took the TEST set on a one-line production marker")
        shown = proc.stdout + proc.stderr
        self.assertIn("lists no digests", shown, "the refusal does not say the marker holds the files to nothing: %s" % shown)
        self.assertIn("nothing was written", shown)

    def test_the_test_set_with_another_sets_marker_is_refused_by_digest(self):
        # a marker that does list five digests — the digests of another set's files: a mismatch, not a missing word
        other = {}
        for key in ("rootfs/TEST-usr.erofs", "rootfs/TEST-usr.verity", "rootfs/TEST-rootfs-build.json",
                    "uki/TEST-staging.efi", "uki/TEST-staging.signed.json"):
            other[key] = hashlib.sha256(("another set's " + key).encode()).hexdigest()
        path = os.path.join(self.out, "another-set-manifest.json")
        with open(path, "w") as f:
            json.dump({"test_only": False, "files": other}, f)
        proc = self.check_set(path, "0")
        self.assertNotEqual(proc.returncode, 0, "a marker for another set installed this one")
        shown = proc.stdout + proc.stderr
        self.assertIn("different sha256", shown, "the refusal is not the digest mismatch: %s" % shown)
        self.assertIn("nothing was written", shown)

    def test_the_files_say_staging_whatsoever_the_marker_says(self):
        # the marker is the set's own word on its files (their digests, test_only false) — but the files say
        # staging: the rootfs record is the staging variant, and the UKI's signed command line carries the word
        # a production install takes neither, and nothing is written
        proc = self.check_set(self.manifest_with_files(False), "0")
        self.assertNotEqual(proc.returncode, 0, "a production install took a set whose files say staging")
        shown = proc.stdout + proc.stderr
        self.assertIn("staging variant", shown, "the refusal does not name the record's variant: %s" % shown)
        self.assertIn("nothing was written", shown)
        # ... and with a production-variant record, the UKI's signed command line alone says staging
        with open(self.paths["rootfs_record"], "w") as f:
            json.dump({"commit": "c" * 40, "variant": "production", "usr": {"roothash": ROOTHASH}}, f)
        self.manifest_with_files(False)     # the marker's digests cover the record the set holds
        proc = self.check_set(os.path.join(self.out, "marker.json"), "0")
        self.assertNotEqual(proc.returncode, 0, "a production install took a set whose UKI says staging")
        shown = proc.stdout + proc.stderr
        self.assertIn("regalia.staging=1", shown, "the refusal does not name the command line's word: %s" % shown)
        self.assertIn("nothing was written", shown)

    def test_a_marker_that_says_production_beside_the_test_set_is_refused(self):
        # the TEST certificates' subjects, and the set's own variant, in a marker that says production:
        # the marker contradicts itself, whatever the files' digests
        docs = (
            {"test_only": False, "test_certificates": dict(TEST_SUBJECTS)},
            {"test_only": False, "test_certificates": {"keys/TEST-secure-boot.crt": "O=staging,CN=TEST secure-boot key"}},
            {"test_only": False, "variant": "staging"},
        )
        for number, doc in enumerate(docs):
            with self.subTest(number=number, says=sorted(doc)):
                path = os.path.join(self.out, "contradicting-marker.json")
                with open(path, "w") as f:
                    json.dump(doc, f)
                proc = run_block(self.marker, path, "0")
                self.assertNotEqual(proc.returncode, 0, "a self-contradicting marker was read as production: %r" % (doc,))
                self.assertIn("contradicts itself", proc.stdout + proc.stderr)


class TheProductionSetFromTheSigner(uki_fixture.ProductionSet):
    """A production-shaped set made through the build's own signing step (`uki.py sign`, regalia-kms-3nct), with the
    marker that step wrote, and no marker of the test's own: the installer's step 1 takes it without --staging. A
    TEST set through the same step gets no marker, and the marker holds each of the five files it names."""

    @classmethod
    def setUpClass(cls):
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("no openssl on this machine")
        super().setUpClass()
        uki_fixture.setUpModule()           # the fixture's signing keys and inventory, removed with this module
        cls.binding = block(text(INSTALLER), BIND_BEGIN, BIND_END)

    def install_inputs(self):
        """The five install inputs, in the order the installer gives set_bind: the UKI and its signed record as the
        signer wrote them, then the /usr record and images it was given."""
        return (os.path.join(self.out, "image-7.efi"), os.path.join(self.out, "image-7.signed.json"),
                self.inputs["usr_record"], self.usr, self.usr_verity)

    def signed_set(self):
        code, shown = self.sign_command(*self.usr_images())
        self.assertEqual(code, 0, "the signing step did not take the production set's /usr images: %s" % shown)
        self.assertTrue(os.path.exists(self.marker), "the signing step wrote no production marker: %s" % shown)

    def test_the_set_the_signer_made_installs_without_the_staging_word(self):
        self.signed_set()
        proc, verity_log = run_installer_step1(self.d, uki_fixture.USRHASH, self.marker, "0", self.install_inputs())
        shown = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, "the installer refused the production set the signer made: %s" % shown)
        self.assertIn("marker: the set says production (test_only False), as its manifest says", proc.stdout)
        self.assertIn("binding: the set's five install inputs are the files its marker's digests name, and the files say production",
                      proc.stdout)
        with open(verity_log) as f:
            self.assertTrue(f.read().strip().endswith(uki_fixture.USRHASH), "the /usr image was not verified")
        # the same set is not the staging run's: with --staging the marker and the command line disagree
        proc, _ = run_installer_step1(self.d, uki_fixture.USRHASH, self.marker, "1", self.install_inputs())
        self.assertNotEqual(proc.returncode, 0, "a production set installed with --staging")
        self.assertIn("they must agree", proc.stdout + proc.stderr)

    def test_a_test_set_through_the_same_step_is_refused(self):
        inputs = self.staging_inputs()
        code, shown = self.sign_command(*self.usr_images(), keys=self.staging_subject_keys(), inputs=inputs)
        self.assertEqual(code, 1, "the signing step did not refuse the TEST set: %s" % shown)
        self.assertIn("a TEST key signs no production set", shown)
        self.assertFalse(os.path.exists(self.marker), "the TEST set got a production marker")
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")), "a refused signing wrote an image")

    def test_the_signers_marker_holds_each_of_the_five_files(self):
        self.signed_set()
        inputs = self.install_inputs()
        proc = run_block(self.binding, self.marker, "0", *inputs)
        self.assertEqual(proc.returncode, 0, "(control) the set as signed was refused: %s" % (proc.stdout + proc.stderr))
        for path, label in zip(inputs, ("the UKI (--uki)", "the UKI's signed record (--uki-record)",
                                        "the rootfs record (--rootfs-record)", "usr.erofs (--usr)", "usr.verity (--usr-verity)")):
            with self.subTest(file=os.path.basename(path)):
                with open(path, "rb") as f:
                    before = f.read()
                with open(path, "wb") as f:
                    f.write(before + b"\n")
                proc = run_block(self.binding, self.marker, "0", *inputs)
                shown = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, "a file the marker does not describe was taken")
                self.assertIn("the set's marker names a different sha256 for %s" % label, shown)
                self.assertIn("nothing was written", shown)
                with open(path, "wb") as f:
                    f.write(before)
        # and through the whole of step 1: a record still well-formed, so only the marker's digest can refuse it
        with open(self.inputs["usr_record"], "ab") as f:
            f.write(b"\n")
        proc, _ = run_installer_step1(self.d, uki_fixture.USRHASH, self.marker, "0", inputs)
        self.assertNotEqual(proc.returncode, 0, "the installer took a rootfs record the marker does not describe")
        self.assertIn("different sha256 for the rootfs record", proc.stdout + proc.stderr)


class TheBootJobsMarker(unittest.TestCase):
    """e2e/unlock-boot-qemu.sh installs its guest's disk with the marker `uki.py sign` wrote (regalia-kms-3nct), and
    writes none itself. The job needs root and QEMU: here its text is read, its comments left out and each continued
    command joined into one line."""

    @classmethod
    def setUpClass(cls):
        code = "\n".join(line for line in text(BOOT_JOB).splitlines() if not line.lstrip().startswith("#"))
        cls.lines = code.replace("\\\n", " ").splitlines()

    def one(self, pattern):
        """The one command line that matches: (its index, its words)."""
        found = [(i, line) for i, line in enumerate(self.lines) if re.search(pattern, line)]
        self.assertEqual(len(found), 1, "%d command lines match %r" % (len(found), pattern))
        return found[0][0], shlex.split(found[0][1])

    def install(self):
        """The installer's words: from its --disk to the redirection of its output."""
        at, words = self.one(r"image/install-host\.sh --disk")
        return at, words[words.index("--disk"):words.index(">")]

    @staticmethod
    def option(words, name):
        return words[words.index(name) + 1]

    def test_the_signer_is_given_the_set_the_disk_is_installed_from(self):
        _, call = self.one(r"^uki_image e2e ")
        self.assertEqual(len(call), 6, "the signing of the installed image is given no /usr images: %r" % (call,))
        given = call[5].split()
        self.assertEqual(given[::2], ["--usr", "--usr-verity"])
        sign = [line for line in self.lines if "deploy.baremetal.uki sign" in line]
        self.assertEqual(len(sign), 1)
        self.assertIn("$KEYS ${5:-}", sign[0], "uki_image does not hand its fifth argument to the signer")
        # the marker lists the files by name: the installer must be given each under the name the signer saw
        _, words = self.install()
        for signed, option in ((given[1], "--usr"), (given[3], "--usr-verity"), (call[4], "--rootfs-record"),
                               ("e2e.efi", "--uki"), ("e2e.signed.json", "--uki-record")):
            with self.subTest(option=option):
                self.assertEqual(os.path.basename(self.option(words, option)), os.path.basename(signed))

    def test_the_installer_is_given_the_signers_marker_and_no_staging_word(self):
        _, words = self.install()
        self.assertEqual(self.option(words, "--manifest"), "$W/e2e.manifest.json", "the installer is not given the signer's marker")
        self.assertNotIn("--staging", words, "a production set is installed without the staging run's word")

    def test_the_signers_marker_is_carried_out_before_the_build_is_removed(self):
        signed, _ = self.one(r"^uki_image e2e ")
        carried, words = self.one(r"^cp .*out/e2e\.manifest\.json")
        self.assertEqual(words, ["cp", "$ROOT/tmp/uki/out/e2e.signed.json", "$ROOT/tmp/uki/out/e2e.manifest.json", "$W/"])
        removed, _ = self.one(r'^rm -rf "\$ROOT/tmp/uki"')
        installed, _ = self.install()
        self.assertEqual(sorted((signed, carried, removed, installed)), [signed, carried, removed, installed], "out of order")

    def test_the_job_writes_no_marker_of_its_own(self):
        self.assertEqual([line for line in self.lines if "test_only" in line], [], "the job writes a marker by hand")
        # a marker is named twice: carried out of the build, and given to the installer
        named = [line for line in self.lines if "manifest.json" in line]
        self.assertEqual(len(named), 2, "a marker is made or used elsewhere: %r" % (named,))


if __name__ == "__main__":
    unittest.main()
