"""deploy/baremetal/tpm-lockout.sh, run rootless without a TPM: a stubbed tpm2_getcap on PATH, a stubbed
`id`, and the tpm2 write tools logging their invocations instead of making them (regalia-kms-ptzk).

The guard: every property the script reads is read ONCE, in the main shell, and validated before anything
is printed or decided. A value read in a $( ) substitution fails() only the subshell, and the script went
on printing the property as unset -- or reading the absence of lockoutAuthSet as "none set", which the
staging run sheet's 2.7a guard then answers by running --set, and --set answers by trying the write with
the authorization it never read."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "baremetal" / "tpm-lockout.sh"
TEST_AUTH = "lockout-auth-for-this-test-0001"


def getcap(auth=0, max_auth_fail="0x20", in_lockout=0, lockout_counter="0x0", drop_auth_line=False):
    """What tpm2_getcap properties-variable prints of a TPM with the policy (tests/test_baremetal_host_probe.py's
    GETCAP captured the same shape from a software TPM): `auth` for lockoutAuthSet, or no line for it at all; the
    values go in verbatim, so a malformed one (a trailing word, a lone quote, a sign) can be planted."""
    lines = (
        "TPM2_PT_PERMANENT:\n"
        "  ownerAuthSet:              0\n"
        "  lockoutAuthSet:            %s\n"
        "  inLockout:                 %s\n"
        "  disableClear:              0\n"
        "TPM2_PT_HR_NV_INDEX: 0x0\n"
        "TPM2_PT_LOCKOUT_COUNTER: %s\n"
        "TPM2_PT_MAX_AUTH_FAIL: %s\n"
        "TPM2_PT_LOCKOUT_INTERVAL: 0x258\n"
        "TPM2_PT_LOCKOUT_RECOVERY: 0x15180\n" % (auth, in_lockout, lockout_counter, max_auth_fail))
    if drop_auth_line:
        lines = "\n".join(line for line in lines.splitlines() if "lockoutAuthSet" not in line) + "\n"
    return lines


STATUS_NO_AUTH = (
    "TPM LOCKOUT SETTINGS\n"
    "  failed tries before lockout : 32   (policy 32)\n"
    "  seconds for a try to heal   : 600   (policy 600)\n"
    "  lockout-hierarchy recovery  : 86400 s   (policy 86400)\n"
    "  lockout authorization set   : NO (anyone on this host can change the above)\n"
    "  failed tries counted now    : 0\n"
    "  in lockout                  : no\n")
# The run sheet's 2.7a guard matches exactly this line of exactly this block.
RUNSHEET_GUARD_LINE = "lockout authorization set   : NO"
STATUS_AUTH = STATUS_NO_AUTH.replace(
    "lockout authorization set   : NO (anyone on this host can change the above)",
    "lockout authorization set   : yes")


class TpmLockoutScript(unittest.TestCase):
    def run_script(self, mode, props, stdin=""):
        """The script in `mode`, the only tools it can reach the stubs: the getcap stub prints `props`, the write
        tools log instead of writing, `id` says root. Returns (the run, what reached the write tools)."""
        awk = shutil.which("awk")
        self.assertTrue(awk, "awk is required to run the script (every other tool it calls is a stub)")
        with tempfile.TemporaryDirectory() as tmp:
            stubs, log = Path(tmp) / "bin", Path(tmp) / "calls"
            stubs.mkdir()
            (stubs / "getcap.txt").write_text(props)
            for name, body in {
                "id": "#!/bin/sh\nprintf '0\\n'\n",
                "tpm2_getcap": "#!/bin/sh\ncat '%s'\n" % (stubs / "getcap.txt"),
                "tpm2_dictionarylockout": "#!/bin/sh\nprintf 'tpm2_dictionarylockout %%s\\n' \"$*\" >> '%s'\n" % log,
                "tpm2_changeauth": "#!/bin/sh\nprintf 'tpm2_changeauth %%s\\n' \"$*\" >> '%s'\n" % log,
            }.items():
                path = stubs / name
                path.write_text(body)
                path.chmod(0o755)
            env = dict(os.environ)
            real = sorted({os.path.dirname(tool) for tool in (awk, shutil.which("bash"), shutil.which("cat")) if tool})
            env["PATH"] = os.pathsep.join([str(stubs)] + real)
            env.pop("TPM2TOOLS_TCTI", None)
            args = [mode] if isinstance(mode, str) else list(mode)
            done = subprocess.run([shutil.which("bash") or "bash", str(SCRIPT)] + args,
                                  input=stdin, capture_output=True, text=True, env=env)
            return done, (log.read_text() if log.exists() else "")

    def test_a_property_the_tpm_does_not_report_fails_by_name_before_anything_is_printed_or_sent(self):
        """No lockoutAuthSet line: --status and --set fail by the property's name, print nothing (no NO line), and
        never reach a tpm2 write. The absence must not be read as "no authorization set": the run sheet's 2.7a guard
        runs --set exactly when the status says so, and an absent value is not a read one."""
        props = getcap(drop_auth_line=True)
        for mode in ("--status", "--set", "--clear"):
            with self.subTest(mode=mode):
                done, calls = self.run_script(mode, props, stdin=TEST_AUTH + "\n")
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("FAIL: the TPM did not report lockoutAuthSet", done.stderr)
                self.assertEqual(done.stdout, "", "nothing is printed before every property is validated")
                self.assertNotIn(RUNSHEET_GUARD_LINE, done.stdout)
                self.assertEqual(calls, "", "a property the TPM did not report must never reach a tpm2 write")

    def test_a_property_the_tpm_does_not_report_as_a_number_fails_by_name_before_anything_is_printed_or_sent(self):
        props = getcap(max_auth_fail="0x2G")
        for mode in ("--status", "--set"):
            with self.subTest(mode=mode):
                done, calls = self.run_script(mode, props, stdin=TEST_AUTH + "\n")
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("FAIL: the TPM reported TPM2_PT_MAX_AUTH_FAIL = '0x2G', which is not a number", done.stderr)
                self.assertEqual(done.stdout, "", "nothing is printed before every property is validated")
                self.assertEqual(calls, "", "a value that is not a number must never reach a tpm2 write")

    def test_malformed_values_after_the_name_fail_by_name_before_anything_is_printed_or_sent(self):
        """Text after the number ("0 junk") and a value that is one quote character are malformed tool output, not
        reports: the awk took the second field only, and bash's printf '%d' turns a leading quote into the code of
        the next character, of which there is none (0), so both used to read as 0 -- lockoutAuthSet would print the
        NO line, and --set would take the empty-authorization branch to the write. Now the whole value after the name
        must be decimal digits, or 0x and hex: no sign, no space, nothing after."""
        for raw in ("0 junk", "'"):
            props = getcap(auth=raw)
            for mode in ("--status", "--set"):
                with self.subTest(raw=raw, mode=mode):
                    done, calls = self.run_script(mode, props, stdin=TEST_AUTH + "\n")
                    self.assertEqual(done.returncode, 1, done.stderr)
                    self.assertIn("FAIL: the TPM reported lockoutAuthSet = '%s', which is not a number" % raw,
                                  done.stderr)
                    self.assertEqual(done.stdout, "", "nothing is printed before every property is validated")
                    self.assertNotIn(RUNSHEET_GUARD_LINE, done.stdout)
                    self.assertEqual(calls, "", "a malformed value must never reach a tpm2 write")

    def test_a_property_out_of_range_fails_by_name_before_anything_is_printed_or_sent(self):
        """lockoutAuthSet is a bit the TPM sets: 2 is not a report this script can decide on. It must fail by the
        property's name, print nothing (no NO line), and never reach a tpm2 write: read as 'none set', the run sheet's
        2.7a guard would run --set, and --set would take the empty-authorization branch and reach the write with the
        authorization it never read. A signed value is not a range failure: it fails the form gate (see below)."""
        props = getcap(auth=2)
        for mode in ("--status", "--set"):
            with self.subTest(mode=mode):
                done, calls = self.run_script(mode, props, stdin=TEST_AUTH + "\n")
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("FAIL: the TPM reported lockoutAuthSet = '2', which is not 0 or 1", done.stderr)
                self.assertEqual(done.stdout, "", "nothing is printed before every property is validated")
                self.assertNotIn(RUNSHEET_GUARD_LINE, done.stdout)
                self.assertEqual(calls, "", "a flag the TPM does not report as 0 or 1 must never reach a tpm2 write")

    def test_in_lockout_out_of_range_fails_by_name_before_anything_is_printed_or_sent(self):
        """inLockout is the other bit the TPM sets: 2 is not a report this script can decide on, exactly like a
        lockoutAuthSet that is not 0 or 1. The check already covered inLockout; no test exercised it."""
        props = getcap(in_lockout=2)
        for mode in ("--status", "--set"):
            with self.subTest(mode=mode):
                done, calls = self.run_script(mode, props, stdin=TEST_AUTH + "\n")
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("FAIL: the TPM reported inLockout = '2', which is not 0 or 1", done.stderr)
                self.assertEqual(done.stdout, "", "nothing is printed before every property is validated")
                self.assertNotIn(RUNSHEET_GUARD_LINE, done.stdout)
                self.assertEqual(calls, "", "a flag the TPM does not report as 0 or 1 must never reach a tpm2 write")

    def test_a_negative_count_fails_by_name_before_anything_is_printed_or_sent(self):
        """None of the four counts is negative; no test covered a negative one. A sign is not part of the accepted
        form (decimal digits, or 0x and hex), so a negative count now fails at the form gate, by name, where the
        range check used to catch it."""
        props = getcap(lockout_counter="-1")
        for mode in ("--status", "--set"):
            with self.subTest(mode=mode):
                done, calls = self.run_script(mode, props, stdin=TEST_AUTH + "\n")
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("FAIL: the TPM reported TPM2_PT_LOCKOUT_COUNTER = '-1', which is not a number",
                              done.stderr)
                self.assertEqual(done.stdout, "", "nothing is printed before every property is validated")
                self.assertNotIn(RUNSHEET_GUARD_LINE, done.stdout)
                self.assertEqual(calls, "", "a count the TPM does not report as a non-negative number must never reach a tpm2 write")

    def test_clear_with_an_unknown_flag_fails_before_anything_is_read_or_sent(self):
        """--clear with a flag the script does not know: the argument loop refuses it, before the root check, before
        the TPM is read, before any write. No test covered a bad flag."""
        done, calls = self.run_script(["--clear", "--bogus"], getcap(), stdin=TEST_AUTH + "\n")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("FAIL: unknown argument '--bogus' (see --help)", done.stderr)
        self.assertEqual(done.stdout, "")
        self.assertEqual(calls, "", "a refused flag must never reach a tpm2 write")

    def test_help_prints_the_header_but_not_the_shellcheck_directive(self):
        """--help prints the comment header down to the first command; the ShellCheck directive that sits there is
        for the linter, not the operator, and is left out. Nothing is read or sent."""
        done, calls = self.run_script("--help", getcap())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("tpm-lockout.sh", done.stdout.splitlines()[0])
        self.assertIn("raw /dev/tpm0 is refused", done.stdout)
        self.assertNotIn("shellcheck", done.stdout)
        self.assertNotIn("set -uo pipefail", done.stdout)
        self.assertEqual(calls, "")

    def test_the_status_block_is_byte_identical_when_every_property_is_reported(self):
        """The good TPM, authorization not set: the block the run sheet matches, byte for byte, the NO line in it;
        --status still exits 1, for the missing authorization, not for a value it could not read."""
        done, calls = self.run_script("--status", getcap())
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertEqual(done.stdout, STATUS_NO_AUTH)
        self.assertIn(RUNSHEET_GUARD_LINE, STATUS_NO_AUTH)
        self.assertEqual(calls, "")

    def test_the_status_block_says_yes_and_exit_is_zero_when_the_policy_and_authorization_are_set(self):
        done, calls = self.run_script("--status", getcap(auth=1))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, STATUS_AUTH)
        self.assertEqual(calls, "")


if __name__ == "__main__":
    unittest.main()
