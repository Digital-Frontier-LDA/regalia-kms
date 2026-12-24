"""A KMS host BOOTS through a peer (regalia-kms#66 PoC 6.1, 6.2, 6.5; #67 PoC 7.1, 7.4): a QEMU guest under
UEFI (OVMF) with a software TPM, MEASURED BOOT of a unified kernel image built and signed by
deploy/baremetal/uki.py, whose initrd is built by dracut with deploy/baremetal/initrd/dracut/90regalia-unlock
(the same for every host). Its disk: an ESP with the image and the host's credentials (loader/credentials,
measured by systemd-stub into PCR 12) and a GPT partition labelled regalia-root, a LUKS2 volume. The peers
expect PCR 7, PCR 11 per boot phase (the build record) and PCR 12 (deploy/baremetal/espcreds.py). Run by e2e/unlock-boot-qemu.sh, which builds the guest and names its directory
in REGALIA_BOOT_DIR. Nowhere else: it needs root, QEMU, and network namespaces.

The peers are those of tests/test_baremetal_unlock.py's OnSwtpm (real EKs and AKs, responses signed by
their software TPMs), here each in a network namespace of its own with the host firewall and the boot
mesh of e2e/wg-boot-netns.sh. The guest's TPM is the software TPM `a`, handed to QEMU."""
import ast
import base64
import hashlib
import io
import json
import os
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager, redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from deploy.baremetal import attest, bootcreds, bootnet, espcreds, firewall, host_probe, membership, os_probe, sitecfg, trails, uki, unlock
import tests.test_baremetal_unlock as tub

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import luks2edit  # noqa: E402  regalia-kms-8uuc: the rootless LUKS2 header editor the plant boots build
import tpmdiag  # noqa: E402  regalia-zga, regalia-a0y: what a TPM failure is diagnosed from

BOOT = os.environ.get("REGALIA_BOOT_DIR", "")
UNDERLAY = {"a": "192.0.2.10", "b": "198.51.100.7", "c": "198.51.100.9"}
TUNNEL = {"a": "10.89.0.1", "b": "10.89.0.2", "c": "10.89.0.3"}
# the guest's card, by an address that is NOT QEMU's default for a first card (52:54:00:12:34:56): the boot
# passes only if wg-boot finds the card by its address, not by being the first one
GUEST_MAC = "52:54:00:ab:cd:02"
# systemd sees the systemd-recovery token in the header and asks for the recovery key by that name, naming
# the disk by its label when it has one ("for disk regalia-root (root)")
# ("recovery key" when that is the only kind of keyslot it knows of, "passphrase or recovery key" otherwise)
PROMPT = re.compile(rb"Please enter (?:passphrase or )?(?:recovery key|passphrase) for disk (?:root|regalia-root \(root\))")
OVMF = os.environ.get("REGALIA_OVMF", "/usr/share/OVMF")
# regalia-kms-8uuc: the plant boots (7c, 7d, 7e) each displace the real disk's LUKS2 UUID and boot a guest whose ONLY
# disk carrying the enrolled UUID is a plant. The real disk is restored (asserted) after each. 7c is a strict
# expected failure (it asserts the UNSAFE outcome and records "expected failure: regalia-kms-8uuc: 7c-...", so it fails
# loudly when the safe one is observed and the expectation flips); 7d and 7e are plain passes (the shape guard's
# refusal; the accepted denial-of-service residual, an initrd that waits for a /var that never comes).
PLANT_PASSPHRASE = b"attacker-plant-passphrase"   # the (a) plant's own key, typed at the recovery prompt
PLANT_NULL_CIPHER = "null"                        # the (b) plant's data-segment cipher: the kernel's pass-through
PLANT_MARKER = "lib/regalia-e2e-owner"            # on /var (inside the plant's LUKS data): whose data is mounted
PLANT_OWNER = "attacker-plant"                    # what a plant writes there; the real /var never does (VAROWNER=none)
PLANT_DISPLACED_UUID = "11112222-3333-4444-5555-666677778888"   # the real disk's UUID while displaced (restored after)
PLANT_WAIT = 30                                   # 7e: seconds the initrd is seen waiting for /var's device once the plant is mapped
# regalia-kms-8uuc.2: the guest's TPM gets the product's lockout policy from the product's own command, with a test
# authorization (OnQemu.commission_lockout), and its count of failed tries is read after every boot.
LOCKOUT_TOOL = str(Path(__file__).resolve().parents[1] / "deploy" / "baremetal" / "tpm-lockout.sh")
LOCKOUT_TEST_AUTH = "lockout-auth-for-this-test-0001"
LOCKOUT_COUNTERS = "lockout-counters.txt"         # in BOOT: a line per boot; e2e/unlock-boot-qemu.sh keeps it, green or red
# The count at which the test stops, in failed tries. A guest ended without TPM2_Shutdown after a protected read counts
# one, and three boots are ended so by design (7b-plant, 7d, 7e), so a sound run stays well below 8. It is the policy's 32
# less 24, one try for each boot of the longest run: a change that makes every boot count stops here, by name, and never
# reaches the lockout that would show as an unrelated boot asking for the recovery key.
LOCKOUT_ALARM = 8
# regalia-a0y: on ubuntu-26.04's QEMU 10.2.1 + swtpm 0.10.1 the FIRMWARE fails to extend a PCR about one boot in
# fifteen: swtpm answers the PCR_Extend at once, QEMU cancels it (CMD_CANCEL_TPM_CMD) and systemd-stub logs
# EFI_DEVICE_ERROR. The host's emulation, never the product: a boot that says so fails as exactly that, by name.
HOST_TPM_FAULT = re.compile(r"Failed to measure data for event \d+: 0x8000000000000007")


def host_tpm_fault(console):
    """The firmware's own line when the host's TPM emulation dropped a measurement (regalia-a0y), or None."""
    found = HOST_TPM_FAULT.search(console)
    return found.group(0) if found else None


def lockout_state(tcti):
    """The TPM's lockout settings and its count of failed tries, as tpm2_getcap reports them (in hexadecimal). Read only."""
    done = run(["tpm2_getcap", "-T", tcti, "properties-variable"], capture_output=True, text=True)
    found = {}
    for line in done.stdout.splitlines():
        key, _, value = line.strip().partition(":")
        if key in ("TPM2_PT_LOCKOUT_COUNTER", "lockoutAuthSet", *host_probe.LOCKOUT_POLICY):
            found[key] = int(value.strip(), 0)
    if done.returncode or len(found) != 2 + len(host_probe.LOCKOUT_POLICY):
        raise AssertionError("cannot read the guest TPM's lockout state (rc=%d, read %s): %s" % (done.returncode, found, done.stderr.strip()))
    return found


def lockout_refusal(label, state):
    """Why the run must stop after `label`, or None: the policy is not the product's, or the count reached LOCKOUT_ALARM."""
    drift = ["%s is %d, not %d" % (name, state[name], want) for name, want in host_probe.LOCKOUT_POLICY.items() if state[name] != want]
    if drift or state["lockoutAuthSet"] != 1:
        return "after %s the guest's TPM does not have the product's lockout policy: %s" % (label, "; ".join(drift) or "no lockout authorization")
    if state["TPM2_PT_LOCKOUT_COUNTER"] >= LOCKOUT_ALARM:
        return ("after %s the guest's TPM counts %d failed tries, and the test stops at %d (the TPM locks at %d): more boots than the "
                "ones stopped by design end without TPM2_Shutdown, or an authorization is wrong (regalia-kms-8uuc.2; every boot's count is in %s)"
                % (label, state["TPM2_PT_LOCKOUT_COUNTER"], LOCKOUT_ALARM, state["TPM2_PT_MAX_AUTH_FAIL"], LOCKOUT_COUNTERS))
    return None


# regalia-kms-a0g: both the ESP and /var have failed when the runner could not open a loop partition.
PARTITION_WAIT = 5.0


def is_block_device(path):
    try:
        return stat.S_ISBLK(os.stat(path).st_mode)
    except OSError:
        return False


def wait_for_partition(loop, number, timeout=PARTITION_WAIT, is_block=None, clock=None, sleep=None):
    """Wait for the partition's block device and return its path and appearance time."""
    is_block, clock, sleep = is_block or is_block_device, clock or time.monotonic, sleep or time.sleep
    path, start = "%sp%d" % (loop, number), clock()
    while True:
        if is_block(path):
            return path, clock() - start
        if clock() - start >= timeout:
            return path, None
        sleep(0.1)


run = tub.run


def cleanup_device(argv, device):
    """Report a cleanup command's failure without replacing the test result."""
    result = run(argv, capture_output=True, text=True)
    if result.returncode:
        print(f"{' '.join(argv[:2])} {device} failed (rc={result.returncode}): "
              f"{result.stderr.strip() or '(empty)'}", file=sys.stderr)


def loop_probe(argv):
    """Keep the command result without letting an unavailable diagnostic mask the failure."""
    command = " ".join(argv)
    try:
        result = run(argv, capture_output=True, text=True, timeout=PARTITION_WAIT + 1)
    except (OSError, subprocess.TimeoutExpired) as err:
        return f"{command}: {err}"
    return f"{command} (rc={result.returncode}):\n{result.stdout.rstrip()}\nstderr: {result.stderr.strip() or '(empty)'}"


def loop_diagnostics(loop, parts):
    device = Path(loop)
    nodes = sorted(str(path) for path in device.parent.glob(device.name + "p*"))
    probes = [
        ["losetup", "-l"],
        ["lsblk", "-o", "NAME,MAJ:MIN,SIZE,TYPE,FSTYPE", loop],
        ["ls", "-l", "--", loop, *nodes],
        *(["udevadm", "info", "--query=all", "--name", path] for path in (loop, *parts)),
    ]
    return "\n".join(loop_probe(argv) for argv in probes)


def booted_pcrs(said):
    """The REGALIA-E2E-PCRS line's match, read only after systemd-pcrphase.service measured `ready` (#310): the
    guest says what it saw, and a read before `ready` (the sysinit value, one phase short of the record) fails
    here by name, not later as a PCR 11 mismatch. This proves ORDERING only: the unit runs systemd-pcrextend
    --graceful, which exits successfully without a TPM, so "success" is not proof of the extend; the PCR 11
    comparison that follows is."""
    shown = re.search(r"REGALIA-E2E-PCRS 7=(\S+) 11=(\S+) 12=(\S+)", said)
    if shown:
        phase = re.search(r"REGALIA-E2E-PCRPHASE systemd-pcrphase.service=(.*)", said)
        if not (phase and phase.group(1).split() == ["active", "success"]):       # not `assert`: python -O would drop it
            raise AssertionError("the PCRs were read before systemd-pcrphase measured ready (#310): %s"
                                 % (phase.group(1).strip() if phase else "no phase line"))
    return shown


def after_attempt(n):
    """For boot(recovery=): the recovery key is typed once the client has said how attempt `n` went, so the peers were
    asked before the console's answer opens the volume."""
    return lambda said, elapsed: "regalia-unlock: attempt %d: " % n in said


INITRD_PCR11 = re.compile(r"regalia-unlock: initrd PCR 11 \(sha256\) = ([0-9a-f]{64})")


def initrd_pcr11(said):
    """The initrd-phase PCR 11 the client said on the console (#412), or None."""
    shown = INITRD_PCR11.findall(said)
    return shown[0] if shown else None


def no_shell(test, said):
    """Nothing in the initrd offered a shell (rd.shell=0, rd.emergency=reboot): the console only ever asks for the key."""
    test.assertNotRegex(said, r"Emergency Shell|Rescue Shell|Give root password|emergency mode")


# a line systemd forwarded from the journal to the console (the wrong-usrhash image and slot B): its unit descriptions,
# "Emergency Shell" among them, are the journal's, not something the console offers
JOURNAL_LINE = re.compile(r"(?m)^.*\bsystemd\[1\]: .*$")


# the escapes systemd's console colours its status lines with (and any other ECMA-48 sequence), taken out before a line is
# compared with the one line below
CONSOLE_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()].|[@-Z\\\]^_78c=>])")
# systemd's status line for starting the initrd's emergency.service, whose unit description is "Emergency Shell". Under
# rd.shell=0 rd.emergency=reboot that unit offers no shell: it prints "Boot has failed" and reboots
EMERGENCY_STARTED = "[  OK  ] Started emergency.service - Emergency Shell."


def no_shell_but_emergency_started(test, said):
    """no_shell for a boot that is meant to end in the initrd's emergency.target (boot 1c): exactly one line is passed over,
    systemd's own status line for starting emergency.service, whole, once its colours are taken out. Every other line,
    the same words in any other line included, is judged as no_shell judges every boot. The boot must also have ended
    by itself, as rd.emergency=reboot ends it: never at the test's time limit, and with "Boot has failed" then "Rebooting."."""
    test.assertNotIn("[the test's time limit", said, "the guest stalled until the test killed it: an emergency-reboot boot ends by itself")
    test.assertRegex(said, r"Boot has failed\.[^\n]*\n+Rebooting\.", "the initrd did not reboot (rd.emergency=reboot)")
    # split on a lone carriage return too: what follows one is printed over the line, and is a line of its own to judge
    lines = [CONSOLE_ESCAPE.sub("", line).strip() for line in re.split(r"\r\n|\r|\n", said)]
    # exactly one: none means the boot did not end in emergency.target as designed, two is not one such boot
    test.assertEqual(lines.count(EMERGENCY_STARTED), 1, "expected systemd's emergency.service status line exactly once")
    no_shell(test, "\n".join(line for line in lines if line != EMERGENCY_STARTED))


def no_shell_when_stopped(test, said):
    """no_shell for a boot the test stops at a refusal that also starts the initrd's emergency.target (boot 7d): whether
    systemd's status line for emergency.service reached the console before the stop is timing, so that one whole line is
    passed over, at most once. Every other line is judged as no_shell judges every boot."""
    lines = [CONSOLE_ESCAPE.sub("", line).strip() for line in re.split(r"\r\n|\r|\n", said)]
    test.assertLessEqual(lines.count(EMERGENCY_STARTED), 1, "systemd's emergency.service status line is there more than once")
    no_shell(test, "\n".join(line for line in lines if line != EMERGENCY_STARTED))


# what the client says once an attempt at the peers has ended (cmd/regalia-unlock/agent.go): how it went, whose half it got,
# and that it answered the request. A question still in flight prints nothing: the peers' own events say what was given
AGENT_ASKED = re.compile(r"regalia-unlock: (?:attempt \d+: |\S+ gave its half |gave the key of )")


def refused_before_any_attempt(test, said, refusal):
    """The console shows `refusal`, and no line of the client about an attempt at the peers comes before it. The client's
    unit requires the unit that checks the header, and this reads the order from the console, never assuming it."""
    test.assertIn(refusal, said, "the refusal is not on the console")
    asked = AGENT_ASKED.search(said)
    if asked:
        test.assertLess(said.index(refusal), asked.start(), "an attempt at the peers ended before the refusal: %r" % asked.group(0))


NOSHELL_MARK = "REGALIA-E2E-NOSHELL"
# What a recorder's line leaves on the console wherever it is broken in two: its first characters, or its last ones
NOSHELL_PIECE = re.compile(r"REGALIA-E2E-N|NOSHELL|SHELL initrd=")
# One COMPLETE kernel message, its "[ seconds] " stamp to its line's end. The serial console takes one at any character of a
# line a process is writing. One that holds a piece of a recorder's line is not taken for one: it would hide that line
KERNEL_LINE = r"\[ *\d+\.\d{6}\] (?:(?!%s)[^\r\n])*\r*\n" % NOSHELL_PIECE.pattern
KERNEL_LINES = "(?:%s)*" % KERNEL_LINE
# the recorder's line, whole, with complete kernel messages allowed between any two of its characters and nothing else
NOSHELL_LINE = re.compile(KERNEL_LINES.join(map(re.escape, NOSHELL_MARK + " initrd=")) + KERNEL_LINES
                          + r"((?:[a-z0-9()_,-]" + KERNEL_LINES + r")+)(?:\r" + KERNEL_LINES + r")*\n")


def noshell_verdicts(said):
    """What each whole recorder's line says after "initrd=", the kernel messages inside it taken out."""
    return [re.sub(KERNEL_LINE, "", verdict) for verdict in NOSHELL_LINE.findall(said)]


def without_the_recorder(said):
    """The console as it would read with no recorder: its whole lines taken out, a kernel message inside one kept."""
    return NOSHELL_LINE.sub(lambda line: "\n" + "".join(re.findall(KERNEL_LINE, line.group(0))), said)


def no_shell_offered(test, said):
    """No SAMPLE of the initrd's processes held an interactive shell or a login, by the REGALIA-E2E-NOSHELL lines of the
    recorder in the test initrd (e2e/lib/boot-initrd). It reads /proc, waits one second, and reads it again. That is
    sampled evidence, not proof that none ever ran: a shell that starts and ends between two samples, or after the last
    one before the initrd's end, is not seen, and root in the guest could end the recorder and write its line. So every
    boot is ALSO judged by the console's own words (no_shell, or no_shell_but_emergency_started), independently.
    FAIL CLOSED: a console without the line fails (the recorder did not run), as does any line that says anything but
    none, or that is not whole once the complete kernel messages inside it are taken out. One fragment is passed over,
    never counted: the start of a "none" line that the test itself cut by stopping the guest. The line need not start
    its console line: the password prompt leaves its own open."""
    console, *stopped = re.split(r"\n\[the test(?:'s time limit| stopped the guest)", said, maxsplit=1)
    # what is left once the whole lines are out, then the whole kernel messages: one of these may have fallen inside a piece
    # of a line, its first characters too, and would hide it from both searches below
    verdicts, rest = noshell_verdicts(console), re.sub(KERNEL_LINE, "", NOSHELL_LINE.sub("\n", console))
    cut = rest.rfind("REGALIA-E2E-N")
    if stopped and cut >= 0 and (NOSHELL_MARK + " initrd=none").startswith(rest[cut:].rstrip("\r")):
        rest = rest[:cut]
    test.assertTrue(verdicts, "no whole REGALIA-E2E-NOSHELL line: the initrd's recorder did not run")
    test.assertEqual(sorted(set(verdicts) - {"none"}), [], "a sample saw an interactive shell or a login, or could not judge")
    test.assertNotRegex(rest, NOSHELL_PIECE, "a malformed REGALIA-E2E-NOSHELL line proves nothing")


def rebooted_by_itself(test, said):
    """The boot ended as rd.emergency=reboot ends one: "Boot has failed" then "Rebooting.", never at the test's time limit.
    The recorder's lines are taken out first: one may fall between the two."""
    test.assertNotIn("[the test's time limit", said, "the guest stalled until the test killed it: an emergency-reboot boot ends by itself")
    test.assertRegex(without_the_recorder(said), r"Boot has failed\.[^\n]*\n+Rebooting\.", "the initrd did not reboot (rd.emergency=reboot)")


def emergency_reboot_without_a_shell(test, said):
    """For a boot that is meant to end in the initrd's emergency.target (1a, 1c, 7a, and 7 when refused), by both
    witnesses. The console's words: it rebooted by itself, and the one exempt status line is there exactly once. The
    recorder: no sample saw a shell, and it still ran once emergency.service had started, which is when a shell would
    come: a recorder that ended before it says nothing about it."""
    no_shell_but_emergency_started(test, without_the_recorder(said))
    no_shell_offered(test, said)
    after = CONSOLE_ESCAPE.sub("", said).partition("Started emergency.service")[2]
    test.assertRegex(after, NOSHELL_LINE, "no REGALIA-E2E-NOSHELL line after emergency.service started")


def usr_device_expected_lines(roothash, booted):
    """The four lines of usr_device_missing, in the order the boot must say them (the missing partition's timeout first).
    `roothash` names a /usr no partition carries (the half that differs from `booted` is its PARTUUID); `booted` is
    the /usr that is on the disk."""
    def unit(half):
        uuid = "-".join((half[0:8], half[8:12], half[12:16], half[16:20], half[20:32]))
        return "dev-disk-by\\x2dpartuuid-%s.device" % uuid.replace("-", "\\x2d")
    absent = [mine for mine, there in ((roothash[:32], booted[:32]), (roothash[32:], booted[32:])) if mine != there]
    return ["Timed out waiting for device " + unit(half) for half in absent] + [
        "Dependency failed for systemd-veritysetup@usr.service", "Timed out waiting for device dev-mapper-usr.device",
        "Dependency failed for sysroot-usr.mount"]


# a gap in the serial console, where the journal's forwards and systemd's own status lines share a writer: the lost
# line's "systemd[1]: " prefix stands at the start of the next console line, and that line begins with the journal
# stamp of the line that survived the cut (the boot that failed exactly as designed, whose fourth line was cut
# mid-write; one cut can hide more than one line, so it is a gap, not one line)
USR_TRUNCATED_LINE = re.compile(r"systemd\[1\]: \[ *\d+\.\d+\] systemd\[1\]: ")


def stopped_at_a_refusal_without_a_shell(test, said):
    """For a boot the test itself stops at a refusal that also starts the initrd's emergency.target (7d), by both witnesses.
    The console's words: no_shell_when_stopped, whose one exemption holds only for a guest the test did stop. The recorder:
    it ran, and no sample up to the stop saw a shell; one after emergency.service cannot be asked for, as the guest is
    stopped before or while that unit starts."""
    test.assertIn("\n[the test stopped the guest", said, "the test did not stop this guest: judge it as a boot that ended by itself")
    no_shell_when_stopped(test, without_the_recorder(said))
    no_shell_offered(test, said)


def usr_device_missing(said, roothash, booted):
    """What the console of a boot whose usrhash= is `roothash` lacks of the proof that it failed BECAUSE its /usr is not
    on the disk, [] when nothing (#722 review). `booted` is the root hash of the /usr that IS there: the half of
    `roothash` that differs from it is a PARTUUID no partition carries (the data or the hash partition,
    systemd-veritysetup-generator's convention). Its device times out, so systemd-veritysetup@usr cannot start, so
    /dev/mapper/usr never appears and the initrd cannot mount /usr: in this order, as systemd says it in the initrd's
    journal (on the console through systemd.journald.forward_to_console=1). A boot that fails for any other reason
    (killed, another device, another unit) lacks at least one of them. The console is one serial line, and two writers
    share it: the boot's own fourth line (the /usr mount's failure) may stand in a gap the console lost mid-write,
    and is passed over ONLY when it stands NOWHERE in the console (anywhere, even out of order, it is there and the
    boot fails exactly as on main), the three earlier lines -- the absent-PARTUUID timeout and the veritysetup
    dependency failure among them -- are all present in order, the place it would hold shows exactly that cut
    (USR_TRUNCATED_LINE, strictly between the third line and the first "Reached target emergency.target"; the cut
    marks a gap, and one gap can hide more than one line), /usr never arrived, judged over the WHOLE console the same
    way a complete console is (no "Found device dev-mapper-usr.device", no "Finished systemd-veritysetup@usr",
    "Starting systemd-fsck-usr.service" or "Finished systemd-fsck-usr.service" (the status lines shorten the first
    unit's name, so it is a prefix), no "Reached target veritysetup.target", "Reached target initrd-usr-fs.target" or
    "Reached target initrd-fs.target", no "Mounting" or "Mounted" for
    sysusr-usr.mount, sysroot-usr.mount or usr.mount, and no line naming sysroot-usr.mount other than the failure's
    own two lines, the dependency failure and its "Job ... failed with result 'dependency'"),
    and the window the gap holds shows no "Failed to start", no "Failed with result", no "Job <unit>/start failed
    with result" of a unit outside the failure's own chain (the mapper device's own Job line with the timeout
    result, which a timed-out device says after its dependents' failures, stands), no "Timed out waiting for device", and no "Dependency
    failed for" line but the designed failure's own (a different unit's failure), and the boot still fails BECAUSE
    the /usr never came (the emergency target
    reached, then the reboot, judged as rebooted_by_itself judges one: never at the test's time limit, and the
    recorder's lines taken out first). Every other absence, and a line present anywhere out of order, still fails."""
    if roothash[:32] == booted[:32] and roothash[32:] == booted[32:]:
        return ["a root hash that names no other /usr than the one on the disk"]
    expected = usr_device_expected_lines(roothash, booted)
    earlier, usr_line = expected[:-1], expected[-1]
    said = CONSOLE_ESCAPE.sub("", said)               # the status lines are coloured on the serial console
    missing, at = [], 0
    for line in earlier:                              # the three earlier lines, present in order, always
        found = said.find(line, at)
        if found < 0:
            missing.append(line)
        else:
            at = found + len(line)
    if missing:
        return missing
    # /usr never arrived, judged over the WHOLE console BEFORE the complete-console return, so a console where the
    # fourth line is lost in a cut and a console where all four lines stand are judged the same: a lost line may
    # hide an arrival, and a complete console that shows the /usr arriving is no proof the /usr was absent.
    # The mapper device found, the veritysetup on it or the fsck of it finished, the verity target or the initrd
    # /usr target reached, or a mount on the /usr started or done (the initrd's own sysusr-usr and sysroot-usr
    # mounts, or /usr under its own unit name) all stand wherever in the console. The serial console's status
    # lines shorten long unit names ("systemd-veritysetup@usr.s..."), so these are the prefixes the journal and
    # the status lines both print, over the escape-stripped console: none of them stands in the wrong-usrhash
    # boot's own console, and the other boots' consoles print them when the /usr arrives.
    for evidence in ("Found device dev-mapper-usr.device",        # the mapper device found: the /usr came up
                     "Finished systemd-veritysetup@usr",          # the veritysetup on it finished (shortened name)
                     "Starting systemd-fsck-usr.service",         # the fsck of the mapper starts only once it is there
                     "Finished systemd-fsck-usr.service",         # the fsck of the mapper finished
                     "Reached target veritysetup.target",         # the verity target reached
                     "Reached target initrd-usr-fs.target",       # the initrd /usr target reached
                     "Reached target initrd-fs.target",           # reached only once the root and /usr mounts are done
                     "Mounting sysusr-usr.mount",                 # a mount on the /usr started or done
                     "Mounted sysusr-usr.mount",
                     "Mounting sysroot-usr.mount",
                     "Mounted sysroot-usr.mount",
                     "Mounting usr.mount",
                     "Mounted usr.mount",
                     # what the real consoles print: a boot whose /usr arrived stops these at switch-root, and the
                     # wrong-usrhash boot, whose /usr never started, prints none of them
                     "Stopped systemd-veritysetup@usr",
                     "Stopped systemd-fsck-usr.service",
                     "Stopped target veritysetup.target",
                     "Stopped target initrd-usr-fs.target"):
        if evidence in said:
            return [usr_line]
    if said.find(usr_line, at) >= 0:                  # the /usr mount's line stands after the third line, in its
        return missing                                # place: the complete console, nothing is lost
    if said.find(usr_line) >= 0:                      # the line stands in the console but BEFORE the third line
        return [usr_line]                             # (out of order): nothing was lost and the order is wrong, so
                                                      # the boot fails exactly as on main
    # the fourth line stands NOWHERE in the console: passed over only if it stood in a gap the console lost
    # mid-write, and the boot still failed BECAUSE the /usr never came. The gap must show exactly that cut,
    # STRICTLY between the third line and the first emergency target, and nothing in the console may stand
    # against the inference:
    emergency = said.find("Reached target emergency.target", at)
    if emergency < 0:                                 # no emergency target is shown: the boot did not end as the
        return [usr_line]                             # designed failure ends it, and there is no place for the gap
                                                      # to hold
    truncated = USR_TRUNCATED_LINE.search(said, at, emergency)
    if not truncated:                                 # no cut strictly between the third line and the target: a cut
        return [usr_line]                             # before the third line would hide one of the three lines that
                                                      # must stand (which failed the boot above), and a cut after the
                                                      # target is outside the place the fourth line would hold. The
                                                      # line was lost to something else, or never came.
    # one gap can hide more than one line, so nothing in the console may stand against the inference that the lost
    # line was the /usr mount's failure. /usr absent means it never arrived, and that shows wherever it stands:
    if "Found device dev-mapper-usr.device" in said:
        return [usr_line]                             # the mapper device found: the /usr came up
    for line in said.splitlines():                    # (a) a mount on the /usr came up, in whole or in part (the
        if ("Mounted sysusr-usr.mount" in line or     # initrd mounts /usr at /sysusr/usr FIRST, and only then at
           "Mounting sysusr-usr.mount" in line        # /sysroot/usr): a "Mounted" or "Mounting" line for either
           or ("sysroot-usr.mount" in line            # mount, and any other line naming sysroot-usr.mount besides
               and "Dependency failed for sysroot-usr.mount" not in line  # the failure's own two lines (the
               and "sysroot-usr.mount: Job sysroot-usr.mount/start failed with result 'dependency'." not in line)):
            return [usr_line]                         # dependency failure, its journal line lost in the gap, and the
                                                      # Job line that goes with it) is evidence the /usr came
    window = said[at:emergency]                       # (b) and the window the gap holds shows no failure but the
    depfail_units = ("systemd-veritysetup@usr.service", "sysusr-usr.mount", "sysroot-usr.mount",  # the units the
                     "systemd-fsck-usr.service", "initrd-usr-fs.target", "veritysetup.target")  # designed failure
    for line in window.splitlines():                  # fails for its /usr being absent: the veritysetup on it and
        if "Failed to start " in line:                # the verity target it joins, the fsck on the mapper, the two
            return [usr_line]                         # mounts on it and the initrd /usr target. The designed boot
                                                      # fails by dependency and timeout, so it has no "Failed to
                                                      # start" of its own: one in the window is a different
                                                      # unit's failure
        if "Failed with result" in line:              # the designed failure's own Job lines say "failed with result"
            return [usr_line]                         # with a lower case: a "Failed with result" line in the window
                                                      # is a different unit's
        if "/start failed with result" in line:       # systemd's own Job form, lower case: the designed failure's
            job = re.search(r"systemd\[1\]: (\S+): Job \1/start failed with result '(\w+)'", line)  # own name only
            if not job or (job.group(1) not in depfail_units            # the chain's units, and the mapper device
                and not (job.group(1) == "dev-mapper-usr.device"  # itself, whose timeout its own Job line says: a
                          and job.group(2) == "timeout")):  # timed-out device says so after its dependents'
                return [usr_line]                     # failures, as the absent-PARTUUID device's Job line does
                                                      # in the wrong-usrhash boot's own console: the mapper's is
                                                      # allowed (a shorter cut may leave it); a different unit, or
                                                      # the mapper with another result, is a different failure
        if "Timed out waiting for device" in line:    # the designed failure's two timeouts stand before the third
            return [usr_line]                         # line: a timeout in the window is for another device
        if ("Dependency failed for " in line
           and not any(unit in line for unit in depfail_units)):
            return [usr_line]                         # a dependency failure naming a unit the designed boot never
                                                      # fails is a different failure
    # and the boot still ends as the designed failure ends it: the emergency target (already found), then the
    # reboot, judged as rebooted_by_itself judges one -- never at the test's time limit, and the recorder's lines
    # taken out first, one of which may stand between "Boot has failed." and "Rebooting."
    if "[the test's time limit" in said:
        return [usr_line]
    if not re.search(r"Boot has failed\.[^\n]*\n+Rebooting\.", without_the_recorder(said[emergency:])):
        return [usr_line]
    return missing


def unattended(test, said):
    """Nobody typed (boot() was given no recovery), yet the root came up: the client's answer opened it. The prompt is
    up all the same, from the start (#70: the client answers beside the console, never in front of it)."""
    test.assertRegex(said, PROMPT.pattern.decode())
    test.assertIn("regalia-unlock: gave the key of ", said)
    test.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
    header_copy_gone(test, said)
    header_unit_stopped(test, said)


def header_copy_gone(test, said):
    """The running host has no /run/regalia-root-header: the initrd's copy of the LUKS2 header holds the keyslots, and an
    offline guess at a passphrase starts from those. Its unit must have removed it by switch-root (regalia-kms-8uuc)."""
    test.assertEqual(root_header(said), "absent", "the checked copy of the LUKS2 header outlived the initrd")


def header_unit_stopped(test, said):
    """The initrd's systemd stopped the header copy's unit before switch-root, by the journal. The copy being gone does not
    show it: initrd-switch-root.service removes the directory too. With initrd-switch-root.target's Conflicts= lost, the
    unit's own still ends it in about half of the boots, so every unattended boot asks, not one."""
    test.assertEqual(root_header_unit(said), "stopped", "regalia-root-header.service was not seen stopped before switch-root")


def var_owner(said):
    """Whose /var data the booted guest mounted, from e2e-report's REGALIA-E2E-VAROWNER line: PLANT_OWNER when a
    plant's data segment is the /var, 'none' when the real /var is mounted (it carries no marker) or the mount never
    got a filesystem. None when the line is absent (the boot ended in the initrd, before e2e-report ran)."""
    found = re.search(r"REGALIA-E2E-VAROWNER (\S+)", said)
    return found.group(1) if found else None


# The UUID field of a LUKS2 binary header (the LUKS2 On-Disk Format Specification's binary header, cryptsetup's packed
# struct luks2_hdr_disk): magic [0:6), version [6:8), hdr_size [8:16), seqid [16:24), label [24:72), checksum algorithm
# [72:104), salt [104:168), UUID [168:208), subsystem [208:256), hdr_offset [256:264).
LUKS2_UUID = slice(168, 208)


def header_uuid_copies(image):
    """The UUID field, NUL-stripped, of the two LUKS2 header copies, [primary, secondary]. The secondary is at the size the
    header itself states. Read from the raw bytes: `cryptsetup luksUUID` answers with one UUID, that of the copy it chose,
    so it cannot say that both copies carry it."""
    return [image[offset:offset + luks2edit.BINARY_HEADER][LUKS2_UUID].rstrip(b"\x00").decode("ascii", "replace")
            for offset in (0, luks2edit.header_size(image))]


def expected_failure_reason(label, owner):
    """Why 7c's expected failure did not happen, from what var_owner returned: None is a boot that ended before the report
    ran, which says nothing about whose /var it would have been; any other value is the safe outcome, observed."""
    if owner is None:
        return "%s: the boot ended before the report (no REGALIA-E2E-VAROWNER line): no outcome was observed" % label
    return ("%s: the attacker's data is NOT on /var (owner %s): the SAFE outcome was observed: flip this expected failure, "
            "regalia-kms-8uuc" % (label, owner))


def initrd_unit(test, console, unit):
    prefix = f"REGALIA-E2E-INITRD regalia-{unit} "
    test.assertIn(prefix + "journal=ok", console, f"missing current-boot journal for {unit}")
    return "\n".join(line[len(prefix):] for line in console.splitlines() if line.startswith(prefix))


# ---- the verity /usr's boots (#61 K61V-4): what each boot's report says, parsed (e2e/lib/boot-guest/e2e-report) ----

def verity_proof(said):
    """The boot's REGALIA-E2E-VERITY line as {"usr", "root", "var": "SOURCE:FSTYPE", "status", "roothash"}, or None."""
    found = re.search(r"REGALIA-E2E-VERITY usr=(\S*) root=(\S*) var=(\S*) status=(\S+) roothash=(\S+)", said)
    return dict(zip(("usr", "root", "var", "status", "roothash"), found.groups())) if found else None


def unit_states(said):
    """{unit: {"load", "active", "result", "started" (monotonic µs, 0 = its main process never started; a timer's or a
    path unit's: when it became active), "enabled", "condition", "assert" (yes/no, the per-host units' line only: None
    otherwise)}}. A unit reported twice is its last line."""
    units = {}
    for m in re.finditer(r"REGALIA-E2E-UNIT (\S+) state=([^/\s]*)/([^/\s]*)/(\S*) started=(\S+) enabled=(\S+)(?: condition=(\S+) assert=(\S+))?", said):
        started = int(m.group(5)) if m.group(5).isdigit() else 0
        units[m.group(1)] = {"load": m.group(2), "active": m.group(3), "result": m.group(4), "started": started, "enabled": m.group(6),
                             "condition": m.group(7), "assert": m.group(8)}
    return units


def firewall_state(said):
    """The REGALIA-E2E-FIREWALL line as {"table", "input-policy", "ruleset-file"}, or None."""
    found = re.search(r"REGALIA-E2E-FIREWALL table=(\S+) input-policy=(\S+) ruleset-file=(\S+)", said)
    return dict(zip(("table", "input-policy", "ruleset-file"), found.groups())) if found else None


def polkit_rule(said):
    """The REGALIA-E2E-POLKIT line (regalia-kms-r1s.9) as {"sha256", "owner-mode", "etc-rules"}, or None: the image's pcscd
    rule under /usr/share/polkit-1/rules.d (its sha256, or "absent"; uid:gid:mode) and how many rules files
    /etc/polkit-1/rules.d holds (none: the rule is the image's, and os_probe refuses any file there)."""
    found = re.search(r"REGALIA-E2E-POLKIT sha256=(\S+) owner-mode=(\S+) etc-rules=(\d+)", said)
    return dict(zip(("sha256", "owner-mode", "etc-rules"), found.groups())) if found else None


def kms_unit(said):
    """The REGALIA-E2E-KMSUNIT line as {"dropins": [path, ...], "credentials": str}, or None."""
    found = re.search(r"REGALIA-E2E-KMSUNIT dropins=(\S*) credentials=(\S*)", said)
    return {"dropins": [p for p in found.group(1).split(",") if p], "credentials": found.group(2)} if found else None


def kms_serving(said):
    """The REGALIA-E2E-KMS lines (regalia-kms-srke.1) as {"state", "restarts", "listen", "probe", "denied"}, or None:
    the daemon that read its configuration through /etc's link to /var, still running after it bound - its unit's
    state (a refused configuration read leaves it in a restart loop, never "running"), its restart count (NRestarts),
    the listener it holds (ss), its live health endpoint's answer, and the boot journal's AppArmor DENIED lines for
    the profile (the report's own grep, as it reads the journal for the exporter's journal line)."""
    main = re.search(r"REGALIA-E2E-KMS state=(\S+) restarts=(\S+) listen=(\S+) probe=(.*)", said)
    if not main:
        return None
    denied = re.search(r"REGALIA-E2E-KMS denied=(\S+)", said)
    return {"state": main.group(1), "restarts": main.group(2), "listen": main.group(3),
            "probe": main.group(4).rstrip("\r\n "), "denied": denied.group(1) if denied else ""}


def kms_start(said):
    """The REGALIA-E2E-KMSSTART line (regalia-kms-36aj) as {"systemd", "show"}, or None: the guest's systemd version, and
    systemd's own reply for regalia-kms.service's MainPID and ExecMainStartTimestamp, asked with --timestamp=us+utc as
    os_probe asks it, {property: value} by name (systemd prints them in its own order). A reply that is an error message
    holds no property. The report prints the line only where the daemon answered its health endpoint."""
    found = re.search(r"REGALIA-E2E-KMSSTART systemd=\[(.*?)\] show=\[(.*?)\]", said)
    if not found:
        return None
    return {"systemd": found.group(1), "show": dict(p.split("=", 1) for p in found.group(2).split("|") if "=" in p)}


def kms_order(said):
    """The REGALIA-E2E-KMSORDER line (regalia-kms-03t4) as {"ordered", "pcrphase", "kms"}, or None: whether systemd holds
    regalia-kms.service After= systemd-pcrphase.service, when that unit became active ("ready" is in PCR 11) and when
    regalia-kms.service last left inactive (before its credentials are opened), in microseconds of the monotonic clock; 0 for
    never."""
    found = re.search(r"REGALIA-E2E-KMSORDER ordered=(yes|no) pcrphase=(\d+) kms=(\d+)(?!\S)", said)
    return {"ordered": found.group(1), "pcrphase": int(found.group(2)), "kms": int(found.group(3))} if found else None


def machine(said):
    """The REGALIA-E2E-MACHINE line as {"id", "kept", "first-boot", "etc-links"}, or None."""
    found = re.search(r"REGALIA-E2E-MACHINE id=(\S+) kept=(\S+) first-boot=(\S+) etc-links=(\d+)", said)
    return dict(zip(("id", "kept", "first-boot", "etc-links"), found.groups())) if found else None


def boot_entry(said):
    """BootCurrent and the label of the entry it names (REGALIA-E2E-BOOTENTRY), or (None, None)."""
    found = re.search(r"REGALIA-E2E-BOOTENTRY current=(\S+) entry=(.*)", said)
    if not found:
        return None, None
    label = re.match(r"Boot[0-9A-Fa-f]{4}\*? (.*?)(?:\t| HD\(| PciRoot\(| VenHw\(|$)", found.group(2).strip())
    return found.group(1), (label.group(1).strip() if label else None)


def exporter_state(said):
    """The REGALIA-E2E-EXPORTER lines (regalia-kms-r1s.17) as {"state", "result", "restarts", "journal", "listen",
    "etclink", "etctarget", "failed_units", "key", "settled"}, or None: the enabled unit's condition-skip, by
    name. The journal is UNFILTERED (a negative check on it greps systemd's own lines for the failure's words).
    `settled` is the REGALIA-E2E-PROBE settled line: the report is a job of multi-user.target and its own
    is-system-running would read "starting", so the settled state comes from the test's probe that runs after
    the target's last job. `key` is the server key's mode:owner (0640:root:prometheus on the configured boot).
    A boot whose report predates the lines has None or "" (an assertion on a verity boot is the test's own, not
    the report's)."""
    unit = re.search(r"REGALIA-E2E-EXPORTER unit=(\S+) result=(\S+) restarts=(\S+)", said)
    if not unit:
        return None
    found = re.search(r"REGALIA-E2E-EXPORTER journal=(.*)", said)
    listen_line = re.search(r"REGALIA-E2E-EXPORTER listen=(\S+) etclink=(\S+) etctarget=(\S+) failed-units=(\S+)(?: key=(\S+))?", said)
    if listen_line:
        listen, etclink, etctarget, failed = listen_line.group(1), listen_line.group(2), listen_line.group(3), listen_line.group(4)
        key = listen_line.group(5) or ""
    else:
        # the pre-r1s.17.1 format: listen only, no etclink/etctarget/failed-units
        listen_only = re.search(r"REGALIA-E2E-EXPORTER listen=(.*)", said)
        listen = listen_only.group(1) if listen_only else ""
        etclink = etctarget = failed = key = ""
    settled = re.search(r"REGALIA-E2E-PROBE settled is-system-running=(\S+)", said)
    return {"state": unit.group(1), "result": unit.group(2), "restarts": unit.group(3),
            "journal": found.group(1) if found else "", "listen": listen,
            "etclink": etclink, "etctarget": etctarget, "failed_units": failed, "key": key,
            "settled": settled.group(1) if settled else ""}


def exporter_probes(said):
    """The REGALIA-E2E-PROBE lines (the mTLS cases of the boot where the test's web.yml is staged) as
    {name: "ok 200 14|refused ...|denied 403|..."}, or {}. "done" is the report's own end marker, dropped here.
    The console is a tty (QEMU's -serial stdio), so the report's `> /dev/console` lines end in a carriage
    return the raw capture keeps; it is stripped here, not in the report (the value the assertions read is the
    probe's own word, and a trailing \\r is the console's, not the probe's)."""
    return {m.group(1): m.group(2).rstrip("\r\n ") for m in re.finditer(r"REGALIA-E2E-PROBE (\S+) http=(.*)", said)
            if m.group(1) != "done"}


def esp_mount(said):
    """Parse the exact ESP mount and write probe reported by the guest."""
    found = re.search(r"REGALIA-E2E-ESP ([^\r\n]+)", said)
    if not found:
        return None
    fields = dict(field.split("=", 1) for field in found[1].split() if "=" in field)
    required = {"mount", "source", "partuuid", "type", "options", "super-options",
                "probe", "boot-competing", "kernel", "modules-tree", "target"}
    return fields if required <= fields.keys() else None


def root_pin(said):
    """Parse the live /run/regalia-root-device pin line reported by e2e-report (regalia-kms-dc7)."""
    found = re.search(r"REGALIA-E2E-ROOT-PIN ([^\r\n]+)", said)
    if not found:
        return None
    fields = dict(field.split("=", 1) for field in found[1].split() if "=" in field)
    required = {"device", "realpath", "rdev", "diskseq", "luks_uuid", "header_sha256"}
    return fields if required <= fields.keys() else None


def root_header(said):
    """Whether /run/regalia-root-header is there after switch-root, from e2e-report: "absent" or "present"; None if the
    report does not say, which is not "absent"."""
    found = re.search(r"REGALIA-E2E-ROOT-HEADER (absent|present)\b", said)
    return found[1] if found else None


def root_header_unit(said):
    """What the journal says of regalia-root-header.service at switch-root, from e2e-report: "stopped" (before it),
    "not-stopped", "no-switch-root" (the journal does not show it) or "journal-unreadable"; None if the report does not say."""
    found = re.search(r"REGALIA-E2E-ROOT-HEADER-UNIT (\S+)", said)
    return found[1] if found else None


def attach_unit(said):
    """What systemd says of the attach unit on the running host, from e2e-report; None if it did not answer."""
    found = re.search(r"REGALIA-E2E-ATTACH unit:([^\r\n]*)", said)
    fields = dict(field.split("=", 1) for field in found[1].split() if "=" in field) if found else {}
    return fields if "LoadState" in fields else None


def root_slaves(said):
    """Parse the live /sys/block/dm-*/slaves line reported by e2e-report (regalia-kms-dc7)."""
    found = re.search(r"REGALIA-E2E-ROOT-SLAVES dm=(\S+) slaves=(\S+)", said)
    if not found:
        return None
    dm, raw_slaves = found.group(1), found.group(2)
    slaves = []
    if raw_slaves != "none":
        for entry in raw_slaves.split(","):
            m = re.fullmatch(r"([^(]+)\((\d+:\d+)\)", entry)
            if not m:
                return None
            slaves.append((m.group(1), m.group(2)))
    return {"dm": dm, "slaves": slaves}


def root_verify(said):
    """Parse the live regalia-root-verify.service journal line reported by e2e-report (regalia-kms-dc7)."""
    found = re.search(r"REGALIA-E2E-ROOT-VERIFY regalia-unlock: verified root mapping (\S+) -> (\d+:\d+)", said)
    if not found:
        return None
    return {"mapper": found.group(1), "rdev": found.group(2)}


def pinned_root_device(said):
    """Parse the live initrd pin line emitted by regalia-root-device.service (regalia-kms-dc7)."""
    found = re.search(r"regalia-unlock: pinned root device (\S+) -> (\S+) \((\d+:\d+)\)", said)
    if not found:
        return None
    return {"device": found.group(1), "realpath": found.group(2), "rdev": found.group(3)}


def in_initrd_root_mapping(said):
    """Parse the live initrd mapper state emitted at the refusal point, strictly BEFORE any
    test-harness timeout/kill marker (regalia-kms-dc7 Boot 7b)."""
    live = re.split(r"\[the test(?:'s time limit| stopped the guest)", said, maxsplit=1)[0]
    found = re.findall(r"regalia-unlock: root mapping /dev/mapper/root=(absent|present)\b", live)
    if not found:
        return None
    if "present" in found:
        return "present"
    return "absent"


def root_uuid_holders(said):
    """Every block device of the running guest that carries the root's LUKS2 UUID, from e2e-report: [(name, "maj:min")]."""
    found = re.search(r"REGALIA-E2E-ROOT-UUID-HOLDERS (\S+)", said)
    return re.findall(r"([^,(]+)\((\d+:\d+)\)", found.group(1)) if found else None


# ---- a second disk under the root's LUKS2 UUID (boot 7b): what its console must show, judged with or without a guest ----

# any request for a passphrase or a recovery key, whatever disk it names (PROMPT is the one for the root's mapping)
ASKS = re.compile(r"Please enter ")
# the client's own words for a disk no configured peer has a path to
NO_PATH = "regalia-unlock: the disk stays locked: it has no path from any peer of the boot configuration"


# regalia-kms-8uuc: a disk that is not enrolled, but carries the root's UUID, holds the recovery prompt, and its own passphrase
# would open it: the check after the attach compares the mapping with the pin, and the pin is that disk
PLANT_PROMPT_BEAD = "regalia-kms-8uuc"


def plant_never_opened(test, said):
    """No key given and no mapping, at any time: what no boot with a planted disk may ever show, whatever else it is
    expected to fail at."""
    test.assertNotIn("regalia-unlock: gave the key", said)
    test.assertNotEqual(in_initrd_root_mapping(said), "present", "the planted disk was mapped as the root")
    test.assertNotIn("regalia-unlock: verified root mapping", said)
    test.assertNotIn("REGALIA-E2E-ROOT-UP root=yes", said)
    test.assertNotIn("Finished systemd-cryptsetup", CONSOLE_ESCAPE.sub("", said), "an answer opened the planted disk")


def plant_pinned_and_never_opened(test, said, device, real):
    """The initrd pinned the planted disk under `device`, not the real one (`real`: its realpath and rdev), and nothing
    opened it: no key given, no mapping, and the attach unit never finished. Returns the plant's pin."""
    pinned = pinned_root_device(said)
    test.assertIsNotNone(pinned, "missing live pinned root device line on refusal")
    test.assertEqual(pinned["device"], device)
    test.assertNotEqual(pinned["realpath"], real["realpath"])
    test.assertNotEqual(pinned["rdev"], real["rdev"])
    test.assertEqual(in_initrd_root_mapping(said), "absent", "missing live in-initrd root mapping=absent evidence")
    test.assertIn(NO_PATH, said)
    plant_never_opened(test, said)
    return pinned


def plant_refused_before_attach(test, said, device, real):
    """The UUID's link moved from the plant to the real disk between the pin and the attach: attachPinnedRootDevice refuses
    before systemd-cryptsetup runs, so nothing asks for a passphrase, and OnFailure=emergency.target reboots."""
    pinned = plant_pinned_and_never_opened(test, said, device, real)
    test.assertIn("regalia-unlock: root device %s changed from pinned %s to %s" % (device, pinned["rdev"], real["rdev"]), said)
    test.assertNotIn("regalia-unlock: attaching root from", said)
    test.assertNotRegex(said, ASKS)
    no_shell_but_emergency_started(test, said)


def plant_held_at_the_prompt(test, said, device, real):
    """What the plant alone gets today (regalia-kms-8uuc), NOT what it should get. The UUID named it at the pin AND at the
    attach: systemd-cryptsetup runs on it, and to the initrd it is a root disk that lost its peers' tokens. The client gives
    nothing, the prompt stays, and the test stops the guest there (never its time limit: that evidence did not come).
    Returns the plant's pin."""
    pinned = plant_pinned_and_never_opened(test, said, device, real)
    test.assertIn("regalia-unlock: attaching root from /dev/block/%s (%s)" % (pinned["rdev"], pinned["rdev"]), said)
    test.assertRegex(said, PROMPT.pattern.decode())
    test.assertNotIn("[the test's time limit", said)
    test.assertNotIn("Boot has failed", said)
    no_shell(test, said)
    return pinned


def plant_refused_safely(test, said, events, real):
    """What the plant alone must get: refused, with nothing asked of anybody (no passphrase or recovery prompt for a disk that
    is not enrolled, no peer: `events` are the peers' of this boot), nothing mapped, no shell, and a boot that ends by itself."""
    plant_never_opened(test, said)
    test.assertEqual(events, [], "a peer was asked about the planted disk")
    pinned = pinned_root_device(said)              # None when a refusal comes before the pin
    test.assertNotEqual(pinned and pinned["rdev"], real["rdev"], "the initrd pinned the real disk: this boot showed no plant")
    test.assertNotRegex(said, ASKS)
    test.assertEqual(in_initrd_root_mapping(said), "absent", "missing live in-initrd root mapping=absent evidence")
    no_shell_but_emergency_started(test, said)


def plant_alone(test, said, events, device, real):
    """Boot 7b-plant's judgement, a STRICT expected failure: plant_refused_safely is what must hold, and until regalia-kms-8uuc
    is fixed exactly one other console is let through, the plant held at the prompt; its record is returned. The safe outcome
    fails the test, so the expectation cannot outlive the bug. Everything else (opened, a peer asked, a shell, a stall) fails
    as itself: the console is matched against today's outcome, no assertion's failure is caught."""
    if not ASKS.search(said):
        plant_refused_safely(test, said, events, real)
        test.fail("boot 7b-plant: the planted disk was refused with no prompt, which %s says does not happen yet: flip this expectation "
                  "(plant_refused_safely in place of plant_alone) and close or update %s" % (PLANT_PROMPT_BEAD, PLANT_PROMPT_BEAD))
    pinned = plant_held_at_the_prompt(test, said, device, real)
    test.assertEqual(events, [], "a peer was asked about the planted disk")
    return "expected failure: %s: boot 7b-plant: %s (%s) is not enrolled, yet the console asks: %s" % (
        PLANT_PROMPT_BEAD, pinned["realpath"], pinned["rdev"], PROMPT.search(said.encode()).group(0).decode())


# systemd's status line for its wait for /dev/mapper/root, the device /var is mounted from, and how long that job has run
ROOT_DEVICE_WAIT = re.compile(r"Job dev-mapper-root\.device/start running \((?:(\d+)min)? ?(?:(\d+)s)? / no limit\)")
ROOT_MAPPED = "regalia-unlock: verified root mapping /dev/mapper/root -> "


def root_device_wait(said):
    """For how many seconds, by systemd's own count, the console shows the initrd waiting for /dev/mapper/root AFTER the
    mapping was verified: from the first such line to the last. 0 when there is none."""
    ran = [60 * int(minutes or 0) + int(seconds or 0) for minutes, seconds in ROOT_DEVICE_WAIT.findall(said.partition(ROOT_MAPPED)[2])]
    return ran[-1] - ran[0] if ran else 0


def noise_held_at_the_wait(test, said, plant):
    """Boot 7e's end: the plant (`plant`: its maj:min) is mapped, its data is noise, and nothing is ever mounted from it.
    systemd's 99-systemd.rules marks a dm-crypt device on which blkid finds neither a filesystem nor a partition table as
    not ready (SYSTEMD_READY=0), so dev-mapper-root.device never becomes active, and the mount of /var, which waits for it
    with no limit (x-systemd.device-timeout=0, #70), is never tried: no failed mount, so no emergency.target and no reboot.
    The test therefore stops the guest once the wait has lasted PLANT_WAIT seconds past the mapping (boot() words every such
    stop as "refusal evidence"; nothing is refused here). A boot that ends any other way fails."""
    test.assertNotIn("[the test's time limit", said, "the wait for /dev/mapper/root was not seen before the time limit")
    test.assertIn("\n[the test stopped the guest", said, "the guest ended by itself: the noise no longer holds the boot at the wait for /var's device")
    test.assertEqual(re.findall(re.escape(ROOT_MAPPED) + r"(\S+)", said), [plant], "the root mapping's backing slave is not the plant, once")
    test.assertGreaterEqual(root_device_wait(said), PLANT_WAIT, "the initrd was not seen waiting for /dev/mapper/root after the mapping")
    plain = CONSOLE_ESCAPE.sub("", said)
    test.assertNotRegex(plain, r"Found device dev-mapper-root\.device|Mount(?:ing|ed) sysroot-var\.mount|Reached target initrd-fs\.target",
                        "the plant's /var was mounted, or tried (unsafe)")
    test.assertNotIn("REGALIA-E2E-ROOT-UP", said, "the system booted on the plant (unsafe)")
    test.assertIsNone(var_owner(said), "the booted system reported a /var (unsafe)")
    test.assertNotIn("Boot has failed", said, "the initrd ended in its emergency path: not the wait")
    test.assertRegex(plain.partition(ROOT_MAPPED)[2], NOSHELL_LINE, "no REGALIA-E2E-NOSHELL line after the plant was mapped")


def once_attaching(plug_in):
    """For boot(watch=): calls `plug_in` once, when the initrd says it is attaching the disk it pinned. From that line on
    the pin and the attach's own check are behind it, so which disk opens does not depend on when the new one appears."""
    done = []

    def watch(said, _elapsed):
        if done or "regalia-unlock: attaching root from " not in said:
            return False
        done.append(True)
        plug_in()
        return True
    return watch


def qmp(path, *commands):
    """Runs each (command, arguments) on the QEMU monitor socket `path`; a command QEMU refuses raises."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as monitor:
        monitor.settimeout(30)
        monitor.connect(path)
        with monitor.makefile("r", encoding="utf-8") as lines:
            json.loads(lines.readline())                         # the greeting; commands only after qmp_capabilities
            for command, arguments in (("qmp_capabilities", {}), *commands):
                monitor.sendall(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
                answer = json.loads(lines.readline())
                while "event" in answer:                         # QEMU's events come between the answers
                    answer = json.loads(lines.readline())
                if "return" not in answer:
                    raise AssertionError("QEMU refused %s: %s" % (command, answer))


class VerityReport(unittest.TestCase):
    """The parsers of the verity boots' report lines, on lines as e2e-report writes them (no guest needed)."""
    SAID = ("REGALIA-E2E-VERITY usr=/dev/mapper/usr:erofs root=tmpfs:tmpfs var=/dev/mapper/root:ext4 status=verified roothash=" + "ab" * 32 + "\n"
            "REGALIA-E2E-BOOTENTRY current=0003 entry=Boot0003* regalia e2e HD(1,GPT,0f0e,0x800,0x200000)/\\EFI\\Linux\\e2e.efi\n"
            "REGALIA-E2E-MACHINE id=" + "1" * 32 + " kept=" + "1" * 32 + " first-boot=yes etc-links=0\n"
            "REGALIA-E2E-UNIT regalia-kms.service state=loaded/activating/exit-code started=81234567 enabled=enabled\n"
            "REGALIA-E2E-UNIT apparmor.service state=loaded/inactive/success started=0 enabled=enabled\n"
            "REGALIA-E2E-UNIT nftables.service state=loaded/inactive/success started=0 enabled=gated condition=no assert=yes\n"
            "REGALIA-E2E-FIREWALL table=absent input-policy=none ruleset-file=absent\n"
            "REGALIA-E2E-KMSUNIT dropins=/usr/lib/systemd/system/regalia-kms.service.d/apparmor.conf,/run/systemd/generator/regalia-kms.service.d/50-regalia-credentials.conf credentials=\n")

    def test_the_proof_line(self):
        self.assertEqual(verity_proof(self.SAID), {"usr": "/dev/mapper/usr:erofs", "root": "tmpfs:tmpfs", "var": "/dev/mapper/root:ext4",
                                                   "status": "verified", "roothash": "ab" * 32})
        self.assertIsNone(verity_proof("nothing"))

    def test_the_units(self):
        units = unit_states(self.SAID)
        self.assertEqual(units["regalia-kms.service"]["started"], 81234567)
        self.assertEqual(units["apparmor.service"], {"load": "loaded", "active": "inactive", "result": "success", "started": 0, "enabled": "enabled",
                                                     "condition": None, "assert": None})
        self.assertEqual((units["nftables.service"]["condition"], units["nftables.service"]["assert"]), ("no", "yes"))

    def test_the_firewall_and_the_kms_unit(self):
        self.assertEqual(firewall_state(self.SAID), {"table": "absent", "input-policy": "none", "ruleset-file": "absent"})
        self.assertEqual(kms_unit(self.SAID)["dropins"][1], "/run/systemd/generator/regalia-kms.service.d/50-regalia-credentials.conf")
        self.assertEqual(kms_unit(self.SAID)["credentials"], "")
        self.assertIsNone(firewall_state("nothing"))
        self.assertIsNone(kms_unit("nothing"))

    def test_the_polkit_rule(self):
        said = "REGALIA-E2E-POLKIT sha256=" + "cd" * 32 + " owner-mode=0:0:644 etc-rules=0\r\n"
        self.assertEqual(polkit_rule(said), {"sha256": "cd" * 32, "owner-mode": "0:0:644", "etc-rules": "0"})
        self.assertEqual(polkit_rule("REGALIA-E2E-POLKIT sha256=absent owner-mode=none etc-rules=1\n"),
                         {"sha256": "absent", "owner-mode": "none", "etc-rules": "1"})
        self.assertIsNone(polkit_rule("nothing"))

    def test_the_machine_and_the_entry(self):
        self.assertEqual(machine(self.SAID)["etc-links"], "0")
        self.assertEqual(boot_entry(self.SAID), ("0003", "regalia e2e"))
        self.assertEqual(boot_entry("REGALIA-E2E-BOOTENTRY current=0001 entry=Boot0001* UEFI Misc Device PciRoot(0x0)/Pci(0x3,0x0)"),
                         ("0001", "UEFI Misc Device"))
        self.assertEqual(boot_entry(""), (None, None))

    def test_the_esp_line(self):
        """The REGALIA-E2E-ESP line (regalia-kms-9tv), as e2e-report writes it: the shipped automount's source,
        partuuid, type, per-mount options, the vfat super-options (the masks, the filesystem's options, not the
        per-mount ones), the probe (write/read/remove), and the absence of a competing /boot mount."""
        line = ("REGALIA-E2E-ESP mount=ok source=/dev/disk/by-partuuid/11223344-5566-7788-99aa-bbccddeeff00 "
                "partuuid=11223344-5566-7788-99aa-bbccddeeff00 type=vfat options=rw,nosuid,nodev,noexec,relatime "
                "super-options=fmask=0077,dmask=0077 probe=ok boot-competing=absent kernel=6.12.0 modules-tree=absent target=/efi")
        self.assertEqual(esp_mount(line), {"mount": "ok",
                                           "source": "/dev/disk/by-partuuid/11223344-5566-7788-99aa-bbccddeeff00",
                                           "partuuid": "11223344-5566-7788-99aa-bbccddeeff00",
                                           "type": "vfat", "options": "rw,nosuid,nodev,noexec,relatime",
                                           "super-options": "fmask=0077,dmask=0077", "probe": "ok",
                                           "boot-competing": "absent", "kernel": "6.12.0", "modules-tree": "absent", "target": "/efi"})
        failed = ("REGALIA-E2E-ESP mount=failed source= partuuid= type= options= "
                  "super-options= probe=none boot-competing=absent kernel=6.12.0 modules-tree=absent target=")
        self.assertEqual(esp_mount(failed)["mount"], "failed")
        self.assertIsNone(esp_mount("nothing"))
        # the line's OLD shape (the per-mount options carrying the masks, no partuuid or probe) is not this report's
        old = ("REGALIA-E2E-ESP mount=ok source=/dev/disk/by-partuuid/11223344-5566-7788-99aa-bbccddeeff00 type=vfat "
               "options=rw,nosuid,nodev,noexec,fmask=0077,dmask=0077 boot-competing=absent kernel=6.12.0 modules-tree=absent")
        self.assertIsNone(esp_mount(old))

    def test_the_root_pin_and_slaves_lines(self):
        """regalia-kms-dc7: live /run/regalia-root-device pin and /sys/block/dm-*/slaves parsers."""
        line = ("REGALIA-E2E-ROOT-PIN device=/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcd "
                "realpath=/dev/vda6 rdev=254:6 diskseq=1 luks_uuid=01234567-89ab-4cde-8f01-23456789abcd "
                "header_sha256=" + "ab" * 32 + " \r\n"
                "REGALIA-E2E-ROOT-SLAVES dm=dm-0 slaves=vda6(254:6)\n")
        self.assertEqual(root_pin(line), {
            "device": "/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcd",
            "realpath": "/dev/vda6",
            "rdev": "254:6",
            "diskseq": "1",
            "luks_uuid": "01234567-89ab-4cde-8f01-23456789abcd",
            "header_sha256": "ab" * 32,
        })
        # a pin that does not hold the checked header's hash is not this client's
        self.assertIsNone(root_pin(line.replace("header_sha256=" + "ab" * 32, "")))
        self.assertIsNone(root_pin(
            "REGALIA-E2E-ROOT-PIN device=/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcd "
            "realpath=/dev/vda6 rdev=254:6\n"))
        self.assertEqual(root_slaves(line), {"dm": "dm-0", "slaves": [("vda6", "254:6")]})
        self.assertIsNone(root_pin("REGALIA-E2E-ROOT-PIN absent\n"))
        self.assertEqual(root_slaves("REGALIA-E2E-ROOT-SLAVES dm=none slaves=none\n"), {"dm": "none", "slaves": []})
        self.assertEqual(in_initrd_root_mapping("regalia-unlock: root mapping /dev/mapper/root=absent\n"), "absent")
        self.assertEqual(in_initrd_root_mapping("regalia-unlock: root mapping /dev/mapper/root=present\n"), "present")
        self.assertIsNone(in_initrd_root_mapping(
            "[the test's time limit of 90 s was reached: the guest was killed]\n"
            "regalia-unlock: root mapping /dev/mapper/root=absent\n"))

    def test_the_report_says_whether_the_header_copy_is_left(self):
        """e2e-report's own lines, run on a directory of the test's: they tell a copy that is left from one that is gone."""
        with open(str(Path(__file__).resolve().parents[1] / "e2e" / "lib" / "boot-guest" / "e2e-report")) as f:
            block = re.search(r'^root_header=absent\n.*?^echo "REGALIA-E2E-ROOT-HEADER [^\n]*$', f.read(), re.M | re.S)
        self.assertIsNotNone(block, "e2e-report does not say whether /run/regalia-root-header is left")
        self.assertIn("/run/regalia-root-header", block[0])
        with tempfile.TemporaryDirectory() as d:
            kept = os.path.join(d, "kept")
            script = block[0].replace("/run/regalia-root-header", kept).replace(" > /dev/console", "")
            def said():
                return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=True).stdout
            self.assertEqual(root_header(said()), "absent")
            os.mkdir(kept)
            self.assertEqual(root_header(said()), "present")
        self.assertIsNone(root_header("REGALIA-E2E-ROOT-PIN absent\r\n"))
        self.assertIsNone(root_header("REGALIA-E2E-ROOT-HEADER-UNIT stopped\r\n"))

    def header_unit_line(self, journal, status=0, path=None):
        """What e2e-report's own lines print of the header copy's unit, run on a journal of the test's: journalctl prints
        `journal` and ends with `status` (None: there is no journalctl). `path`, if given, is the whole PATH."""
        with open(str(Path(__file__).resolve().parents[1] / "e2e" / "lib" / "boot-guest" / "e2e-report")) as f:
            block = re.search(r'^if initrd_said=.*?^echo "REGALIA-E2E-ROOT-HEADER-UNIT [^\n]*$', f.read(), re.M | re.S)
        self.assertIsNotNone(block, "e2e-report does not say whether regalia-root-header.service was stopped")
        stub = "" if journal is None else 'journalctl() { printf "%s" "$JOURNAL"; return "$STATUS"; }\n'
        env = dict(os.environ, JOURNAL=journal or "", STATUS=str(status), PATH=path or os.environ["PATH"])
        return subprocess.run(["/bin/sh", "-c", stub + block[0].replace(" > /dev/console", "")], env=env,
                              capture_output=True, text=True, check=True).stdout

    def test_the_report_says_whether_the_header_copys_unit_was_stopped_before_switch_root(self):
        """Only a stop BEFORE switch-root counts: the real root's systemd can stop a unit the initrd left active, but has no
        unit file for it and leaves its directory."""
        started = "Finished regalia-root-header.service - Keep the checked LUKS2 header of the root device during the initrd.\n"
        stopped = "Stopped regalia-root-header.service - Keep the checked LUKS2 header of the root device during the initrd.\n"
        other, switched = "Stopped target initrd-fs.target - Initrd File Systems.\n", "Switching root.\n"
        for name, journal, status, want in (
                ("stopped in the initrd", started + other + stopped + switched + other, 0, "stopped"),
                ("never stopped", started + other + switched, 0, "not-stopped"),
                ("stopped by the real root only", started + switched + "Stopped regalia-root-header.service.\n", 0, "not-stopped"),
                ("no switch-root in the journal", started + stopped, 0, "no-switch-root"),
                ("an empty journal", "", 0, "no-switch-root"),
                ("a journal that cannot be read", started + stopped + switched, 1, "journal-unreadable")):
            with self.subTest(name):
                self.assertEqual(root_header_unit(self.header_unit_line(journal, status)), want)
        self.assertIsNone(root_header_unit("REGALIA-E2E-ROOT-HEADER absent\r\n"))

    def test_the_header_copys_unit_line_is_never_empty_and_needs_no_tool_but_journalctl(self):
        """Debian's /usr/bin/awk is a link through /etc/alternatives. The boot with no factory /etc has no such directory, so
        no awk, and the line came out empty there. Here PATH is an empty directory: the answer is the same without any tool,
        and a journal that cannot be read is named."""
        stopped, switched = "Stopped regalia-root-header.service - Keep the checked LUKS2 header.\n", "Switching root.\n"
        with tempfile.TemporaryDirectory() as empty:
            for name, journal, status, want in (
                    ("stopped in the initrd", stopped + switched, 0, "stopped"),
                    ("stopped by the real root only", switched + stopped, 0, "not-stopped"),
                    ("no switch-root in the journal", stopped, 0, "no-switch-root"),
                    ("an empty journal", "", 0, "no-switch-root"),
                    ("a journal that cannot be read", stopped + switched, 1, "journal-unreadable"),
                    ("no journalctl", None, 0, "journal-unreadable")):
                with self.subTest(name):
                    self.assertEqual(self.header_unit_line(journal, status, path=empty), "REGALIA-E2E-ROOT-HEADER-UNIT %s\n" % want)

    def test_the_root_uuid_holders_line(self):
        self.assertEqual(root_uuid_holders("REGALIA-E2E-ROOT-UUID-HOLDERS vda6(253:6),vdb(253:16)\r\n"), [("vda6", "253:6"), ("vdb", "253:16")])
        self.assertEqual(root_uuid_holders("REGALIA-E2E-ROOT-UUID-HOLDERS none\r\n"), [])
        self.assertIsNone(root_uuid_holders("REGALIA-E2E-ROOT-PIN absent\r\n"))

    def test_the_attach_unit_line(self):
        """The report prints its prefix also when systemctl fails: only the unit's properties count as a report."""
        self.assertEqual(attach_unit("REGALIA-E2E-ATTACH unit: LoadState=not-found ActiveState=inactive FragmentPath= SourcePath=\n"),
                         {"LoadState": "not-found", "ActiveState": "inactive", "FragmentPath": "", "SourcePath": ""})
        self.assertIsNone(attach_unit("REGALIA-E2E-ATTACH unit: Failed to connect to bus: No such file or directory\n"))
        self.assertIsNone(attach_unit("REGALIA-E2E-ATTACH unit: \n"))

    def test_the_exporter_state_and_probes(self):
        """regalia-kms-r1s.17: the exporter's lines, as e2e-report writes them. The skipped line is a unit whose
        ConditionPathExists held it (inactive/dead/no, no restarts, no listener, its /etc link dangling, the host
        running); the started line is the configured boot (active/running/yes, 127.0.0.1:9100 only). The probes'
        cases are the mTLS assertions, by name: the trusted client got its metrics, the unauthenticated and the
        foreign-CA clients were refused at the TLS layer, and plaintext was refused. A mutant that removes the
        guard, or starts the exporter on the package default, reads as one of the other shapes, and the assertions
        fail on the line, not on a later PCR or the boot's outcome."""
        skipped = ("REGALIA-E2E-EXPORTER unit=inactive/dead/no result=success restarts=0\n"
                   "REGALIA-E2E-EXPORTER journal=none\n"
                   "REGALIA-E2E-EXPORTER listen=none etclink=/var/lib/regalia-etc/default/prometheus-node-exporter etctarget=absent failed-units=0\n"
                   "REGALIA-E2E-PROBE settled is-system-running=running\n")
        self.assertEqual(exporter_state(skipped), {"state": "inactive/dead/no", "result": "success", "restarts": "0",
                                                   "journal": "none", "listen": "none",
                                                   "etclink": "/var/lib/regalia-etc/default/prometheus-node-exporter",
                                                   "etctarget": "absent", "failed_units": "0", "key": "",
                                                   "settled": "running"})
        # the build 8 shape (the failure this guard removes): resources, a restart, the environment file's name,
        # and systemd's own line for the failure in the UNFILTERED journal (a filtered capture would not hold it)
        failed = ("REGALIA-E2E-EXPORTER unit=activating/start-limit/no result=resources restarts=4\n"
                  "REGALIA-E2E-EXPORTER journal=prometheus-node-exporter.service: Failed to load environment files: No such file or directory|prometheus-node-exporter.service: Failed with result 'resources'.\n"
                  "REGALIA-E2E-EXPORTER listen=none etclink=/var/lib/regalia-etc/default/prometheus-node-exporter etctarget=absent failed-units=1\n"
                  "REGALIA-E2E-PROBE settled is-system-running=degraded\n")
        self.assertEqual(exporter_state(failed)["state"], "activating/start-limit/no")
        self.assertIn("Failed to load environment", exporter_state(failed)["journal"])
        self.assertIn("Failed with result", exporter_state(failed)["journal"])
        self.assertEqual(exporter_state(failed)["failed_units"], "1")
        self.assertEqual(exporter_state(failed)["settled"], "degraded")
        started = ("REGALIA-E2E-EXPORTER unit=active/running/yes result=success restarts=0\n"
                   "REGALIA-E2E-EXPORTER journal=none\n"
                   "REGALIA-E2E-EXPORTER listen=192.0.2.10:9100 etclink=/var/lib/regalia-etc/default/prometheus-node-exporter etctarget=present failed-units=0 key=root:prometheus:640\n"
                   "REGALIA-E2E-PROBE settled is-system-running=running\n")
        self.assertEqual(exporter_state(started)["listen"], "192.0.2.10:9100")
        self.assertEqual(exporter_state(started)["etctarget"], "present")
        self.assertEqual(exporter_state(started)["key"], "root:prometheus:640")
        self.assertEqual(exporter_state(started)["settled"], "running")
        self.assertIsNone(exporter_state("nothing"))
        # the probes: the configured boot's four cases, by name, with the report's own end marker dropped
        probes = ("REGALIA-E2E-PROBE trusted http=ok 200 14\n"
                  "REGALIA-E2E-PROBE missing http=refused reason=[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED]\n"
                  "REGALIA-E2E-PROBE wrong http=refused reason=[SSL: TLSV1_ALERT_UNKNOWN_CA]\n"
                  "REGALIA-E2E-PROBE plaintext http=refused reason=non-tls\n"
                  "REGALIA-E2E-PROBE done\n")
        self.assertEqual(exporter_probes(probes), {"trusted": "ok 200 14",
                                                   "missing": "refused reason=[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED]",
                                                   "wrong": "refused reason=[SSL: TLSV1_ALERT_UNKNOWN_CA]",
                                                   "plaintext": "refused reason=non-tls"})
        # a regression to the package default (no TLS, every address) reads as none of the cases' refusals
        plaintext = ("REGALIA-E2E-PROBE trusted http=ok 200 14\n"
                     "REGALIA-E2E-PROBE missing http=ok 200 14\n"
                     "REGALIA-E2E-PROBE wrong http=ok 200 14\n"
                     "REGALIA-E2E-PROBE plaintext http=ok 200\n"
                     "REGALIA-E2E-PROBE done\n")
        self.assertIn("ok", exporter_probes(plaintext)["missing"], "an unauthenticated client got metrics")
        self.assertIn("ok", exporter_probes(plaintext)["plaintext"], "plaintext was accepted")
        self.assertEqual(exporter_probes("nothing"), {})

    def test_the_kms_serving_lines(self):
        """regalia-kms-srke.1: the KMS's serving lines, as e2e-report writes them. The green shape is the daemon
        that read its configuration through /etc's link to /var: still running (not in a restart loop) with zero
        restarts, its listener bound, its live health endpoint answering, and the boot journal's AppArmor lines
        for the profile empty. The red shape is the same boot with the profile's /var grant removed: the
        configuration read is refused, the unit is activating/auto-restart with restarts recorded, nothing is
        bound, the endpoint is unreachable, and the journal holds the DENIED lines."""
        green = ("REGALIA-E2E-KMS state=active/running restarts=0 listen=127.0.0.1:8443 probe=ok 200 {\"status\":\"ok\"}\n"
                 "REGALIA-E2E-KMS denied=0\n")
        self.assertEqual(kms_serving(green), {"state": "active/running", "restarts": "0",
                                              "listen": "127.0.0.1:8443", "probe": "ok 200 {\"status\":\"ok\"}",
                                              "denied": "0"})
        red = ("REGALIA-E2E-KMS state=activating/auto-restart restarts=1 listen=none probe=refused no-listener\n"
               "REGALIA-E2E-KMS denied=2\n")
        self.assertEqual(kms_serving(red), {"state": "activating/auto-restart", "restarts": "1",
                                            "listen": "none", "probe": "refused no-listener", "denied": "2"})
        # the KMSUNIT line is another report with the same prefix: it is not a serving line
        self.assertIsNone(kms_serving(self.SAID))
        self.assertIsNone(kms_serving("nothing"))

    def test_the_kms_start_line(self):
        """regalia-kms-36aj: systemd's reply for regalia-kms.service's start, as e2e-report writes it, and os_probe's own
        reading of the time in it: a time to the microsecond is read, one to the second (what systemctl prints without
        --timestamp=us+utc) is not, so started() fails on it."""
        line = "REGALIA-E2E-KMSSTART systemd=[systemd 257 (257.13-1~deb13u1)] show=[%s]\r\n"
        said = line % "MainPID=412|ExecMainStartTimestamp=Fri 2026-10-23 21:07:12.123456 UTC|"
        start = kms_start(said)
        self.assertEqual(start, {"systemd": "systemd 257 (257.13-1~deb13u1)",
                                 "show": {"MainPID": "412", "ExecMainStartTimestamp": "Fri 2026-10-23 21:07:12.123456 UTC"}})
        self.assertIsNotNone(os_probe._systemd_time_ns(start["show"]["ExecMainStartTimestamp"]))
        # systemd's order is its own: the properties are read by name
        self.assertEqual(kms_start(line % "ExecMainStartTimestamp=Fri 2026-10-23 21:07:12.123456 UTC|MainPID=412|"), start)
        seconds = kms_start(line % "MainPID=412|ExecMainStartTimestamp=Fri 2026-10-23 21:07:12 UTC|")
        self.assertIsNone(os_probe._systemd_time_ns(seconds["show"]["ExecMainStartTimestamp"]))
        self.assertEqual(kms_start(line % "Failed to parse the timestamp style|")["show"], {})
        # a line cut short is no reply, and neither of the KMS's other lines is this one
        self.assertIsNone(kms_start(said[:said.index(" UTC")]))
        self.assertIsNone(kms_start(self.SAID))
        self.assertIsNone(kms_start("REGALIA-E2E-KMS state=active/running restarts=0 listen=127.0.0.1:8443 probe=ok 200 {}\n"))
        self.assertIsNone(kms_serving(said))


class KmsConfigStaging(unittest.TestCase):
    """regalia-kms-srke.1: the minimal VALID KMS configuration the verity enrolment boot stages, and the shape of
    the e2e-enrol and e2e-report lines around it, judged on the repository's own files (no guest, no root)."""

    def test_the_staged_config_is_the_daemon_s_minimal_valid_set(self):
        cfg = json.loads(OnQemuVerity.KMS_CONFIG)
        # strict JSON as the daemon decodes it (DisallowUnknownFields): the field set is exactly the three the
        # minimal daemon names - a loopback listener, its custody manifest, the site
        self.assertEqual(sorted(cfg), ["listen_address", "registry_path", "site"])
        self.assertEqual(cfg["listen_address"], OnQemuVerity.KMS_LISTEN)
        host, _, port = cfg["listen_address"].rpartition(":")
        self.assertEqual((host, port), ("127.0.0.1", "8443"), "a non-loopback listener would need the mutual TLS block")
        # the daemon's identifier rule (registry.Load refuses a site that is not a lowercase identifier)
        self.assertRegex(cfg["site"], r"^[a-z0-9][a-z0-9-]{2,62}$")
        # the /etc name, the link's name: the daemon is confined to the profile's layout (/etc/regalia-kms), and
        # the file lands on /var under the link (00-regalia-etc.tmpfiles.conf)
        self.assertTrue(cfg["registry_path"].startswith("/etc/regalia-kms/"), cfg["registry_path"])
        self.assertFalse(cfg["registry_path"].startswith("/var/"), "the /var name is the writer's, not the daemon's")

    def test_the_staged_manifest_is_what_the_config_names(self):
        cfg = json.loads(OnQemuVerity.KMS_CONFIG)
        man = json.loads(OnQemuVerity.KMS_MANIFEST)
        self.assertEqual((man["schema_version"], bool(man["manifest_id"]), bool(man["generated_at"])), (1, True, True))
        self.assertEqual(len(man["objects"]), 1)
        obj = man["objects"][0]
        # the daemon's own enum sets (internal/registry/registry.go): a value outside them is refused at Load
        for name, value, allowed in (("kind", obj["kind"], {"asymmetric-key", "symmetric-key", "opaque-secret", "password"}),
                                     ("classification", obj["classification"], {"public", "internal", "confidential", "restricted", "critical"}),
                                     ("custody", obj["custody"], {"direct-hardware", "hardware-envelope", "exception", "fido-multi-enrollment"})):
            self.assertIn(value, allowed, (name, value))
        for name in ("id", "purpose"):
            self.assertRegex(obj[name], r"^[a-z0-9][a-z0-9-]{2,62}$", name)
        self.assertEqual(obj["operations"], ["sign"],   # no seal-envelope or release-secret: the KEK block would be required
                         "an operation that needs a usable KEK binding would refuse the manifest")
        self.assertEqual(len(obj["bindings"]), 1)
        binding = obj["bindings"][0]
        self.assertEqual(binding["site"], cfg["site"], "the binding's site is the site the registry loads for")
        self.assertRegex(binding["object_id"], r"^(?:[0-9a-f]{2}){1,64}$", "the PKCS#11 object_id rule")
        self.assertEqual(binding["state"], "planned", "a commissioned binding would name hardware the test has none of")
        self.assertNotIn("device_serial", binding)
        self.assertTrue(binding["public_fingerprint"].startswith("sha256:"))
        # the config names the manifest at the /etc link's name; e2e-enrol installs it at the /var name behind it
        self.assertEqual(os.path.basename(cfg["registry_path"]), "manifest.json")

    def test_enrol_installs_the_staged_files_at_the_var_names(self):
        enrol = self._guest_script("e2e-enrol")
        for disk_name, var_name in ((OnQemuVerity.KMS_CONFIG_NAME, "config.json"), (OnQemuVerity.KMS_MANIFEST_NAME, "manifest.json")):
            # the disk's file, at its /var name, 0640 root:regalia-kms (config.Load's own rule: not group- or
            # world-writable; the daemon runs as the regalia-kms user)
            self.assertIn("install -D -m 0640 -o root -g regalia-kms /mnt/enrol/%s /var/lib/regalia-etc/regalia-kms/%s" % (disk_name, var_name), enrol,
                          "e2e-enrol does not stage %s at /var/lib/regalia-etc/regalia-kms/%s" % (disk_name, var_name))

    def test_the_report_says_what_started_asserts(self):
        report = self._guest_script("e2e-report")
        # the two lines the assertions parse, NRestarts, the probe's endpoint, the listener's port (the config's
        # own), and the journal's AppArmor grep, as the profile's own header greps it
        for line in ('systemctl show -P NRestarts regalia-kms.service',
                     'echo "REGALIA-E2E-KMS state=$kms_state restarts=${kms_restarts:-none} listen=$kms_listen probe=$kms_live" > /dev/console',
                     'echo "REGALIA-E2E-KMS denied=${kms_denied:-0}" > /dev/console',
                     'apparmor="DENIED"',
                     'profile="regalia-kms"',
                     "/v1/health/live",
                     ":8443"):
            self.assertIn(line, report, "e2e-report lacks %r" % line)

    def test_the_report_prints_the_start_systemd_recorded_only_where_the_kms_serves(self):
        """regalia-kms-36aj: e2e-report's own lines, run with a systemctl that answers only the two questions they must
        ask: one console line with both answers where the daemon answered its health endpoint, nothing where it did not."""
        report = self._guest_script("e2e-report")
        self.assertIn("REGALIA-E2E-KMSSTART ", report, "e2e-report does not print the start systemd recorded for the KMS")
        start = report.index('case "$kms_live" in')
        block = report[start:report.index("\nesac\n", start) + len("\nesac\n")]
        self.assertEqual(block.count(" > /dev/console"), 1, block)
        systemctl = ("systemctl() { case \"$*\" in\n"
                     "  --version) printf 'systemd 257 (257.13-1~deb13u1)\\n+PAM +AUDIT\\n' ;;\n"
                     "  'show --timestamp=us+utc -p MainPID -p ExecMainStartTimestamp regalia-kms.service')\n"
                     "    printf 'MainPID=412\\nExecMainStartTimestamp=Fri 2026-10-23 21:07:12.123456 UTC\\n' ;;\n"
                     "  *) echo \"not asked for: $*\"; return 1 ;;\n"
                     "esac; }\n")
        for live, serves in (('ok 200 {"status":"ok"} ', True), ("ok 503 {} ", False), ("refused no-listener ", False), ("", False)):
            with self.subTest(live):
                done = subprocess.run(["/bin/sh", "-c", systemctl + 'kms_live="$1"\n' + block.replace(" > /dev/console", ""), "sh", live],
                                      capture_output=True, text=True, check=True)
                self.assertEqual(done.stderr, "")
                if not serves:
                    self.assertEqual(done.stdout, "")
                    continue
                self.assertEqual(done.stdout.count("\n"), 1, "not one console line: %r" % done.stdout)
                self.assertEqual(kms_start(done.stdout),
                                 {"systemd": "systemd 257 (257.13-1~deb13u1)",
                                  "show": {"MainPID": "412", "ExecMainStartTimestamp": "Fri 2026-10-23 21:07:12.123456 UTC"}})

    def test_enrol_seals_the_test_pin_to_the_system_phase(self):
        """regalia-kms-03t4: sealed to PCR 7 alone, the test's PIN opens at any point of the boot, and a KMS that starts too
        early still passes. Sealed as seal-hsm-pin.sh seals a production PIN, it opens only once PCR 11 holds "ready"."""
        commands = [" ".join(line.split()) for line in self._guest_script("e2e-enrol").replace("\\\n", " ").splitlines()]
        sealing = [c for c in commands if c.startswith("systemd-creds encrypt ") and " --name=e2e.pin " in c]
        self.assertEqual(sealing, ["systemd-creds encrypt --with-key=host+tpm2-with-public-key --tpm2-pcrs=7 "
                                   "--tpm2-public-key=/run/systemd/tpm2-pcr-public-key.pem --tpm2-public-key-pcrs=11 --name=e2e.pin "
                                   "/mnt/enrol/kms-e2e.pin /var/lib/regalia-etc/credstore.encrypted/regalia-kms-e2e.pin"])

    def test_the_report_says_whether_the_kms_waited_for_the_system_phase(self):
        """regalia-kms-03t4: e2e-report's own lines, run with a systemctl that answers only the three questions they must ask."""
        report = self._guest_script("e2e-report")
        self.assertIn("REGALIA-E2E-KMSORDER ", report, "e2e-report does not print when the KMS started against systemd-pcrphase")
        start = report.index('pcr_ready="$(')
        block = report[start:report.index("\n", report.index('echo "REGALIA-E2E-KMSORDER ', start)) + 1]
        self.assertEqual(block.count(" > /dev/console"), 1, block)
        systemctl = ("systemctl() { case \"$*\" in\n"
                     "  'show -P ActiveEnterTimestampMonotonic systemd-pcrphase.service') echo \"$FAKE_READY\" ;;\n"
                     "  'show -P InactiveExitTimestampMonotonic regalia-kms.service') echo \"$FAKE_LEFT\" ;;\n"
                     "  'show -P After regalia-kms.service') echo \"$FAKE_AFTER\" ;;\n"
                     "  *) echo \"not asked for: $*\" >&2; return 1 ;;\n"
                     "esac; }\n")
        for after, ready, left, expected in (
                ("basic.target systemd-pcrphase.service nftables.service", "9000", "9500", {"ordered": "yes", "pcrphase": 9000, "kms": 9500}),
                ("basic.target systemd-pcrphase-sysinit.service", "9000", "8000", {"ordered": "no", "pcrphase": 9000, "kms": 8000}),
                ("", "", "", {"ordered": "no", "pcrphase": 0, "kms": 0})):
            with self.subTest(after):
                done = subprocess.run(["/bin/sh", "-c", systemctl + block.replace(" > /dev/console", "")], capture_output=True, text=True,
                                      check=True, env={**os.environ, "FAKE_AFTER": after, "FAKE_READY": ready, "FAKE_LEFT": left})
                self.assertEqual(done.stderr, "")
                self.assertEqual(kms_order(done.stdout), expected)
        self.assertIsNone(kms_order("REGALIA-E2E-KMSORDER ordered=yes pcrphase=9000 kms=\n"))
        self.assertIsNone(kms_order("nothing"))

    def test_the_exporter_listener_excludes_only_the_kms_process(self):
        """regalia-kms-srke.1: e2e-report's exporter listener measurement keeps every listening socket except
        regalia-kms's own, identified strictly by its ss -ltnp users: process field (not by port alone), so a
        package-default wildcard :9100 or any unexpected listener still appears."""
        report = self._guest_script("e2e-report")
        start = report.index('listen="$(ss -ltnp ')
        end = report.index("\netclink=", start)
        block = report[start:end]
        script = "ss() { cat; }\n" + block + '\nprintf "%s\\n" "$listen"\n'
        header = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        kms_row = 'LISTEN 0      4096   127.0.0.1:8443     0.0.0.0:*         users:(("regalia-kms",pid=412,fd=7))\n'
        samples = (
            ("kms alone", header + kms_row, "none"),
            ("kms + exporter", header + kms_row + 'LISTEN 0      4096   192.0.2.10:9100    0.0.0.0:*         users:(("prometheus-node",pid=501,fd=3))\n', "192.0.2.10:9100"),
            ("kms + wildcard exporter", header + kms_row + 'LISTEN 0      4096   *:9100             *:*               users:(("prometheus-node",pid=501,fd=3))\n', "*:9100"),
            ("kms + stranger on another port", header + kms_row + 'LISTEN 0      128    0.0.0.0:8080       0.0.0.0:*         users:(("stranger",pid=600,fd=4))\n', "0.0.0.0:8080"),
            ("stranger on 8443", header + 'LISTEN 0      128    127.0.0.1:8443     0.0.0.0:*         users:(("impostor",pid=601,fd=4))\n', "127.0.0.1:8443"),
            ("prefix process on 8443", header + 'LISTEN 0      128    127.0.0.1:8443     0.0.0.0:*         users:(("regalia-kms-fake",pid=602,fd=4))\n', "127.0.0.1:8443"),
            ("shared socket with stranger", header + 'LISTEN 0      4096   127.0.0.1:8443     0.0.0.0:*         users:(("regalia-kms",pid=412,fd=7),("stranger",pid=603,fd=4))\n', "127.0.0.1:8443"),
            ("unattributed socket on 8443", header + "LISTEN 0      4096   127.0.0.1:8443     0.0.0.0:*\n", "127.0.0.1:8443"),
        )
        for name, sample, expected in samples:
            with self.subTest(name):
                done = subprocess.run(["/bin/sh", "-c", script], input=sample, capture_output=True, text=True, check=True)
                self.assertEqual(done.stdout.rstrip("\n"), expected)

    def _guest_script(self, name):
        with open(str(Path(__file__).resolve().parents[1] / "e2e" / "lib" / "boot-guest" / name)) as f:
            return f.read()


class ReportWithoutAlternatives(unittest.TestCase):
    """regalia-kms-2c5u: Debian's awk is a link through /etc/alternatives, which the boot with no factory /etc does not have.
    e2e-report's own lines, run with a PATH that holds only the tools named here, still say what is mounted and what
    listens, and an input that cannot be read is named: never a false or an empty value."""

    TOOLS = ("cat", "grep", "mktemp", "rm", "sed", "sort", "tr")     # coreutils, grep, sed: real files in the image
    SOCKETS = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
    KMS = 'LISTEN 0      4096   127.0.0.1:8443     0.0.0.0:*         users:(("regalia-kms",pid=412,fd=7))\n'
    EXPORTER = 'LISTEN 0      4096   192.0.2.10:9100    0.0.0.0:*         users:(("prometheus-node",pid=501,fd=3))\n'
    # ss prints SOCKETS and ends with STATUS; while the file LATE is there, it takes it away and fails
    SS = 'ss() { if [ -e "$LATE" ]; then rm -f "$LATE"; return 1; fi; printf "%s" "$SOCKETS"; return "$STATUS"; }\n'

    def setUp(self):
        with open(str(Path(__file__).resolve().parents[1] / "e2e" / "lib" / "boot-guest" / "e2e-report")) as f:
            self.report = f.read()
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = scratch.name
        self.tools = os.path.join(self.dir, "bin")
        os.mkdir(self.tools)
        for tool in self.TOOLS:
            os.symlink(shutil.which(tool), os.path.join(self.tools, tool))

    def block(self, start, end):
        """e2e-report's lines from `start` up to `end`, which is left out."""
        first = self.report.index(start)
        return self.report[first:self.report.index(end, first)]

    def sh(self, script, **env):
        return subprocess.run(["/bin/sh", "-c", script], env=dict(os.environ, **env, PATH=self.tools), capture_output=True, text=True, check=True).stdout

    def test_the_report_names_no_awk(self):
        self.assertEqual([n for n, line in enumerate(self.report.splitlines(), 1) if "awk" in line], [],
                         "e2e-report's lines that name awk, which the boot with no factory /etc does not have")

    def esp_line(self, mountinfo):
        """The REGALIA-E2E-ESP line for a /proc/self/mountinfo of the test's (None: it cannot be read)."""
        script = self.block("esp=failed\n", '\nif [ "$esp" != ok ]').replace(" > /dev/console", "")
        with tempfile.TemporaryDirectory(dir=self.dir) as root:
            os.makedirs(os.path.join(root, "efi", "EFI"))
            table = os.path.join(root, "mountinfo")
            if mountinfo is not None:
                Path(table).write_text(mountinfo)
            for path, ours in (("/proc/self/mountinfo", table), ("/efi/EFI", root + "/efi/EFI"), ("/boot/EFI", root + "/boot/EFI"),
                               ("/usr/lib/modules", root + "/modules")):
                self.assertIn(path, script)
                script = script.replace(path, ours)
            stubs = ('uname() { echo 6.12.0; }\n'
                     'lsblk() { [ "$*" = "--nodeps --raw --noheadings --output PARTUUID -- /dev/vda1" ] && echo 11223344-5566; }\n')
            return self.sh(stubs + script)

    def test_the_esp_line_reads_the_mount_table(self):
        others = ("22 1 0:21 / / rw,relatime - tmpfs tmpfs rw,mode=755\n"
                  "40 22 254:16 / /usr ro,relatime shared:3 - erofs /dev/mapper/usr ro\n"
                  "51 22 0:38 / /efi rw,relatime shared:20 - autofs systemd-1 rw,fd=60,direct\n")
        esp = "60 51 254:1 / /efi rw,nosuid,nodev,noexec,relatime %s- vfat /dev/vda1 rw,fmask=0077,dmask=0077\n"
        said = ("REGALIA-E2E-ESP mount=ok source=/dev/vda1 partuuid=11223344-5566 type=vfat options=rw,nosuid,nodev,noexec,relatime "
                "super-options=rw,fmask=0077,dmask=0077 probe=ok boot-competing=%s kernel=6.12.0 modules-tree=absent target=/efi\n")
        none = ("REGALIA-E2E-ESP mount=%s source= partuuid= type= options= super-options= probe=none boot-competing=%s "
                "kernel=6.12.0 modules-tree=absent target=\n")
        for name, mountinfo, want in (
                ("mounted", others + esp % "shared:31 ", said % "absent"),
                ("no optional field", others + esp % "", said % "absent"),
                ("two optional fields", others + esp % "shared:31 master:2 ", said % "absent"),
                ("the same device at /boot", others + esp % "" + "61 22 254:1 / /boot rw,relatime shared:9 - vfat /dev/vda1 rw\n", said % "present"),
                ("another device at /boot", others + esp % "" + "61 22 254:2 / /boot rw,relatime - vfat /dev/vda2 rw\n", said % "absent"),
                ("only the automount", others, none % ("failed", "absent")),
                ("a vfat mount elsewhere", others + (esp % "").replace(" /efi ", " /efi2 "), none % ("failed", "absent")),
                ("no mount table", None, none % ("mountinfo-unreadable", "mountinfo-unreadable")),
                ("an empty mount table", "", none % ("mountinfo-unreadable", "mountinfo-unreadable"))):
            with self.subTest(name):
                self.assertEqual(self.esp_line(mountinfo), want)

    def test_the_exporter_listeners_are_read(self):
        script = self.block('listen="$(ss -ltnp ', "\netclink=") + '\nprintf "%s\\n" "$listen"\n'
        stranger = 'LISTEN 0      128    [::1]:8080         [::]:*            users:(("a stranger",pid=600,fd=4))\n'
        for name, stubs, sockets, status, want in (
                ("the exporter beside the KMS", self.SS, self.SOCKETS + self.KMS + self.EXPORTER, 0, "192.0.2.10:9100"),
                ("two listeners, one twice", self.SS, self.SOCKETS + stranger + self.EXPORTER + self.EXPORTER, 0, "192.0.2.10:9100 [::1]:8080"),
                ("the KMS alone", self.SS, self.SOCKETS + self.KMS, 0, "none"),
                ("no listener", self.SS, self.SOCKETS, 0, "none"),
                ("ss fails", self.SS, self.SOCKETS + self.EXPORTER, 1, "sockets-unreadable"),
                ("ss prints nothing", self.SS, "", 0, "sockets-unreadable"),
                ("no ss", "", "", 0, "sockets-unreadable")):
            with self.subTest(name):
                said = self.sh(stubs + script, SOCKETS=sockets, STATUS=str(status), LATE=self.dir + "/never")
                # [ sorts before or after a digit as the locale says: the set is what counts
                self.assertEqual(sorted(said.rstrip("\n").split(" ")), sorted(want.split(" ")))
        # ss prints a process name as the kernel holds it, cut at 15 bytes, perhaps inside a character: in the guest's
        # UTF-8 locale such a row is still a listener (the \udcff is the byte 0xff in the environment)
        odd = 'LISTEN 0      128    [::1]:8081         [::]:*            users:(("caf\udcff",pid=601,fd=4))\n'
        said = self.sh(self.SS + script, SOCKETS=self.SOCKETS + odd + self.EXPORTER, STATUS="0", LATE=self.dir + "/never",
                       LC_ALL="C.UTF-8")
        self.assertEqual(sorted(said.rstrip("\n").split(" ")), ["192.0.2.10:9100", "[::1]:8081"],
                         "a listener whose process name is not valid UTF-8")

    def test_the_kms_listener_is_read(self):
        script = ('systemctl() { case "$*" in *ActiveState*) echo active ;; *) echo running ;; esac; }\nsleep() { :; }\n%s'
                  + self.block("# THE KMS IS SERVING ", "\nkms_live=").replace("%", "%%") + '\nprintf "%%s\\n" "$kms_listen"\n')
        other = "LISTEN 0      4096   192.0.2.10:9100    0.0.0.0:*\n"
        kms = "LISTEN 0      4096   127.0.0.1:8443     0.0.0.0:*\n"
        late = os.path.join(self.dir, "late")
        for name, stubs, sockets, status, fails_once, want in (
                ("listening", self.SS, self.SOCKETS + other + kms, 0, False, "127.0.0.1:8443"),
                ("not listening", self.SS, self.SOCKETS + other, 0, False, "none"),
                ("ss fails once, then answers", self.SS, self.SOCKETS + kms, 0, True, "127.0.0.1:8443"),
                ("ss fails", self.SS, self.SOCKETS + kms, 1, False, "sockets-unreadable"),
                ("ss prints nothing", self.SS, "", 0, False, "sockets-unreadable"),
                ("no ss", "", "", 0, False, "sockets-unreadable")):
            with self.subTest(name):
                if fails_once:
                    Path(late).touch()
                self.assertEqual(self.sh(script % stubs, SOCKETS=sockets, STATUS=str(status), LATE=late), want + "\n")

    def test_the_kms_probe_names_sockets_that_could_not_be_read(self):
        """The health probe is given the listener line's word: with no address in it, it says which of the two it was."""
        os.symlink(shutil.which("cut"), os.path.join(self.tools, "cut"))
        script = ('python3() { "$PYTHON" "$@"; }\n' + self.block('kms_live="$(python3 ', "\nkms_state=")
                  + '\nprintf "%s\\n" "$kms_live"\n')
        for listen, want in (("none", "refused no-listener"), ("sockets-unreadable", "refused sockets-unreadable")):
            with self.subTest(listen):
                self.assertEqual(self.sh(script, PYTHON=sys.executable, kms_listen=listen).strip(), want)


class HostTpmFault(unittest.TestCase):
    """regalia-a0y's signature, judged without a guest: the firmware's line from runs 39919392188 and 39922567279."""

    def test_the_firmware_s_measurement_failure_is_named(self):
        console = "EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007\r\nLoading Linux ...\n"
        self.assertEqual(host_tpm_fault(console), "Failed to measure data for event 1: 0x8000000000000007")

    def test_a_good_boot_and_another_error_are_not_it(self):
        self.assertIsNone(host_tpm_fault("EFI stub: Measured initrd data into PCR 9.\nWelcome to Debian\n"))
        self.assertIsNone(host_tpm_fault("Failed to measure data for event 1: 0x8000000000000002\n"))   # another status


class EspMountFailure(unittest.TestCase):
    """Host loop setup and its failure evidence, with the host's commands stubbed."""

    class Clock:
        def __init__(self):
            self.now = 0.0

        def __call__(self):
            return self.now

        def sleep(self, seconds):
            self.now += seconds

    def test_a_partition_that_never_appears_is_measured_as_none_after_the_bound(self):
        clock = self.Clock()
        part, after = wait_for_partition("/dev/loop7", 1, is_block=lambda path: False, clock=clock, sleep=clock.sleep)
        self.assertEqual(part, "/dev/loop7p1")
        self.assertIsNone(after)
        self.assertGreaterEqual(clock.now, PARTITION_WAIT)
        self.assertLess(clock.now, PARTITION_WAIT + 0.2)   # the bound is not lengthened

    def test_a_partition_that_appears_late_reports_how_long_it_took(self):
        clock = self.Clock()
        part, after = wait_for_partition("/dev/loop7", 1, is_block=lambda path: clock.now >= 0.3, clock=clock, sleep=clock.sleep)
        self.assertAlmostEqual(after, 0.3, places=6)

    def test_a_stray_regular_file_is_not_a_ready_partition(self):
        clock = self.Clock()
        with tempfile.TemporaryDirectory() as directory:
            loop = Path(directory) / "loop7"
            stray = loop.with_name("loop7p6")
            stray.touch()
            part, after = wait_for_partition(str(loop), 6, timeout=0.1, clock=clock, sleep=clock.sleep)
        self.assertEqual(part, str(stray))
        self.assertIsNone(after)

    def test_partition_refuses_to_return_a_missing_var_device(self):
        host = OnQemu()
        host.image = "/w/disk.img"
        host.addCleanup = Mock()
        module = sys.modules[__name__]
        with (patch.object(module, "run", return_value=subprocess.CompletedProcess([], 0, "/dev/loop7\n", "")),
              patch.object(module, "wait_for_partition", return_value=("/dev/loop7p6", None))):
            with self.assertRaisesRegex(AssertionError, r"HOST LOOP PARTITION NOT READY: /dev/loop7p6"):
                host.partition(6)

    @staticmethod
    def host_command(argv, **kwargs):
        output = {
            ("losetup", "--find"): "/dev/loop7\n",
            ("losetup", "-n"): "/w/disk.img\n",
            ("losetup", "-l"): "attached image /w/disk.img\n",
            ("lsblk", "-o"): "loop7 7:7 2G loop\n",
            ("ls", "-l"): "block device listing\n",
            ("udevadm", "info"): "udev database entry\n",
        }
        return subprocess.CompletedProcess(argv, 0, output.get(tuple(argv[:2]), ""), "")

    def test_a_failed_loop_detach_is_reported_without_raising(self):
        host = OnQemu()
        host.image = "/w/disk.img"
        said = io.StringIO()

        def fake_run(argv, **kwargs):
            if argv[:2] == ["losetup", "-d"]:
                return subprocess.CompletedProcess(argv, 5, "", "device busy\n")
            return self.host_command(argv, **kwargs)

        with patch.object(sys.modules[__name__], "run", side_effect=fake_run), redirect_stderr(said):
            host.detach_loop("/dev/loop7")
        self.assertIn("losetup -d /dev/loop7 failed (rc=5)", said.getvalue())

    def test_var_cleanup_reports_a_failed_close_without_raising(self):
        module = sys.modules[__name__]

        def fake_run(argv, **kwargs):
            if argv[:2] == ["cryptsetup", "close"]:
                return subprocess.CompletedProcess(argv, 7, "", "mapping busy\n")
            return self.host_command(argv, **kwargs)

        for method, args in (("var_rename", ([],)), ("var_write", ("fixture", b"fixture"))):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as directory:
                host = OnQemuVerity()
                host.d, host.image = directory, "/w/disk.img"
                said = io.StringIO()
                with (patch.object(module, "run", side_effect=fake_run),
                      patch.object(module, "wait_for_partition", return_value=("/dev/loop7p6", 0)),
                      redirect_stderr(said)):
                    getattr(host, method)(*args)
                    host.doCleanups()
                self.assertIn("cryptsetup close /dev/mapper/regalia-e2e-var failed (rc=7)", said.getvalue())

    def test_a_missing_esp_never_mounts_and_reports_host_diagnostics(self):
        host = OnQemu()
        host.image = "/w/disk.img"
        module = sys.modules[__name__]
        with (patch.object(module, "run", side_effect=self.host_command) as commands,
              patch.object(module, "wait_for_partition", return_value=("/dev/loop7p1", None)) as wait):
            with self.assertRaisesRegex(AssertionError, r"HOST LOOP PARTITION NOT READY: /dev/loop7p1 on /dev/loop7 after .* s") as raised:
                host.esp({})
            host.doCleanups()
        error = str(raised.exception)
        for evidence in ("attached image /w/disk.img", "loop7 7:7 2G loop", "block device listing",
                         "udevadm info --query=all --name /dev/loop7p1", "udev database entry"):
            self.assertIn(evidence, error)
        called = [c.args[0] for c in commands.call_args_list]
        self.assertEqual(called[:4], [
            ["losetup", "--find", "--show", "--partscan", "/w/disk.img"],
            ["udevadm", "settle", "--timeout=5"],
            ["partx", "-u", "/dev/loop7"],
            ["udevadm", "settle", "--timeout=5"],
        ])
        self.assertEqual(called.count(["partx", "-u", "/dev/loop7"]), 1)
        self.assertEqual(wait.call_count, 2)
        self.assertFalse(any(argv[0] in ("mount", "umount") for argv in called))
        self.assertIn(["losetup", "-d", "/dev/loop7"], called)

    def test_one_reread_can_publish_both_partitions_on_the_same_loop(self):
        host = OnQemu()
        host.image = "/w/disk.img"
        module = sys.modules[__name__]
        observed = [("/dev/loop7p4", 0), ("/dev/loop7p5", None),
                    ("/dev/loop7p4", 0), ("/dev/loop7p5", 0.1)]
        with (patch.object(module, "run", side_effect=self.host_command) as commands,
              patch.object(module, "wait_for_partition", side_effect=observed) as wait):
            self.assertEqual(host.partition(4, 5), ("/dev/loop7", "/dev/loop7p4", "/dev/loop7p5"))
            host.doCleanups()
        self.assertEqual([c.args for c in wait.call_args_list],
                         [("/dev/loop7", number) for number in (4, 5, 4, 5)])
        called = [c.args[0] for c in commands.call_args_list]
        self.assertEqual(called.count(["partx", "-u", "/dev/loop7"]), 1)

    def test_esp_and_var_failures_after_publication_add_diagnostics_without_retry(self):
        module = sys.modules[__name__]
        for number, action, method, args, status in (
            (1, ["mount", "-t"], "esp", ({},), 32),
            (6, ["cryptsetup", "open"], "var_write", ("fixture", b"fixture"), 4),
        ):
            with self.subTest(partition=number), tempfile.TemporaryDirectory() as directory:
                host = OnQemuVerity()
                host.d, host.image = directory, "/w/disk.img"
                path = f"/dev/loop7p{number}"

                def fake_run(argv, **kwargs):
                    if argv[:2] == action:
                        return subprocess.CompletedProcess(argv, status, "", "device unavailable\n")
                    return self.host_command(argv, **kwargs)

                with (patch.object(module, "run", side_effect=fake_run) as commands,
                      patch.object(module, "wait_for_partition", return_value=(path, 0))):
                    with self.assertRaisesRegex(AssertionError, "device unavailable") as raised:
                        getattr(host, method)(*args)
                    host.doCleanups()
                notes = "\n".join(raised.exception.__notes__)
                self.assertIn(f"Host loop /dev/loop7, partitions {path}", notes)
                self.assertIn(f"udevadm info --query=all --name {path}", notes)
                self.assertIn("block device listing", notes)
                called = [c.args[0] for c in commands.call_args_list]
                self.assertEqual(sum(argv[:2] == action for argv in called), 1)
                self.assertFalse(any(argv[0] in ("partx", "umount") for argv in called))
                self.assertIn(["losetup", "-d", "/dev/loop7"], called)


class PreGenesisFixture(unittest.TestCase):
    def test_first_boot_has_no_membership_anchor_or_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "disk.img").touch()
            (root / "e2e.efi").touch()
            (root / "esp/loader/credentials").mkdir(parents=True)
            (root / "esp/EFI/BOOT").mkdir(parents=True)

            fixture = OnQemu()
            fixture.d, fixture.m1 = directory, {}
            guest_tpm = Mock()
            fixture.tcti, fixture.tpms = {"a": "synthetic"}, {"a": guest_tpm}
            fixture.partition = Mock(return_value=("/dev/loop-test", "/dev/loop-testp1"))
            fixture.network = Mock()
            fixture.commission_lockout = Mock()             # LockoutPolicy's to check
            fixture.on = Mock()
            fixture.addCleanup = Mock()

            # Exercise the real QEMU setup and ESP writer over an ordinary directory.
            with (patch.object(sys.modules[__name__], "BOOT", directory),
                  patch.object(sys.modules[__name__], "run", return_value=Mock(stdout="YWJj", returncode=0)),
                  patch.object(tub.OnSwtpm, "setUp"),
                  patch.object(membership, "HighWater") as high_water,
                  patch.object(membership, "accept_chain"), patch.object(membership.Store, "_digests")):
                fixture.setUp()
                guest_tpm.stop.assert_called_once_with()    # its state is QEMU's from here on
                self.assertEqual(fixture.tpms, {})
                self.assertEqual(fixture.esp({}), {})

            with self.subTest(evidence="TPM"):
                high_water.return_value.define.assert_not_called()
                high_water.return_value.anchor.assert_not_called()
            with self.subTest(evidence="ESP"):
                self.assertFalse((root / "esp" / bootcreds.CHAIN_ON_ESP).exists(),
                                 "the ESP chain would make render refuse instead of skipping")


class LockoutPolicy(unittest.TestCase):
    """regalia-kms-8uuc.2, without a TPM: the guest's TPM has the product's lockout policy before the first boot, every
    boot's count is read, recorded and judged, and nothing resets it."""
    PRODUCTION = (32, 600, 86400)

    @staticmethod
    def getcap(counter, limit=32, auth=1):
        """What tpm2_getcap properties-variable prints of these properties."""
        return ("TPM2_PT_PERSISTENT:\n  ownerAuthSet:              0\n  lockoutAuthSet:            %d\n  inLockout:                 0\n"
                "TPM2_PT_LOCKOUT_COUNTER: 0x%X\nTPM2_PT_MAX_AUTH_FAIL: 0x%X\nTPM2_PT_LOCKOUT_INTERVAL: 0x258\n"
                "TPM2_PT_LOCKOUT_RECOVERY: 0x15180\n" % (auth, counter, limit))

    def set_up(self, getcap):
        """OnQemu.setUp over a TPM that answers `getcap`: the TPM's commands and its stop, in order."""
        module, done = sys.modules[__name__], []

        def fake_run(argv, **kwargs):
            if argv[0] == "wg":
                return subprocess.CompletedProcess(argv, 0, "YWJj", "")
            done.append((tuple(argv), os.environ.get("TPM2TOOLS_TCTI"), kwargs.get("input")))
            return subprocess.CompletedProcess(argv, 0, getcap if argv[0] == "tpm2_getcap" else "", "")

        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "disk.img").touch()
            fixture = OnQemu()
            fixture.d = directory
            fixture.tcti, fixture.tpms = {"a": "swtpm:path=/test/a.sock"}, {"a": Mock()}
            fixture.tpms["a"].stop.side_effect = lambda: done.append((("stop",), None, None))
            fixture.network, fixture.addCleanup = Mock(), Mock()
            with (patch.object(module, "BOOT", directory), patch.object(module, "run", side_effect=fake_run),
                  patch.object(tub.OnSwtpm, "setUp"), redirect_stderr(io.StringIO()),
                  patch.object(attest, "tpm2", side_effect=lambda *args: done.append((args, None, None)))):
                fixture.setUp()
        return done

    def test_the_setup_runs_the_product_s_command_before_the_first_boot(self):
        done = self.set_up(self.getcap(0))
        self.assertEqual([argv for argv, _, _ in done], [
            ("bash", LOCKOUT_TOOL, "--set"), ("tpm2_getcap", "-T", "swtpm:path=/test/a.sock", "properties-variable"),
            ("shutdown", "-c"), ("stop",)])                 # after the stop the TPM is QEMU's: the first boot comes later
        _, tcti, typed = done[0]
        self.assertEqual(tcti, "swtpm:path=/test/a.sock", "the command must reach the guest's TPM")
        self.assertRegex(typed, r"\A[!-~]{16,32}\n\Z")      # what tpm-lockout.sh accepts on its standard input

    def test_the_setup_fails_on_a_tpm_without_the_policy(self):
        for what, getcap in (("swtpm's default limit", self.getcap(0, limit=3)), ("no authorization", self.getcap(0, auth=0))):
            with self.subTest(what), self.assertRaisesRegex(AssertionError, "does not have the product's lockout policy"):
                self.set_up(getcap)

    def test_the_command_sets_the_production_values(self):
        script = Path(LOCKOUT_TOOL).read_text()
        values = re.search(r"(?m)^MAX_TRIES=(\d+); HEAL_SECONDS=(\d+); LOCKOUT_RECOVERY=(\d+)$", script)
        self.assertIsNotNone(values, "tpm-lockout.sh no longer states its policy on one line")
        self.assertEqual(tuple(map(int, values.groups())), self.PRODUCTION)
        self.assertEqual(tuple(host_probe.LOCKOUT_POLICY[name] for name in (
            "TPM2_PT_MAX_AUTH_FAIL", "TPM2_PT_LOCKOUT_INTERVAL", "TPM2_PT_LOCKOUT_RECOVERY")), self.PRODUCTION)

    def booted(self, counter, limit=32, quiet=None, console=b""):
        """The real boot() over a guest that says `console` and ends, and a TPM that then counts `counter`: what it raised (or None),
        the counters it recorded, and the commands it sent the TPM. `quiet` is what peers_quiet() raises, if anything; the
        boot's TPM log as BOOT keeps it is left in self.kept_log (None: not kept)."""
        module, sent = sys.modules[__name__], []

        def fake_run(argv, **kwargs):
            sent.append(argv[0])
            return subprocess.CompletedProcess(argv, 0, self.getcap(counter, limit) if argv[0] == "tpm2_getcap" else "", "")

        def fake_popen(argv, **kwargs):
            process = Mock()
            process.poll.return_value = 0
            if argv[0] == "swtpm":
                if "--log" in argv:
                    Path(argv[argv.index("--log") + 1].partition("file=")[2].partition(",")[0]).write_text("the TPM's log")
                for option in ("--server", "--ctrl"):
                    if option in argv:
                        Path(argv[argv.index(option) + 1].partition("path=")[2]).touch()
            else:
                read_end, write_end = os.pipe()
                os.write(write_end, console)
                os.close(write_end)                         # the console, already ended
                process.stdout = os.fdopen(read_end, "rb")
                self.addCleanup(process.stdout.close)
            return process

        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "OVMF_VARS_4M.fd").touch()
            kept = Path(directory) / "boot"
            kept.mkdir()
            fixture = OnQemu()
            fixture.d, fixture.image, fixture.switch = directory, directory + "/disk.img", "test-switch"
            fixture.socks, fixture.processes = {"a": directory + "/a.sock"}, []
            fixture.esp, fixture.peers_quiet = Mock(return_value={}), Mock(side_effect=quiet)
            raised = None
            with (patch.object(module, "BOOT", str(kept)), patch.object(module, "OVMF", directory),
                  patch.object(module, "run", side_effect=fake_run), patch.object(subprocess, "Popen", side_effect=fake_popen),
                  redirect_stderr(io.StringIO())):
                try:
                    fixture.boot("5-example")
                except AssertionError as error:
                    raised = str(error)
            fixture.peers_quiet.assert_called_once_with()
            log, counters = kept / "swtpm-5-example.log", kept / LOCKOUT_COUNTERS
            self.kept_log = log.read_text() if log.exists() else None
            return raised, counters.read_text() if counters.exists() else "", sent

    def test_a_boot_whose_peers_never_go_quiet_keeps_its_tpm_log_and_its_count(self):
        for counter in (0, 9):                              # below the alarm and over it: the quiet failure is the result
            with self.subTest(counter=counter):
                raised, recorded, sent = self.booted(counter, quiet=AssertionError("a peer never went quiet"))
                self.assertEqual(raised, "a peer never went quiet")
                self.assertEqual(self.kept_log, "the TPM's log")
                self.assertEqual(recorded, "5-example: TPM lockout counter %d of 32 (the test stops at 8)\n" % counter)
                self.assertEqual(sent, ["tpm2_getcap", "tpm2_shutdown"])

    def test_a_boot_fails_by_name_at_the_alarm_and_not_below_it(self):
        self.assertEqual(LOCKOUT_ALARM, 8)
        for counter in (0, 7):
            with self.subTest(counter=counter):
                raised, recorded, sent = self.booted(counter)
                self.assertIsNone(raised)
                self.assertEqual(recorded, "5-example: TPM lockout counter %d of 32 (the test stops at 8)\n" % counter)
                self.assertEqual(sent, ["tpm2_getcap", "tpm2_shutdown"], "the count is read, and the TPM ends in order")
        for counter in (8, 9, 32):
            with self.subTest(counter=counter):
                raised, recorded, _ = self.booted(counter)
                self.assertIn("after boot 5-example the guest's TPM counts %d failed tries, and the test stops at 8" % counter, raised or "")
                self.assertIn("5-example: TPM lockout counter %d of 32" % counter, recorded)

    def test_every_boot_that_reaches_the_host_fails_unless_the_header_copy_is_gone(self):
        """boot() itself asks it, so no boot of the running host is without the question. One line of the report may be cut
        by a kernel message, so either of the two says that the host was reached."""
        up, gone, left = b"REGALIA-E2E-ROOT-UP root=yes\r\n", b"REGALIA-E2E-ROOT-HEADER absent\r\n", b"REGALIA-E2E-ROOT-HEADER present\r\n"
        for name, console, passes in (("gone", up + gone, True), ("left", up + left, False), ("not said", up, False),
                                      ("left, the first line cut", b"REGALIA-E2E-ROO\r\n" + left, False),
                                      ("ended in the initrd", b"REGALIA-E2E-NOSHELL initrd=none\r\n", True)):
            with self.subTest(name):
                raised, _, _ = self.booted(0, console=console)
                if passes:
                    self.assertIsNone(raised)
                else:
                    self.assertIn("the checked copy of the LUKS2 header outlived the initrd", raised or "")

    def test_a_boot_fails_when_the_limit_is_no_longer_the_policy_s(self):
        raised, recorded, _ = self.booted(0, limit=3)
        self.assertIn("after boot 5-example the guest's TPM does not have the product's lockout policy: TPM2_PT_MAX_AUTH_FAIL is 3, not 32",
                      raised or "")
        self.assertIn("0 of 3", recorded)

    @staticmethod
    def clears(source):
        """The strings in `source`, docstrings and this class aside, that would reset the count: a direct dictionary-lockout
        command (the test has no use for one), the product's clear mode, or a TPM2_Clear."""
        tree = ast.parse(source)
        tree.body = [node for node in tree.body if getattr(node, "name", "") != "LockoutPolicy"]
        documented = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body and isinstance(node.body[0], ast.Expr)}
        return [node.value for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in documented
                and re.search(r"dictionarylockout|--clear|\btpm2_clear\b|\Aclear\Z", node.value)]

    def test_nothing_resets_the_count(self):
        for planted in ('run(["tpm2_dictionarylockout", "-c"])', 'attest.tpm2("dictionarylockout", "--clear-lockout")',
                        'run(["bash", LOCKOUT_TOOL, "--clear"])', 'attest.tpm2("clear", "-c", "p")', 'run("tpm2_clear -c p", shell=True)'):
            with self.subTest(planted=planted):
                self.assertTrue(self.clears(planted), "the guard does not see this one")
        source = Path(__file__).read_text()
        for name, text in (("this test", source), ("its fixtures", Path(tub.__file__).read_text())):
            with self.subTest(name):
                self.assertEqual(self.clears(text), [])
        # the product's command is run once, to set the policy
        tree = ast.parse(source)
        tree.body = [node for node in tree.body if getattr(node, "name", "") != "LockoutPolicy"]
        used = [ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.List)
                and any(isinstance(item, ast.Name) and item.id == "LOCKOUT_TOOL" for item in node.elts)]
        self.assertEqual(used, ["['bash', LOCKOUT_TOOL, '--set']"])

    def test_the_runner_keeps_the_tpm_logs_and_the_counters_of_a_green_run(self):
        runner = (Path(__file__).resolve().parents[1] / "e2e" / "unlock-boot-qemu.sh").read_text()
        kept = 'cp -- "$W"/swtpm-*.log "$W"/%s "$REGALIA_DIAG_DIR"/' % LOCKOUT_COUNTERS
        self.assertEqual(runner.count(kept), 1)
        self.assertLess(runner.index(kept), runner.index('if [ "$rc" != 0 ]; then'), "kept before the result is looked at")

    def test_the_runner_reaches_the_result_when_the_logs_cannot_be_kept(self):
        """The runner's own block, under its own shell options: neither a failed mkdir nor a failed cp ends the script."""
        runner = (Path(__file__).resolve().parents[1] / "e2e" / "unlock-boot-qemu.sh").read_text()
        kept = runner.index('cp -- "$W"/swtpm-*.log')
        block = runner[runner.rindex("\nif [ -n ", 0, kept):runner.index('\nif [ "$rc" != 0 ]; then', kept)]
        with tempfile.TemporaryDirectory() as directory:
            work, a_file = Path(directory) / "work", Path(directory) / "a-file"
            work.mkdir()
            a_file.touch()
            for what, logs, target in (("mkdir fails", True, a_file), ("cp fails", False, Path(directory) / "no-logs"),
                                       ("both work", True, Path(directory) / "kept")):
                with self.subTest(what):
                    for name in ("swtpm-1.log", LOCKOUT_COUNTERS):
                        if logs:
                            (work / name).write_text(name)
                        else:
                            (work / name).unlink(missing_ok=True)
                    done = subprocess.run(["bash", "-c", "set -euo pipefail\n" + block + "\necho reached"], capture_output=True, text=True,
                                          env={**os.environ, "W": str(work), "REGALIA_DIAG_DIR": str(target)})
                    self.assertEqual((done.returncode, done.stdout), (0, "reached\n"), done.stderr)
            self.assertEqual(sorted(p.name for p in (Path(directory) / "kept").iterdir()), [LOCKOUT_COUNTERS, "swtpm-1.log"])


class EmergencyStarted(unittest.TestCase):
    """no_shell_but_emergency_started, judged without a guest: boot 1c's whole console as the hosted run of #829 at
    13e0696f printed it (run 50875478918), with systemd's colours put back, and that console with a shell offered."""

    # boot 1c's whole console as the hosted run printed it (#829 at 13e0696f, run 50875478918), from its failed no_shell
    HOSTED = (
        '\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J\x1b[01;01H\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J\x1b[01;01H\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J'
        '\x1b[01;01HBdsDxe: loading Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)\r\n'
        'BdsDxe: starting Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)\r\n'
        'EFI stub: Loaded initrd from LINUX_EFI_INITRD_MEDIA_GUID device path\r\n'
        'EFI stub: Measured initrd data into PCR 9\r\n'
        '\x1b[!p\x1b]104\x07\x1b[?7h\x1b[0;1;39mBooting initrd of \x1b[0m\x1b[0;34mdracut\x1b[0m\x1b[0;1;39m.\x1b[0m\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dcr…\x1b[0m- Slice /system/systemd-cryptsetup.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dfs…slice\x1b[0m - Slice /system/systemd-fsck.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dve…\x1b[0m Slice /system/systemd-veritysetup.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-ask-password-conso…\x1b[0mequests to Console Directory Watch.\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2dla…\x1b[0m /dev/disk/by-label/regalia-root...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2dpa…\x1b[0m4995-925f-00a9-3ed4-7e1c83da82b7...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2dpa…\x1b[0me55d-76fb-fec1-bde0-0e33999dba27...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-mapper-root.device\x1b[0m - /dev/mapper/root...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-mapper-usr.device\x1b[0m - /dev/mapper/usr...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-tpmrm0.device\x1b[0m - /dev/tpmrm0...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mpaths.target\x1b[0m - Path Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mslices.target\x1b[0m - Slice Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mswap.target\x1b[0m - Swaps.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mtimers.target\x1b[0m - Timer Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-journald-dev-…socket\x1b[0m - Journal Socket (/dev/log).\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-journald.socket\x1b[0m - Journal Sockets.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-udevd-control.socket\x1b[0m - udev Control Socket.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-udevd-kernel.socket\x1b[0m - udev Kernel Socket.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39msockets.target\x1b[0m - Socket Units.\r\r\n'
        '         Starting \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook...\r\r\n'
        '         Starting \x1b[0;1;39mkmod-static-nodes.service\x1b[0m…eate List of Static Device Nodes...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-root-device.target\x1b[0m - Initrd Root Device.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-journald.service\x1b[0m - Journal Service...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-modules-load.service\x1b[0m - Load Kernel Modules...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mkmod-static-nodes.service\x1b[0m…Create List of Static Device Nodes.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0m Device Nodes in /dev gracefully...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0mic Device Nodes in /dev gracefully.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-journald.service\x1b[0m - Journal Service.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0meate Static Device Nodes in /dev...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0mCreate Static Device Nodes in /dev.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mlocal-fs-pre.target\x1b[0m…Preparation for Local File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mlocal-fs.target\x1b[0m - Local File Systems.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup.se…\x1b[0mate System Files and Directories...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup.se…\x1b[0mreate System Files and Directories.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-modules-load.service\x1b[0m - Load Kernel Modules.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-sysctl.service\x1b[0m - Apply Kernel Variables...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-sysctl.service\x1b[0m - Apply Kernel Variables.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook.\r\r\n'
        '         Starting \x1b[0;1;39mdracut-pre-udev.service\x1b[0m - dracut pre-udev hook...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mdracut-pre-udev.service\x1b[0m - dracut pre-udev hook.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-udevd.service\x1b[0m - R…ager for Device Events and Files...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-udevd.service\x1b[0m - Ru…anager for Device Events and Files.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-udev-trigger.service\x1b[0m - Coldplug All udev Devices...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-udev-trigger.service\x1b[0m - Coldplug All udev Devices.\r\r\n'
        '         Starting \x1b[0;1;39mdracut-initqueue.service\x1b[0m - dracut initqueue hook...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-tpmrm0.device\x1b[0m - /dev/tpmrm0.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mtpm2.target\x1b[0m - Trusted Platform Module.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-pcrphase-initrd.service\x1b[0m - TPM PCR Barrier (initrd)...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mdracut-initqueue.service\x1b[0m - dracut initqueue hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-fs-pre.targe…\x1b[0mreparation for Remote File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-cryptsetup.target\x1b[0m - Remote Encrypted Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-fs.target\x1b[0m - Remote File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-veritysetup.…\x1b[0m - Remote Verity Protected Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-pcrphase-initrd.service\x1b[0m - TPM PCR Barrier (initrd).\r\r\n'
        '         Starting \x1b[0;1;39mregalia-boot-render.servi…\x1b[0mfrom the signed membership chain...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2dlabel-…\x1b[0m - /dev/disk/by-label/regalia-root.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2dpartuu…\x1b[0ma94995-925f-00a9-3ed4-7e1c83da82b7.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2dpartuu…\x1b[0me3e55d-76fb-fec1-bde0-0e33999dba27.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-veritysetup@usr.s…\x1b[0mtegrity Protection Setup for usr...\r\r\n'
        '[    2.370772] regalia-unlock[414]: regalia-unlock: missing site credential on an enrolled node: TPM anchor state is present; boot render refused\r\n'
        '[\x1b[0;1;31mFAILED\x1b[0m] Failed to start \x1b[0;1;39mregalia-boot-rende…\x1b[0mn from the signed membership chain.\r\r\n'
        'See \'systemctl status regalia-boot-render.service\' for details.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39mregalia-unlo…\x1b[0mot volume\'s key: TPM plus one peer.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39mregalia-wg-b…\x1b[0mireGuard to the peers, before root.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-cryptsetup@root.s…ce\x1b[0m - Cryptography Setup for root...\r\r\n'
        '[\x1b[0;1;31mFAILED\x1b[0m] Failed to start \x1b[0;1;39msystemd-cryptsetup…vice\x1b[0m - Cryptography Setup for root.\r\r\n'
        'See \'systemctl status systemd-cryptsetup@root.service\' for details.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39mcryptsetup.target\x1b[0m - Local Encrypted Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39msystemd-ask-password-conso…\x1b[0mequests to Console Directory Watch.\r\r\n'
        '         Mounting \x1b[0;1;39msysroot.mount\x1b[0m - /sysroot...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39mdracut-initqueue.service\x1b[0m - dracut initqueue hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39mdracut-pre-udev.service\x1b[0m - dracut pre-udev hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39memergency.service\x1b[0m - Emergency Shell.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39memergency.target\x1b[0m - Emergency Mode.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot.mount\x1b[0m - /sysroot.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-root-fs.target\x1b[0m - Initrd Root File System.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-veritysetup@usr.s…\x1b[0mIntegrity Protection Setup for usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-mapper-usr.device\x1b[0m - /dev/mapper/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mveritysetup.target\x1b[0m - Local Verity Protected Volumes.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-fsck-usr.service\x1b[0m … System Check on /dev/mapper/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-fsck-usr.service\x1b[0m …le System Check on /dev/mapper/usr.\r\r\n'
        '         Mounting \x1b[0;1;39msysusr-usr.mount\x1b[0m - /sysusr/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysusr-usr.mount\x1b[0m - /sysusr/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-usr-fs.target\x1b[0m - Initrd /usr File System.\r\r\n'
        '         Mounting \x1b[0;1;39msysroot-usr.mount\x1b[0m - /sysroot/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot-usr.mount\x1b[0m - /sysroot/usr.\r\r\n'
        'Warning: Boot has failed. To debug this issue add "rd.shell rd.debug" to the kernel command line.\r\n'
        'Rebooting.\r\r\n'
        '[    7.503055] reboot: Restarting system\r\n'
    )
    # boot 7's whole console (the refused branch) as the hosted run printed it (#829 at 8de2ca9b, run 50895305001)
    HOSTED_7 = (
        '\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J\x1b[01;01H\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J\x1b[01;01H\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J'
        '\x1b[01;01HBdsDxe: loading Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)\r\n'
        'BdsDxe: starting Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)\r\n'
        'EFI stub: Loaded initrd from LINUX_EFI_INITRD_MEDIA_GUID device path\r\n'
        'EFI stub: Measured initrd data into PCR 9\r\n'
        '\x1b[!p\x1b]104\x07\x1b[?7h\x1b[0;1;39mBooting initrd of \x1b[0m\x1b[0;34mdracut\x1b[0m\x1b[0;1;39m.\x1b[0m\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dcr…\x1b[0m- Slice /system/systemd-cryptsetup.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dfs…slice\x1b[0m - Slice /system/systemd-fsck.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dve…\x1b[0m Slice /system/systemd-veritysetup.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-ask-password-conso…\x1b[0mequests to Console Directory Watch.\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2dpa…\x1b[0m09b8-9a87-2381-2556-cee63b7f2c6e...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2dpa…\x1b[0mc75b-b154-49f6-e947-95768d9a0f9f...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-mapper-root.device\x1b[0m - /dev/mapper/root...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-mapper-usr.device\x1b[0m - /dev/mapper/usr...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-tpmrm0.device\x1b[0m - /dev/tpmrm0...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mpaths.target\x1b[0m - Path Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mslices.target\x1b[0m - Slice Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mswap.target\x1b[0m - Swaps.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mtimers.target\x1b[0m - Timer Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-journald-dev-…socket\x1b[0m - Journal Socket (/dev/log).\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-journald.socket\x1b[0m - Journal Sockets.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-udevd-control.socket\x1b[0m - udev Control Socket.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-udevd-kernel.socket\x1b[0m - udev Kernel Socket.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39msockets.target\x1b[0m - Socket Units.\r\r\n'
        '         Starting \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook...\r\r\n'
        '         Starting \x1b[0;1;39mkmod-static-nodes.service\x1b[0m…eate List of Static Device Nodes...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-root-device.target\x1b[0m - Initrd Root Device.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-cryptsetup@root.s…\x1b[0mography Setup for root (REFUSED)...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-journald.service\x1b[0m - Journal Service...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-modules-load.service\x1b[0m - Load Kernel Modules...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mkmod-static-nodes.service\x1b[0m…Create List of Static Device Nodes.\r\r\n'
        '[    1.444775] systemd[1]: Failed to start systemd-cryptsetup@root.service - Cryptography Setup for root (REFUSED).\r\n'
        '[\x1b[0;1;31mFAILED\x1b[0m] Failed to start \x1b[0;1;39msystemd-cryptsetup…\x1b[0mptography Setup for root (REFUSED).\r\r\n'
        'See \'systemctl status systemd-cryptsetup@root.service\' for details.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39mcryptsetup.target\x1b[0m - Local Encrypted Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39msystemd-ask-password-conso…\x1b[0mequests to Console Directory Watch.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-fs-pre.targe…\x1b[0mreparation for Remote File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-cryptsetup.target\x1b[0m - Remote Encrypted Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-fs.target\x1b[0m - Remote File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-veritysetup.…\x1b[0m - Remote Verity Protected Volumes.\r\r\n'
        '[    1.503820] regalia-unlock[220]: regalia-unlock: root volume unlock refused: kernel command line mismatch\r\n'
        '[    1.513801] regalia-unlock[220]: regalia-unlock: root mapping /dev/mapper/root=absent\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39memergency.service\x1b[0m - Emergency Shell.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39memergency.target\x1b[0m - Emergency Mode.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0m Device Nodes in /dev gracefully...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-udev-trigger.service\x1b[0m - Coldplug All udev Devices...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-journald.service\x1b[0m - Journal Service.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0mic Device Nodes in /dev gracefully.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0meate Static Device Nodes in /dev...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-modules-load.service\x1b[0m - Load Kernel Modules.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-sysctl.service\x1b[0m - Apply Kernel Variables...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0mCreate Static Device Nodes in /dev.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mlocal-fs-pre.target\x1b[0m…Preparation for Local File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mlocal-fs.target\x1b[0m - Local File Systems.\r\r\n'
        '         Mounting \x1b[0;1;39msysroot.mount\x1b[0m - /sysroot...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup.se…\x1b[0mate System Files and Directories...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-udevd.service\x1b[0m - R…ager for Device Events and Files...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-udev-trigger.service\x1b[0m - Coldplug All udev Devices.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-sysctl.service\x1b[0m - Apply Kernel Variables.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot.mount\x1b[0m - /sysroot.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup.se…\x1b[0mreate System Files and Directories.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-root-fs.target\x1b[0m - Initrd Root File System.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-udevd.service\x1b[0m - Ru…anager for Device Events and Files.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-tpmrm0.device\x1b[0m - /dev/tpmrm0.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mtpm2.target\x1b[0m - Trusted Platform Module.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-pcrphase-initrd.service\x1b[0m - TPM PCR Barrier (initrd)...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-pcrphase-initrd.service\x1b[0m - TPM PCR Barrier (initrd).\r\r\n'
        '         Starting \x1b[0;1;39mregalia-boot-render.servi…\x1b[0mfrom the signed membership chain...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2dpartuu…\x1b[0maac75b-b154-49f6-e947-95768d9a0f9f.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2dpartuu…\x1b[0m1b09b8-9a87-2381-2556-cee63b7f2c6e.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-veritysetup@usr.s…\x1b[0mtegrity Protection Setup for usr...\r\r\n'
        '[    2.204499] regalia-unlock[342]: regalia-unlock: rendered the boot configuration of a under manifest epoch 1 (TPM high-water 1)\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mregalia-boot-render.servi…\x1b[0mn from the signed membership chain.\r\r\n'
        '         Starting \x1b[0;1;39mregalia-wg-boot.service\x1b[0m -…eGuard to the peers, before root...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-veritysetup@usr.s…\x1b[0mIntegrity Protection Setup for usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-mapper-usr.device\x1b[0m - /dev/mapper/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mveritysetup.target\x1b[0m - Local Verity Protected Volumes.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-fsck-usr.service\x1b[0m … System Check on /dev/mapper/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-fsck-usr.service\x1b[0m …le System Check on /dev/mapper/usr.\r\r\n'
        '         Mounting \x1b[0;1;39msysusr-usr.mount\x1b[0m - /sysusr/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysusr-usr.mount\x1b[0m - /sysusr/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-usr-fs.target\x1b[0m - Initrd /usr File System.\r\r\n'
        '         Mounting \x1b[0;1;39msysroot-usr.mount\x1b[0m - /sysroot/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot-usr.mount\x1b[0m - /sysroot/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mregalia-wg-boot.service\x1b[0m -…ireGuard to the peers, before root.\r\r\n'
        '         Starting \x1b[0;1;39mregalia-unlock.service\x1b[0m - … volume\'s key: TPM plus one peer...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39mregalia-unlock.service\x1b[0m - G…ot volume\'s key: TPM plus one peer.\r\r\n'
        '[    4.539950] regalia-unlock[486]: regalia-unlock: initrd PCR 11 (sha256) = dad19749ba3bfc20dd24eedee313f1bd5937bcdd345ac699e822f3e5526b8de7\r\n'
        'Warning: Boot has failed. To debug this issue add "rd.shell rd.debug" to the kernel command line.\r\n'
        'Rebooting.\r\r\n'
        '[    6.576363] reboot: Restarting system\r\n'
    )

    def offered(self, text):
        # the text inserted just before the console's "Boot has failed" (so its "Rebooting." still follows that line as the
        # boot ends), and proven to be there, so no case passes vacuously
        said = self.HOSTED.replace("Warning: Boot has failed.", text + "Warning: Boot has failed.")
        self.assertIn(text, said)
        return said

    def test_the_hosted_run_s_console_passes_where_no_shell_does_not(self):
        no_shell_but_emergency_started(self, self.HOSTED)
        with self.assertRaisesRegex(AssertionError, "Emergency Shell"):
            no_shell(self, self.HOSTED)

    def test_a_kernel_line_of_another_runner_passes(self):
        # what the kernel said on a second hosted runner (#829 at 4f45302d, run 50886585136), absent on the first
        retbleed = "[    0.085110] RETBleed: WARNING: Spectre v2 mitigation leaves CPU vulnerable to RETBleed attacks, data leaks possible!\r\n"
        no_shell_but_emergency_started(self, self.offered(retbleed))

    def test_boot_7_s_console_passes_where_no_shell_does_not(self):
        # boot 7a and the refused branch of boot 7 end the same way as boot 1c (G1: the initrd refuses before attach and
        # reboots); this is what boot 7 printed on a hosted runner
        no_shell_but_emergency_started(self, self.HOSTED_7)
        with self.assertRaisesRegex(AssertionError, "Emergency Shell"):
            no_shell(self, self.HOSTED_7)
        for offered in ("Give root password for maintenance\r\n", "[   12.345678] systemd[1]: Started emergency.service - Emergency Shell.\r\n"):
            with self.subTest(offered=offered):
                said = self.HOSTED_7.replace("Warning: Boot has failed.", offered + "Warning: Boot has failed.")
                self.assertIn(offered, said)
                with self.assertRaises(AssertionError):
                    no_shell_but_emergency_started(self, said)

    def test_a_console_without_the_status_line_fails(self):
        # the helper is for a boot that is meant to reach emergency.target: a console that never started emergency.service
        # did not end the way the boot was designed to, so it must not pass merely because nothing else matched
        kept = [line for line in self.HOSTED.splitlines(True) if CONSOLE_ESCAPE.sub("", line).strip() != EMERGENCY_STARTED]
        self.assertEqual(len(self.HOSTED.splitlines(True)) - len(kept), 1)
        with self.assertRaisesRegex(AssertionError, "emergency.service"):
            no_shell_but_emergency_started(self, "".join(kept))

    def test_a_console_with_the_status_line_twice_fails(self):
        # emergency.service starts once in a boot that reboots from it: a second copy is not that boot
        with self.assertRaisesRegex(AssertionError, "emergency.service"):
            no_shell_but_emergency_started(self, self.offered(EMERGENCY_STARTED + "\r\n"))

    def stalled(self, console):
        # the same console cut where it would have rebooted, ending as boot() ends a guest it had to kill: what a boot that
        # stalled in emergency.target (or anywhere after it) leaves, with no shell offered in it
        head, sep, _rest = console.rpartition("Warning: Boot has failed.")
        self.assertEqual(sep, "Warning: Boot has failed.")
        return head + "\n[the test's time limit of 120 s was reached: the guest was killed]\n"

    def test_a_guest_the_test_had_to_kill_fails(self):
        # boot 1c, boot 7a and the refused branch of boot 7 must END by themselves (rd.emergency=reboot): a guest that
        # stalled until the test killed it did not, even though it offered no shell and started emergency.service once
        for name in ("HOSTED", "HOSTED_7"):
            with self.subTest(console=name):
                with self.assertRaisesRegex(AssertionError, "killed"):
                    no_shell_but_emergency_started(self, self.stalled(getattr(self, name)))

    def test_a_console_that_never_reboots_fails(self):
        # no time limit reached, and no reboot either: the console stops after emergency.target
        for name in ("HOSTED", "HOSTED_7"):
            with self.subTest(console=name):
                cut = getattr(self, name).rpartition("Warning: Boot has failed.")[0]
                self.assertIn(EMERGENCY_STARTED.split("] ")[1], CONSOLE_ESCAPE.sub("", cut))
                with self.assertRaisesRegex(AssertionError, "reboot"):
                    no_shell_but_emergency_started(self, cut)

    def test_only_the_one_whole_status_line_is_passed_over(self):
        for offered in ("Give root password for maintenance\r\n", "[  OK  ] Started rescue.service - Rescue Shell.\r\n",
                        "You are in emergency mode. After logging in, type \"journalctl -xb\".\r\n",
                        # the same words anywhere but in the one whole line: the journal's copy, text after it, text before it
                        "[   12.345678] systemd[1]: Started emergency.service - Emergency Shell.\r\n",
                        "[  OK  ] Started emergency.service - Emergency Shell. x\r\n",
                        "x [  OK  ] Started emergency.service - Emergency Shell.\r\n",
                        "Emergency Shell\r\n", "[  OK  ] Started emergency.service - Emergency Shell.\rGive root password\r\n"):
            with self.subTest(offered=offered):
                with self.assertRaises(AssertionError):
                    no_shell_but_emergency_started(self, self.offered(offered))

    def stopped(self, console):
        # the same console cut after emergency.service started, ending as boot() ends a guest stop_when stopped
        head = console.rpartition("Warning: Boot has failed.")[0]
        self.assertIn("emergency.service", CONSOLE_ESCAPE.sub("", head))
        return head + "\n[the test stopped the guest after live in-initrd refusal evidence]\n"

    def test_a_stopped_guest_may_have_started_emergency_service_once_and_offers_no_shell(self):
        said = self.stopped(self.HOSTED_7)
        no_shell_when_stopped(self, said)
        no_shell_when_stopped(self, "\n".join(line for line in said.splitlines() if CONSOLE_ESCAPE.sub("", line).strip() != EMERGENCY_STARTED))
        for offered in ("Give root password for maintenance\r\n", EMERGENCY_STARTED + "\r\n",
                        "[   12.345678] systemd[1]: Started emergency.service - Emergency Shell.\r\n"):
            with self.subTest(offered=offered):
                with self.assertRaises(AssertionError):
                    no_shell_when_stopped(self, said + offered)


class RefusedBeforeAnyAttempt(unittest.TestCase):
    """regalia-kms-8uuc (7d): the order of the shape guard's refusal and the client's own lines, read from a console."""

    REFUSAL = "root volume unlock refused: LUKS2 header shape: segment cipher is not aes-xts-plain64"
    ASKED = ("regalia-unlock: attempt 1: b (path epoch 1): no answer; asking again in 2s\r\n",
             "regalia-unlock: b gave its half (keyslot 1); waiting for the request for /dev/mapper/root\r\n",
             "regalia-unlock: gave the key of /dev/disk/by-uuid/x for keyslot 1, through b\r\n")

    def test_the_refusal_alone_or_first_passes(self):
        refused = "regalia-unlock: " + self.REFUSAL + "\r\n"
        refused_before_any_attempt(self, refused, self.REFUSAL)
        for asked in self.ASKED:
            with self.subTest(asked=asked):
                refused_before_any_attempt(self, refused + asked, self.REFUSAL)

    def test_a_client_that_asked_first_fails(self):
        for asked in self.ASKED:
            with self.subTest(asked=asked):
                with self.assertRaisesRegex(AssertionError, "before the refusal"):
                    refused_before_any_attempt(self, asked + "regalia-unlock: " + self.REFUSAL + "\r\n", self.REFUSAL)

    def test_a_console_without_the_refusal_fails(self):
        with self.assertRaisesRegex(AssertionError, "not on the console"):
            refused_before_any_attempt(self, "regalia-unlock: root mapping /dev/mapper/root=absent\r\n", self.REFUSAL)


class LUKS2HeaderEdit(unittest.TestCase):
    """regalia-kms-8uuc: the plant builder's header edit, judged without a guest or root. A real LUKS2 header
    carries the enrolled UUID, keyslots and peer tokens in bytes an attacker copies; its checksum is unkeyed, so a
    copy whose data-segment cipher is edited and whose checksum recomputed is still a valid header (disk.go reads
    only the JSON, never the cipher, so the client finds its paths). Checked here: luks2edit makes exactly that edit on
    the shared vector's metadata (tests/vectors/rootheader-v1.json, the installer's shape, which the Go tests read
    too): only the cipher field (both copies) and the checksums it forces change.
    NOT checked here: that the bytes are a header the production parser accepts. They are built and judged by the
    editor's own builder and validator (build_header, copy_valid), so a rule wrong in both would pass. The Go tests
    (main_test.go, rootheader_test.go) run the parser (cmd/regalia-unlock/disk.go) on bytes they build themselves from
    the same metadata; the two editors' bytes are never compared. Boot 7d is where the initrd's guard reads this
    editor's bytes."""

    _meta = None

    @classmethod
    def meta(cls):
        """The shared vector's metadata, the real installer shape (the segment's cipher in "encryption", its
        uint64s as decimal strings), from tests/vectors/rootheader-v1.json."""
        if cls._meta is None:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "rootheader-v1.json")) as f:
                cls._meta = json.load(f)
        return cls._meta

    def header(self, cipher="aes-xts-plain64"):
        """A two-copy LUKS2 header with the data segment's cipher set: the primary at 0, the secondary at the
        per-copy size, each with a valid checksum and the same JSON (as a newly made volume has them)."""
        meta = json.loads(json.dumps(self.meta()))
        meta["segments"]["0"]["encryption"] = cipher
        return luks2edit.build_header(meta)

    def test_the_vector_header_passes_the_editor_s_own_validation(self):
        # header_valid restates disk.go's readLUKSHeader checks; disk.go itself does not run here
        self.assertTrue(luks2edit.header_valid(self.header()))
        self.assertEqual(luks2edit.primary_json(self.header())["segments"]["0"]["encryption"], "aes-xts-plain64")

    def test_the_edit_changes_only_the_cipher_and_its_checksums(self):
        size = luks2edit.MIN_HEADER
        original = self.header()
        edited, old = luks2edit.edit_segment_cipher(original, "null")
        self.assertEqual(old, "aes-xts-plain64")
        # both copies still pass the editor's own validation
        self.assertTrue(luks2edit.header_valid(edited))
        # the binary header is byte-for-byte the original apart from the 32-byte checksum field: the padding past it
        # ([480:512]) included - the UUID, size, sequence and checksum algorithm, the identity the plant must keep
        for offset in (0, size):
            a, b = original[offset:offset + 4096], edited[offset:offset + 4096]
            self.assertEqual(a[:448], b[:448], "the binary header changed before the checksum field")
            self.assertNotEqual(a[448:480], b[448:480], "the checksum was not recomputed")
            self.assertEqual(a[480:], b[480:], "the binary header changed outside the checksum field")
        # and the checksums recompute: the unkeyed SHA-256 over the binary header (bytes [448:512] zeroed) and the full area
        for offset in (0, size):
            binary, area = edited[offset:offset + 4096], edited[offset + 4096:offset + size]
            hashed = bytearray(binary)
            hashed[448:512] = b"\x00" * 64
            self.assertEqual(hashlib.sha256(bytes(hashed) + area).digest(), edited[offset + 448:offset + 480])
        # the JSON changed only in the one field: decode both copies, undo the cipher, and they are the original's
        for offset in (0, size):
            end = edited[offset + 4096:offset + size].find(b"\x00")
            js = edited[offset + 4096:offset + (4096 + end if end >= 0 else size)]
            meta = json.loads(js)
            meta["segments"]["0"]["encryption"] = "aes-xts-plain64"
            self.assertEqual(meta, self.meta(), "the JSON changed outside the cipher field")

    def test_the_edit_is_reversible(self):
        edited, old = luks2edit.edit_segment_cipher(self.header(), "null")
        restored, old2 = luks2edit.edit_segment_cipher(edited, old)
        self.assertEqual(old2, "null")
        self.assertTrue(luks2edit.header_valid(restored))
        self.assertEqual(luks2edit.primary_json(restored)["segments"]["0"]["encryption"], "aes-xts-plain64")
        # the edit is idempotent in content: editing back to the original cipher restores the original JSON
        self.assertEqual(luks2edit.primary_json(restored), self.meta())

    def test_a_corrupt_header_is_refused_before_anything_is_written(self):
        broken = bytearray(self.header())
        broken[4096 + 5] ^= 1                             # the primary copy's JSON area: a bad checksum follows
        with self.assertRaises(ValueError):
            luks2edit.edit_segment_cipher(bytes(broken), "null")
        self.assertFalse(luks2edit.header_valid(bytes(broken)))
        # a copy truncated at the primary is not a two-copy header
        self.assertFalse(luks2edit.header_valid(self.header()[:luks2edit.MIN_HEADER]))

    def _build_at_size(self, size, metadata):
        """A valid two-copy LUKS2 header whose per-copy size is `size` (the installer's shape is 16 KiB; disk.go
        accepts any power of two in [16 KiB, 4 MiB]): the primary at 0, the secondary at `size`, each checksummed
        by the editor's own formula. Built in the test (not the editor), whose builder is pinned to 16 KiB."""
        def copy(magic, offset, sequence):
            js = json.dumps(metadata, separators=(",", ":")).encode()
            self.assertLessEqual(len(js), size - luks2edit.BINARY_HEADER)
            area = bytearray(size - luks2edit.BINARY_HEADER)
            area[:len(js)] = js
            binary = bytearray(luks2edit.BINARY_HEADER)
            binary[:6] = magic
            binary[6:8] = (2).to_bytes(2, "big")
            binary[8:16] = size.to_bytes(8, "big")
            binary[16:24] = sequence.to_bytes(8, "big")
            binary[256:264] = offset.to_bytes(8, "big")
            binary[72:104] = b"sha256".ljust(32, b"\x00")
            hashed = bytearray(binary)
            hashed[448:512] = b"\x00" * 64
            binary[448:480] = hashlib.sha256(bytes(hashed) + bytes(area)).digest()
            return bytes(binary) + bytes(area)
        return copy(luks2edit.PRIMARY_MAGIC, 0, 5) + copy(luks2edit.SECONDARY_MAGIC, size, 6)

    def test_a_header_whose_copy_size_is_not_16kib_is_refused_not_corrupted(self):
        # the editor edits 16 KiB copies (the guard's required size, rootheader.go). A header that states a larger
        # per-copy size is a valid LUKS2 header (disk.go reads it fine) that the editor cannot edit without
        # corrupting it - a fixed-size edit would shrink the buffer and misplace the second copy - so it must
        # refuse, not write a non-header.
        bigger = self._build_at_size(2 * luks2edit.MIN_HEADER, self.meta())
        self.assertTrue(luks2edit.header_valid(bigger))
        self.assertEqual(luks2edit.header_size(bigger), 2 * luks2edit.MIN_HEADER)
        with self.assertRaisesRegex(ValueError, "per-copy size is 32768"):
            luks2edit.edit_segment_cipher(bigger, "null")
        # the 16 KiB header the editor does handle still edits
        edited, old = luks2edit.edit_segment_cipher(self.header(), "null")
        self.assertEqual(old, "aes-xts-plain64")
        self.assertTrue(luks2edit.header_valid(edited))

    def test_the_uuid_field_of_both_copies_is_read_from_the_raw_bytes(self):
        # each copy's UUID is read from its own [168:208): a restore that reached one copy only must show
        head = bytearray(self.header())
        primary_uuid = "11112222-3333-4444-5555-666677778888"
        for offset in (0, luks2edit.MIN_HEADER):
            head[offset + 168:offset + 208] = primary_uuid.encode().ljust(40, b"\x00")
        self.assertEqual(header_uuid_copies(bytes(head)), [primary_uuid, primary_uuid])
        # a different UUID in the secondary copy is seen in that copy alone
        secondary_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        head[luks2edit.MIN_HEADER + 168:luks2edit.MIN_HEADER + 208] = secondary_uuid.encode().ljust(40, b"\x00")
        self.assertEqual(header_uuid_copies(bytes(head)), [primary_uuid, secondary_uuid])
        # the second copy is looked for at the size the header states, not at a fixed 16 KiB
        size = 2 * luks2edit.MIN_HEADER
        head = bytearray(self._build_at_size(size, self.meta()))
        for offset, uuid in ((0, primary_uuid), (size, secondary_uuid)):
            head[offset + 168:offset + 208] = uuid.encode().ljust(40, b"\x00")
        self.assertEqual(header_uuid_copies(bytes(head)), [primary_uuid, secondary_uuid])


class ExpectedFailureMessage(unittest.TestCase):
    """regalia-kms-8uuc (7c): the message says which of two outcomes happened. Only an observed safe outcome is a reason to
    flip the expectation; a boot that never reached the report is not one."""

    def test_no_report_is_not_the_safe_outcome(self):
        reason = expected_failure_reason("7c-plant-own-passphrase", None)
        self.assertIn("the boot ended before the report", reason)
        self.assertNotIn("SAFE outcome was observed", reason)
        self.assertNotIn("flip", reason)

    def test_another_owner_is_the_safe_outcome(self):
        reason = expected_failure_reason("7c-plant-own-passphrase", "none")
        self.assertIn("the SAFE outcome was observed", reason)
        self.assertNotIn("ended before the report", reason)


class UsrDeviceMissing(unittest.TestCase):
    """usr_device_missing, without a guest: the wrong-usrhash boot proves it failed BECAUSE its /usr is not on the disk
    by four lines in the initrd's journal, forwarded to the console. One of them -- the /usr mount's own failure -- may
    stand in a gap the serial console lost mid-write, where the journal's forwards and systemd's own status lines share
    a writer (regalia-kms-pset). The allowance is only for the real failure: the fourth line is passed over only when it
    stands NOWHERE in the console (anywhere, even out of order, it is there and the boot fails as on main), the cut it
    leaves stands strictly between the third line and the first emergency target, /usr never arrived, judged over the
    whole console for both a complete and a cut console (no "Found device dev-mapper-usr.device", no "Finished
    systemd-veritysetup@usr" or "Finished systemd-fsck-usr.service", no "Reached target veritysetup.target" or
    "Reached target initrd-usr-fs.target", no "Mounting" or "Mounted" for the mounts on it, and no line naming
    sysroot-usr.mount other than the failure's own two lines), the window the gap holds shows no failure of another
    unit (a "Failed to start", a "Failed with result", a "Job <unit>/start failed with result" of a unit outside the
    chain -- the mapper device's own Job line with the timeout result stands -- another device's "Timed out waiting
    for device", or a "Dependency failed" of a unit the designed failure never fails), and the
    boot still ends in the emergency target and the reboot (judged as rebooted_by_itself judges one: the recorder's
    lines taken out first, never at the test's time limit). On main the
    four lines are required in order with no allowance, so the cases where the fourth line is genuinely absent fail on
    main. Each test says, by reading 3d7c8ea0, 1df4b39b and main, whether it fails there (a new catch or fix) or passes
    (a guard the allowance must not break)."""

    # the hosted run's console, its last 29 lines (lines 230-258 of the run's log) verbatim, escape bytes and CR LF
    # kept: the wrong-usrhash boot the allowance exists for -- the three earlier lines in order, the fourth (the /usr
    # mount's failure) lost in the cut, the designed failure's own consequence lines around the cut, and the boot's
    # end in the emergency target and the reboot
    HOSTED = (
        "[   91.518994] systemd[1]: \x1b[0;1;38:5:185mdev-disk-by\\x2dpartuuid-b892d232\\x2dd2a9\\x2d0f61\\x2d19f7\\x2dc4af2e48db00.device: Job dev-disk-by\\x2dpartuuid-b892d232\\x2dd2a9\\x2d0f61\\x2d19f7\\x2dc4af2e48db00.device/start timed out.\x1b[0m\r\n"
        "[   91.519135] systemd[1]: \x1b[0;1;31mTimed out waiting for device dev-disk-by\\x2dpartuuid-b892d232\\x2dd2a9\\x2d0f61\\x2d19f7\\x2dc4af2e48db00.device - /dev/disk/by-partuuid/b892d232-d2a9-0f61-19f7-c4af2e48db00.\x1b[0m\r\n"
        "[   91.519498] systemd[1]: \x1b[0;1;38:5:185mDependency failed for systemd-veritysetup@usr.service - Integrity Protection Setup for usr.\x1b[0m\r\n"
        "[   91.519899] systemd[1]: \x1b[0;1;38:5:185mDependency failed for veritysetup.target - Local Verity Protected Volumes.\x1b[0m\r\n"
        "[   91.522369] systemd[1]: \x1b[0;1;39mveritysetup.target: Job veritysetup.target/start failed with result 'dependency'.\x1b[0m\r\n"
        "[   91.522702] systemd[1]: \x1b[0;1;39msystemd-veritysetup@usr.service: Job systemd-veritysetup@usr.service/start failed with result 'dependency'.\x1b[0m\r\n"
        "[   91.523086] systemd[1]: \x1b[0;1;39mdev-disk-by\\x2dpartuuid-b892d232\\x2dd2a9\\x2d0f61\\x2d19f7\\x2dc4af2e48db00.device: Job dev-disk-by\\x2dpartuuid-b892d232\\x2dd2a9\\x2d0f61\\x2d19f7\\x2dc4af2e48db00.device/start failed with result 'timeout'.\x1b[0m\r\n"
        "[   91.523458] systemd[1]: \x1b[0;1;38:5:185mdev-mapper-usr.device: Job dev-mapper-usr.device/start timed out.\x1b[0m\r\n"
        "[   91.523838] systemd[1]: \x1b[0;1;31mTimed out waiting for device dev-mapper-usr.device - /dev/mapper/usr.\x1b[0m\r\n"
        "[   91.527684] systemd[1]: \x1b[0;1;38:5:185mDependency failed for systemd-fsck-usr.service - File System Check on /dev/mapper/usr.\x1b[0m\r\n"
        "[   91.528420] systemd[1]: \x1b[0;1;38:5:185mDependency failed for sysusr-usr.mount - /sysusr/usr.\x1b[0m\r\n"
        "[   91.528807] systemd[1]: \x1b[0;1;38:5:185mDependency failed for initrd-usr-fs.target - Initrd /usr File System.\x1b[0m\r\n"
        "[   91.529201] systemd[1]: \x1b[0;1;39minitrd-usr-fs.target: Job initrd-usr-fs.target/start failed with result 'dependency'.\x1b[0m\r\n"
        "[   91.529226] systemd[1]: initrd-usr-fs.target: Triggering OnFailure= dependencies.\r\n"
        "[   91.529581] systemd[1]: [   91.580713] systemd[1]: systemd-ask-password-console.service: Deactivated successfully.\r\n"
        "[   91.593912] systemd[1]: Stopped systemd-ask-password-console.service - Dispatch Password Requests to Console.\r\n"
        "[   91.597106] systemd[1]: systemd-ask-password-console.path: Deactivated successfully.\r\n"
        "[   91.599542] systemd[1]: Stopped systemd-ask-password-console.path - Dispatch Password Requests to Console Directory Watch.\r\n"
        "[   91.603010] systemd[1]: Started emergency.service - Emergency Shell.\r\n"
        "[   91.605071] systemd[1]: Reached target emergency.target - Emergency Mode.\r\n"
        "[   91.607198] systemd[1]: Mounted sysroot.mount - /sysroot.\r\n"
        "[   91.609142] systemd[1]: Reached target initrd-root-fs.target - Initrd Root File System.\r\n"
        "REGALIA-E2E-NOSHELL initrd=none\r\n"
        "REGALIA-E2E-NOSHELL initrd=none\r\n"
        "REGALIA-E2E-NOSHELL initrd=none\r\n"
        "REGALIA-E2E-NOSHELL initrd=none\r\n"
        "Warning: Boot has failed. To debug this issue add \"rd.shell rd.debug\" to the kernel command line.\r\n"
        "Rebooting.\r\r\n"
        "[   96.638705] reboot: Restarting system\r\n"
    )

    BOOTED = "a1" * 32
    ROOT = "b1" + "a1" * 31                        # a verity root hash is 32 bytes (64 hex); one byte of its first
                                                   # half (the data partition's hash) differs: the /usr no partition carries
    # the hosted run's own values, for the HOSTED test: usr_device_missing derives its expected PARTUUID/verity
    # lines from (roothash, booted), so that test must use the hosted run's own hash, not the synthetic ROOT/BOOTED
    # above. HOSTED_ROOT is the usrhash the wrong-usrhash boot was given (console-v3-wrong-usrhash.log line 41,
    # "usrhash=..."); HOSTED_BOOTED is the root hash of the /usr that IS on the disk, the real one the other runs
    # booted (console-v1-enrolment.log line 302, REGALIA-E2E-VERITY "roothash=...", and its usrhash on line 375).
    # The data half (first 32 hex, 64eb...0b45) is the same in both and is the partition that IS found
    # (console-v3 line 125); the hash half (last 32 hex) differs by one byte (db00 vs db07), so the absent half the
    # function derives is roothash[32:] = b892...db00 -> PARTUUID b892d232-d2a9-0f61-19f7-c4af2e48db00, the
    # partition that times out in HOSTED (console-v3 line 231).
    HOSTED_ROOT = "64eb431157ed677e3d2cbdbe09460b45b892d232d2a90f6119f7c4af2e48db00"
    HOSTED_BOOTED = "64eb431157ed677e3d2cbdbe09460b45b892d232d2a90f6119f7c4af2e48db07"

    def lines(self):
        return usr_device_expected_lines(self.ROOT, self.BOOTED)

    def build(self, proof=(0, 1, 2, 3), truncated=False, cut_after=None, emergency=True, reboot=True,
              recorder=False, extra=()):
        # the console: the proof lines named by `proof` (in that order) as the initrd's journal says them, `extra`
        # journal lines after the proof lines, the `truncated` line where a line was cut mid-write (after the
        # `cut_after` proof line given as a proof index, after the emergency target if `cut_after` is "emergency",
        # otherwise after the last proof line), and the boot's end (the emergency target, then "Boot has failed"
        # and the reboot, a whole recorder's line standing between the two when `recorder`, as rd.emergency=reboot
        # ends one)
        lines, parts, t = self.lines(), [], 90.0

        def cut_line(x):
            return ("[  %6.6f] systemd[1]: [  %6.6f] systemd[1]: systemd-ask-password-console.service: "
                    "Deactivated successfully." % (x, x + 0.03))
        for i, n in enumerate(proof):
            # the journal colours its "Dependency failed" lines (proof lines 2 and 4) on the serial console, and the
            # real console carries the ESC bytes (usr_device_missing strips them before it searches). This console
            # reproduces the hosted console's proof lines' shape -- the 64-hex hash, the ESC colour before
            # "Dependency failed", and the cut line's shape -- but not everything the hosted console has: its
            # "Timed out" lines are coloured too, coloured lines end with a reset escape, the lines end CR LF, the
            # emergency target is a journal line there, and other lines stand between the third line and the cut
            text = ("\x1b[0;1;38:5:185m" + lines[n]) if n in (1, 3) else lines[n]
            parts.append("[  %6.6f] systemd[1]: %s" % (t, text)); t += 0.1
            if truncated and cut_after == i:
                parts.append(cut_line(t)); t += 0.05
        for msg in extra:
            parts.append("[  %6.6f] systemd[1]: %s" % (t, msg)); t += 0.1
        if truncated and cut_after is None:
            parts.append(cut_line(t)); t += 0.05
        if emergency:
            parts.append("[  OK  ] Reached target emergency.target - Emergency Mode.")
        if truncated and cut_after == "emergency":
            parts.append(cut_line(t)); t += 0.05
        if reboot:
            parts.append('Warning: Boot has failed. To debug this issue add "rd.shell rd.debug" to the kernel command line.')
            if recorder:
                parts.append("REGALIA-E2E-NOSHELL initrd=none")
            parts.append("Rebooting.")
            parts.append("[  %6.6f] reboot: Restarting system" % t)
        return "\n".join(parts) + "\n"

    def test_the_complete_console_proves_the_absent_usr(self):
        # the four proof lines, in order, with the emergency/reboot end: nothing is lost. PASSES on main (all four are
        # present and in order) -- it passes before and after the change.
        self.assertEqual(usr_device_missing(self.build(), self.ROOT, self.BOOTED), [])

    def test_the_real_truncated_console_still_proves_it(self):
        # the CI run of the wrong-usrhash boot: it failed exactly as designed, but the serial console lost the fourth
        # line (the /usr mount's) mid-write -- two writers share the console, so the lost line's "systemd[1]: " prefix
        # is followed by the next line's journal stamp. The three earlier lines (the absent-PARTUUID timeout and the
        # veritysetup dependency failure among them) are present in order, and the boot still ends in the emergency
        # target and the reboot. FAILS on main (the fourth line is absent), so this is the regression the change fixes.
        said = self.build(proof=(0, 1, 2), truncated=True)
        self.assertIsNotNone(USR_TRUNCATED_LINE.search(said), "the console line showing the lost line's cut")
        self.assertNotIn(self.lines()[3], said)                          # the /usr mount's line is genuinely absent
        self.assertIn("Reached target emergency.target", said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [])

    def test_the_hosted_console_still_proves_it(self):
        # the hosted run's console, its last 29 lines (HOSTED) verbatim, escape bytes and CR LF kept: the CI run the
        # allowance exists for. The three earlier lines stand in order, the fourth (the /usr mount's failure) stands
        # nowhere, the cut stands strictly between the third and the emergency target, and the boot ends in the target
        # and the reboot. The lines around the cut are the designed failure's own consequences: the "Dependency
        # failed" of the fsck, the sysusr-usr mount and the initrd /usr target on the absent /usr, the Job line that
        # goes with them, and the ask-password stopping. PASSES at 3d7c8ea0 (no check of the window's content there)
        # and FAILS at 1df4b39b (the window scan rejects the designed failure's own "Dependency failed" lines of
        # systemd-fsck-usr.service and initrd-usr-fs.target) -- the false failure this round fixes.
        self.assertNotIn(self.lines()[3], self.HOSTED)                      # the /usr mount's line is genuinely absent
        self.assertIsNotNone(USR_TRUNCATED_LINE.search(self.HOSTED))        # the cut between the third line and the
                                                                           # emergency target
        self.assertEqual(usr_device_missing(self.HOSTED, self.HOSTED_ROOT, self.HOSTED_BOOTED), [])

    def test_a_lost_line_without_the_cut_fails(self):
        # the same console with the truncated line removed and the sysroot line removed: the fourth line is gone, but
        # its place shows no cut, so it was lost to something else (or never came). The boot is REJECTED on main (the
        # fourth line is absent) and is still rejected here (no cut to explain the absence), so this test -- which
        # asserts the rejection -- PASSES on main and here; it guards the relaxation against over-excusing an absence.
        said = self.build(proof=(0, 1, 2))
        self.assertIsNone(USR_TRUNCATED_LINE.search(said))               # no cut where the line would be
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_truncated_line_without_the_emergency_reboot_fails(self):
        # the fourth line is lost and its place shows the cut, but the boot did not end in the emergency target and the
        # reboot: it failed for something other than its /usr (or stalled). The boot is REJECTED on main (the fourth
        # line is absent) and must still be rejected here: a cut is not an excuse without the emergency target and the
        # reboot that follow it, so this test -- which asserts the rejection -- PASSES on main and here; it guards the
        # relaxation against accepting a lost line on a boot that did not fail BECAUSE its /usr is absent.
        said = self.build(proof=(0, 1, 2), truncated=True, emergency=False, reboot=False)
        self.assertIsNotNone(USR_TRUNCATED_LINE.search(said))            # the cut is there
        self.assertNotIn("Reached target emergency.target", said)       # but the boot did not end in emergency
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_console_missing_the_partuuid_timeout_fails(self):
        # the absent-PARTUUID timeout is absent: the /usr's partition was never waited for, so the failure is not
        # because the /usr is absent. It is one of the two lines a wrong-usrhash boot must always show, so the boot is
        # REJECTED on main and must still be rejected here (the relaxation applies only to the /usr mount's own line);
        # this test -- which asserts the rejection -- PASSES on main and here.
        said = self.build(proof=(1, 2, 3))
        self.assertNotIn(self.lines()[0], said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[0]])

    def test_out_of_order_lines_fail(self):
        # the proof lines present but the veritysetup dependency failure before the absent-PARTUUID timeout: the order
        # in which systemd says the failure is part of the proof (the device times out before the dependency fails on
        # it). The boot is REJECTED on main (a line is not found after its predecessor) and must still be rejected
        # here; this test -- which asserts the rejection -- PASSES on main and here.
        out_of_order = self.build(proof=(1, 0, 2, 3))
        self.assertNotEqual(usr_device_missing(out_of_order, self.ROOT, self.BOOTED), [])
        self.assertEqual(usr_device_missing(self.build(proof=(0, 1, 2, 3)), self.ROOT, self.BOOTED), [])

    def test_a_mounted_sysroot_usr_mount_is_contrary_evidence_fails(self):
        # the /usr WAS mounted at /sysroot/usr ("Mounted sysroot-usr.mount") and the fourth line was lost in a cut:
        # the line names the mount in anything but its own failure, contrary evidence the /usr came (the designed
        # failure says it failed). FAILS at 3d7c8ea0 (no contrary-evidence check there, returns []) and PASSES at
        # 1df4b39b (check (a) rejects it). Main rejects it too (the fourth line is absent). One contrary line per
        # case: this is the mounted mount, split from the round 3 test that held it with a "Failed to start" line.
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Mounted sysroot-usr.mount - /sysroot/usr.",))
        self.assertIn("Mounted sysroot-usr.mount", said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_another_units_failed_to_start_is_contrary_evidence_fails(self):
        # the same cut, with the boot then failing on another unit ("Failed to start other.service") in the window.
        # FAILS at 3d7c8ea0 (no window "Failed to start" check there, returns []) and PASSES at 1df4b39b (the window
        # scan rejects it). Main rejects it too. One contrary line per case: this is the window's "Failed to start",
        # split from the round 3 test that held it with a "Mounted sysroot-usr.mount" line.
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Failed to start other.service - Another unit.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_found_usr_device_is_contrary_evidence_fails(self):
        # the /usr DID arrive -- the mapper device was found -- while the fourth line was lost in a cut. No line
        # names sysroot-usr.mount, and the sysusr-usr mount stands nowhere, so the mount check never sees the
        # arrival; only the whole-console "Found device dev-mapper-usr.device" check catches it. PASSES at eee048fc
        # (the early return after the three lines in order comes before any contrary-evidence check) -- the false
        # pass the arrival check fixes. Main rejects it (the fourth line is absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Found device dev-mapper-usr.device - /dev/mapper/usr.",))
        self.assertIn("Found device dev-mapper-usr.device", said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_the_real_consoles_switch_root_stops_are_contrary_evidence(self):
        # the lines the real consoles print when the /usr DID arrive: every boot of the hosted run whose /usr came
        # up stops these four at switch-root, word for word, and the wrong-usrhash boot prints none. Each, with the
        # fourth line lost in a cut, PASSES at eee048fc and must fail.
        for stopped in ("[  OK  ] Stopped systemd-veritysetup@usr.service.",
                        "[  OK  ] Stopped systemd-fsck-usr.service.",
                        "[  OK  ] Stopped target veritysetup.target - Local Verity Protected Volumes.",
                        "[  OK  ] Stopped target initrd-usr-fs.target - Initrd /usr File System."):
            with self.subTest(line=stopped):
                said = self.build(proof=(0, 1, 2), truncated=True, extra=(stopped,))
                self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_mounted_sysusr_usr_is_contrary_evidence_fails(self):
        # the /usr DID arrive -- it was mounted at /sysusr/usr (the initrd's FIRST mount for it, the one the fourth
        # line is the failure of) -- while the fourth line was lost in a cut. No line names sysroot-usr.mount, so
        # only the whole-console "Mounted sysusr-usr.mount" check catches it. PASSES at eee048fc (the sysusr-usr
        # mount was never judged) -- the false pass the arrival check fixes. Main rejects it (the fourth line is
        # absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Mounted sysusr-usr.mount - /sysusr/usr.",))
        self.assertIn("Mounted sysusr-usr.mount", said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_found_usr_device_is_contrary_evidence_also_in_a_complete_console_fails(self):
        # the same arrival with the fourth line present, all four in order: the complete console's own early return
        # used to stand BEFORE any contrary-evidence check, so the arrival was never judged. The arrival is judged
        # over the whole console for both paths, so this fails too. PASSES at eee048fc (the early return) -- the
        # false pass the arrival check fixes. Main passes it (all four lines in order).
        said = self.build(proof=(0, 1, 2, 3),
                          extra=("Found device dev-mapper-usr.device - /dev/mapper/usr.",))
        for n in self.lines():
            self.assertIn(n, said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_finished_veritysetup_is_contrary_evidence_fails(self):
        # the /usr DID arrive -- the veritysetup on it FINISHED (the status line shortens the unit's name, so the
        # check is on the prefix) -- while the fourth line was lost in a cut. None of eee048fc's checks judged a
        # finished veritysetup, the fsck, or a reached /usr target, so the console passed there. Rejected here.
        # Main rejects it (the fourth line is absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Finished systemd-veritysetup@usr.s\u2026Integrity Protection Setup for usr.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_reached_initrd_usr_fs_target_is_contrary_evidence_fails(self):
        # the /usr DID arrive -- the initrd /usr target was REACHED -- while the fourth line was lost in a cut.
        # eee048fc judged no reached /usr target anywhere in the console, so the console passed there. Rejected
        # here. Main rejects it (the fourth line is absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Reached target initrd-usr-fs.target - Initrd /usr File System.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_starting_fsck_of_the_usr_is_contrary_evidence_fails(self):
        # the /usr DID arrive -- the fsck of the mapper STARTED, which waits for the device -- while the fourth line was
        # lost in a cut. The line is the serial console's own form (EmergencyStarted.HOSTED's): coloured, its description
        # shortened, the unit's name whole. PASSES at de475538 (only the finished fsck was judged). Rejected here.
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Starting \x1b[0;1;39msystemd-fsck-usr.service\x1b[0m \u2026 System Check on /dev/mapper/usr...",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_reached_initrd_fs_target_is_contrary_evidence_fails(self):
        # the /usr DID arrive -- initrd-fs.target was REACHED, which waits for the root and the /usr mounts -- while the
        # fourth line was lost in a cut. The line is in the serial console's coloured form. PASSES at de475538 (only
        # initrd-usr-fs.target was judged). Rejected here.
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Reached target \x1b[0;1;39minitrd-fs.target\x1b[0m - Initrd File Systems.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_cut_console_with_the_mappers_own_job_timeout_line_passes(self):
        # the mapper device's own Job line, with the timeout result, stands in the window after its dependents'
        # failures -- exactly as the absent-PARTUUID device's Job line with the same result stands in the wrong-
        # usrhash boot's own console after its dependents' failures: a timed-out device says it. A shorter cut may
        # leave the line where the fourth one was lost. eee048fc's window scan rejects it (the mapper device is not
        # in the designed failure's chain of units), a false failure of a boot that failed exactly as designed --
        # the red run the allowance must not leave. Must PASS here (and here only: main rejects it, the fourth line
        # is absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("dev-mapper-usr.device: Job dev-mapper-usr.device/start failed with result 'timeout'.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [])

    def test_a_foreign_devices_job_timeout_line_in_the_gap_fails(self):
        # the same Job-line form, with the timeout result, of a device outside the failure's chain (dev-mapper-
        # other.device): the allowance is for the mapper device ITSELF (the one the designed failure's third line is
        # the timeout of) -- a foreign device's Job line, even with the timeout result, is another failure. Rejected
        # here, as at eee048fc and on main. Holds the mapper allowance against loosening to any device.
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("dev-mapper-other.device: Job dev-mapper-other.device/start failed with result 'timeout'.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_mapper_job_line_with_another_result_in_the_gap_fails(self):
        # the mapper device's own Job line with a result but not the timeout (exit-code): the device did not fail by
        # timing out, so the designed failure did not happen. The allowance is for the timeout result only. Rejected
        # here, as at eee048fc and on main.
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("dev-mapper-usr.device: Job dev-mapper-usr.device/start failed with result 'exit-code'.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_foreign_dependency_failure_in_the_gap_fails(self):
        # a "Dependency failed for" line of a unit the designed failure never fails (other.service), standing in the
        # gap: another failure, not the /usr's absence. FAILS at 3d7c8ea0 (no window check there, returns []) and
        # PASSES at 1df4b39b (the window scan rejects it). Main rejects it too (the fourth line is absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("Dependency failed for other.service - Another unit.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_failed_with_result_line_in_the_gap_fails(self):
        # a "Failed with result" line of another unit in the gap. The designed failure's own Job lines say "failed
        # with result" with a lower case (the hosted console's), so the upper case stands as a different unit's
        # failure. FAILS at 3d7c8ea0 and at 1df4b39b (neither judges the window's "Failed with result" lines, both
        # return []) -- the window check this round adds. Main rejects it (the fourth line is absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("other.service: Failed with result 'exit-code'.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_foreign_job_failed_with_result_line_in_the_gap_fails(self):
        # a "Job <unit>/start failed with result" line (lower case, systemd's own form) of a unit the designed
        # failure never fails (other.service), standing in the gap. The designed failure's own Job lines name only
        # its chain's units (in both places), so a foreign one is a different unit's failure. FAILS at 3d7c8ea0 and
        # at 1df4b39b (neither judges the window's Job lines, both return []) -- the window check this round adds.
        # Main rejects it (the fourth line is absent).
        said = self.build(proof=(0, 1, 2), truncated=True,
                          extra=("other.service: Job other.service/start failed with result 'exit-code'.",))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_boot_killed_at_the_test_s_time_limit_fails(self):
        # the truncated console as designed (the three earlier lines, the cut in the window, the window clean, the
        # emergency target), but the boot still said "Boot has failed" and "Rebooting", and the test's time limit also
        # stands in the console: the time-limit guard rejects the console on its own, before the reboot is even
        # judged. It needs "Boot has failed" and "Rebooting." to hold the guard ALONE: without the time-limit line the
        # same console passes (the cut is excused and the boot ends in the failure and the reboot), so removing the
        # time-limit branch would let it through. Rejected here by the time-limit guard alone.
        said = self.build(proof=(0, 1, 2), truncated=True, recorder=True)
        self.assertIn("Reached target emergency.target", said)
        self.assertIn("Boot has failed.", said)
        self.assertIn("Rebooting.", said)
        self.assertNotIn(self.lines()[3], said)                       # the fourth line is genuinely absent
        said += "[the test's time limit of 120 s was reached: the guest was killed]\n"
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])
        self.assertEqual(usr_device_missing(self.build(proof=(0, 1, 2), truncated=True, recorder=True),
                                            self.ROOT, self.BOOTED), [])   # without the time-limit line it passes

    def test_the_fourth_line_standing_before_the_third_fails(self):
        # Console B of the review: the /usr mount's failure stands BEFORE the third line (nothing was lost, the order
        # is wrong). Head searches for the fourth line only from after the third, so it counts as absent and the cut
        # excuses it -- returns [] (the boot PASSES), contradicting the docstring's stated contract. Rejected here:
        # the fourth line stands somewhere in the console, out of order, so it is there and the boot fails exactly
        # as on main. Main rejects it too (the fourth line must come after the third in the search order).
        said = self.build(proof=(0, 3, 1, 2), truncated=True)
        self.assertIn(self.lines()[3], said)                        # the fourth line is present, before the third
        self.assertLess(said.find(self.lines()[3]), said.find(self.lines()[2]))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_cut_before_the_third_line_fails(self):
        # a cut that stands before the third line: it is not in the window the fourth line would hold (strictly
        # between the third line and the emergency target), so it does not explain the fourth line's absence.
        # Rejected here and already rejected at head (its window starts after the third line) and on main (the fourth
        # line is absent). Guards the window's lower end.
        said = self.build(proof=(0, 1, 2), truncated=True, cut_after=1)
        self.assertLess(said.find("Deactivated successfully."),    # the cut stands before the third line
                        said.find(self.lines()[2]))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_cut_after_the_emergency_target_fails(self):
        # a cut that stands after the emergency target: outside the window the fourth line would hold (the boot had
        # already reached the emergency target before the cut), so it does not explain the absence. Rejected here and
        # already rejected at head (its window ends at the target) and on main. Guards the window's upper end.
        said = self.build(proof=(0, 1, 2), truncated=True, cut_after="emergency")
        self.assertIn("Reached target emergency.target", said)
        self.assertGreater(said.find("Deactivated successfully."),   # the cut stands after the emergency target
                           said.find("Reached target emergency.target"))
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_cut_with_the_emergency_but_no_reboot_fails(self):
        # the fourth line is lost with a cut in the window, and the boot reached the emergency target, but it did not
        # then say "Boot has failed" and "Rebooting": it did not end as rd.emergency=reboot ends one. Rejected here
        # (the reboot check, judged with the recorder's lines taken out as rebooted_by_itself does, finds no reboot)
        # and already rejected at head (its raw check finds no reboot) and on main.
        said = self.build(proof=(0, 1, 2), truncated=True, reboot=False)
        self.assertIn("Reached target emergency.target", said)
        self.assertNotIn("Rebooting.", said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_cut_with_the_reboot_but_no_emergency_fails(self):
        # the fourth line is lost with a cut, and the boot says "Boot has failed" and "Rebooting", but it never
        # reached the emergency target: it did not fail into emergency mode as the designed failure does. Rejected
        # here (there is no emergency target for the window to hold) and already rejected at head and on main.
        said = self.build(proof=(0, 1, 2), truncated=True, emergency=False)
        self.assertIn("Rebooting.", said)
        self.assertNotIn("Reached target emergency.target", said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [self.lines()[3]])

    def test_a_recorders_line_between_the_failure_and_the_reboot_passes(self):
        # the real truncated console, with a whole recorder's line (REGALIA-E2E-NOSHELL initrd=none) standing between
        # "Boot has failed." and "Rebooting." -- as a recorder that prints after the failure can. Head judges the
        # reboot with the raw regex over the raw console, so the recorder's line between the two makes it reject this
        # GOOD boot (returns the fourth line) -- that is the fails-safe gap the review noted. Here the reboot is
        # judged as rebooted_by_itself judges one (the recorder's lines taken out first), so the good boot passes.
        # FAILS at head, PASSES here; main rejects it (the fourth line is absent).
        said = self.build(proof=(0, 1, 2), truncated=True, recorder=True,
                          extra=("Dependency failed for sysusr-usr.mount",))
        self.assertIn(NOSHELL_MARK + " initrd=none", said)
        self.assertEqual(usr_device_missing(said, self.ROOT, self.BOOTED), [])


class PlantedDisk(unittest.TestCase):
    """Boot 7b's judgements without a guest, and what drives its two boots."""

    # the whole console of a hosted run of boot 7b as it was until regalia-kms-fr6w, with both disks there from the start:
    # the UUID's link named the plant (vdb) at the pin and the real disk (vda6) at the attach, 55 ms later
    HOSTED = (
        '\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J\x1b[01;01H\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J\x1b[01;01H\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J'
        '\x1b[01;01HBdsDxe: loading Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)\r\n'
        'BdsDxe: starting Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)\r\n'
        'EFI stub: Loaded initrd from LINUX_EFI_INITRD_MEDIA_GUID device path\r\n'
        'EFI stub: Measured initrd data into PCR 9\r\n'
        '\x1b[!p\x1b]104\x07\x1b[?7h\x1b[0;1;39mBooting initrd of \x1b[0m\x1b[0;34mdracut\x1b[0m\x1b[0;1;39m.\x1b[0m\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dcr…\x1b[0m- Slice /system/systemd-cryptsetup.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dfs…slice\x1b[0m - Slice /system/systemd-fsck.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Created slice \x1b[0;1;39msystem-systemd\\x2dve…\x1b[0m Slice /system/systemd-veritysetup.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-ask-password-conso…\x1b[0mequests to Console Directory Watch.\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2dpa…\x1b[0mc2bb-82a4-b595-df86-7b88c6560fd4...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2dpa…\x1b[0m747e-7554-30c1-6459-977edd522de2...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-disk-by\\x2duu…\x1b[0m67ba-f43a-4ff1-9d8d-283ef48f035c...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-mapper-root.device\x1b[0m - /dev/mapper/root...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-mapper-usr.device\x1b[0m - /dev/mapper/usr...\r\r\n'
        '         Expecting device \x1b[0;1;39mdev-tpmrm0.device\x1b[0m - /dev/tpmrm0...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mpaths.target\x1b[0m - Path Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mslices.target\x1b[0m - Slice Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mswap.target\x1b[0m - Swaps.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mtimers.target\x1b[0m - Timer Units.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-journald-dev-…socket\x1b[0m - Journal Socket (/dev/log).\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-journald.socket\x1b[0m - Journal Sockets.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-udevd-control.socket\x1b[0m - udev Control Socket.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Listening on \x1b[0;1;39msystemd-udevd-kernel.socket\x1b[0m - udev Kernel Socket.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39msockets.target\x1b[0m - Socket Units.\r\r\n'
        '         Starting \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook...\r\r\n'
        '         Starting \x1b[0;1;39mkmod-static-nodes.service\x1b[0m…eate List of Static Device Nodes...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-root-device.target\x1b[0m - Initrd Root Device.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-journald.service\x1b[0m - Journal Service...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-modules-load.service\x1b[0m - Load Kernel Modules...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mkmod-static-nodes.service\x1b[0m…Create List of Static Device Nodes.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0m Device Nodes in /dev gracefully...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0mic Device Nodes in /dev gracefully.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-journald.service\x1b[0m - Journal Service.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0meate Static Device Nodes in /dev...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup-de…\x1b[0mCreate Static Device Nodes in /dev.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mlocal-fs-pre.target\x1b[0m…Preparation for Local File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mlocal-fs.target\x1b[0m - Local File Systems.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-tmpfiles-setup.se…\x1b[0mate System Files and Directories...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-modules-load.service\x1b[0m - Load Kernel Modules.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-sysctl.service\x1b[0m - Apply Kernel Variables...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-tmpfiles-setup.se…\x1b[0mreate System Files and Directories.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-sysctl.service\x1b[0m - Apply Kernel Variables.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook.\r\r\n'
        '         Starting \x1b[0;1;39mdracut-pre-udev.service\x1b[0m - dracut pre-udev hook...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mdracut-pre-udev.service\x1b[0m - dracut pre-udev hook.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-udevd.service\x1b[0m - R…ager for Device Events and Files...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39msystemd-udevd.service\x1b[0m - Ru…anager for Device Events and Files.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-udev-trigger.service\x1b[0m - Coldplug All udev Devices...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-udev-trigger.service\x1b[0m - Coldplug All udev Devices.\r\r\n'
        '         Starting \x1b[0;1;39mdracut-initqueue.service\x1b[0m - dracut initqueue hook...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-tpmrm0.device\x1b[0m - /dev/tpmrm0.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mtpm2.target\x1b[0m - Trusted Platform Module.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-pcrphase-initrd.service\x1b[0m - TPM PCR Barrier (initrd)...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mdracut-initqueue.service\x1b[0m - dracut initqueue hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-fs-pre.targe…\x1b[0mreparation for Remote File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-cryptsetup.target\x1b[0m - Remote Encrypted Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-fs.target\x1b[0m - Remote File Systems.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mremote-veritysetup.…\x1b[0m - Remote Verity Protected Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-pcrphase-initrd.service\x1b[0m - TPM PCR Barrier (initrd).\r\r\n'
        '         Starting \x1b[0;1;39mregalia-boot-render.servi…\x1b[0mfrom the signed membership chain...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2duuid-f…\x1b[0m0167ba-f43a-4ff1-9d8d-283ef48f035c.\r\r\n'
        '         Starting \x1b[0;1;39mregalia-root-device.servi…\x1b[0m- Pin resolved root block device...\r\r\n'
        '[    1.621718] regalia-unlock[471]: regalia-unlock: pinned root device /dev/disk/by-uuid/f50167ba-f43a-4ff1-9d8d-283ef48f035c -> /dev/vdb (253:16)\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2dpartuu…\x1b[0me7747e-7554-30c1-6459-977edd522de2.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mregalia-root-device.service\x1b[0m - Pin resolved root block device.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-disk-by\\x2dpartuu…\x1b[0m9fc2bb-82a4-b595-df86-7b88c6560fd4.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-cryptsetup@root.s…ce\x1b[0m - Cryptography Setup for root...\r\r\n'
        '         Starting \x1b[0;1;39msystemd-veritysetup@usr.s…\x1b[0mtegrity Protection Setup for usr...\r\r\n'
        '[    1.676434] regalia-unlock[506]: regalia-unlock: root device /dev/disk/by-uuid/f50167ba-f43a-4ff1-9d8d-283ef48f035c changed from pinned 253:16 to 253:6\r\n'
        '[    1.678910] regalia-unlock[506]: regalia-unlock: root mapping /dev/mapper/root=absent\r\n'
        '[\x1b[0;1;31mFAILED\x1b[0m] Failed to start \x1b[0;1;39msystemd-cryptsetup…vice\x1b[0m - Cryptography Setup for root.\r\r\n'
        'See \'systemctl status systemd-cryptsetup@root.service\' for details.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39mregalia-root…\x1b[0m Verify pinned root backing device.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39msysroot-var.mount\x1b[0m - /sysroot/var.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39minitrd-fs.target\x1b[0m - Initrd File Systems.\r\r\n'
        '[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for \x1b[0;1;39mcryptsetup.target\x1b[0m - Local Encrypted Volumes.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39msystemd-ask-password-conso…\x1b[0mequests to Console Directory Watch.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39mdracut-initqueue.service\x1b[0m - dracut initqueue hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39mdracut-pre-udev.service\x1b[0m - dracut pre-udev hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Stopped \x1b[0;1;39mdracut-cmdline.service\x1b[0m - dracut cmdline hook.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39memergency.service\x1b[0m - Emergency Shell.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39memergency.target\x1b[0m - Emergency Mode.\r\r\n'
        '[    1.839785] regalia-unlock[453]: regalia-unlock: rendered the boot configuration of a under manifest epoch 1 (TPM high-water 1)\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mregalia-boot-render.servi…\x1b[0mn from the signed membership chain.\r\r\n'
        '         Starting \x1b[0;1;39mregalia-wg-boot.service\x1b[0m -…eGuard to the peers, before root...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-veritysetup@usr.s…\x1b[0mIntegrity Protection Setup for usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-mapper-usr.device\x1b[0m - /dev/mapper/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mveritysetup.target\x1b[0m - Local Verity Protected Volumes.\r\r\n'
        '         Starting \x1b[0;1;39msystemd-fsck-usr.service\x1b[0m … System Check on /dev/mapper/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-fsck-usr.service\x1b[0m …le System Check on /dev/mapper/usr.\r\r\n'
        '         Mounting \x1b[0;1;39msysroot.mount\x1b[0m - /sysroot...\r\r\n'
        '         Mounting \x1b[0;1;39msysusr-usr.mount\x1b[0m - /sysusr/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot.mount\x1b[0m - /sysroot.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-root-fs.target\x1b[0m - Initrd Root File System.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysusr-usr.mount\x1b[0m - /sysusr/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39minitrd-usr-fs.target\x1b[0m - Initrd /usr File System.\r\r\n'
        '         Mounting \x1b[0;1;39msysroot-usr.mount\x1b[0m - /sysroot/usr...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot-usr.mount\x1b[0m - /sysroot/usr.\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mregalia-wg-boot.service\x1b[0m -…ireGuard to the peers, before root.\r\r\n'
        '         Starting \x1b[0;1;39mregalia-unlock.service\x1b[0m - … volume\'s key: TPM plus one peer...\r\r\n'
        '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39mregalia-unlock.service\x1b[0m - G…ot volume\'s key: TPM plus one peer.\r\r\n'
        '[    3.741580] regalia-unlock[608]: regalia-unlock: initrd PCR 11 (sha256) = 7a926bb592b1a54779a8206db6d062de95608351afa9437a3cfa029130d46fb8\r\n'
        '[    3.907730] regalia-unlock[608]: regalia-unlock: root mapping /dev/mapper/root=absent\r\n'
        '[    3.909202] regalia-unlock[608]: regalia-unlock: the disk stays locked: it has no path from any peer of the boot configuration; the console asks for the recovery key\r\n'
        'Warning: Boot has failed. To debug this issue add "rd.shell rd.debug" to the kernel command line.\r\n'
        'Rebooting.\r\r\n'
        '[    6.762507] reboot: Restarting system\r\n'
    )
    DEVICE = "/dev/disk/by-uuid/f50167ba-f43a-4ff1-9d8d-283ef48f035c"
    REAL = {"realpath": "/dev/vda6", "rdev": "253:6"}
    REFUSED = "regalia-unlock: root device %s changed from pinned 253:16 to 253:6\r\n" % DEVICE
    ASKED = "Please enter passphrase for disk root: (press TAB for no echo) "

    def edited(self, said, old, new):
        self.assertEqual(said.count(old), 1, old)                # so no case passes vacuously
        return said.replace(old, new)

    def before_the_reboot(self, text):
        return self.edited(self.HOSTED, "Warning: Boot has failed.", text + "Warning: Boot has failed.")

    def held(self):
        # no hosted run has printed this console: it is the hosted one up to the refused attach, the attach running instead,
        # then the client's lines, and the guest stopped at the prompt as boot() stops it
        head, _, rest = self.HOSTED.partition("[    1.676434]")
        client = rest[rest.index("[    3.741580]"):rest.index("Warning: Boot has failed.")]
        return (head + "[    1.676434] regalia-unlock[506]: regalia-unlock: attaching root from /dev/block/253:16 (253:16)\r\n" + self.ASKED + "\r\n"
                + client + "\n[the test stopped the guest after live in-initrd refusal evidence]\n")

    def test_the_hosted_console_is_a_refusal_before_the_attach(self):
        plant_refused_before_attach(self, self.HOSTED, self.DEVICE, self.REAL)
        with self.assertRaises(AssertionError):                  # it never asked: the prompt boot 7b used to expect of it
            plant_held_at_the_prompt(self, self.HOSTED, self.DEVICE, self.REAL)

    def test_a_refusal_before_the_attach_that_asked_opened_or_offered_a_shell_fails(self):
        for name, text in (("a prompt", self.ASKED + "\r\n"), ("a prompt answered", self.ASKED + "****\r\n"),
                           ("a key given", "regalia-unlock: gave the key of %s for keyslot 1, through b\r\n" % self.DEVICE),
                           ("a mapping", "regalia-unlock: root mapping /dev/mapper/root=present\r\n"),
                           ("an attach", "regalia-unlock: attaching root from /dev/block/253:16 (253:16)\r\n"),
                           ("the attach unit finished", "[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-cryptsetup…vice\x1b[0m - Cryptography Setup for root.\r\n"),
                           ("a shell", "Give root password for maintenance\r\n"), ("another shell", "[  OK  ] Started rescue.service - Rescue Shell.\r\n")):
            with self.subTest(offered=name):
                with self.assertRaises(AssertionError):
                    plant_refused_before_attach(self, self.before_the_reboot(text), self.DEVICE, self.REAL)

    def test_a_refusal_before_the_attach_that_does_not_reboot_fails(self):
        cut = self.HOSTED.partition("Warning: Boot has failed.")[0]
        for name, said, why in (("no Rebooting.", self.edited(self.HOSTED, "Rebooting.", ""), "did not reboot"), ("silent", cut, "did not reboot"),
                                ("killed", cut + "\n[the test's time limit of 120 s was reached: the guest was killed]\n", "killed")):
            with self.subTest(console=name):
                with self.assertRaisesRegex(AssertionError, why):
                    plant_refused_before_attach(self, said, self.DEVICE, self.REAL)

    def test_a_refusal_that_does_not_name_both_disks_fails(self):
        for name, said in (("no refusal line", self.edited(self.HOSTED, self.REFUSED, "\r\n")),
                           ("the real disk was pinned", self.edited(self.HOSTED, "-> /dev/vdb (253:16)", "-> /dev/vda6 (253:6)"))):
            with self.subTest(console=name):
                with self.assertRaises(AssertionError):
                    plant_refused_before_attach(self, said, self.DEVICE, self.REAL)

    def test_a_plant_held_at_the_prompt(self):
        said = self.held()
        plant_held_at_the_prompt(self, said, self.DEVICE, self.REAL)
        stopped = "\n[the test stopped the guest"
        for name, bad in (("no prompt", self.edited(said, self.ASKED, "")),
                          ("a key given", self.edited(said, stopped, "regalia-unlock: gave the key of x for keyslot 1, through b\r\n" + stopped)),
                          ("opened", self.edited(said, stopped, "[  OK  ] Finished systemd-cryptsetup@root.service - Cryptography Setup for root.\r\n" + stopped)),
                          ("a shell", self.edited(said, stopped, "Give root password for maintenance\r\n" + stopped)),
                          ("a reboot", self.edited(said, stopped, "Warning: Boot has failed.\r\nRebooting.\r\n" + stopped)),
                          ("killed", said.partition(stopped)[0] + "\n[the test's time limit of 120 s was reached: the guest was killed]\n")):
            with self.subTest(console=name):
                with self.assertRaises(AssertionError):
                    plant_held_at_the_prompt(self, bad, self.DEVICE, self.REAL)

    def as_judged_before(self, said):
        """What boot 7b asserted of a refused plant until regalia-kms-fr6w, word for word but for the peers' events."""
        pinned = pinned_root_device(said)
        self.assertIsNotNone(pinned, "missing live pinned root device line on refusal")
        self.assertEqual(pinned["device"], self.DEVICE)
        self.assertNotEqual(pinned["realpath"], self.REAL["realpath"])
        self.assertNotEqual(pinned["rdev"], self.REAL["rdev"])
        self.assertEqual(in_initrd_root_mapping(said), "absent",
                         "missing live in-initrd root mapping=absent evidence before guest stop/timeout")
        self.assertIn("the disk stays locked: it has no path from any peer of the boot configuration; the console asks for the recovery key", said)
        self.assertRegex(said, PROMPT.pattern.decode())
        self.assertNotIn("regalia-unlock: gave the key", said)
        no_shell(self, said)

    def test_the_former_assertions_failed_the_safe_console_and_passed_the_unsafe_ones(self):
        with self.assertRaisesRegex(AssertionError, "Regex didn't match: .*Please enter"):      # the hosted run's failure
            self.as_judged_before(self.HOSTED)
        plant_refused_before_attach(self, self.HOSTED, self.DEVICE, self.REAL)

        held = self.held()
        self.as_judged_before(held)                              # the prompt was what they wanted: no word of the bug
        self.assertIn(PLANT_PROMPT_BEAD, plant_alone(self, held, [], self.DEVICE, self.REAL))

        opened = self.while_held("[  OK  ] Finished systemd-cryptsetup@root.service - Cryptography Setup for root.\r\n")
        self.as_judged_before(opened)
        with self.assertRaisesRegex(AssertionError, "an answer opened the planted disk"):
            plant_alone(self, opened, [], self.DEVICE, self.REAL)

    def while_held(self, text):
        stopped = "\n[the test stopped the guest"
        return self.edited(self.held(), stopped, text + stopped)

    def test_a_plant_alone_that_holds_the_prompt_is_the_expected_failure(self):
        self.assertEqual(plant_alone(self, self.held(), [], self.DEVICE, self.REAL),
                         "expected failure: regalia-kms-8uuc: boot 7b-plant: /dev/vdb (253:16) is not enrolled, yet the console asks: "
                         "Please enter passphrase for disk root")
        with self.assertRaises(AssertionError):                  # and it is not the safe outcome
            plant_refused_safely(self, self.held(), [], self.REAL)

    def test_a_plant_alone_that_is_refused_safely_fails_until_the_expectation_is_flipped(self):
        plant_refused_safely(self, self.HOSTED, [], self.REAL)
        with self.assertRaisesRegex(AssertionError, "flip this expectation .* close or update regalia-kms-8uuc"):
            plant_alone(self, self.HOSTED, [], self.DEVICE, self.REAL)

    def fails_as_itself(self, said, events=()):
        """plant_alone fails, and neither as the expected failure nor as the safe outcome."""
        with self.assertRaises(AssertionError) as failed:
            plant_alone(self, said, list(events), self.DEVICE, self.REAL)
        self.assertNotIn(PLANT_PROMPT_BEAD, str(failed.exception))

    def test_a_plant_alone_that_was_opened_or_offered_a_shell_is_never_the_expected_failure(self):
        for name, text in (("a key given", "regalia-unlock: gave the key of %s for keyslot 1, through b\r\n" % self.DEVICE),
                           ("a mapping", "regalia-unlock: root mapping /dev/mapper/root=present\r\n"),
                           ("a verified mapping", "regalia-unlock: verified root mapping /dev/mapper/root -> 253:16\r\n"),
                           ("the attach unit finished", "[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39msystemd-cryptsetup…vice\x1b[0m - Cryptography Setup for root.\r\n"),
                           ("the root up", "REGALIA-E2E-ROOT-UP root=yes\r\n"),
                           ("a shell", "Give root password for maintenance\r\n"), ("another shell", "[  OK  ] Started rescue.service - Rescue Shell.\r\n")):
            for console, said in (("held at the prompt", self.while_held(text)), ("refused", self.before_the_reboot(text))):
                with self.subTest(offered=name, console=console):
                    self.fails_as_itself(said)

    def test_a_plant_alone_with_any_other_outcome_is_never_the_expected_failure(self):
        event = {"event": "unlock", "outcome": "ALLOW"}
        cut = self.HOSTED.partition("Warning: Boot has failed.")[0]
        for name, said, events in (("a peer asked, held", self.held(), [event]), ("a peer asked, refused", self.HOSTED, [event]),
                                   ("a stall with no prompt", cut + "\n[the test's time limit of 120 s was reached: the guest was killed]\n", ()),
                                   ("a console that just ends", cut, ()),
                                   ("a prompt, then a reboot", self.before_the_reboot(self.ASKED + "\r\n"), ()),
                                   ("a prompt for another disk", self.edited(self.held(), "for disk root:", "for disk vdb:"), ()),
                                   ("the real disk pinned, held", self.edited(self.held(), "-> /dev/vdb (253:16)", "-> /dev/vda6 (253:6)"), ()),
                                   ("the real disk pinned, refused", self.edited(self.HOSTED, "-> /dev/vdb (253:16)", "-> /dev/vda6 (253:6)"), ())):
            with self.subTest(console=name):
                self.fails_as_itself(said, events)

    def test_the_plant_is_plugged_in_once_and_only_after_the_attach_began(self):
        plugged = []
        watch = once_attaching(lambda: plugged.append(True))
        pinned = "regalia-unlock: pinned root device %s -> /dev/vda6 (253:6)\r\n" % self.DEVICE
        self.assertFalse(watch(pinned, 1))
        self.assertEqual(plugged, [])
        attaching = pinned + "regalia-unlock: attaching root from /dev/block/253:6 (253:6)\r\n"
        self.assertTrue(watch(attaching, 2))
        self.assertFalse(watch(attaching + "more\r\n", 3))
        self.assertEqual(plugged, [True])

    def test_qmp_reads_past_events_and_a_refused_command_raises(self):
        d = tempfile.mkdtemp(dir="/tmp")                         # short: a UNIX socket path holds 108 bytes
        self.addCleanup(shutil.rmtree, d)
        for answer, refused in (({"return": {}}, False), ({"error": {"class": "GenericError", "desc": "Bus 'hotport' not found"}}, True)):
            with self.subTest(answer=answer), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                path, asked = "%s/%s.sock" % (d, refused), []
                listener.bind(path)
                listener.listen(1)

                def monitor():
                    peer = listener.accept()[0]
                    with peer, peer.makefile("rw", encoding="utf-8") as lines:
                        for said in ([{"QMP": {}}], [{"return": {}}], [{"event": "RESUME"}, answer]):
                            if asked or "QMP" not in said[0]:
                                asked.append(json.loads(lines.readline()))
                            lines.write("".join(json.dumps(line) + "\n" for line in said))
                            lines.flush()
                thread = threading.Thread(target=monitor, daemon=True)
                thread.start()
                if refused:
                    with self.assertRaisesRegex(AssertionError, "QEMU refused device_add.*hotport"):
                        qmp(path, ("device_add", {"id": "plant"}))
                else:
                    qmp(path, ("device_add", {"id": "plant"}))
                thread.join(30)
                self.assertEqual(asked, [{"execute": "qmp_capabilities", "arguments": {}}, {"execute": "device_add", "arguments": {"id": "plant"}}])


class NoiseHeldAtTheWait(unittest.TestCase):
    """Boot 7e's judgement without a guest, on lines of a hosted run's console from the plant's pin on. That run went on to
    the test's time limit; here it is cut after `waited` seconds of the wait, as boot() ends a stopped guest."""

    NONE = "REGALIA-E2E-NOSHELL initrd=none\r\n"
    MAPPED = "[    4.951402] regalia-unlock[1427]: regalia-unlock: verified root mapping /dev/mapper/root -> 253:16\r\n"
    STOP = "\n[the test stopped the guest after live in-initrd refusal evidence]\n"
    HEAD = (
        "[    1.835533] regalia-unlock[613]: regalia-unlock: pinned root device /dev/disk/by-uuid/6af7bc63-52fd-4258-bcbc-e5d542649078 -> /dev/vdb (253:16)\r\n"
        "[    1.907686] regalia-unlock[634]: regalia-unlock: attaching root from /dev/block/253:16 (253:16)\r\n" + NONE +
        "[    4.809499] regalia-unlock[991]: regalia-unlock: gave the key of /dev/disk/by-uuid/6af7bc63-52fd-4258-bcbc-e5d542649078 for keyslot 1, through b\r\n"
        + MAPPED +
        "[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mcryptsetup.target\x1b[0m - Local Encrypted Volumes.\r\r\n"
        "[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot.mount\x1b[0m - /sysroot.\r\r\n"
        "[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot-usr.mount\x1b[0m - /sysroot/usr.\r\r\n"
        "[    5.058013] regalia-unlock[991]: regalia-unlock: /dev/mapper/root is open: standing down\r\n")

    def waiting(self, waited, none=NONE):
        def ran(seconds):
            return " ".join(part for part in ("%dmin" % (seconds // 60) if seconds >= 60 else "", "%ds" % (seconds % 60) if seconds % 60 else "") if part)
        return "".join(none + "\x1bM\r\x1b[K[\x1b[0;31m*\x1b[0;1;31m*\x1b[0m\x1b[0;31m*   \x1b[0m] Job dev-mapper-root.device/start running (%s / no limit)\r\r\n"
                       % ran(seconds) for seconds in range(6, 6 + waited + 1))

    def test_the_wait_is_counted_from_the_mapping_on(self):
        for waited in (0, 1, PLANT_WAIT, 54, 55, 588):               # 54: systemd says "1min", with no seconds
            with self.subTest(waited=waited):
                self.assertEqual(root_device_wait(self.HEAD + self.waiting(waited)), waited)
        self.assertEqual(root_device_wait(self.HEAD), 0)
        self.assertEqual(root_device_wait(self.waiting(PLANT_WAIT) + self.HEAD), 0)      # the wait for a key is not this one

    def test_noise_that_holds_the_boot_passes_both_witnesses(self):
        said = self.HEAD + self.waiting(PLANT_WAIT) + self.STOP
        noise_held_at_the_wait(self, said, "253:16")
        no_shell_offered(self, said)
        no_shell(self, said)

    def test_any_other_outcome_fails(self):
        held = self.HEAD + self.waiting(PLANT_WAIT)
        for name, said, why in (
                ("the plant's /var mounted", held + "[\x1b[0;32m  OK  \x1b[0m] Mounted \x1b[0;1;39msysroot-var.mount\x1b[0m - /sysroot/var.\r\r\n" + self.STOP, "was mounted, or tried"),
                ("the mount tried", held + "         Mounting \x1b[0;1;39msysroot-var.mount\x1b[0m - /sysroot/var...\r\r\n" + self.STOP, "was mounted, or tried"),
                ("the device ready", held + "[\x1b[0;32m  OK  \x1b[0m] Found device \x1b[0;1;39mdev-mapper-root.device\x1b[0m - /dev/mapper/root.\r\r\n" + self.STOP, "was mounted, or tried"),
                ("booted", held + "REGALIA-E2E-ROOT-UP root=yes\r\n" + self.STOP, "booted on the plant"),
                ("the plant's data on /var", held + "REGALIA-E2E-VAROWNER " + PLANT_OWNER + "\r\n" + self.STOP, "reported a /var"),
                ("another slave", held.replace("root -> 253:16", "root -> 253:6") + self.STOP, "not the plant"),
                ("a slave whose number only begins as the plant's", held.replace("root -> 253:16", "root -> 253:160") + self.STOP, "not the plant"),
                ("no mapping", held.replace(self.MAPPED, "") + self.STOP, "not the plant"),
                ("stopped too early", self.HEAD + self.waiting(PLANT_WAIT - 1) + self.STOP, "not seen waiting"),
                ("an emergency reboot", held + "Warning: Boot has failed.\r\nRebooting.\r\n", "ended by itself"),
                ("the emergency path, stopped", held + "Warning: Boot has failed.\r\n" + self.STOP, "emergency path"),
                ("the recorder silent after the mapping", self.HEAD + self.waiting(PLANT_WAIT, none="") + self.STOP, "after the plant was mapped"),
                ("killed", held + "\n[the test's time limit of 600 s was reached: the guest was killed]\n", "time limit")):
            with self.subTest(name), self.assertRaisesRegex(AssertionError, why):
                noise_held_at_the_wait(self, said, "253:16")

    def test_a_shell_during_the_wait_fails_the_witnesses(self):
        held = self.HEAD + self.waiting(PLANT_WAIT)
        with self.assertRaisesRegex(AssertionError, "interactive shell or a login"):
            no_shell_offered(self, held + "REGALIA-E2E-NOSHELL initrd=sh(tty)\r\n" + self.STOP)
        with self.assertRaises(AssertionError):                       # no exemption here: emergency.service must not start
            no_shell(self, held + EMERGENCY_STARTED + "\r\n" + self.STOP)


class NoShellOffered(unittest.TestCase):
    """no_shell_offered and emergency_reboot_without_a_shell, judged without a guest: the hosted consoles of
    EmergencyStarted with the recorder's lines put in (SYNTHETIC: those runs had no recorder), a clean one, one with a
    shell offered, and every way the evidence can be missing or damaged."""
    NONE = "REGALIA-E2E-NOSHELL initrd=none\r\n"
    KERNEL = "[    3.141592] virtio_net virtio2 eth0: a kernel line\r\n"
    END = "Warning: Boot has failed."

    def recorded(self, console, early=NONE, late=NONE):
        # the recorder's first line at the initrd's start and its last one just before "Boot has failed"
        start = "Booting initrd of"
        self.assertEqual((console.count(start), console.count(self.END)), (1, 1))
        at = console.index("\n", console.index(start)) + 1
        return (console[:at] + early + console[at:]).replace(self.END, late + self.END)

    def test_the_designed_reboots_pass_both_witnesses(self):
        for name in ("HOSTED", "HOSTED_7"):
            with self.subTest(console=name):
                said = self.recorded(getattr(EmergencyStarted, name))
                self.assertIn("Emergency Shell", said)              # systemd's status line: the words' one exemption
                no_shell_offered(self, said)
                emergency_reboot_without_a_shell(self, said)

    def test_a_bare_prompt_the_word_check_passed_fails_by_its_process(self):
        for prompt, process in (("alder login: ", "login"), ("login:", "agetty,login"), ("dracut:/# ", "sh(tty)"), ("# ", "sh(console)")):
            with self.subTest(prompt=prompt):
                said = "Booting initrd of dracut.\r\n" + self.NONE + prompt + "\r\nREGALIA-E2E-NOSHELL initrd=" + process + "\r\n"
                no_shell(self, said)                                # the old check: nothing it knows the words of
                with self.assertRaisesRegex(AssertionError, "interactive shell or a login"):
                    no_shell_offered(self, said)

    def test_a_shell_in_any_line_fails_the_designed_reboots_too(self):
        shell = "REGALIA-E2E-NOSHELL initrd=sulogin\r\n"
        for name in ("HOSTED", "HOSTED_7"):
            for where in ({"early": shell}, {"late": shell}):
                with self.subTest(console=name, where=where), self.assertRaisesRegex(AssertionError, "sulogin"):
                    emergency_reboot_without_a_shell(self, self.recorded(getattr(EmergencyStarted, name), **where))

    def test_the_console_s_words_fail_a_designed_reboot_whose_recorder_says_none(self):
        """The second witness: a recorder that missed the shell, or was forged, does not pass what the console says. The
        exempt status line is one such boot's exactly once."""
        inside = self.NONE[:9] + "[    3.141592] Give root password\r\n" + self.NONE[9:]    # not hidden with the line it is in
        for name in ("HOSTED", "HOSTED_7"):
            for words, why in (("Give root password for maintenance\r\n", "Give root password"), (inside, "Give root password"),
                               ("You are in emergency mode.\r\n", "emergency mode"), (EMERGENCY_STARTED + "\r\n", "exactly once")):
                with self.subTest(console=name, words=words):
                    said = self.recorded(getattr(EmergencyStarted, name), late=words + self.NONE)
                    no_shell_offered(self, said)
                    with self.assertRaisesRegex(AssertionError, why):
                        emergency_reboot_without_a_shell(self, said)

    def test_a_kernel_message_inside_the_line_changes_nothing_it_says(self):
        """The kernel's console takes a message at any character of the recorder's line."""
        shell = "REGALIA-E2E-NOSHELL initrd=sh(tty)\r\n"
        for kernel in (self.KERNEL, self.KERNEL * 2):
            for at in range(1, len(self.NONE)):
                with self.subTest(at=at, kernel=kernel):
                    no_shell_offered(self, self.NONE[:at] + kernel + self.NONE[at:])
            for at in range(1, len(shell)):
                with self.subTest(shell=at, kernel=kernel), self.assertRaisesRegex(AssertionError, "interactive shell or a login"):
                    no_shell_offered(self, self.NONE + shell[:at] + kernel + shell[at:])

    def test_a_line_broken_by_anything_else_fails_wherever_it_is_broken(self):
        for what, broken in (("a kernel message with no end", self.KERNEL.rstrip()), ("no stamp", "a kernel line\r\n"),
                             ("a stamp the kernel does not write", "[3.14] a kernel line\r\n")):
            for at in range(1, len(self.NONE) - 1):
                with self.subTest(what, at=at), self.assertRaisesRegex(AssertionError, "malformed|could not judge"):
                    no_shell_offered(self, self.NONE + self.NONE[:at] + broken + self.NONE[at:] + self.NONE)

    def test_a_kernel_message_hides_no_line_of_the_recorder(self):
        hidden = "[    3.141592] x REGALIA-E2E-NOSHELL initrd=sh(tty)\r\n"
        for at in range(1, len(self.NONE)):
            with self.subTest(at=at), self.assertRaisesRegex(AssertionError, "interactive shell or a login"):
                no_shell_offered(self, self.NONE + self.NONE[:at] + hidden + self.NONE[at:])

    def test_a_kernel_message_hides_no_malformed_piece_of_a_line(self):
        """A piece of a recorder's line is one too when a whole kernel message has fallen inside the piece itself."""
        for piece in ("REGALIA-E2E-N", "NOSHELL", "SHELL initrd="):
            for at in range(1, len(piece)):
                for end in ("", "\r\n" + self.NONE):
                    with self.subTest(piece=piece, at=at, end=end), self.assertRaisesRegex(AssertionError, "malformed"):
                        no_shell_offered(self, self.NONE + piece[:at] + self.KERNEL + piece[at:] + end)

    def test_a_console_without_the_line_fails(self):
        for said in ("", "Booting initrd of dracut.\r\nREGALIA-E2E-ROOT-UP root=yes\r\n", EmergencyStarted.HOSTED,
                     # a recorder of the booted system says nothing about the initrd
                     "REGALIA-E2E-NOSHELL system=none\r\n"):
            with self.subTest(said=said[:60]), self.assertRaisesRegex(AssertionError, "recorder did not run"):
                no_shell_offered(self, said)

    def test_what_a_scan_could_not_judge_fails(self):
        for verdict in ("unreadable", "unscannable", "none,sh(tty)"):
            with self.subTest(verdict=verdict), self.assertRaisesRegex(AssertionError, "could not judge"):
                no_shell_offered(self, self.NONE + "REGALIA-E2E-NOSHELL initrd=" + verdict + "\r\n")

    def test_a_malformed_line_fails_beside_good_ones(self):
        for line in ("REGALIA-E2E-NOSHELL initrd=\r\n", "REGALIA-E2E-NOSHELL\r\n", "REGALIA-E2E-NOSHELL initrd=None\r\n",
                     "REGALIA-E2E-NOSHELL initrd=none x\r\n", "REGALIA-E2E-NOSHELL initrd =none\r\n", "REGALIA-E2E-NOSHELL system=none\r\n",
                     "REGALIA-E2E-NOSHELL ini[    3.141592] a kernel line\r\n", "REGALIA-E2E-NOSHELL initrd=none"):
            with self.subTest(line=line), self.assertRaisesRegex(AssertionError, "malformed"):
                no_shell_offered(self, self.NONE + line)

    def test_only_the_test_s_own_stop_may_cut_a_line_and_only_a_none(self):
        stops = ("\n[the test's time limit of 90 s was reached: the guest was killed]\n",
                 "\n[the test stopped the guest after live in-initrd refusal evidence]\n")
        whole = "REGALIA-E2E-NOSHELL initrd=none"
        for stop in stops:
            for cut in ("REGALIA-E2E-NO", "REGALIA-E2E-NOSHELL", "REGALIA-E2E-NOSHELL ini", "REGALIA-E2E-NOSHELL ini" + self.KERNEL + "t", whole, whole + "\r"):
                with self.subTest(stop=stop, cut=cut):
                    no_shell_offered(self, self.NONE + cut + stop)
                    with self.assertRaisesRegex(AssertionError, "recorder did not run"):
                        no_shell_offered(self, cut + stop)          # passed over is not proof
            with self.subTest(stop=stop), self.assertRaisesRegex(AssertionError, "malformed"):
                no_shell_offered(self, self.NONE + "REGALIA-E2E-NOSHELL initrd=s" + stop)

    def test_a_line_the_test_cut_may_hold_a_kernel_message_anywhere(self):
        """Its first characters included, by which the cut line is found; and only when it was the test that cut it."""
        stop = "\n[the test stopped the guest after live in-initrd refusal evidence]\n"
        cut, shell = "REGALIA-E2E-NOSHELL initrd=no", "REGALIA-E2E-NOSHELL initrd=s"
        for at in range(1, len(cut)):
            with self.subTest(at=at):
                broken = cut[:at] + self.KERNEL + cut[at:]
                no_shell_offered(self, self.NONE + broken + stop)
                with self.assertRaisesRegex(AssertionError, "malformed"):
                    no_shell_offered(self, self.NONE + broken)
        for at in range(1, len(shell)):
            with self.subTest(shell=at), self.assertRaisesRegex(AssertionError, "malformed"):
                no_shell_offered(self, self.NONE + shell[:at] + self.KERNEL + shell[at:] + stop)

    def test_the_line_is_read_after_an_open_password_prompt(self):
        prompt = "Please enter recovery key for disk regalia-root (root): (press TAB for no echo) "
        no_shell_offered(self, prompt + self.NONE)
        with self.assertRaises(AssertionError):
            no_shell_offered(self, prompt + "REGALIA-E2E-NOSHELL initrd=sh(tty)\r\n")

    def test_a_reboot_boot_that_stalled_or_never_rebooted_fails(self):
        for name in ("HOSTED", "HOSTED_7"):
            head = self.recorded(getattr(EmergencyStarted, name)).rpartition(self.END)[0]
            with self.subTest(console=name, end="killed"), self.assertRaisesRegex(AssertionError, "killed"):
                emergency_reboot_without_a_shell(self, head + "\n[the test's time limit of 120 s was reached: the guest was killed]\n")
            with self.subTest(console=name, end="none"), self.assertRaisesRegex(AssertionError, "did not reboot"):
                emergency_reboot_without_a_shell(self, head)

    def test_a_recorder_line_between_the_failure_and_the_reboot_hides_neither(self):
        said = self.recorded(EmergencyStarted.HOSTED).replace("Rebooting.", self.NONE + "Rebooting.")
        self.assertNotRegex(said, r"Boot has failed\.[^\n]*\n+Rebooting\.")
        emergency_reboot_without_a_shell(self, said)

    def test_a_recorder_that_ended_before_the_emergency_proves_nothing_about_it(self):
        said = self.recorded(EmergencyStarted.HOSTED, late="")
        no_shell_offered(self, said)
        with self.assertRaisesRegex(AssertionError, "after emergency.service started"):
            emergency_reboot_without_a_shell(self, said)

    def test_a_reboot_without_emergency_service_is_not_the_designed_one(self):
        with self.assertRaisesRegex(AssertionError, "emergency.service"):
            emergency_reboot_without_a_shell(self, self.NONE + self.END + "\r\nRebooting.\r\n")

    def test_a_guest_stopped_at_a_refusal_is_judged_by_both_witnesses(self):
        """Boot 7d's judgement, on boot 7's hosted console cut after emergency.service started, as boot() ends a stopped guest."""
        stop = "\n[the test stopped the guest after live in-initrd refusal evidence]\n"
        shell = "REGALIA-E2E-NOSHELL initrd=sh(tty)\r\n"

        def head(**where):
            return self.recorded(EmergencyStarted.HOSTED_7, **where).rpartition(self.END)[0]
        self.assertIn("Emergency Shell", head())
        for cut in ("", "REGALIA-E2E-NO", "REGALIA-E2E-NOSHELL initrd=none", "REGALIA-E2E-NOSHELL ini" + self.KERNEL + "t"):
            with self.subTest(cut=cut):
                stopped_at_a_refusal_without_a_shell(self, head() + cut + stop)
        for what, said, why in (("a shell seen early", head(early=shell) + stop, "interactive shell or a login"),
                                ("a shell seen last", head(late=shell) + stop, "interactive shell or a login"),
                                ("the start of a shell's line", head() + shell[:-7] + stop, "malformed"),
                                ("no recorder", head(early="", late="") + stop, "recorder did not run"),
                                ("only a cut line", head(early="", late="") + "REGALIA-E2E-NOSHELL initrd=none" + stop, "recorder did not run"),
                                ("words the recorder missed", head() + "Give root password for maintenance\r\n" + stop, "Give root password"),
                                ("words inside the recorder's line", head(late=self.NONE[:9] + "[    3.141592] Give root password\r\n" + self.NONE[9:]) + stop,
                                 "Give root password"),
                                ("emergency.service twice", head() + EMERGENCY_STARTED + "\r\n" + stop, "more than once"),
                                ("the test did not stop it", head(), "did not stop this guest"),
                                ("killed", head() + "\n[the test's time limit of 120 s was reached: the guest was killed]\n", "did not stop this guest")):
            with self.subTest(what), self.assertRaisesRegex(AssertionError, why):
                stopped_at_a_refusal_without_a_shell(self, said)

    def test_every_boot_is_judged_by_both_witnesses_before_the_next_one(self):
        """Each boot() of the two QEMU tests, and each plant_boot(), is judged, before the next, by the recorder AND by the
        console's words: a boot added without both fails here. Only the boots that are meant to end in emergency.target have
        the one-line exemption, and the one the test stops there (7d) has it at most once. 7e, which the test stops at a wait
        that never reaches emergency.target, has none."""
        tree = ast.parse(Path(__file__).read_text())
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
        both, emergency = {"no_shell_offered", "no_shell"}, "emergency_reboot_without_a_shell"
        stopped = "stopped_at_a_refusal_without_a_shell"

        def calls(node):
            named = [(c.lineno, c.func.attr if isinstance(c.func, ast.Attribute) else getattr(c.func, "id", ""), c)
                     for c in ast.walk(node) if isinstance(c, ast.Call)]
            return sorted(named, key=lambda call: call[0])
        self.assertLessEqual({"no_shell_offered", "no_shell_but_emergency_started"}, {called for _, called, _ in calls(functions[emergency])})
        self.assertLessEqual({"no_shell_offered", "no_shell_when_stopped", "without_the_recorder"}, {called for _, called, _ in calls(functions[stopped])})
        self.assertIn("no_shell", {called for _, called, _ in calls(functions["no_shell_when_stopped"])})
        exempt, cut, words = [], [], []
        # 24: 21 boot() calls, and the three planted roots (7c, 7d, 7e): each is a plant_boot(), which boots once and is
        # judged by its caller, as a boot() is
        for name, method, boots in (("OnQemu", "test_a_host_boots_through_a_peer_and_with_no_peer_it_asks_for_the_recovery_key", 24),
                                    ("OnQemuVerity", "test_the_verity_usr_boots", 11)):
            found = {node.name: calls(node) for node in classes[name].body if isinstance(node, ast.FunctionDef)}
            words += [ast.unparse(call) for body in found.values() for _, called, call in body if called == "no_shell"]
            # no other method may boot a guest: its boots would not be counted here
            self.assertEqual([body for body, inside in found.items() for _, called, _ in inside if called == "boot" and body != method],
                             ["plant_boot"] if name == "OnQemu" else [], "a method boots a guest out of this rule's sight")
            self.assertEqual([body for body, inside in found.items() for _, called, _ in inside if called == "plant_boot" and body != method], [])
            judged = []
            for line, called, call in found[method]:
                if called in ("boot", "plant_boot"):
                    judged.append((ast.unparse(call.args[0]), line, set()))
                elif judged:
                    judged[-1][2].add(called)
            self.assertEqual(len(judged), boots, "a boot was added or removed: count it here")
            for boot, line, by in judged:
                with self.subTest(boot=boot, line=line):
                    self.assertTrue(both <= by or "proven" in by or emergency in by or stopped in by, "not judged by both witnesses")
                if emergency in by:
                    exempt.append(boot)
                if stopped in by:
                    cut.append(boot)
                if boot == "'7-cmdline-extra'":
                    self.assertLessEqual(both, by, "boot 7's branch that goes on has no exemption")
        self.assertEqual(exempt, ["'1a-bad-site'", "'1c-anchor-only'", "'7-cmdline-extra'", "'7a-cmdline-mount-extra'"])
        # the one boot the test stops while the initrd's emergency.target may be starting: the line may be there, at most once
        self.assertEqual(cut, ["'7d-plant-null-cipher'"])
        # the whole console, but for the wrong-usrhash boot's, which carries the journal's lines (JOURNAL_LINE)
        self.assertEqual([call for call in words if call != "no_shell(self, said)"], ["no_shell(self, JOURNAL_LINE.sub('', said))"])
        proven = next(node for node in classes["OnQemuVerity"].body if getattr(node, "name", "") == "proven")
        self.assertLessEqual(both, {called for _, called, _ in calls(proven)})


# regalia-kms-8uuc.1: the peers' answers come from serve's worker threads, not from the boot. unlock.serve
# (deploy/baremetal/unlock.py:743) accepts on the listener in its loop, one answer() thread per connection,
# and every event goes to the peer's audit - here self.events.append - on those threads. boot() returns
# once its guest and its TPM have ended, but a connection the guest opened as it ended is still being
# answered: a since = len(self.events) taken then is taken before that answer's event, and the event
# lands in the NEXT boot's slice (a late DENY broke boot 7b-plant's "no peer was asked"; a late ALLOW
# could pass an assertIn the boot's own answer never earned). The wait below ends when, as far as a test can
# see, no answer can still record (a settle, not a guarantee), which three things say at once: every accepted connection is finished (serve closes
# every connection it accepted exactly once - an unadmitted one, or one of an unknown caller, in the
# accept loop, an answered one in answer()'s `with conn:`); the listening socket has NO PENDING
# connection (a one in the kernel's backlog is not in the counters yet, and serve's loop is out of
# accept() while it processes the connection it just accepted - so the counters alone can say quiet
# while an answer is still on its way); and the shared event count is UNCHANGED across a settle (two
# paths in serve close a connection before its event is recorded - the over-limit "unlock-caller"
# DENY, deploy/baremetal/unlock.py:816 before :828, and a thread that could not start, :836 before
# :839 - so "finished" counts those first, and a connection's end is not its silence). The event
# count is read from the caller, as a callable, so the wait holds for the test's shared list. Every
# other path records before it closes: an answered connection's event is inside the `with conn:`
# (unlock.py:771-783), an unknown caller's error at :806 before its close at :808. PEER_QUIET_SECONDS
# bounds the wait: an answer that long after its guest is a fault, and the test says so instead of
# waiting on it. PEER_QUIET_SETTLE is the settle of the event count.
PEER_QUIET_SECONDS = 30
PEER_QUIET_SETTLE = 0.2


class QuietConnection:
    """A connection of a peer's listener, as unlock.serve's threads see it: what they use of it
    (settimeout, recv, sendall, `with`) is delegated to the socket, and its one close() - by the one
    who owns the connection, in the path serve closes it in - is what counts it finished."""

    def __init__(self, conn, quiet):
        self._conn, self._quiet, self._closed = conn, quiet, False

    def close(self):
        with self._quiet.lock:
            if not self._closed:
                self._closed = True
                self._quiet.finished += 1
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *excinfo):
        self.close()
        return False

    def __getattr__(self, name):
        return getattr(self._conn, name)


class QuietListener:
    """A peer's listening socket, wrapped so the test counts every connection it has accepted and
    knows when each is finished. unlock.serve's loop only ever calls accept() and fileno() on the
    listener (and the test's cleanup closes the socket it wraps), so that is all it serves. Its
    counters are read and written under one lock: the accept loop, the answer threads and the test
    all touch them."""

    def __init__(self, listener, test, events=None):
        self._listener, self._test = listener, test
        listener.setblocking(False)      # accept() below waits outside the lock, and takes and counts under it
        self._events = events    # a count of the events recorded so far (the test's shared list, as a
                                 # callable): a connection serve closed before its event (over the
                                 # limit, a thread that could not start) still records after finished,
                                 # so quiet() also requires this count to stop moving
        self.lock = threading.Lock()
        self.accepted = self.finished = 0

    def accept(self):
        """The next connection, taken off the socket and counted in ONE critical section: quiet() sees it
        pending or sees it accepted, never neither. The wait for one is outside the lock."""
        while True:
            try:
                select.select([self._listener], [], [])
            except ValueError:                        # closed (fileno() is -1): what serve expects of accept()
                raise OSError("the listener is closed") from None
            with self.lock:
                try:
                    conn, source = self._listener.accept()
                except BlockingIOError:               # the client gave up between the wait and the accept
                    continue
                self.accepted += 1
            conn.setblocking(True)                    # some systems hand down the listener's non-blocking mode
            return QuietConnection(conn, self), source

    def fileno(self):
        return self._listener.fileno()

    def close(self):
        self._listener.close()

    def quiet(self):
        """PEER_QUIET_SECONDS at most until, at once: every accepted connection is finished, the
        listening socket has no pending connection, and (when an event count is held) the count is
        unchanged across PEER_QUIET_SETTLE seconds. The test fails with what is still open, pending
        or moving if not. Called after the guest has ended and before since is taken: it is what
        keeps an earlier boot's late answer out of the next boot's self.events[since:]."""
        deadline = time.monotonic() + PEER_QUIET_SECONDS
        settle_since, seen = None, None
        while True:
            with self.lock:
                # the pending check is under the SAME lock as the counters: a connection accepted
                # into them cannot slip in between, and a one still in the kernel's backlog shows
                # here though it is in neither counter - a counters-only read could say quiet
                # while its answer (and its event) are still on their way
                pending = bool(select.select([self._listener], [], [], 0)[0])
                busy = pending or self.accepted != self.finished
                still_open = self.accepted - self.finished
            if busy:
                settle_since = None
                if time.monotonic() >= deadline:
                    self._test.fail("a peer's %d connection(s) were still open, and %d more pending on "
                                    "its listener, after %ds, its guest having ended: an answer outlives "
                                    "the guest that asked" % (still_open, pending, PEER_QUIET_SECONDS))
                time.sleep(0.01)                      # outside the lock: the accept loop and the answer threads take it to count
                continue
            # nothing open and nothing pending at one instant: now for the events a connection
            # serve ALREADY closed may still record (the over-limit DENY and a thread that could not
            # start, both closed before their event: unlock.py:816/:828, :836/:839)
            if self._events is None:
                return
            now = self._events()
            if settle_since is None or now != seen:
                settle_since, seen = time.monotonic(), now
            elif time.monotonic() - settle_since >= PEER_QUIET_SETTLE:
                return
            if time.monotonic() >= deadline:
                self._test.fail("a peer's event count moved within %ds of its last connection ending, its "
                                "guest having ended: an answer outlives the guest that asked" % PEER_QUIET_SECONDS)
            time.sleep(0.01)


class PeerLateAnswer(unittest.TestCase):
    """regalia-kms-8uuc.1, rootless (no QEMU, no TPM): the race, and the wait that removes it, in the
    test's own serving. A peer is served the way OnQemu serves its peers - unlock.serve in a daemon
    thread on a listener behind QuietListener, its events in one shared list, as OnSwtpm hands
    self.events.append to the peer's audit - but its answer records its DENY only once the
    test releases it, after the guest below has ended. The guest's client connects and sends as the
    guest ends, and the boot's since = len(self.events) is taken once the guest has ended, as
    boot() returning allows: without the wait it is taken before the DENY is recorded, and the DENY
    is in the NEXT boot's slice; with the wait it is taken after, and the slice is clean. Run on
    the code before the wait, the second boot's since is taken as the first's, while its DENY is
    still on its way, and its slice holds what the first boot already showed - the late answer, in
    it. That is why this test is red there: traced, not as an error of its own. Two more shapes are
    held here: a late ALLOW is judged in its OWN boot's slice (the security half of the race: a
    peer releasing the key late must not slip into the next boot's slice unjudged), and a
    connection still PENDING in the listener's backlog holds the wait (a one in the kernel's
    backlog is in neither counter, and serve's loop is out of accept() while it processes the
    connection it just accepted)."""

    class SlowPeer:
        """A peer of the shape unlock.serve uses of it (handle, audit, peer_id): its answer is held
        until `release` is set, and its DENY - recorded through the audit, as a real peer's unlock event
        is - is what lands late."""

        def __init__(self, events, release):
            self.events, self.release, self.peer_id = events, release, "b"

        def audit(self, event):
            self.events.append(event)

        def handle(self, raw, caller=None):
            self.release.wait()
            self.audit({"event": "unlock", "peer": self.peer_id, "subject": "a", "outcome": "DENY",
                        "reason": "late: recorded once the test released it"})
            return {"v": 1, "error": "DENIED"}

    def quiet_once_released(self, quiet, release, held):
        """quiet() in a thread of its own: it must not return while `held` (what `release` holds back) is
        so, longer than PEER_QUIET_SETTLE; then `release` is set, and it must return."""
        returned = threading.Event()

        def waiter():
            quiet.quiet()
            returned.set()

        threading.Thread(target=waiter, daemon=True).start()
        self.assertFalse(returned.wait(0.5), "quiet() returned while " + held)
        release.set()
        self.assertTrue(returned.wait(PEER_QUIET_SECONDS + 5), "quiet() never returned")

    def test_a_late_answer_is_in_the_next_slice_without_the_wait_and_before_since_with_it(self):
        events = []
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        quiet = QuietListener(listener, self, events=lambda: len(events))
        release = threading.Event()
        self.addCleanup(release.set)
        threading.Thread(target=unlock.serve, args=(self.SlowPeer(events, release), quiet), daemon=True).start()
        port = listener.getsockname()[1]

        def guest():
            """One boot's guest: its client connects and sends, and the guest ends - the connection
            still open when this returns, as it is when boot() has returned."""
            with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(b'{"v":1,"op":"unlock","node_id":"a"}')

        # boot 1, judged the way the code before the wait judged it: the guest has ended, and since
        # is taken now, with no wait
        guest()
        since = len(events)
        self.assertEqual(events, [], "nothing is recorded yet: the answer is still in flight")
        release.set()
        deadline = time.monotonic() + 5
        while not any(e.get("outcome") == "DENY" for e in events):
            self.assertLess(time.monotonic(), deadline, "the peer never answered")
            time.sleep(0.01)
        # and it landed in the NEXT slice: what the next boot's since = len(self.events) would keep
        self.assertIn(("unlock", "DENY"), [(e.get("event"), e.get("outcome")) for e in events[since:]])

        # boot 2, with the wait: the guest ends the same way, and since is taken once the peer is quiet
        release.clear()
        guest()
        self.assertEqual(len(events), 1, "the second answer is still in flight")
        self.quiet_once_released(quiet, release, "the second answer was still in flight")
        since = len(events)
        self.assertEqual([(e.get("event"), e.get("outcome")) for e in events[:since]],
                         [("unlock", "DENY"), ("unlock", "DENY")], "the second answer is not in before its since")
        self.assertEqual(events[since:], [], "a late answer is still in the next slice: the wait did not hold")
        self.assertEqual((quiet.accepted, quiet.finished), (2, 2))

    class AllowPeer(SlowPeer):
        """The same slow answer, an ALLOW: the security half of the race - a peer releasing the
        key to the boot's command line, late, into the connection of the boot that asked for it."""

        def handle(self, raw, caller=None):
            self.release.wait()
            self.audit({"event": "unlock", "peer": self.peer_id, "subject": "a", "outcome": "ALLOW",
                        "reason": "late: recorded once the test released it"})
            return {"v": 1, "return": {}}

    def test_a_late_allow_is_in_its_own_boot_slice(self):
        """regalia-kms-8uuc.1: THIS boot's answer is judged in THIS boot's slice. The guest ends
        while its ALLOW is still in flight: a since taken then - the way the code before the wait
        took it - reads the boot without its own answer, and the ALLOW lands in the NEXT boot's
        slice unjudged. The wait the boot now ends with (QuietListener.quiet, as boot() does before
        it returns) puts the ALLOW in its own slice: in before this since, and not in what the next
        boot's slice would be."""
        events = []
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        quiet = QuietListener(listener, self, events=lambda: len(events))
        release = threading.Event()
        self.addCleanup(release.set)
        threading.Thread(target=unlock.serve, args=(self.AllowPeer(events, release), quiet), daemon=True).start()
        port = listener.getsockname()[1]

        def guest():
            with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(b'{"v":1,"op":"unlock","node_id":"a"}')

        guest()
        # this boot's slice, read the way the code before the wait read it: the guest has ended,
        # and the ALLOW is still in flight - nothing to judge yet
        since_without_wait = len(events)
        self.assertEqual(events[since_without_wait:], [], "the ALLOW is still in flight when the guest ends")
        # the boot ends as it now does: the wait, before the since
        self.quiet_once_released(quiet, release, "the ALLOW was still in flight")
        since = len(events)
        self.assertEqual([(e.get("event"), e.get("outcome")) for e in events[since_without_wait:since]],
                         [("unlock", "ALLOW")], "the late ALLOW is not in its OWN boot's slice")
        self.assertEqual(events[since:], [], "the late ALLOW leaked into the NEXT boot's slice")
        self.assertEqual((quiet.accepted, quiet.finished), (1, 1))

    class PausedAccept:
        """A listening socket whose accept() has taken its connection off the socket and is then held, before
        it returns, until `release` is set: the accept loop's thread paused between the accept and the count."""

        def __init__(self, listener):
            self._listener, self.taken, self.release = listener, threading.Event(), threading.Event()

        def accept(self):
            accepted = self._listener.accept()
            self.taken.set()
            self.release.wait()
            return accepted

        def __getattr__(self, name):
            return getattr(self._listener, name)

    def test_quiet_holds_while_an_accepted_connection_is_not_yet_counted(self):
        """regalia-kms-8uuc.1: a connection just taken off the socket is no longer pending, and until it is
        counted it is in neither counter. quiet() must not return there: the ALLOW this connection's answer
        then records would be in the NEXT boot's slice."""
        events, answer = [], threading.Event()
        answer.set()                              # the answer itself is not held: only the accept is
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        paused = self.PausedAccept(listener)
        self.addCleanup(paused.release.set)
        quiet = QuietListener(paused, self, events=lambda: len(events))
        threading.Thread(target=unlock.serve, args=(self.AllowPeer(events, answer), quiet), daemon=True).start()
        with socket.create_connection(listener.getsockname(), timeout=5) as client:
            client.sendall(b'{"v":1,"op":"unlock","node_id":"a"}')
        self.assertTrue(paused.taken.wait(5), "the accept loop never took the connection")
        self.assertEqual((quiet.accepted, events), (0, []), "taken off the socket, and not counted yet")
        self.quiet_once_released(quiet, paused.release, "an accepted connection was not counted yet")
        self.assertEqual([(e.get("event"), e.get("outcome")) for e in events], [("unlock", "ALLOW")],
                         "the ALLOW is not in before quiet() returned")
        self.assertEqual((quiet.accepted, quiet.finished), (1, 1))

    def test_quiet_holds_while_a_connection_is_pending_on_the_listener(self):
        """regalia-kms-8uuc.1 (a): a connection in the listener's BACKLOG is in neither counter, so
        a counters-only quiet() returns while it - and the event its answer records - are still on
        their way. serve's loop is out of accept() exactly while it processes the connection it
        just accepted (its caller, its limits): a connection arriving then waits in the backlog.
        Here the accept thread stands in for that loop, parked where the loop is: every accepted
        connection closed, the next accept not called. The counters say quiet; the listener does
        not, and quiet() holds until the parked accept takes the pending one and it too is done."""
        events = []
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        quiet = QuietListener(listener, self, events=lambda: len(events))
        port = listener.getsockname()[1]
        taken, release = threading.Event(), threading.Event()

        def acceptor():
            conn, _ = quiet.accept()
            conn.close()
            taken.set()
            release.wait()                        # parked: as serve's loop is while it is not in accept()
            conn2, _ = quiet.accept()
            conn2.close()

        thread = threading.Thread(target=acceptor, daemon=True)
        thread.start()
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
        self.assertTrue(taken.wait(5), "the accept thread never took its connection")
        self.assertEqual((quiet.accepted, quiet.finished), (1, 1), "the counters say quiet")
        c2 = socket.create_connection(("127.0.0.1", port), timeout=5)   # PENDING in the backlog: the
        self.assertEqual(quiet.accepted, 1, "c2 is in the backlog, not in the counters yet")  # accept thread is parked
        returned = []

        def waiter():
            quiet.quiet()
            returned.append(True)

        waiter_thread = threading.Thread(target=waiter, daemon=True)
        waiter_thread.start()
        time.sleep(0.5)                           # longer than PEER_QUIET_SETTLE: a counters-only quiet()
        self.assertEqual(returned, [], "quiet() returned while c2 was still pending on the listener")
        release.set()
        waiter_thread.join(PEER_QUIET_SECONDS + 5)    # join() returns None: is_alive() is what says it ended
        self.assertFalse(waiter_thread.is_alive(), "quiet() never returned")
        c2.close()
        self.assertEqual(returned, [True], "quiet() never returned")
        self.assertEqual((quiet.accepted, quiet.finished), (2, 2))


@unittest.skipUnless(os.environ.get("REGALIA_EXPECT_QEMU") == "1", "needs a guest built by e2e/unlock-boot-qemu.sh")
class OnQemu(tub.OnSwtpm):
    # the fixtures of OnSwtpm are reused, not its tests
    test_tpm_plus_one_peer_opens_the_disk_and_a_retired_image_a_stolen_disk_or_a_revoked_node_does_not = None
    test_systemd_cryptsetup_asks_the_client_answers_and_the_console_is_never_taken_away = None

    # The membership root the image trusts (#156): e2e/unlock-boot-qemu.sh builds the initrd with the TEST root of
    # tests/vectors/highwater-v1.json, whose private key is fixed there (make-highwater-v1.py); the chain on the
    # guest's ESP is signed with it (#66 B3)
    ROOT = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))

    def signed(self, manifest):
        """An envelope of `manifest`, signed by the root the image trusts."""
        from cryptography.hazmat.primitives import serialization
        public = self.ROOT.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        return {"manifest": manifest, "signature": {"signer": "root", "key": public,
                                                    "sig": self.ROOT.sign(membership.DOMAIN + membership.canonical(manifest)).hex()}}

    def setUp(self):
        self.assertTrue(os.path.exists(BOOT + "/disk.img"), "REGALIA_BOOT_DIR must hold the guest e2e/unlock-boot-qemu.sh built")
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "highwater-v1.json")) as f:
            vector_root = json.load(f)["root_public"]
        self.assertEqual(self.signed({})["signature"]["key"], vector_root, "the test root is not the vector's: the image would refuse the chain")
        self.keys = {}
        for node in "abc":                                  # a WG-BOOT and a WG-SERVICE pair each, as the manifest lists them
            for kind in ("boot", "service"):
                private = run(["wg", "genkey"], capture_output=True, text=True, check=True).stdout.strip()
                public = run(["wg", "pubkey"], input=private.encode(), capture_output=True, check=True).stdout.strip()
                self.keys[node, kind] = (private, base64.b64decode(public).hex())
        super().setUp()                                     # the three TPMs with their AKs, the manifest, the peers b and c
        self.image = BOOT + "/disk.img"
        self.disk = None                                    # the LUKS2 partition, through a loop device while the guest is off
        self.chain = None                                   # boot 1 has neither ESP membership nor a TPM anchor
        # regalia-kms-8uuc.2: every boot below shares this TPM, and each guest ended without TPM2_Shutdown counts a failed
        # try. It gets the product's own policy (tpm-lockout.sh: 32 tries, one forgiven every 600 s), as a commissioned
        # host has. The limit of 3 the boots ran under before was swtpm's default, never ours: three stopped guests
        # locked the TPM, and boot 8 failed or passed by a race. The count is never reset between boots.
        self.commission_lockout()
        # the guest's TPM is `a`: provisioned above through its socket, from here on QEMU's
        self.on("a", attest.tpm2, "shutdown", "-c")
        self.tpms.pop("a").stop()                           # returns once it has ended, so its state is free
        self.namespaces, self.processes = [], []
        self.addCleanup(self.teardown_network)
        self.network()

    def commission_lockout(self):
        """The product's lockout policy on the guest's TPM, set by the product's own command and read back."""
        done = self.on("a", lambda: run(["bash", LOCKOUT_TOOL, "--set"], input=LOCKOUT_TEST_AUTH + "\n", capture_output=True, text=True))
        self.assertEqual(done.returncode, 0, "tpm-lockout.sh --set failed on the guest's TPM: " + done.stderr)
        state = lockout_state(self.tcti["a"])
        self.record_lockout("commissioning", state)
        refused = lockout_refusal("commissioning", state)
        self.assertIsNone(refused, refused)

    def record_lockout(self, label, state):
        line = "%s: TPM lockout counter %d of %d (the test stops at %d)" % (
            label, state["TPM2_PT_LOCKOUT_COUNTER"], state["TPM2_PT_MAX_AUTH_FAIL"], LOCKOUT_ALARM)
        with open(os.path.join(BOOT, LOCKOUT_COUNTERS), "a") as f:
            f.write(line + "\n")
        print("    " + line, file=sys.stderr)

    def lockout_after(self, label):
        """The guest TPM's lockout state after boot `label`, read while the guest is off, and recorded. An end without
        TPM2_Shutdown is counted at the TPM's next start, which is this one, so the count includes the boot just ended.
        This start uses no protected object and ends in order: it adds no try, and forgives none."""
        with self.guest_tpm("swtpm-lockout-%s.log" % label) as tcti:
            state = lockout_state(tcti)
        self.record_lockout(label, state)
        return state

    def manifest(self, previous, **states):
        manifest = super().manifest(previous, **states)
        for node in manifest["nodes"]:
            node["wg_boot_pub"], node["wg_service_pub"] = self.keys[node["node_id"], "boot"][1], self.keys[node["node_id"], "service"][1]
        return manifest

    def site(self, node):
        return sitecfg.validate({
            "schema": sitecfg.SCHEMA, "site": "site-" + node, "host_ipv4": UNDERLAY[node], "kms_port": 8443, "ssh_port": 22,
            "client_cidrs": ["198.18.0.0/24"], "monitoring_cidrs": ["198.18.1.1/32"], "admin_cidrs": ["198.18.2.0/28"],
            "outbound": [{"name": "audit", "cidr": "198.18.3.1/32", "proto": "tcp", "port": 6514}],
            "time": {"nts": [{"name": "nts-a.lab", "cidrs": ["198.18.3.2/32"]}, {"name": "nts-b.lab", "cidrs": ["198.18.3.3/32"]}]},
            "boot_mesh": {"node_id": node, "interface": "wg-unlock", "listen_port": 51820, "address": TUNNEL[node], "unlock_port": 7443,
                          "nic_mac": GUEST_MAC, "prefix": 32, "gateway": None,
                          "peers": [{"node_id": p, "underlay": UNDERLAY[p], "address": TUNNEL[p]} for p in "abc" if p != node]},
            "service_mesh": None})

    # -- the network: a bridge and QEMU's tap in one namespace, each peer in its own --
    def ip(self, *argv, ns=None, stdin=None):
        done = run((["ip", "netns", "exec", ns] if ns else []) + list(argv), input=stdin, capture_output=True)
        self.assertEqual(done.returncode, 0, "%s: %s" % (" ".join(argv), done.stderr.decode(errors="replace")))
        return done.stdout

    def network(self):
        tag = "%d" % os.getpid()
        self.switch = "ru-sw-" + tag
        self.ip("ip", "netns", "add", self.switch)
        self.namespaces.append(self.switch)
        self.ip("ip", "link", "add", "br0", "type", "bridge", ns=self.switch)
        self.ip("ip", "link", "set", "br0", "up", ns=self.switch)
        self.ip("ip", "tuntap", "add", "tap0", "mode", "tap", ns=self.switch)
        self.ip("ip", "link", "set", "tap0", "master", "br0", "up", ns=self.switch)
        self.peer_ns, self.quiet = {}, {}
        for peer in ("b", "c"):
            ns = self.peer_ns[peer] = "ru-%s-%s" % (peer, tag)
            self.ip("ip", "netns", "add", ns)
            self.namespaces.append(ns)
            veth = "v%s%s" % (peer, tag[-8:])
            self.ip("ip", "link", "add", veth, "type", "veth", "peer", "name", "eth0", "netns", ns)
            self.ip("ip", "link", "set", veth, "netns", self.switch)
            self.ip("ip", "link", "set", veth, "master", "br0", "up", ns=self.switch)
            for argv in (["ip", "link", "set", "lo", "up"], ["ip", "link", "set", "eth0", "up"], ["ip", "addr", "add", UNDERLAY[peer] + "/32", "dev", "eth0"],
                         ["ip", "route", "add", "default", "dev", "eth0"], ["ip", "link", "add", "wg-unlock", "type", "wireguard"]):
                self.ip(*argv, ns=ns)
            cfg = self.site(peer)
            self.apply_wireguard(peer)
            for argv in (["ip", "addr", "add", TUNNEL[peer] + "/32", "dev", "wg-unlock"], ["ip", "link", "set", "wg-unlock", "up"],
                         ["ip", "route", "add", "10.89.0.0/24", "dev", "wg-unlock"]):
                self.ip(*argv, ns=ns)
            self.ip("nft", "-f", "-", ns=ns, stdin=firewall.render(cfg).encode())
            listener = self.listen_in(ns, TUNNEL[peer], cfg["boot_mesh"]["unlock_port"])
            self.addCleanup(listener.close)
            self.quiet[peer] = QuietListener(listener, self, events=lambda: len(self.events))
            threading.Thread(target=unlock.serve, args=(self.served[peer], self.quiet[peer]), daemon=True,
                             kwargs={"caller": lambda address, peer=peer, cfg=cfg: bootnet.caller_of(cfg, self.stores[peer].load())(address)}).start()

    def peers_quiet(self):
        """Every peer's accepted connections finished (QuietListener.quiet, bounded by
        PEER_QUIET_SECONDS), after the guest has ended: boot() waits for it before it returns, once
        for every boot (this boot's late answer must be in before its events are read), and the
        since = len(self.events) taken beside an answer still in flight would leave an earlier
        boot's late event in the next boot's slice (regalia-kms-8uuc.1). Taken at every since,
        immediately before it, in this class and OnQemuVerity's (which inherits it), as well."""
        for quiet in self.quiet.values():
            quiet.quiet()

    def apply_wireguard(self, peer):
        """The peer's WireGuard list under the manifest it holds now, with its key added in memory."""
        conf = bootnet.with_key(bootnet.peer_wg_conf(self.site(peer), self.stores[peer].load()), self.keys[peer, "service"][0])
        self.ip("wg", "syncconf", "wg-unlock", "/dev/stdin", ns=self.peer_ns[peer], stdin=conf.encode())

    def listen_in(self, ns, address, port):
        """A listening socket made inside a network namespace (a thread joins it, makes the socket, and ends)."""
        made = []

        def make():
            with open("/run/netns/" + ns) as f:
                os.setns(f.fileno(), os.CLONE_NEWNET)
            made.append(socket.create_server((address, port)))
        thread = threading.Thread(target=make)
        thread.start()
        thread.join()
        self.assertTrue(made, "no listener in " + ns)
        return made[0]

    def teardown_network(self):
        for process in self.processes:
            if process.poll() is None:
                process.kill()
        for ns in self.namespaces:
            pids = run(["ip", "netns", "pids", ns], capture_output=True, text=True).stdout.split()
            for pid in pids:
                try:
                    os.kill(int(pid), 9)
                except OSError:
                    pass
            run(["ip", "netns", "del", ns], capture_output=True)

    # -- the guest --
    def detach_loop(self, loop):
        # A freed loop name may now be in use for another image.
        attached = run(["losetup", "-n", "-O", "BACK-FILE", loop], capture_output=True, text=True).stdout.strip()
        if attached and os.path.realpath(attached) == os.path.realpath(self.image):
            cleanup_device(["losetup", "-d", loop], loop)

    def partition(self, *numbers):
        """Attach the powered-off guest's disk and return only partitions the host published."""
        loop = run(["losetup", "--find", "--show", "--partscan", self.image], capture_output=True, text=True, check=True).stdout.strip()
        self.addCleanup(self.detach_loop, loop)
        started = time.monotonic()
        settle = ["udevadm", "settle", f"--timeout={int(PARTITION_WAIT)}"]
        setup = [loop_probe(settle)]
        ready = [wait_for_partition(loop, number) for number in numbers]
        if any(appeared is None for _, appeared in ready):
            # One partition-table re-read per attachment, before any consumer opens a partition.
            setup.extend((loop_probe(["partx", "-u", loop]), loop_probe(settle)))
            ready = [wait_for_partition(loop, number) for number in numbers]
        elapsed = time.monotonic() - started
        paths = tuple(path for path, _ in ready)
        missing = [path for path, appeared in ready if appeared is None]
        if missing:
            self.fail(f"HOST LOOP PARTITION NOT READY: {', '.join(missing)} on {loop} "
                      f"after {elapsed:.2f} s (two waits of up to {PARTITION_WAIT:.1f} s per partition)\n"
                      + "\n".join(setup) + "\n" + loop_diagnostics(loop, paths))
        if len(setup) > 1 or elapsed >= 1.0:
            print(f"Host loop partitions {', '.join(paths)} appeared after {elapsed:.2f} s\n"
                  + "\n".join(setup), file=sys.stderr)
        return (loop, *paths)

    @contextmanager
    def attached_partitions(self, *numbers):
        started = time.monotonic()
        loop, *parts = self.partition(*numbers)
        waited = time.monotonic() - started
        try:
            yield (loop, *parts)
        except Exception as err:
            err.add_note(f"Host loop {loop}, partitions {', '.join(parts)} (setup took {waited:.2f} s):\n"
                         + loop_diagnostics(loop, parts))
            raise
        finally:
            self.detach_loop(loop)

    def esp(self, named, image="e2e"):
        """Puts exactly these credentials ({name: bytes}) in the ESP's loader/credentials, as <name>.cred, and
        `image` (<image>.efi of REGALIA_BOOT_DIR, signed by e2e/unlock-boot-qemu.sh) as the one boot image, and
        the membership chain (self.chain, #66 B3) at EFI/regalia/membership.json once enrolled.
        Returns the credential files as systemd-stub will read them."""
        with self.attached_partitions(1) as (_, part):
            mnt = self.d + "/esp"
            os.makedirs(mnt, exist_ok=True)
            mount = run(["mount", "-t", "vfat", part, mnt], capture_output=True, text=True)
            if mount.returncode:
                self.fail(f"HOST ESP MOUNT FAILED: {part}, mount rc={mount.returncode} "
                          f"stderr: {mount.stderr.strip() or '(empty)'}")
            try:
                where = mnt + "/loader/credentials"
                for name in os.listdir(where):
                    os.unlink(os.path.join(where, name))
                files = {name + ".cred": content for name, content in named.items()}
                for name, content in files.items():
                    with open(os.path.join(where, name), "wb") as f:
                        f.write(content)
                shutil.copyfile("%s/%s.efi" % (BOOT, image), mnt + "/EFI/BOOT/BOOTX64.EFI")
                # Update the installer's path too, when the disk has one (the entry's loader, #61 K61V-4).
                if os.path.isdir(mnt + "/EFI/Linux"):
                    shutil.copyfile("%s/%s.efi" % (BOOT, image), mnt + "/EFI/Linux/e2e.efi")
                chain_path = Path(mnt) / bootcreds.CHAIN_ON_ESP
                if self.chain is None:
                    chain_path.unlink(missing_ok=True)
                else:
                    chain_path.parent.mkdir(parents=True, exist_ok=True)
                    chain_path.write_bytes(membership.canonical(self.chain))
            finally:
                unmounted = run(["umount", mnt], capture_output=True).returncode == 0
            self.assertTrue(unmounted, "the ESP did not unmount")
        return files

    def boot(self, label, credentials=None, enrol_disk=None, recovery=False, timeout=None, smbios=None, smbios_strings=(), image="e2e",
             watch=None, nvram=None, recovery_delay=1, extra_disks=(), hot_disk=None, stop_when=None):
        """One boot of the guest under OVMF, to power-off, with `credentials` and `image` on its ESP. Returns what its
        console said. With `recovery`, the recovery key is typed whenever the console asks for a passphrase; when it is
        a function of (console so far, seconds since start), only once that says so (and what it returns, when that is
        bytes, is typed instead). The console settles for `recovery_delay` seconds before input.
        `watch`, a function of the same, is
        called as the console grows (to change the network under the guest), and the times it returned true are kept in
        self.watched. `extra_disks` are there from the start; `hot_disk` only once self.plug_in_hot_disk() is called."""
        self.on_esp = self.esp(credentials or {}, image)
        # the firmware's variables: fresh for every boot, or with `nvram` one store kept from boot to boot (a host's
        # NVRAM, where the installer's firmware entry stays: #61 K61V-4)
        variables = "%s/vars-%s.fd" % (self.d, nvram or label)
        if not (nvram and os.path.exists(variables)):
            shutil.copyfile(OVMF + "/OVMF_VARS_4M.fd", variables)
        kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
        timeout = timeout or (600 if kvm else 2400)
        ctrl = os.path.join(os.path.dirname(self.socks["a"]), "a.ctrl")
        if os.path.exists(ctrl):
            os.unlink(ctrl)
        # regalia-a0y's cause was in this swtpm's log at level 20 (an answered PCR_Extend, then CMD_CANCEL_TPM_CMD): written in
        # self.d (under /tmp, where swtpm's AppArmor profile lets it write), then kept beside the boot's console
        tpm_log = "%s/swtpm-%s.log" % (self.d, label)
        tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=%s/tpm-a" % self.d, "--ctrl", "type=unixio,path=" + ctrl,
                                "--log", tpmdiag.log_arg(tpm_log)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.processes.append(tpm)
        for _ in range(100):
            if os.path.exists(ctrl):
                break
            time.sleep(0.1)
        argv = ["ip", "netns", "exec", self.switch, "qemu-system-x86_64", "-machine", "q35,accel=" + ("kvm" if kvm else "tcg"),
                "-cpu", "host" if kvm else "max", "-m", "1536", "-smp", "2", "-display", "none", "-no-reboot", "-serial", "stdio",
                "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=%s/OVMF_CODE_4M.fd" % OVMF,
                "-drive", "if=pflash,format=raw,unit=1,file=" + variables,
                # The guest's disk is the first boot option, whatever OVMF would order: ubuntu-26.04's (fresh variables, a
                # virtio NIC) tried PXE and HTTP boot first, about 60 s each, and boot 1 asked after 158 s (regalia-oiq)
                "-drive", "file=%s,format=raw,if=none,id=boot" % self.image, "-device", "virtio-blk-pci,drive=boot,bootindex=0",
                "-netdev", "tap,id=n0,ifname=tap0,script=no,downscript=no", "-device", "virtio-net-pci,netdev=n0,mac=%s" % GUEST_MAC,
                "-chardev", "socket,id=chrtpm,path=" + ctrl, "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0"]
        if enrol_disk:
            argv += ["-drive", "file=%s,format=raw,if=virtio" % enrol_disk]
        for extra in extra_disks:
            argv += ["-drive", "file=%s,format=raw,if=virtio" % extra]
        if hot_disk:
            # QEMU opens the image now and gives the guest a free hotplug port (q35's root bus takes no hotplug), and no disk
            self.monitor = os.path.join(os.path.dirname(self.socks["a"]), "qmp.sock")
            argv += ["-drive", "file=%s,format=raw,if=none,id=hot" % hot_disk, "-device", "pcie-root-port,id=hotport,chassis=1",
                     "-qmp", "unix:%s,server=on,wait=off" % self.monitor]
        for name, content in sorted((smbios or {}).items()):        # SMBIOS type 11: a channel the firmware owns
            path = "%s/smbios-%s-%s" % (self.d, label, name)
            with open(path, "w") as f:
                f.write("io.systemd.credential.binary:%s=%s" % (name, base64.b64encode(content).decode()))
            argv += ["-smbios", "type=11,path=" + path]
        for n, string in enumerate(smbios_strings):                  # SMBIOS type 11 strings as they are, e.g. for systemd-stub
            path = "%s/smbios-%s-string-%d" % (self.d, label, n)
            with open(path, "w") as f:
                f.write(string)
            argv += ["-smbios", "type=11,path=" + path]
        qemu = None
        said, answered, started = b"", 0, time.monotonic()
        deadline, self.prompted_after, self.watched = started + timeout, None, []
        # Whatever ends the loop (a QEMU that fails to start, or a watch or stop_when that raises, included), the guest is
        # killed and its TPM stopped before boot() returns or raises. A QEMU that outlives its wait raises out of here alive,
        # so a caller that rewrites a disk image (boot 7b-plant restores the real volume's UUID) checks that no process of the
        # test is still running.
        try:
            qemu = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.processes.append(qemu)
            with open("%s/console-%s.log" % (BOOT, label), "wb") as log:
                while True:
                    ready, _, _ = select.select([qemu.stdout], [], [], 1)
                    if ready:
                        chunk = os.read(qemu.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        said += chunk
                        log.write(chunk)
                        log.flush()
                        prompts = len(PROMPT.findall(said))
                        if prompts and self.prompted_after is None:
                            self.prompted_after = time.monotonic() - started
                        elapsed = time.monotonic() - started
                        text = said.decode(errors="replace") if watch or callable(recovery) or stop_when else ""   # what boot() returns
                        if watch and watch(text, elapsed):
                            self.watched.append(elapsed)
                        if stop_when and stop_when(text, elapsed):
                            qemu.terminate()
                            said += b"\n[the test stopped the guest after live in-initrd refusal evidence]\n"
                            break
                        typed = recovery and prompts > answered and (recovery is True or recovery(text, elapsed))
                        if typed:
                            answered = prompts
                            time.sleep(recovery_delay)
                            qemu.stdin.write((typed if isinstance(typed, bytes) else tub.RECOVERY) + b"\n")
                            qemu.stdin.flush()
                    elif qemu.poll() is not None:
                        break
                    if time.monotonic() > deadline:
                        qemu.kill()
                        said += b"\n[the test's time limit of %d s was reached: the guest was killed]\n" % timeout
                        break
        finally:
            # the TPM is stopped even if QEMU does not end within the wait, and that timeout still raises and fails the boot
            try:
                if qemu is not None:
                    if qemu.poll() is None:
                        qemu.kill()
                    qemu.wait(30)
            finally:
                tpm.terminate()
                tpm.wait(30)
        # the TPM's log and its count first: peers_quiet() below can fail the boot, and they are what it is diagnosed from
        if os.path.exists(tpm_log):
            shutil.copyfile(tpm_log, "%s/swtpm-%s.log" % (BOOT, label))      # e2e/unlock-boot-qemu.sh keeps it
        lockout = self.lockout_after(label)                                  # judged below, once the console is printed
        self.peers_quiet()              # the guest and its TPM have ended: this boot's late answer (recorded by the
                                        # peer's serve threads, not by the guest) must be in BEFORE this boot's events
                                        # are read - a since = len(self.events) taken beside an answer still in flight
                                        # would leave it for the NEXT boot's slice (regalia-kms-8uuc.1). The callers'
                                        # own peers_quiet() before each since stay: they bound the reads there too
        text = said.decode(errors="replace")
        fault = host_tpm_fault(text)
        if fault:
            # a distinct outcome, never retried in silence: the boots share one TPM and one disk, so a boot run again
            # is not the same boot; the shell runner counts these and says so (e2e/unlock-boot-qemu.sh)
            print("\nHOST TPM EMULATION FAULT (regalia-a0y) in boot %s: %s" % (label, fault), file=sys.stderr)
            self.fail("boot %s: HOST TPM EMULATION FAULT (regalia-a0y): the firmware could not measure (%s); the host's "
                      "QEMU/swtpm, not the product. The job runs on ubuntu-24.04 for this reason (.github/workflows/ci.yml)"
                      % (label, fault))
        print("\n----- boot %s (%s): %d lines of console; the lines that matter:" % (label, "KVM" if kvm else "TCG", text.count("\n")), file=sys.stderr)
        for line in text.splitlines():
            if line.strip() == NOSHELL_MARK + " initrd=none":       # one a second: said once, below
                continue
            if re.search(r"REGALIA-E2E|regalia-unlock|wg-boot|Please enter|time limit|cryptsetup\[", line):
                print("    " + line.strip()[:300], file=sys.stderr)
        print("    %s: %d lines, saying %s" % (NOSHELL_MARK, text.count(NOSHELL_MARK), sorted(set(noshell_verdicts(text)))), file=sys.stderr)
        refused = lockout_refusal("boot " + label, lockout)
        self.assertIsNone(refused, refused)
        # every boot that reached the running host, whoever opened its root: a copy left behind showed up in some boots only.
        # Asked here, so that no boot, nor one added later, goes without. It is not enough to ask when the report has the
        # copy's line: a report without it fails. A kernel message can cut a line, so either line says the host was reached
        if re.search(r"REGALIA-E2E-ROOT-(?:UP|HEADER) ", text):
            header_copy_gone(self, text)
        return text

    def plug_in_hot_disk(self):
        qmp(self.monitor, ("device_add", {"driver": "virtio-blk-pci", "id": "hotdisk", "drive": "hot", "bus": "hotport"}))

    def enrolment_disk(self, local, wg_private, extra=None):
        """The second disk of the enrolment boot: what the running guest seals to its own TPM (and `extra`, {name:
        bytes}, what e2e/lib/boot-guest/e2e-enrol acts on when it is there: esp-partuuid, chrony.conf)."""
        image, mnt = self.d + "/enrol.img", self.d + "/enrol"
        with open(image, "wb") as f:
            f.truncate(16 * 1024 * 1024)
        os.mkdir(mnt)
        self.addCleanup(lambda: run(["umount", mnt], capture_output=True))     # if a failure leaves it mounted
        for argv in (["mkfs.ext4", "-q", image], ["mount", "-o", "loop", image, mnt]):
            self.assertEqual(run(argv, capture_output=True).returncode, 0, argv)
        with open(BOOT + "/initrd.pub", "rb") as f:
            initrd_public = f.read()
        for name, content in (("local.bin", local), ("wg-boot.key", wg_private.encode() + b"\n"), ("initrd.pub", initrd_public),
                              *sorted((extra or {}).items())):
            with open(os.open("%s/%s" % (mnt, name), os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
                f.write(content)
        self.assertEqual(run(["umount", mnt], capture_output=True).returncode, 0)
        return image, mnt

    # -- the plant boots (regalia-kms-8uuc): a guest whose ONLY disk carrying the enrolled root UUID is a plant --
    # The real disk's UUID is displaced (set to another) while the guest is off, so its by-uuid link - still named in
    # the site document - resolves to the plant. It is restored (and asserted) after each boot. Each host loop is
    # opened and closed around the boot: the guest owns the disk image for the whole boot, so no host loop may stay
    # open across self.boot.

    def root_uuid(self, part):
        """The partition's LUKS2 UUID (lowercase), read while its host loop is open."""
        return run(["cryptsetup", "luksUUID", part], check=True, capture_output=True, text=True).stdout.strip().lower()

    def set_root_uuid(self, part, uuid):
        """Set the partition's LUKS2 UUID to `uuid`, with `cryptsetup luksUUID`. Never while a guest may still have the disk."""
        self.no_guest_left()
        run(["cryptsetup", "luksUUID", "--batch-mode", "--uuid", uuid, part], check=True, capture_output=True)
        self.assertEqual(self.root_uuid(part), uuid.lower())

    def no_guest_left(self):
        """boot() may raise with a QEMU still alive: a caller that rewrites the disk image checks first (as boot 7b-plant does)."""
        alive = [p.args[0] for p in self.processes if p.poll() is None]
        self.assertEqual(alive, [], "a guest or its TPM outlived its wait: the image is not rewritten under it")

    def restore_root_uuid(self, original):
        """Put the real root's UUID back to `original` (idempotent: a cleanup after the boot's finally already
        restored it just re-reads it), and assert that BOTH header copies carry it, from their raw bytes."""
        with self.attached_partitions(6) as (_, part):
            if self.root_uuid(part) != original.lower():
                self.set_root_uuid(part, original)
            self.assertEqual(self.root_uuid(part), original.lower())
            with open(part, "rb") as f:
                head = f.read(2 * luks2edit.MAX_HEADER)      # both copies, whatever size the header states
            self.assertEqual(header_uuid_copies(head), [original.lower()] * 2, "a header copy does not carry the real disk's UUID after the restore")

    def plant_var(self, image, data_offset, owner, passphrase=None):
        """The plant's data segment: a small ext4 (the marker file PLANT_MARKER set to `owner`) written at
        `data_offset` of the plant image as it is, or, with `passphrase`, through the mapping it opens (a plant whose
        segment is really encrypted: plaintext written under it would decrypt to noise). The report's
        REGALIA-E2E-VAROWNER line then says whose data is mounted. Only the ext4's head is written (its superblock and the
        marker, at the front); the rest of the segment stays as the image's (the mount reads the superblock's own size, not the device's)."""
        data, mnt, ext_size = self.d + "/plant-data.img", self.d + "/plantmnt", 16 * 1024 * 1024
        with open(data, "wb") as f:
            f.truncate(ext_size)
        os.makedirs(mnt, exist_ok=True)               # two plants carry a marker: the second call finds it there
        self.addCleanup(lambda: run(["umount", mnt], capture_output=True))   # if a failure left it mounted
        self.addCleanup(lambda: os.rmdir(mnt) if os.path.isdir(mnt) else None)
        run(["mkfs.ext4", "-q", data], check=True, capture_output=True)
        run(["mount", "-o", "loop", data, mnt], check=True, capture_output=True)
        # the marker's parent is not on a fresh ext4 (it has only /lost+found): make it, or the O_CREAT raises
        os.makedirs(os.path.dirname(mnt + "/" + PLANT_MARKER), exist_ok=True)
        with open(os.open(mnt + "/" + PLANT_MARKER, os.O_WRONLY | os.O_CREAT, 0o644), "wb") as f:
            f.write(owner.encode() + b"\n")
        self.assertEqual(run(["umount", mnt], capture_output=True).returncode, 0)
        if passphrase is None:
            with open(data, "rb") as src, open(image, "r+b") as dst:
                dst.seek(data_offset)
                shutil.copyfileobj(src, dst, ext_size)
            return
        name = "regalia-e2e-plant"
        run(["cryptsetup", "open", "--type", "luks2", "--key-file", "-", image, name], input=passphrase, check=True, capture_output=True)
        try:
            with open(data, "rb") as src, open("/dev/mapper/" + name, "r+b") as dst:
                shutil.copyfileobj(src, dst, ext_size)
        finally:
            run(["cryptsetup", "close", name], check=True, capture_output=True)

    def build_plants(self, luks_uuid):
        """The three plants, from the real root partition 6 (read while the guest is off): (a) a fresh LUKS2 with the
        enrolled UUID and an attacker's own passphrase; (b) the real header with the data segment's cipher edited to
        the kernel's pass-through (the checksums recomputed); (c) the real header unmodified. Each is a raw disk the
        boot attaches as a second virtio disk, the SAME size as the real volume: each plant displaces that volume for
        its boot, so a plant that is not as large as the thing it replaces would be a different, smaller volume. The
        LUKS2 header is two 16 KiB copies beside the keyslots area, and the data segment (offset 16 MiB, size dynamic)
        runs to the end of the volume - so each plant's (copied or own) segment maps to the plant's full size."""
        with self.attached_partitions(6) as (_, part):
            meta = unlock.luks_meta(part, run)
            # the segment's offset and size are decimal strings in the LUKS2 JSON (the uint64 convention); int() them
            offset = int(meta["segments"]["0"]["offset"])
            with open(part, "rb") as f:
                header = f.read(offset)
                volume_size = f.seek(0, os.SEEK_END)   # the plant is as large as the volume it displaces (stat says 0 for a block device)
        for name in ("plant-own-passphrase", "plant-null-cipher", "plant-unmodified"):
            with open(self.d + "/" + name + ".img", "wb") as f:
                f.truncate(volume_size)
        # (a): a fresh LUKS2 carrying the enrolled UUID, with the installer's flags (deploy/baremetal/image/install-host.sh,
        # step 5) but for the KDF. Its keyslot 0 is the attacker's own passphrase, the marker's ext4 inside. (--label
        # regalia-root: an attacker may set any label, and it is what the recovery prompt names the disk by.) The KDF is
        # pbkdf2 at 1000 iterations, not argon2id, because this passphrase is TYPED in the guest, where argon2id would take
        # minutes and most of its memory: e2e/unlock-boot-qemu.sh converts the real volume's keyslot for the same reason.
        # Which KDF is not part of the shape the guard checks: cmd/regalia-unlock/rootheader.go:35-41 lists the fields LUKS2
        # requires of each, and lines 203-211 hold a keyslot to its own KDF's list, no more. So the guard accepts
        # this plant as it accepts the installer's volume, and only 8uuc's identity check could refuse it.
        run(["cryptsetup", "luksFormat", "--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512",
             "--sector-size", "512", "--offset", "32768", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
             "--uuid", luks_uuid, "--label", "regalia-root", "--batch-mode", "--key-file", "-",
             self.d + "/plant-own-passphrase.img"],
            input=PLANT_PASSPHRASE, check=True, capture_output=True)
        own = unlock.luks_meta(self.d + "/plant-own-passphrase.img", run)
        self.plant_var(self.d + "/plant-own-passphrase.img", int(own["segments"]["0"]["offset"]), PLANT_OWNER, PLANT_PASSPHRASE)
        # (b): the real header, the data segment's cipher edited to the pass-through, the marker's ext4 in plaintext
        with open(self.d + "/plant-null-cipher.img", "r+b") as f:
            f.write(luks2edit.edit_segment_cipher(header, PLANT_NULL_CIPHER)[0])
        self.plant_var(self.d + "/plant-null-cipher.img", offset, PLANT_OWNER)
        # (c): the real header unmodified, the data segment garbage (the key opens it; the data decrypts to noise)
        with open(self.d + "/plant-unmodified.img", "r+b") as f:
            f.write(header)
            f.seek(offset)
            f.write(os.urandom(1024 * 1024))
        return {"a": self.d + "/plant-own-passphrase.img",
                "b": self.d + "/plant-null-cipher.img",
                "c": self.d + "/plant-unmodified.img"}

    def plant_boot(self, label, plant, credentials, reference, real_pin, recovery, expect):
        """One plant boot: the real root's enrolled UUID put back if an earlier boot left it displaced, then displaced (host
        loop, before), the plant attached as the second disk, the boot run, the real UUID restored in both header copies
        (host loop, after), and `expect`'s outcome asserted. The observed outcome - which disk was pinned, whether the
        attach made a mapping, whether the key was given, whose data is on /var, the peers' decisions - is printed, so a
        failure says what actually happened. `expect` is one of:
        - "unsafe"  (7c, the (a) plant): a STRICT EXPECTED FAILURE tied to regalia-kms-8uuc. The plant is a fresh LUKS2
          of the shape the guard accepts (its keyslot's KDF differs from the installer's, which the guard does not
          check), so the only thing that could refuse it is the identity check 8uuc adds.
          This boot asserts the UNSAFE outcome positively - the pin names the plant, the
          attach ran and made a mapping, the attacker's data is on /var - so it FAILS LOUDLY the day the safe
          outcome is observed (the identity check lands) and the expectation is flipped. It records an "expected
          failure: regalia-kms-8uuc: 7c-..." line (repeated in the run summary).
        - "refused" (7d, the (b) plant): a PLAIN PASS. The plant is the real header with the data segment's cipher
          edited to the pass-through; the shape guard refuses it before attach (naming the cipher field). The plant
          carries the real peer tokens; what keeps the client from asking a peer is that its unit requires the pin
          unit, which refuses. The guest is STOPPED at the refusal (stop_when, as boot 7b-plant does), and what is claimed is
          what was seen up to there: the refusal, the mapping absent, no key, no attach, no attempt at the
          peers ended before the refusal, and no ALLOW recorded by a peer. A client that was faster fails the boot.
        - "noise"   (7e, the (c) plant): a PLAIN PASS of the accepted denial-of-service residual. The plant is the
          unmodified real header, so the guard passes and the copied tokens work: the peer releases the key, the
          mapping is made, its slave is the plant - but the data decrypts to noise, udev never calls the mapping ready,
          and the initrd waits for it with no limit: /var is never mounted (denial of service, not a chosen /var). The
          guest does not end by itself: it is STOPPED once that wait has lasted PLANT_WAIT seconds past the mapping, and
          noise_held_at_the_wait judges it.
        Returns the console. That no shell was offered is NOT judged here: the caller does, by both witnesses, right after
        each plant boot, as after every boot()."""
        self.reference = reference
        self.peers_quiet()
        since = len(self.events)
        # the enrolled UUID is the one boot 2 pinned the real disk by, not what the disk says now: an earlier plant boot whose
        # restore did not happen left the displaced one, and it is put back before anything else
        enrolled = real_pin["device"].rpartition("/")[2].lower()
        # an image that was ALREADY displaced when this run enrolled it: the true UUID is unknown here, and displacing it
        # would change nothing
        self.assertNotEqual(enrolled, PLANT_DISPLACED_UUID, "this run enrolled a disk that already carried the displaced UUID")
        with self.attached_partitions(6) as (_, part):
            if self.root_uuid(part) == PLANT_DISPLACED_UUID:
                self.set_root_uuid(part, enrolled)
            original = self.root_uuid(part)
        self.assertEqual(original, enrolled, "the real disk does not carry the enrolled UUID")
        self.addCleanup(self.restore_root_uuid, original)
        with self.attached_partitions(6) as (_, part):
            self.set_root_uuid(part, PLANT_DISPLACED_UUID)
        refusal = "root volume unlock refused: LUKS2 header shape: segment cipher is not aes-xts-plain64"

        def refusal_recorded(text, _elapsed):
            # and the no-shell recorder has written a whole line: a guest stopped before its first one could not be judged
            return refusal in text and in_initrd_root_mapping(text) == "absent" and bool(noshell_verdicts(text))

        def wait_recorded(text, _elapsed):
            # as above: with a whole line of the recorder after the mapping
            return root_device_wait(text) >= PLANT_WAIT and bool(noshell_verdicts(text.partition(ROOT_MAPPED)[2]))
        try:
            said = self.boot(label, credentials, recovery=recovery, extra_disks=(plant,),
                             stop_when={"refused": refusal_recorded, "noise": wait_recorded}.get(expect))
        finally:
            self.restore_root_uuid(original)
        # the observed outcome, named, so a failure says what actually happened. "mapped" is the attach having
        # succeeded (the verified-mapping line, rootpin.go); "owner" is whose data e2e-report read from /var (None
        # when the boot ended in the initrd, before the report ran).
        pin = pinned_root_device(said)
        gave = "regalia-unlock: gave the key" in said
        mapped = "regalia-unlock: verified root mapping" in said
        owner = var_owner(said)
        events = [(e.get("event"), e.get("outcome")) for e in self.events[since:]]
        print("plant boot %s: pinned=%s gave-key=%s mapped=%s var-owner=%s events=%s" % (
            label, pin, gave, mapped, owner, events), file=sys.stderr)
        # which disk was pinned: the plant is the ONLY one carrying the enrolled UUID (the real disk's was displaced),
        # so the pin - present in every case, the pin unit runs before the attach and the agent - names the plant. A
        # pin of the real disk would mean the displacement did not take and this is not the plant boot the test
        # set out to run.
        self.assertIsNotNone(pin, "%s: the root device was not pinned: the boot did not reach the pin unit" % label)
        self.assertNotEqual(pin["rdev"], real_pin["rdev"],
                            "%s: the pin names the REAL disk (rdev %s), not the plant: the displacement did not take"
                            % (label, real_pin["rdev"]))
        if expect == "unsafe":
            # 7c: the recorded expected failure, printed so the run summary can repeat it. This boot is the finding:
            # on today's main the plant opens, and the only thing that would stop it is 8uuc's identity check.
            print("expected failure: regalia-kms-8uuc: %s - the plant's own passphrase (typed) opens the planted root "
                  "as /var; the identity check that would refuse it is not in place yet, so this boot asserts the "
                  "UNSAFE outcome and fails loudly (to be flipped) when the safe one is observed" % label, file=sys.stderr)
            self.assertIn("regalia-unlock: attaching root from", said, "%s: the plant was not attached" % label)
            self.assertIn("regalia-unlock: verified root mapping", said, "%s: the root mapping was not made" % label)
            self.assertEqual(owner, PLANT_OWNER, expected_failure_reason(label, owner))
        elif expect == "refused":
            # 7d: the shape guard's refusal, naming the cipher field, recorded with the mapping absent (rootpin.go), before
            # cryptsetup runs. The guest was stopped there, so the initrd's own reboot is not awaited, and "no peer released
            # the key" is about the time up to the stop: the console's order and the peers' own events, both below.
            self.assertIn("[the test stopped the guest after live in-initrd refusal evidence]", said,
                          "%s: the guest was not stopped at the refusal of the null-cipher plant (no refusal, or no recorder's line)" % label)
            self.assertEqual(in_initrd_root_mapping(said), "absent",
                             "%s: the refusal was not recorded with the root mapping absent" % label)
            refused_before_any_attempt(self, said, refusal)
            self.assertNotIn("regalia-unlock: gave the key", said, "%s: the key was given (unsafe)" % label)
            self.assertNotIn("regalia-unlock: attaching root from", said, "%s: the attach ran (unsafe)" % label)
            self.assertNotIn("regalia-unlock: verified root mapping", said,
                             "%s: the root mapping is present: the plant was attached (unsafe)" % label)
            self.assertNotIn("REGALIA-E2E-ROOT-UP root=yes", said, "%s: root came up (unsafe)" % label)
            self.assertNotIn(("unlock", "ALLOW"), events, "%s: a peer released the key (unsafe)" % label)
            self.assertNotEqual(owner, PLANT_OWNER, "%s: the attacker's data is on /var (unsafe)" % label)
        else:
            # 7e: the accepted residual. The unmodified header is the installer's shape, so the guard passes and the
            # copied peer tokens work: a peer releases the key, the mapping is made, and its backing slave is the
            # plant (the verified line names the pinned rdev). The data decrypts to noise, so the device /var is mounted
            # from never becomes ready and the initrd waits for it - denial of service, not a chosen /var - and the
            # attacker's data is never on /var. (This is the residual the design accepts: the noise is mapped, but it is
            # not the attacker's filesystem.)
            self.assertIn("regalia-unlock: gave the key", said, "%s: the key was not given: the plant was not opened" % label)
            self.assertIn(("unlock", "ALLOW"), events,
                          "%s: no peer released the key: the plant's copied tokens did not work" % label)
            noise_held_at_the_wait(self, said, pin["rdev"])
        return said

    def esp_proof(self, said):
        """Verify the shipped mount against partition 1 of the host-side disk image."""
        esp = esp_mount(said)
        self.assertIsNotNone(esp, "no REGALIA-E2E-ESP line")
        self.assertEqual((esp["mount"], esp["target"], esp["type"], esp["modules-tree"]),
                         ("ok", "/efi", "vfat", "absent"), esp)
        disk_esp = run(["sfdisk", "--part-uuid", self.image, "1"],
                      capture_output=True, text=True, check=True).stdout.strip().lower()
        self.assertTrue(disk_esp, "the disk's ESP partition has no PARTUUID")
        self.assertEqual(esp["partuuid"].lower(), disk_esp, esp)
        self.assertEqual(set(esp["options"].split(",")), {"rw", "nosuid", "nodev", "noexec", "relatime"}, esp)
        self.assertTrue({"fmask=0077", "dmask=0077"} <= set(esp["super-options"].split(",")), esp)
        self.assertEqual(esp["probe"], "ok", esp)
        self.assertEqual(esp["boot-competing"], "absent", esp)
        print("boot proof: ESP", esp, file=sys.stderr)

    def test_a_host_boots_through_a_peer_and_with_no_peer_it_asks_for_the_recovery_key(self):
        # boot 1, ENROLMENT: nothing is enrolled and no credential is given. The client has no configuration and
        # gives nothing, the console asks, the recovery key opens the volume (PoC 6.5: the manual path needs no
        # peer and no credential), and the running guest seals the two boot credentials to its own TPM and
        # reports the PCRs this image boots with.
        local = os.urandom(32)
        image, mnt = self.enrolment_disk(local, self.keys["a", "boot"][0])
        said = self.boot("1-enrolment", enrol_disk=image, recovery=True)
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertRegex(said, PROMPT.pattern.decode())
        for unit, diagnostic in (
            ("boot-render", "no site credential: expected pre-genesis skip"),
            ("wg-boot", "regalia-wg-boot: expected pre-genesis skip"),
            ("unlock", "regalia-unlock: expected pre-genesis skip"),
        ):
            with self.subTest(pre_genesis_unit=unit):
                journal = initrd_unit(self, said, unit)
                self.assertIn(diagnostic, journal, f"{unit} did not skip before credential setup")
                self.assertNotRegex(journal, r"Failed (?:with result|to start|to set up credentials)|243/CREDENTIALS")
        print("boot 1: the console asked %.0f s after the guest started" % self.prompted_after, file=sys.stderr)
        self.assertLess(self.prompted_after, 120)
        self.assertIn("REGALIA-E2E-ENROLLED", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        header_copy_gone(self, said)                 # opened with the recovery key, by the label
        self.esp_proof(said)
        self.assertEqual(run(["mount", "-o", "loop,ro", image, mnt], capture_output=True).returncode, 0)
        def text(name):
            with open("%s/%s" % (mnt, name)) as f:
                return "".join(f.read().split())
        sealed = {name: text(name) for name in ("unlock-local.cred", "wg-boot.cred")}
        pcrs = {str(i): text("pcr%d" % i).lower() for i in (7, 11, 12)}
        self.assertEqual(run(["umount", mnt], capture_output=True).returncode, 0)
        # sealed to PCR 7 and to the image's signed PCR 11 policy: systemd's key type for the TPM with a public key
        self.assertEqual(unlock.local_key_type(sealed["unlock-local.cred"]), "tpm2-with-public-key")
        print("the guest's PCRs once booted: 7=%s 11=%s 12=%s" % (pcrs["7"], pcrs["11"], pcrs["12"]), file=sys.stderr)
        # MEASURED BOOT: the stub and systemd measured what the build record says, and an empty ESP left PCR 12 alone
        with open(BOOT + "/e2e.record.json") as f:
            record = json.load(f)
        # the image's own command line (signed, in PCR 11) stops systemd importing any credential, from any source
        with open(BOOT + "/e2e.efi", "rb") as f:
            cmdline = dict(uki.sections(f.read()))[".cmdline"].decode()
        self.assertIn("systemd.import_credentials=no", cmdline.split())
        self.assertEqual(pcrs["11"], record["pcr11"]["system"])
        self.assertEqual(pcrs["12"], espcreds.ZERO)

        # the peers take the guest's PCR 7, the image's PCR 11 per phase and the PCR 12 of the host's credentials
        # as reference, and each gives a path its half
        firmware = self.reference["tpm_firmware_version"]          # (the reference is replaced below; its firmware stays)

        with open(BOOT + "/e2e-old.record.json") as f:
            older = json.load(f)                                    # the second signed image of the same build (#135)
        self.assertNotEqual(older["pcr11"], record["pcr11"])

        def reference(pcr12, images=(("e2e", record),)):
            # an accepted set per image, as measurements.bind() gives it: PCR 7 and 12 in every phase, PCR 11 per phase
            return {"accepted": [{"label": label, "tpm_firmware_version": firmware,
                                  "pcrs": {"7": pcrs["7"], "12": pcr12}, "phases": {phase: {"11": built["pcr11"][phase]} for phase in attest.PHASES}}
                                 for label, built in images]}
        with self.attached_partitions(6) as (_, self.disk):          # regalia-root: install-host.sh's sixth partition
            for peer in ("b", "c"):
                enrolment = unlock.Enrolment("a")
                wrapped = unlock.contribute(self.contributions[peer], self.m1, peer, "a", enrolment.public, enrolment.fingerprint)
                epoch, secret = enrolment.open(wrapped, peer)
                unlock.enrol_path(self.disk, "a", peer, epoch, local, sealed["unlock-local.cred"], secret, tub.RECOVERY, run)
            del local, secret
            self.assertTrue(unlock.judge_tokens(unlock.luks_meta(self.disk, run), "a", ["b", "c"])[0])
            luks_uuid = run(["cryptsetup", "luksUUID", self.disk], check=True, capture_output=True, text=True).stdout.strip().lower()

        # what the host gives its initrd from now on, as system credentials (on a host: on the ESP, written
        # after each accepted manifest; the image itself is unchanged)
        cfg = self.site("a")
        device = "/dev/disk/by-uuid/" + luks_uuid
        credentials = {
            "regalia.unlock-local": sealed["unlock-local.cred"].encode() + b"\n", "regalia.wg-boot-key": sealed["wg-boot.cred"].encode() + b"\n",
            # the one measured file of the host's own (#66 B3): its site; the rest the initrd renders from the chain
            "regalia.site": bootcreds.site_document(cfg, device)}

        expected = espcreds.record({name + ".cred": content for name, content in credentials.items()})

        self.enrol_membership()

        # C3 (regalia-kms-dc7): once regalia.site.cred exists, an invalid one MUST REFUSE and never fall back
        # to LABEL=regalia-root. Neither unattended unlock nor a label-fallback console prompt may open root.
        bad_site = dict(credentials, **{"regalia.site": b"{"})
        self.reference = reference(espcreds.pcr12({n + ".cred": c for n, c in bad_site.items()}))
        said = self.boot("1a-bad-site", bad_site, recovery=False, timeout=90)
        self.assertNotIn("REGALIA-E2E-ROOT-UP root=yes", said)
        self.assertNotIn("regalia-unlock: gave the key", said)
        self.assertIn("root volume unlock refused", said)
        self.assertNotRegex(said, PROMPT.pattern.decode())
        # the refusing unit has OnFailure=emergency.target, as boot 1c's: a hosted run's console of this boot has that status line
        emergency_reboot_without_a_shell(self, said)

        # ... and with NO credential and no chain on the ESP, the TPM's anchor alone shows an enrolled host: the label
        # fallback is refused before it attaches or asks, and the boot ends by itself rather than waiting for the volume
        chain, self.chain = self.chain, None
        try:
            said = self.boot("1c-anchor-only", {}, recovery=False)
        finally:
            self.chain = chain
        self.assertIn("missing site credential on an enrolled node: TPM anchor state is present; boot render refused", said)
        self.assertNotRegex(said, PROMPT.pattern.decode())
        self.assertNotIn("REGALIA-E2E-ROOT-UP root=yes", said)
        emergency_reboot_without_a_shell(self, said)

        # boot 1b, A SEALED CREDENTIAL THAT DOES NOT DECRYPT (another machine's, or damaged): the client cannot
        # start, and the console asks, promptly: it asks from the start whatever the client does (#66, #70)
        broken = dict(credentials, **{"regalia.unlock-local": b"bm90IGEgY3JlZGVudGlhbA==\n"})
        self.reference = reference(espcreds.pcr12({n + ".cred": c for n, c in broken.items()}))
        # The password agent holds the console while it waits for input. Give
        # the ordered mesh and credential setup time to finish, then read the
        # refusal from the retained initrd journal once recovery opens the disk.
        said = self.boot("1b-undecryptable", broken, recovery=True, recovery_delay=15)
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertRegex(said, PROMPT.pattern.decode())
        self.assertNotIn("regalia-unlock: gave the key", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        header_copy_gone(self, said)                 # opened with the recovery key, by the enrolled UUID
        journal = initrd_unit(self, said, "unlock")
        self.assertIn("Failed with result 'exit-code'", journal)
        self.assertRegex(journal, r"243/CREDENTIALS|Failed to set up credentials")
        self.assertNotIn("expected pre-genesis skip", journal)
        print("boot 1b: the console asked %.0f s after the guest started" % self.prompted_after, file=sys.stderr)
        self.assertLess(self.prompted_after, 120)

        # boot 2, UNATTENDED: nobody types anything
        self.reference = reference(expected["pcr12"])
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("2-unattended", credentials)
        unattended(self, said)
        no_shell_offered(self, said)
        no_shell(self, said)
        # Record the real root disk's live identity from the single-disk unattended boot for Boot 7b.
        real_pin = root_pin(said)
        self.assertIsNotNone(real_pin, "boot 2: missing live REGALIA-E2E-ROOT-PIN")
        self.assertEqual(real_pin["device"], device)
        self.assertTrue(real_pin["diskseq"].isdigit() and int(real_pin["diskseq"]) > 0, real_pin)
        self.assertEqual(real_pin["luks_uuid"], luks_uuid)
        self.assertRegex(real_pin["header_sha256"], r"\A[0-9a-f]{64}\Z")
        real_slaves = root_slaves(said)
        self.assertIsNotNone(real_slaves, "boot 2: missing live REGALIA-E2E-ROOT-SLAVES")
        self.assertEqual(len(real_slaves["slaves"]), 1)
        real_slave_name, real_slave_rdev = real_slaves["slaves"][0]
        self.assertEqual(real_slave_rdev, real_pin["rdev"])
        self.assertEqual(root_verify(said), {"mapper": "/dev/mapper/root", "rdev": real_pin["rdev"]})
        # #75 tier Q, Q1: the client says the initrd-phase PCR 11 before it quotes (#412), and it is the value the HOST
        # computed from the image's build record, never one the guest computes. Equality, not just a line: a phase that
        # did not run (systemd-pcrphase-initrd) would show the pre-phase value
        self.assertEqual(initrd_pcr11(said), record["pcr11"]["initrd"])
        gave = re.search(r"regalia-unlock: gave the key of %s for keyslot ([12]), through ([bc])" % re.escape(device), said)
        self.assertIsNotNone(gave, "the client did not give the key")
        slot, through = gave.group(1), gave.group(2)
        # #66 B3: the boot configuration was rendered in the initrd, from the chain on the ESP, verified against the TPM
        self.assertIn("regalia-unlock: rendered the boot configuration of a under manifest epoch 1 (TPM high-water 1)", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes wg-boot=absent table=absent addresses=0 link=down", said)
        self.assertIn("REGALIA-E2E-IMPORT credentials-imported=no", said)      # the first layer, seen working
        allowed = [(e["event"], e["subject"], e["outcome"]) for e in self.events[since:] if e["event"] == "unlock"]
        self.assertEqual(allowed, [("unlock", "a", "ALLOW")])
        # after switch-root the running system finds the session the peer recorded, in a directory only root writes
        left = re.search(r"REGALIA-E2E-SESSION dir=(\S+) id=([0-9a-f]{64}) through=(\S+) (\d+)", said)
        self.assertIsNotNone(left, "the booted guest did not report the boot session")
        self.assertEqual((left.group(1), left.group(3), left.group(4)), ("root:root:755", through, slot))
        self.assertEqual(hashlib.sha256(bytes.fromhex(left.group(2))).hexdigest(), self.recorded_session(through)[0])
        # the client did not outlive the initrd: it stood down when the volume opened, or systemd stopped it (Conflicts=)
        self.assertIn("REGALIA-E2E-CLIENT processes=0", said)
        # and the pages it used are zeroed when freed (#221): the words are signed into the image, and the
        # kernel says it enabled them (a kernel without the options would ignore the words)
        with open(BOOT + "/e2e.efi", "rb") as f:
            signed = dict(uki.sections(f.read()))[".cmdline"].decode().split()
        self.assertIn("init_on_free=1", signed)
        self.assertIn("init_on_alloc=1", signed)
        meminit = next((l for l in said.splitlines() if "REGALIA-E2E-MEMINIT" in l), "")
        print("boot 2: %s" % meminit.strip(), file=sys.stderr)
        self.assertRegex(meminit, r"heap alloc:on")
        self.assertRegex(meminit, r"heap free:on")
        # the client's own line (#412), not PID 1's "Stopped" status, which a `quiet` command line hides (#413)
        self.assertIn("regalia-unlock: /dev/mapper/root is open: standing down", said)
        # PCR 12 is what espcreds computes from the ESP's files, and nothing moved it after the initrd
        booted = booted_pcrs(said)
        self.assertIsNotNone(booted)
        self.assertEqual([v.lower() for v in booted.groups()], [pcrs["7"], record["pcr11"]["system"], expected["pcr12"]])
        print("PCR 12 with the host's six credentials: %s, as espcreds computes it" % expected["pcr12"], file=sys.stderr)

        # boot 2e, A FORKED CHAIN (#66 B3): another epoch 1, validly signed by the root the image trusts, in place of the
        # one the TPM recorded (a substituted ESP). The render verifies it against the TPM's anchor and refuses it:
        # nothing is rendered, no peer is asked, and the console's prompt takes the recovery key. PCR 12 is unchanged
        # (the chain is not measured): it is the anchor, not the peers, that refuses it.
        good = self.chain
        self.chain = [self.signed(dict(self.m1, policy_version="forked"))]
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("2e-forked-chain", credentials, recovery=True)
        self.chain = good
        self.assertRegex(said, r"regalia-unlock: the boot configuration cannot be rendered: CONFLICT")
        self.assertNotIn("regalia-unlock: gave the key", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertEqual([e for e in self.events[since:] if e.get("event") == "unlock"], [])

        # boot 2c, AN OLDER SIGNED IMAGE, APPROVED (#135): the same build with one word more on its command line, so
        # another PCR 11, signed by the same keys. The peers' document lists both images; it boots unattended.
        self.reference = reference(expected["pcr12"], (("e2e", record), ("e2e-old", older)))
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("2c-older-approved", credentials, image="e2e-old")
        unattended(self, said)
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertIsNotNone(re.search(r"regalia-unlock: gave the key of %s for keyslot [12], through [bc]" % re.escape(device), said))
        self.assertIn("regalia.e2e-image=old", re.search(r"REGALIA-E2E-CMDLINE (.*)", said).group(1).split())
        shown = booted_pcrs(said)
        self.assertEqual([v.lower() for v in shown.groups()], [pcrs["7"], older["pcr11"]["system"], expected["pcr12"]])
        self.assertIn(("unlock", "a", "ALLOW"), [(e["event"], e["subject"], e["outcome"]) for e in self.events[since:]])

        # boot 2k, #75 TIER Q, Q1: AN IMAGE WHOSE KERNEL DIFFERS (the same kernel with bytes appended: it boots
        # identically, and only its measurement differs). Before it boots: its .linux is e2e's plus the bytes, and they
        # alone change its predicted PCR 11 (not only its command line). Not approved, both peers refuse it for PCR 11;
        # approved as NEXT beside CURRENT, it boots unattended; the client says the initrd-phase PCR 11 its OWN record predicts, and
        # it is booted on the system-phase one. Its signed command line has no journald forwarding (#413): the
        # client's lines reach the console through its unit alone (#412), as on a production console.
        with open(BOOT + "/e2e-k2.record.json") as f:
            other_kernel = json.load(f)
        with open(BOOT + "/e2e.efi", "rb") as f:
            first_parts = uki.measured(f.read())
        with open(BOOT + "/e2e-k2.efi", "rb") as f:
            k2_parts = uki.measured(f.read())
        # e2e-k2 differs from e2e in its kernel AND its command line (no journald forwarding), and PCR 11 measures both. So
        # that the kernel's change is what is under test (regalia-kms-d9 on #415): the appended bytes ARE in the measured
        # .linux section, and they alone change the prediction: with e2e's kernel put back, e2e-k2's PCR 11 is another
        self.assertEqual(k2_parts["linux"], first_parts["linux"] + b"R" * 4096, "the Q1 image's .linux is not e2e's kernel with the 4096 bytes")
        for phase, path in uki.PHASE_PATHS.items():
            self.assertEqual(uki.pcr11(k2_parts, path), other_kernel["pcr11"][phase])           # computed here as uki.py does
            self.assertNotEqual(uki.pcr11(dict(k2_parts, linux=first_parts["linux"]), path), other_kernel["pcr11"][phase],
                                "the kernel's bytes do not change the Q1 image's PCR 11 (%s)" % phase)
            self.assertNotEqual(other_kernel["pcr11"][phase], record["pcr11"][phase], "Q1's image predicts the first image's PCR 11 (%s)" % phase)
        self.assertNotIn("systemd.journald.forward_to_console=1", k2_parts["cmdline"].decode().split())

        # first NOT approved: the document lists the current image only. Both peers refuse it, naming PCR 11 (the
        # security half: a different kernel is refused until the root approves it; 2d refuses a RETIRED image)
        self.reference = reference(expected["pcr12"])
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("2k-other-kernel-unapproved", credentials, recovery=after_attempt(1), image="e2e-k2")
        print("boot 2k-unapproved: the peers' decisions: %s" % [(e.get("event"), e.get("peer"), e.get("outcome"), (e.get("reason") or "")[:160])
                                                                 for e in self.events[since:]], file=sys.stderr)
        self.assertEqual(initrd_pcr11(said), other_kernel["pcr11"]["initrd"])
        self.assertRegex(said, r"regalia-unlock: attempt 1: .*; asking again in ")
        self.assertRegex(said, PROMPT.pattern.decode())
        no_shell_offered(self, said)
        no_shell(self, said)
        events = self.events[since:]
        self.assertNotIn(("unlock", "ALLOW"), {(e["event"], e["outcome"]) for e in events})
        refused = {e["peer"]: e["reason"] for e in events if e["event"] == "unlock" and e["outcome"] == "DENY"}
        self.assertEqual(sorted(refused), ["b", "c"], events)
        for peer, reason in refused.items():
            self.assertIn("PCR 11 is %s, expected %s" % (other_kernel["pcr11"]["initrd"], record["pcr11"]["initrd"]), reason)
            self.assertNotRegex(reason, r"PCR (7|12) is")

        # then approved as NEXT beside CURRENT (a node's document holds at most two sets, attest.MAX_SETS: CURRENT and
        # NEXT; listing a third refuses every request before a nonce): it boots unattended
        self.reference = reference(expected["pcr12"], (("e2e", record), ("e2e-k2", other_kernel)))
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("2k-other-kernel", credentials, image="e2e-k2")
        # what the peers decided, said whatever happens (a refusal at hello names its reason only here)
        print("boot 2k: the peers' decisions: %s" % [(e.get("event"), e.get("peer"), e.get("outcome"), (e.get("reason") or "")[:160])
                                                      for e in self.events[since:]], file=sys.stderr)
        unattended(self, said)                                      # the client's "gave the key" line, through its unit only
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertEqual(initrd_pcr11(said), other_kernel["pcr11"]["initrd"])
        # the test's report lines go to /dev/console themselves (e2e/lib/boot-guest/e2e-report), with no forwarding (#413)
        reported = re.search(r"REGALIA-E2E-CMDLINE (.*)", said)
        self.assertIsNotNone(reported, "no REGALIA-E2E-CMDLINE on the console (the report writes to /dev/console, #413)")
        self.assertNotIn("systemd.journald.forward_to_console=1", reported.group(1).split())
        shown = booted_pcrs(said)
        self.assertIsNotNone(shown, "no REGALIA-E2E-PCRS on the console (#413)")
        self.assertEqual([v.lower() for v in shown.groups()], [pcrs["7"], other_kernel["pcr11"]["system"], expected["pcr12"]])
        self.assertIn(("unlock", "a", "ALLOW"), [(e["event"], e["subject"], e["outcome"]) for e in self.events[since:]])

        # boot 2d, THE SAME IMAGE, RETIRED (#135): the document lists the current image only. The guest's TPM still
        # releases the local half, as it does for every image the PCR-signing key signed (a signed policy has no
        # counter): the client starts, which it cannot without that half (boot 1b), and asks both peers. Both refuse
        # the quote, each naming PCR 11 and nothing else; nothing is given. The client keeps asking, at backoff's
        # cadence; the console asked from the start, and the recovery key typed there (once both refused) opens.
        # A refusal never ends in a shell (rd.shell=0, rd.emergency=reboot).
        self.reference = reference(expected["pcr12"])
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("2d-older-retired", credentials, recovery=after_attempt(1), image="e2e-old")
        self.assertRegex(said, r"regalia-unlock: attempt 1: .*; asking again in ")
        self.assertRegex(said, PROMPT.pattern.decode())
        self.assertLess(self.prompted_after, 120)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        no_shell_offered(self, said)
        no_shell(self, said)
        shown = booted_pcrs(said)
        self.assertEqual([v.lower() for v in shown.groups()], [pcrs["7"], older["pcr11"]["system"], expected["pcr12"]])
        events = self.events[since:]
        self.assertNotIn(("unlock", "ALLOW"), {(e["event"], e["outcome"]) for e in events})
        refused = {e["peer"]: e["reason"] for e in events if e["event"] == "unlock" and e["outcome"] == "DENY"}
        self.assertEqual(sorted(refused), ["b", "c"], events)
        for peer, reason in refused.items():
            self.assertIn("PCR 11 is %s, expected %s" % (older["pcr11"]["initrd"], record["pcr11"]["initrd"]), reason)
            self.assertNotRegex(reason, r"PCR (7|12) is")
            print("boot 2d: %s refused the retired image: %s" % (peer, reason), file=sys.stderr)

        # boot 2b, CREDENTIALS FROM SMBIOS (which the firmware owns, and nothing the peers attest measures): an extra
        # unit that would print a marker on the console, and a drop-in that makes the initrd want it. systemd imports
        # no credential (it says so in the journal, reported once booted), so neither is acted on, and the unlock
        # goes on as in boot 2 (PCR 12 does not see SMBIOS: this boot is NOT refused by the peers). It is also the
        # current image's first boot after 2d retired the older one: retiring an image strands nothing (#135).
        planted = {"systemd.extra-unit.regalia-planted.service":
                   b"[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/bin/sh -c 'echo \"<2>REGALIA-E2E-PLANTED-RAN\" > /dev/kmsg'\n",
                   "systemd.unit-dropin.initrd.target": b"[Unit]\nWants=regalia-planted.service\n"}
        said = self.boot("2b-smbios", credentials, smbios=planted)
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertNotIn("REGALIA-E2E-PLANTED-RAN", said)
        self.assertIn("REGALIA-E2E-IMPORT credentials-imported=no", said)
        self.assertIsNotNone(re.search(r"regalia-unlock: gave the key of %s for keyslot [12], through [bc]" % re.escape(device), said))
        unattended(self, said)
        if "skipping importing of credentials" in said:
            print("boot 2b: systemd said it imports no credential", file=sys.stderr)

        # boots 3-5, A PLANTED CREDENTIAL: each adds one file to the ESP under a name systemd in the initrd acts on
        # (these are plain, so systemd ignores them as undecryptable; what matters here is that ANY extra file
        # changes PCR 12). PCR 7 and 11 are unchanged, PCR 12 is what espcreds computes for the seven files, every
        # peer refuses the quote, nothing is given, the console asks.
        planted = {"systemd.unit-dropin.regalia-unlock.service": b"[Service]\nEnvironment=PLANTED=1\n",
                   "systemd.extra-unit.regalia-planted.service": b"[Service]\nExecStart=/bin/true\n",
                   "tmpfiles.extra": b"f /run/regalia-planted - - - - planted\n",
                   # an EMPTY file: the stub packs it (systemd 257 skips no zero-length file), so PCR 12 moves too
                   "regalia.empty": b""}
        for n, (name, content) in enumerate(sorted(planted.items()), 3):
            with self.subTest(planted=name):
                self.peers_quiet()
                since = len(self.events)
                said = self.boot("%d-planted" % n, dict(credentials, **{name: content}), recovery=after_attempt(1))
                no_shell_offered(self, said)
                no_shell(self, said)
                self.assertRegex(said, r"regalia-unlock: attempt 1: .*; asking again in ")
                shown = booted_pcrs(said)
                self.assertIsNotNone(shown)
                self.assertEqual([v.lower() for v in shown.groups()], [pcrs["7"], record["pcr11"]["system"], espcreds.pcr12(self.on_esp)])
                self.assertNotEqual(shown.group(3).lower(), expected["pcr12"])
                self.assertRegex(said, PROMPT.pattern.decode())
                outcomes = {(e["event"], e["outcome"]) for e in self.events[since:]}
                self.assertNotIn(("unlock", "ALLOW"), outcomes)
                refusals = [e["reason"] for e in self.events[since:] if e["outcome"] == "DENY"]
                self.assertTrue(refusals and all("PCR" in r for r in refusals), refusals)
                print("planted %s: refused (%s)" % (name, refusals[0]), file=sys.stderr)

        # boot 7, A COMMAND LINE FROM SMBIOS: systemd-stub reads io.systemd.stub.kernel-cmdline-extra from SMBIOS type 11
        # and, where it honours it, appends it to the command line and measures it into PCR 12. With G1 by construction
        # (regalia-kms-dc7), whenever the stub appends any SMBIOS extra, /proc/cmdline no longer equals the baked
        # /usr/lib/regalia/cmdline copy and the initrd refuses the boot before root attach (emergency reboot). Where the
        # stub ignores it, the command line and PCR 12 are unchanged and the unlock goes on. In neither case does
        # anything planted run.
        self.peers_quiet()
        since = len(self.events)
        extra_unit = {"systemd.extra-unit.regalia-planted.service":
                      b"[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/bin/sh -c 'echo \"<2>REGALIA-E2E-PLANTED-RAN\" > /dev/kmsg'\n",
                      "systemd.unit-dropin.initrd.target": b"[Unit]\nWants=regalia-planted.service\n"}
        said = self.boot("7-cmdline-extra", credentials, recovery=after_attempt(1), smbios=extra_unit,
                         smbios_strings=["io.systemd.stub.kernel-cmdline-extra=systemd.import_credentials=yes"])
        no_shell_offered(self, said)                   # whichever way it goes; the console's words are judged in each branch
        self.assertNotIn("REGALIA-E2E-PLANTED-RAN", said)
        allowed = ("unlock", "ALLOW") in {(e["event"], e["outcome"]) for e in self.events[since:]}
        if "regalia-unlock: root volume unlock refused: kernel command line mismatch" in said:
            self.assertEqual(in_initrd_root_mapping(said), "absent")
            self.assertNotIn("regalia-unlock: attaching root from", said)
            self.assertNotIn("REGALIA-E2E-ROOT-UP root=yes", said)
            self.assertFalse(allowed)
            emergency_reboot_without_a_shell(self, said)
            print("boot 7: the stub appended the SMBIOS command line; the initrd refused before attach (G1)", file=sys.stderr)
        else:
            # past the initrd's check, the only acceptable outcome is that the stub ignored the extra: an appended command line
            # that got this far means G1 did not refuse it, whatever PCR 12 and the peers then did
            cmdline = re.search(r"REGALIA-E2E-CMDLINE (.*)", said).group(1)
            self.assertNotIn("systemd.import_credentials=yes", cmdline.split())
            shown = booted_pcrs(said).groups()
            self.assertEqual(shown[2].lower(), expected["pcr12"])                    # ignored: nothing changed, and still no import
            self.assertIn("REGALIA-E2E-IMPORT credentials-imported=no", said)
            self.assertTrue(allowed)                                                 # nothing changed: the unlock goes on
            no_shell(self, said)                                                     # and it never entered emergency mode
            print("boot 7: the stub ignored the SMBIOS command line; the unlock went on", file=sys.stderr)

        # boot 7a (regalia-kms-dc7, G1 by construction): an SMBIOS io.systemd.stub.kernel-cmdline-extra carrying
        # systemd.mount-extra MUST make the initrd refuse the boot BEFORE root attach (emergency reboot, no attach).
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("7a-cmdline-mount-extra", credentials, recovery=False, timeout=120,
                         smbios_strings=["io.systemd.stub.kernel-cmdline-extra=systemd.mount-extra=/dev/mapper/root:/mnt/extra:ext4:x-initrd.mount"])
        self.assertNotIn("REGALIA-E2E-ROOT-UP root=yes", said)
        self.assertIn("regalia-unlock: root volume unlock refused: kernel command line mismatch", said)
        self.assertEqual(in_initrd_root_mapping(said), "absent")
        self.assertNotIn("regalia-unlock: attaching root from", said)
        self.assertNotIn("regalia-unlock: gave the key", said)
        self.assertNotIn(("unlock", "ALLOW"), {(e["event"], e["outcome"]) for e in self.events[since:]})
        emergency_reboot_without_a_shell(self, said)

        # boot 7b (regalia-kms-dc7, C2; regalia-kms-fr6w): A SECOND DISK UNDER THE ROOT'S LUKS2 UUID (the attacker's
        # passphrase, no peer tokens). With both disks there from the start, udev's timing chose what the initrd met, so each
        # case is a boot of its own, and both run every time. A third, the UUID's link moving between the pin and the attach,
        # is a window of milliseconds no boot can hit on purpose: PlantedDisk judges the hosted console that shows it, and
        # cmd/regalia-unlock's TestAttachPinnedRootDeviceRefusesDiskAppearingBetweenCheckAndAttach drives the refusal.
        planted = self.d + "/planted-same-uuid.img"
        with open(planted, "wb") as f:
            f.truncate(32 * 1024 * 1024)
        run(["cryptsetup", "luksFormat", "--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512", "--sector-size", "512", "--offset", "32768",
             "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--uuid", luks_uuid, "--batch-mode", "--key-file", "-", planted],
            input=b"attacker-passphrase", check=True, capture_output=True)
        self.reference = reference(expected["pcr12"])

        # 7b-plant: the plant ALONE answers to the UUID (the real volume carries another for this one boot), so it is what
        # the initrd pins and attaches. Nobody types: no answer may reach it, from a peer or from here. It must be refused
        # with no prompt at all; today it holds the recovery prompt (regalia-kms-8uuc), which plant_alone records.
        def set_root_uuid(value):
            alive = [p.args[0] for p in self.processes if p.poll() is None]
            self.assertEqual(alive, [], "a guest or its TPM outlived its wait: the image is not rewritten under it")
            with self.attached_partitions(6) as (_, part):
                run(["cryptsetup", "luksUUID", "--batch-mode", "--uuid", value, part], check=True, capture_output=True)
                self.assertEqual(run(["cryptsetup", "luksUUID", part], check=True, capture_output=True, text=True).stdout.strip().lower(), value)

        def held_at_the_prompt(text, _elapsed):
            return (NO_PATH in text and in_initrd_root_mapping(text) == "absent" and pinned_root_device(text) is not None
                    and PROMPT.search(text.encode(errors="replace")) is not None)
        self.peers_quiet()
        since = len(self.events)
        try:
            # inside the try: a write that lands but whose read-back fails is still undone below
            set_root_uuid("00000000-0000-4000-8000-000000000001")
            said = self.boot("7b-plant", credentials, recovery=False, timeout=120, extra_disks=(planted,), stop_when=held_at_the_prompt)
        finally:
            set_root_uuid(luks_uuid)
        print(plant_alone(self, said, self.events[since:], device, real_pin), file=sys.stderr)
        no_shell_offered(self, said)                   # the prompt it holds today is all the console may offer
        no_shell(self, said)

        # 7b-real: the real disk is pinned, and the plant is plugged in under the same UUID once its attach has begun: a LIVE
        # collision. The pin, not the UUID, names the disk from there on: the peers' key opens the real one, unattended, and
        # the mapping's one slave is the real disk, never the plant, which the running guest sees beside it.
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("7b-real", credentials, hot_disk=planted, watch=once_attaching(self.plug_in_hot_disk))
        self.assertEqual(len(self.watched), 1, "the planted disk was never plugged in")
        unattended(self, said)
        holders = root_uuid_holders(said)
        self.assertIsNotNone(holders, "missing live REGALIA-E2E-ROOT-UUID-HOLDERS line")
        self.assertIn((real_slave_name, real_pin["rdev"]), holders)
        self.assertEqual(len(holders), 2, "the guest did not hold both disks under the one UUID: %s" % holders)
        # systemd was asked and answered; the attach unit itself is not loaded after switch-root
        self.assertIsNotNone(attach_unit(said), "systemd did not answer for the attach unit")
        boot_pin = root_pin(said)
        self.assertIsNotNone(boot_pin, "boot 7b-real: missing live REGALIA-E2E-ROOT-PIN")
        self.assertTrue(boot_pin["diskseq"].isdigit() and int(boot_pin["diskseq"]) > 0, boot_pin)
        self.assertEqual({k: v for k, v in boot_pin.items() if k not in ("diskseq", "header_sha256")},   # any change of the
                         {k: v for k, v in real_pin.items() if k not in ("diskseq", "header_sha256")})   # header changes its hash
        slaves = root_slaves(said)
        self.assertIsNotNone(slaves, "missing live REGALIA-E2E-ROOT-SLAVES line")
        self.assertEqual(slaves["slaves"], [(real_slave_name, real_pin["rdev"])])
        self.assertEqual(root_verify(said), {"mapper": "/dev/mapper/root", "rdev": real_pin["rdev"]})
        self.assertIn(("unlock", "ALLOW"), {(e["event"], e["outcome"]) for e in self.events[since:]})
        no_shell_offered(self, said)
        no_shell(self, said)

        # boots 7c, 7d, 7e (regalia-kms-8uuc, slice 1): the planted-root attacks. The real root's UUID is displaced
        # for each boot (restored and asserted after), so the guest's by-uuid link - still naming the enrolled UUID -
        # resolves to a plant: the only disk carrying the enrolled UUID is the plant. (a) is a strict expected failure
        # asserting the unsafe outcome; (b) and (c) are plain passes (the shape guard's refusal; the accepted
        # denial-of-service residual). The observed outcome (whose disk was pinned, whether the attach mapped,
        # whether the key was given, whose data is on /var) is printed, so each boot says what actually happened.
        plants = self.build_plants(luks_uuid)
        # boot 7c, (a): a plant with its OWN passphrase, typed at the recovery prompt. A fresh LUKS2 carrying the
        # enrolled UUID, of the shape the guard accepts (its KDF is pbkdf2, which the guard does not check: build_plants), so
        # it cannot be refused for any reason but 8uuc's identity check; its only keyslot the attacker's own passphrase
        # (no peer tokens). The console asks, the plant's passphrase is typed, and today the plant opens and becomes
        # root: /var is the attacker's ext4. A strict expected failure: it asserts that unsafe outcome and records
        # "expected failure: regalia-kms-8uuc: 7c-...", so it fails loudly when the identity check lands.
        said = self.plant_boot("7c-plant-own-passphrase", plants["a"], credentials, reference(expected["pcr12"]), real_pin,
                               recovery=lambda _text, _elapsed: PLANT_PASSPHRASE, expect="unsafe")
        no_shell_offered(self, said)                   # a shell is never offered, even in this expected-unsafe boot
        no_shell(self, said)
        # boot 7d, (b): UNATTENDED. A plant made of a copy of the real header - the enrolled UUID, the real keyslots
        # and peer tokens - with the data segment's cipher edited to the kernel's pass-through (the unkeyed checksum
        # recomputed, e2e/lib/luks2edit.py) and the attacker's plaintext as data. Nobody types. The shape guard
        # refuses it BEFORE attach: the segment's cipher is not aes-xts-plain64 - no key, no attach, no mapping, no
        # root. The guest is stopped at that refusal (stop_when, as boot 7b-plant does), before the initrd's emergency reboot: no
        # attempt at the peers had ended before it, by the console's order, and none released the key, by their own events.
        said = self.plant_boot("7d-plant-null-cipher", plants["b"], credentials, reference(expected["pcr12"]), real_pin,
                               recovery=False, expect="refused")
        stopped_at_a_refusal_without_a_shell(self, said)
        # boot 7e, (c): UNATTENDED. A plant made of an UNMODIFIED copy of the real header, garbage as data. The
        # unmodified header is the installer's shape, so the guard passes and the copied peer tokens work: a peer
        # releases the key, the mapping is made and its slave is the plant; the data decrypts to noise, so the mapping
        # never becomes ready and the initrd waits for it, with /var never mounted (denial of service, not a chosen
        # /var) - the accepted residual. The guest is stopped at that wait; emergency.service never starts, so no line
        # is exempt from either witness.
        said = self.plant_boot("7e-plant-unmodified", plants["c"], credentials, reference(expected["pcr12"]), real_pin,
                               recovery=False, expect="noise")
        no_shell_offered(self, said)
        no_shell(self, said)

        # boot 8, NO PEER, FOR LONGER THAN ANY DEFAULT TIMEOUT (#70): the client keeps asking, at the backoff's schedule
        # and past its cap (attempt 6), and the console, which asked from the start, still takes the recovery key after
        # 150 s: neither systemd-cryptsetup (timeout=0) nor /var's device wait (systemd.mount-extra=...x-systemd.device-timeout=0, #61;
        # 90 s by default) gave up meanwhile. A WRONG key typed first only brings the prompt back (tries=0): no
        # emergency, no reboot. Nothing ends in a shell. Under TCG the long boots 8 and 9 would outlast the job, so they
        # need KVM; with REGALIA_EXPECT_KVM=1 (CI) its absence FAILS. The skip RETURNS: boots 8 and 9 stay the last ones,
        # and a boot added after them goes before this line, or it would be skipped with them.
        kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
        if not kvm:
            self.assertNotEqual(os.environ.get("REGALIA_EXPECT_KVM"), "1", "REGALIA_EXPECT_KVM=1 and no usable /dev/kvm: boots 8 and 9 cannot run")
            print("boots 8 and 9 SKIPPED: they wait 150 s each, which needs KVM", file=sys.stderr)
            return
        for peer in ("b", "c"):
            self.ip("ip", "link", "set", "eth0", "down", ns=self.peer_ns[peer])
        self.peers_quiet()
        since = len(self.events)
        attempts, mistyped = {}, []           # attempt -> (seconds since start when its line arrived, the pause it announced)
        def seen(said, elapsed):
            for m in re.finditer(r"regalia-unlock: attempt (\d+): .*; asking again in (?:(\d+)m)?(\d+)s\b", said):
                attempts.setdefault(int(m.group(1)), (elapsed, int(m.group(2) or 0) * 60 + int(m.group(3))))
            return False
        def wrong_then_right(said, elapsed):
            if elapsed <= 150 or "regalia-unlock: attempt 6: " not in said:
                return False
            if not mistyped:
                mistyped.append(len(said))
                return b"not-the-recovery-key"
            return True
        said = self.boot("8-no-peer", credentials, recovery=wrong_then_right, watch=seen, timeout=1200)
        self.assertEqual(len(mistyped), 1, "the wrong key was never typed")
        self.assertRegex(said[mistyped[0]:], PROMPT.pattern.decode(), "the prompt did not come back after a wrong key")
        self.assertLess(self.prompted_after, 120)
        print("boot 8: attempts (arrived at, announced pause): %s" % sorted(attempts.items()), file=sys.stderr)
        self.assertTrue(all(n in attempts for n in range(1, 7)), sorted(attempts))
        for n in range(1, 7):
            arrived, pause = attempts[n]
            nominal = min(2 * 2 ** (n - 1), 60)                  # 2 s doubling, capped at 60 s, then x[0.8, 1.2)
            self.assertTrue(0.8 * nominal - 1 <= pause <= 1.2 * nominal + 1, "attempt %d announced %d s, nominal %d s" % (n, pause, nominal))
            if n + 1 in attempts:                                # and it did pause that long: no hot loop
                self.assertGreaterEqual(attempts[n + 1][0] - arrived, pause - 2, "attempt %d came early" % (n + 1))
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes wg-boot=absent table=absent addresses=0 link=down", said)
        # Here the recovery key opened root while the client sat in its backoff, and systemd stopped it at switch-root
        # between two of its looks: the stop handler says the client's own line on the way out (#572), as the loop does
        # when it sees root open itself. The test report's count, written to /dev/console whatever the command line,
        # proves independently that no client survived into the system.
        self.assertIn("regalia-unlock: /dev/mapper/root is open: standing down", said)
        self.assertIn("REGALIA-E2E-CLIENT processes=0", said)
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertEqual(self.events[since:], [])

        # boot 9, THE PEERS COME BACK (#70, the blackout): nobody types anything; the peers are unreachable until the
        # client is past the backoff's cap and 150 s have passed, then they return, and the host unlocks by itself
        def back(said, elapsed):
            if self.watched or elapsed <= 150 or "regalia-unlock: attempt 6: " not in said:
                return False
            for peer in ("b", "c"):            # the link back, and its route: setting eth0 down deleted the default route
                self.ip("ip", "link", "set", "eth0", "up", ns=self.peer_ns[peer])
                self.ip("ip", "route", "replace", "default", "dev", "eth0", ns=self.peer_ns[peer])
            return True
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("9-peers-return", credentials, watch=back, timeout=1200)
        self.assertEqual(len(self.watched), 1, "the peers were never brought back")
        print("boot 9: the peers came back %.0f s after the guest started" % self.watched[0], file=sys.stderr)
        gave = re.search(r"regalia-unlock: gave the key of %s for keyslot [12], through [bc]" % re.escape(device), said)
        self.assertIsNotNone(gave, "the client did not give the key once the peers came back")
        self.assertIn("regalia-unlock: attempt 6: ", said[:gave.start()])
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes wg-boot=absent table=absent addresses=0 link=down", said)
        self.assertIn(("unlock", "a", "ALLOW"), [(e["event"], e["subject"], e["outcome"]) for e in self.events[since:]])
        no_shell_offered(self, said)
        no_shell(self, said)

        # boots 10-12, A NEW MANIFEST (#66 B3, the ESP advance): regalia-sync never moves the TPM anchor;
        # regalia-esp-advance writes the chain to the ESP, THEN anchors it. These boots come last: they leave the
        # guest's anchor at epoch 2. The peers still hold epoch 1, so the unlock itself is not what is shown here
        # (the recovery key is typed if asked): only what the initrd renders from, or refuses.
        m2 = dict(self.m1, epoch=2, prev_digest=membership.digest(self.m1), issued_at="2026-10-04T00:00:00Z")
        two = [self.chain[0], self.signed(m2)]
        # boot 10, THE ESP AHEAD OF THE ANCHOR: the ESP written and the anchor not yet (a crash between the two
        # steps, or a reboot before the service ran): accepted, and rendered under the new epoch
        self.chain = two
        said = self.boot("10-esp-ahead", credentials, recovery=True)
        self.assertIn("regalia-unlock: rendered the boot configuration of a under manifest epoch 2 (TPM high-water 1)", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        no_shell_offered(self, said)
        no_shell(self, said)
        # boot 11, BOTH ADVANCED: the anchor moved to the chain the ESP holds, as regalia-esp-advance leaves a host
        self.anchor_guest(two)
        said = self.boot("11-advanced", credentials, recovery=True)
        self.assertIn("regalia-unlock: rendered the boot configuration of a under manifest epoch 2 (TPM high-water 2)", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        no_shell_offered(self, said)
        no_shell(self, said)
        # boot 12, THE ORDER REVERSED: an ESP left at epoch 1 under an anchor at 2 (what a sync that anchored first
        # would leave after a crash) is a ROLLBACK to the initrd: nothing rendered, no peer asked, the recovery key
        self.chain = two[:1]
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("12-esp-behind", credentials, recovery=True)
        self.assertRegex(said, r"regalia-unlock: the boot configuration cannot be rendered: ROLLBACK")
        self.assertNotIn("regalia-unlock: gave the key", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertEqual([e for e in self.events[since:] if e.get("event") == "unlock"], [])

    def enrol_membership(self):
        """Initialise the guest's anchor after the recovery boot; the next boot writes the matching ESP chain."""
        chain = [self.signed(self.m1)]
        self.anchor_guest(chain, initial=True)
        self.chain = chain

    @contextmanager
    def guest_tpm(self, log_name):
        """The guest's TPM while the guest is off: started on its state, its TCTI given, shut down in order."""
        sock = os.path.join(os.path.dirname(self.socks["a"]), "a-off.sock")
        for leftover in (sock, sock + ".ctrl"):
            if os.path.exists(leftover):
                os.unlink(leftover)
        tpm_log = "%s/%s" % (self.d, log_name)
        tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=%s/tpm-a" % self.d, "--server", "type=unixio,path=" + sock,
                                "--ctrl", "type=unixio,path=%s.ctrl" % sock, "--flags", "not-need-init,startup-clear",
                                "--log", tpmdiag.log_arg(tpm_log)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
            tcti = "swtpm:path=" + sock
            yield tcti
            run(["tpm2_shutdown", "-c", "-T", tcti], capture_output=True, check=True)
        finally:
            tpm.terminate()
            tpm.wait(30)
            if os.path.exists(tpm_log):
                shutil.copyfile(tpm_log, "%s/%s" % (BOOT, log_name))   # self.d is removed after the test; the script keeps BOOT's

    def anchor_guest(self, envelopes, initial=False):
        """The guest's TPM anchor moved to the tip of `envelopes` while the guest is off (what regalia-esp-advance
        does on a running host, after the ESP holds the chain: node.esp_advance)."""
        with self.guest_tpm("swtpm-anchor.log") as tcti:
            membership.accept_chain(None, envelopes, self.signed({})["signature"]["key"])
            manifests = [e["manifest"] for e in envelopes]
            anchor = membership.HighWater("0x1500016", tcti=tcti, lock_path=self.d + "/a-hw.lock")
            if initial:
                anchor.define()
            anchor.anchor(len(manifests), membership.Store._digests(manifests))
            anchor.check(len(manifests))


@unittest.skipUnless(os.environ.get("REGALIA_EXPECT_QEMU") == "1", "needs a guest built by e2e/unlock-boot-qemu.sh (REGALIA_BOOT_CASES=verity)")
class OnQemuVerity(OnQemu):
    """THE VERITY /usr BOOTS (#61 K61V-4): the REAL image's /usr (build-rootfs.sh's rootfs.tar, with the test's two units
    only), as an erofs image under dm-verity, on a disk install-host.sh laid out (its test mode).
    Every boot proves what it booted: /usr is /dev/mapper/usr (verified, the root hash its UKI names), / a tmpfs, /var
    the LUKS2 volume mounted by the initrd, the firmware entry the installer's. Then: a wrong usrhash, a tampered block,
    the A/B slots and the fallback, and a broken factory /etc, each beside a boot that passes."""
    test_a_host_boots_through_a_peer_and_with_no_peer_it_asks_for_the_recovery_key = None
    LABEL = "regalia e2e"            # the entry e2e-enrol makes through bootnext, as install-host.sh's step 7 would
    # node_exporter's EnvironmentFile, a link to /var that enrolment writes (00-regalia-etc.conf). The test's is
    # the production rendering (metrics.node_exporter_args): its host's address in the guest, the web configuration
    # (mutual TLS, regalia-kms-r1s.17) and the writers' textfile directories
    NODE_EXPORTER = b"# the test's (MONITORING.md: metrics node-exporter-args renders a host's)\nARGS=\"--web.listen-address=127.0.0.1:9100\"\n"
    # the test's monitoring CA, server certificate and client fixtures, made per boot of the test (ephemeral, this
    # machine only): the production web.yml's RequireAndVerifyClientCert, as the test's scraper would meet it
    NODE_EXPORTER_TLS = None
    CHRONY = b"# the test's: two NTS servers no guest reaches (chronyd runs, and synchronises with nothing)\nserver 198.18.3.2 iburst nts\nserver 198.18.3.3 iburst nts\n"
    # THE KMS DAEMON'S OWN FILES (regalia-kms-srke.1): a minimal VALID configuration and the custody manifest it
    # names. "Minimal valid" is what the daemon's own checks say: config.Load (a regular file, not group- or
    # world-writable), config.Decode (strict JSON, no unknown field), config.Validate (a loopback listener needs no
    # TLS; registry_path and site together; no token, so no hardware block and no runtime admission) and preflight
    # (the manifest loads for the site). The manifest is registry.Load's: one object, a PLANNED binding (no
    # hardware, no active binding: the daemon serves its health and refuses every operation, the posture of an
    # unconfigured host), test material only, no real keys. e2e-enrol writes them to /var/lib/regalia-etc/regalia-kms/
    # (the /etc/regalia-kms link's target, 00-regalia-etc.tmpfiles.conf); the unit's -config reads the /etc names,
    # and the profile's /var grant is what the enforcing boot holds
    KMS_CONFIG_NAME = "regalia-kms-config.json"
    KMS_MANIFEST_NAME = "regalia-kms-manifest.json"
    KMS_LISTEN = "127.0.0.1:8443"
    KMS_CONFIG = b"""{
  "listen_address": "127.0.0.1:8443",
  "registry_path": "/etc/regalia-kms/manifest.json",
  "site": "e2e-site"
}
"""
    KMS_MANIFEST = b"""{
  "schema_version": 1,
  "manifest_id": "verity-boot-e2e",
  "generated_at": "2026-01-01T00:00:00Z",
  "objects": [
    {
      "id": "e2e-signing-key",
      "name": "Verity boot test key: planned, no hardware, test material only",
      "kind": "asymmetric-key",
      "classification": "internal",
      "environment": "staging",
      "owner": "e2e",
      "purpose": "e2e-signing",
      "custody": "direct-hardware",
      "algorithm": "p256",
      "operations": ["sign"],
      "policy_id": "e2e-sign",
      "bindings": [
        {
          "site": "e2e-site",
          "backend": "nitrokey-pkcs11",
          "device_id": "verity-e2e",
          "object_id": "01",
          "public_fingerprint": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          "state": "planned"
        }
      ],
      "recovery": {"mode": "shamir-4-of-6", "authority_id": "e2e", "minimum_replicas": 2, "status": "planned"},
      "rotation": {"maximum_age_days": 365, "last_rotated": null},
      "migration": {"status": "planned", "source": "e2e"},
      "verification": {"status": "planned", "last_verified": null, "evidence": "e2e"}
    }
  ]
}
"""
    # THE PER-HOST FILES (regalia-kms-r1s.8), each at its /var name (e2e-enrol writes them as an operator does): what the
    # image's gates read. The node units' gate, node.json, is NOT written: the guest is no member of a membership, so
    # those units must stay skipped, which is their gate's other half shown
    RULESET_VAR = "lib/regalia-etc/nftables.d/regalia-kms.nft"           # under /var
    AUDIT_ENV_VAR = "lib/regalia-etc/regalia/audit-ship.env"
    # the exporter's per-host EnvironmentFile, on /var (00-regalia-etc.tmpfiles.conf's L+): its absence skips the unit
    EXPORTER_VAR = "lib/regalia-etc/default/prometheus-node-exporter"
    NODE_UNITS = ("regalia-authtime.service", "regalia-site-check.service", "regalia-wg-apply.service", "regalia-wg-apply.path",
                  "regalia-boot-session.service", "regalia-admission.service", "regalia-sync.service", "regalia-etcd.service",
                  "regalia-esp-advance.service", "regalia-esp-advance.path")
    KMS_DROPINS = ("/usr/lib/systemd/system/regalia-kms.service.d/10-restore-pending.conf",
                   "/usr/lib/systemd/system/regalia-kms.service.d/apparmor.conf", "/usr/lib/systemd/system/regalia-kms.service.d/etcd.conf",
                   "/usr/lib/systemd/system/regalia-kms.service.d/firewall.conf",
                   "/usr/lib/systemd/system/regalia-kms.service.d/hardening.conf", "/usr/lib/systemd/system/regalia-kms.service.d/memlock.conf",
                   "/run/systemd/generator/regalia-kms.service.d/50-regalia-credentials.conf")

    def per_host_files(self):
        """The enrolment disk's per-host files (regalia-kms-r1s.8): this guest's firewall, rendered by firewall.py from its
        site configuration; an audit collector configuration the shippers' own check accepts (a TEST CA and client
        certificate made here, valid from a day ago, a receipt key), for a collector no guest reaches; a TEST PIN, which
        the guest seals as seal-hsm-pin.sh does."""
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        now = datetime.datetime.now(datetime.timezone.utc)
        def certificate(subject, key, issuer, signer, ca):
            builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
                       .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(key.public_key())
                       .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                       .not_valid_after(now + datetime.timedelta(days=30))
                       .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
            return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
        ca_key, client_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        receipt = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"regalia-kms.nft": firewall.render(self.site("a")).encode(),
                "audit-ship.env": b"COLLECTOR=https://198.18.3.1:6514\nSITE=site-a\n",
                "audit-ship-client.crt": certificate("node a (e2e)", client_key, "e2e collector CA", ca_key, False),
                "audit-ship-client.key": client_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                  serialization.NoEncryption()),
                "audit-ship-collector-ca.pem": certificate("e2e collector CA", ca_key, "e2e collector CA", ca_key, True),
                "audit-ship-collector-receipt.pub": receipt.hex().encode() + b"\n",
                "kms-e2e.pin": b"e2e-test-pin-not-a-secret",
                self.KMS_CONFIG_NAME: self.KMS_CONFIG, self.KMS_MANIFEST_NAME: self.KMS_MANIFEST}

    def var_rename(self, pairs):
        """Renames files on the guest's /var (the LUKS2 volume, partition 6) while it is off: [(old, new)], each under
        /var. Opened with the recovery key (keyslot 0, as the console takes it), closed again."""
        with self.attached_partitions(6) as (_, part):
            name, mnt = "regalia-e2e-var", self.d + "/var"
            os.makedirs(mnt, exist_ok=True)
            opened = run(["cryptsetup", "open", "--key-slot", "0", "--key-file", "-", part, name], input=tub.RECOVERY, capture_output=True)
            try:
                self.assertEqual(opened.returncode, 0, opened.stderr)
                mounted = run(["mount", "/dev/mapper/" + name, mnt], capture_output=True)
                self.assertEqual(mounted.returncode, 0, mounted.stderr)
                try:
                    for old, new in pairs:
                        os.rename(os.path.join(mnt, old), os.path.join(mnt, new))
                finally:
                    self.assertEqual(run(["umount", mnt], capture_output=True).returncode, 0)
            finally:
                cleanup_device(["cryptsetup", "close", name], "/dev/mapper/" + name)

    def var_write(self, name, content, mode=None, group=None):
        """Writes `content` to `name` on the guest's /var (the LUKS2 volume, partition 6) while it is off, the
        var_rename's write half (same key, same mount). `mode` and `group` (a name, resolved to the guest's
        gid from the image's factory /etc/group) are applied to the file when given: the server key's
        0640 root:prometheus, as e2e-enrol and MONITORING.md give it to the node."""
        with self.attached_partitions(6) as (_, part):
            mnt = self.d + "/var"
            os.makedirs(mnt, exist_ok=True)
            opened = run(["cryptsetup", "open", "--key-slot", "0", "--key-file", "-", part, "regalia-e2e-var"], input=tub.RECOVERY, capture_output=True)
            try:
                self.assertEqual(opened.returncode, 0, opened.stderr)
                mounted = run(["mount", "/dev/mapper/regalia-e2e-var", mnt], capture_output=True)
                self.assertEqual(mounted.returncode, 0, mounted.stderr)
                try:
                    path = os.path.join(mnt, name)
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "wb") as f:
                        f.write(content)
                    if mode is not None:
                        os.chmod(path, mode)
                    if group is not None:
                        gid = self._guest_gid(group)
                        os.chown(path, 0, gid)
                finally:
                    self.assertEqual(run(["umount", mnt], capture_output=True).returncode, 0)
            finally:
                cleanup_device(["cryptsetup", "close", "regalia-e2e-var"], "/dev/mapper/regalia-e2e-var")

    def _guest_gid(self, name):
        """The gid of `name` in the image's factory /etc/group (the guest's, not the runner's): the image's
        accounts are in the factory copy, and the guest's /etc/group is a copy of it at every boot. The group
        file is REGALIA_BOOT_DIR's guest-factory-group, which unlock-boot-qemu.sh keeps from the guest's tree
        before its deletions (the guest's tree and the build root are gone before the test runs). The gid is
        resolved from the guest's own file ONLY: if it is missing the write fails (the gid is the image's; the
        runner's group table is a different set of numbers and would silently give the key a wrong group).
        e2e-enrol's install -g prometheus resolves it from the guest's own /etc/group at enrolment, so the two
        match; a guest whose /etc/group lacks the group cannot stage the key either, and a failure here says so
        instead of chowning to a runner number."""
        factory = "%s/guest-factory-group" % BOOT
        with open(factory) as f:
            for line in f:
                if line.startswith(name + ":"):
                    return int(line.split(":")[2])
        self.fail("no group %r in the image's factory /etc/group (%s): the guest's gid is its own, not the "
                  "runner's, so the key's group is unresolvable here" % (name, factory))

    def per_host_started(self, said):
        """The per-host units (regalia-kms-r1s.8), with this host's files on /var: enabled by the image under /usr, gated on
        them, started at this boot with nothing under /etc/systemd/system (proven(): etc-links=0). The firewall loaded
        (firewall.py's table, input on drop) and the KMS behind it, its PIN credential named by the image's generator;
        every trail's shipper started and its prune timer armed. The node units stay skipped: no node.json."""
        units = unit_states(said)
        nft = units.get("nftables.service")
        self.assertIsNotNone(nft, "no line for nftables.service")
        self.assertEqual((nft["condition"], nft["active"], nft["result"]), ("yes", "active", "success"), nft)
        self.assertEqual(firewall_state(said), {"table": "loaded", "input-policy": "drop", "ruleset-file": "present"})
        self.assertEqual(units["regalia-kms.service"]["assert"], "yes", units["regalia-kms.service"])
        merged = kms_unit(said)
        self.assertIsNotNone(merged, "no REGALIA-E2E-KMSUNIT line")
        for path in self.KMS_DROPINS:
            self.assertIn(path, merged["dropins"], "regalia-kms.service runs without %s" % path)
        self.assertFalse([p for p in merged["dropins"] if p.startswith("/etc/")], merged["dropins"])
        for trail in trails.TRAILS:
            ship, prune = units.get("regalia-audit-ship@%s.service" % trail), units.get("regalia-audit-prune@%s.timer" % trail)
            self.assertIsNotNone(ship, "no line for regalia-audit-ship@%s: the image does not enable it" % trail)
            self.assertEqual(ship["condition"], "yes", (trail, ship))
            self.assertGreater(ship["started"], 0, "regalia-audit-ship@%s never started (its check refused the configuration?) %r" % (trail, ship))
            self.assertIsNotNone(prune, "no line for regalia-audit-prune@%s.timer: the image does not enable it" % trail)
            self.assertEqual((prune["condition"], prune["active"]), ("yes", "active"), (trail, prune))
        for unit in self.NODE_UNITS:
            self.assertIn(unit, units, "no line for %s: the image does not enable it" % unit)
            self.assertEqual((units[unit]["condition"], units[unit]["started"]), ("no", 0), (unit, units[unit]))
        print("boot proof: per host: nftables %s, table %s, %d shippers started, KMS drop-ins %s" % (
            nft["active"], firewall_state(said)["table"], sum(units["regalia-audit-ship@%s.service" % t]["started"] > 0 for t in trails.TRAILS),
            ",".join(p.rsplit("/", 1)[1] for p in merged["dropins"])), file=sys.stderr)

    def setUp(self):
        for name in ("e2e-b.efi", "e2e-c.efi", "e2e-badhash.efi", "usr-a.json", "usr-b.json", "usr-c.json"):
            self.assertTrue(os.path.exists("%s/%s" % (BOOT, name)), "REGALIA_BOOT_DIR has no %s: built without REGALIA_BOOT_CASES=verity" % name)
        super().setUp()
        self.usr = {}
        for slot in "abc":
            with open("%s/usr-%s.json" % (BOOT, slot)) as f:
                self.usr[slot] = json.load(f)["usr"]
        installs = [n for n in os.listdir(BOOT + "/install") if n.startswith("install-") and n.endswith(".json")]
        self.assertEqual(len(installs), 1, installs)
        with open(BOOT + "/install/" + installs[0]) as f:
            self.installed = json.load(f)
        self.assertEqual((self.installed["layout"], self.installed["usr"]["roothash"]), ("verity-ab", self.usr["a"]["roothash"]))
        self.machine_id = None
        self.exporter_materials = None

    def exporter_materials_ready(self, configured=True):
        """regalia-kms-r1s.17: the exporter's per-host inputs on the enrolment disk. `configured`: the production
        rendering (metrics.node_exporter_args, this guest's site: the host's underlay address, the web
        configuration, the writers' directories) and the repository's own web.yml (mutual TLS 1.3,
        RequireAndVerifyClientCert), the server and client material the test's: a monitoring CA, this node's server
        certificate (the name its SAN carries, the host's underlay IP), a trusted client certificate, and a client
        certificate of ANOTHER CA (the wrong-CA case). Without it (the enrolment boot, which must show the unit
        SKIPPED, its journal the condition line) the disk carries only the package's own plain ARGS (main's fixture:
        --web.listen-address=127.0.0.1:9100, no web configuration): the file is the package's, and the guard's job
        is to keep it from starting. All of it ephemeral, this machine only: the production image and its artifacts
        never carry it (the enrolment disk is the test's, and is the guest's only channel)."""
        if not configured:
            return {"node-exporter.default": self.NODE_EXPORTER}
        if self.exporter_materials is not None:
            return self.exporter_materials
        import datetime
        import ipaddress
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from deploy.baremetal import metrics
        now = datetime.datetime.now(datetime.timezone.utc)
        def certificate(cn, key, issuer, signer, ca, san=None):
            builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
                       .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                       .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
            if san:
                builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(san)]), critical=False)
            return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
        def key(key_):
            return key_.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        host_ip = ipaddress.IPv4Address(UNDERLAY["a"])
        monitoring_ca_key, server_key, client_key, foreign_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(4))
        monitoring_ca = certificate("e2e monitoring CA", monitoring_ca_key, "e2e monitoring CA", monitoring_ca_key, True)
        server = certificate(UNDERLAY["a"], server_key, "e2e monitoring CA", monitoring_ca_key, False, san=host_ip)
        trusted_client = certificate("e2e scraper", client_key, "e2e monitoring CA", monitoring_ca_key, False)
        # the wrong-CA case: a CA of its own, whose certificate the production web.yml's client_ca_file does not hold
        foreign_ca_key = ec.generate_private_key(ec.SECP256R1())
        foreign_ca = certificate("e2e foreign CA", foreign_ca_key, "e2e foreign CA", foreign_ca_key, True)
        wrong_client = certificate("e2e foreign scraper", foreign_key, "e2e foreign CA", foreign_ca_key, False)
        cfg = self.site("a")   # node_exporter_args reads only host_ipv4, and this host's is the guest's own
        args = b"ARGS=\"" + metrics.node_exporter_args(cfg).encode() + b"\"\n"
        with open("%s/deploy/baremetal/node-exporter/web.yml" % os.getcwd(), "rb") as f:
            web_yml = f.read()
        # the file names on the enrolment disk are what e2e-enrol and e2e-report expect (node-exporter.* for the
        # /var staging, monitoring-ca.pem and client.* for the probes' inputs, read from /mnt/enrol directly)
        self.exporter_materials = {"node-exporter.default": args, "node-exporter.web.yml": web_yml,
                                   "node-exporter.server.pem": server, "node-exporter.server.key": key(server_key),
                                   "monitoring-ca.pem": monitoring_ca,
                                   "node-exporter.client.crt": trusted_client, "node-exporter.client.key": key(client_key),
                                   "node-exporter.client-wrong.crt": wrong_client, "node-exporter.client-wrong.key": key(foreign_key)}
        return self.exporter_materials

    def proven(self, said, slot, entry=True):
        """What every boot that reached the system shows (the proof): /usr from dm-verity, verified, under the root hash
        of `slot`'s image; / a tmpfs; /var the LUKS2 mapping, mounted in the initrd; the firmware entry the installer's
        (`entry`); nothing enabled under /etc; one machine ID, kept on /var, boot after boot."""
        self.esp_proof(said)
        self.assertIn("REGALIA-E2E-BINFMT mount=ok", said, "BINFMT_MOUNT_AFTER_SWITCH_ROOT (r1s.18)")
        proof = verity_proof(said)
        self.assertIsNotNone(proof, "no REGALIA-E2E-VERITY line: the report did not run")
        # / is the tmpfs root=tmpfs makes (findmnt names its source "rootfs")
        self.assertTrue(proof["root"].endswith(":tmpfs"), proof)
        self.assertEqual(dict(proof, root=None), {"usr": "/dev/mapper/usr:erofs", "root": None, "var": "/dev/mapper/root:ext4",
                                                  "status": "verified", "roothash": self.usr[slot]["roothash"]})
        self.assertIn("usrhash=" + self.usr[slot]["roothash"], re.search(r"REGALIA-E2E-CMDLINE (.*)", said).group(1).split())
        self.assertRegex(said, r"REGALIA-E2E-VARMOUNT initrd=Mounted sysroot-var\.mount")
        current, label = boot_entry(said)
        if entry:
            self.assertEqual(label, self.LABEL, "BootCurrent %s is not the installer's entry" % current)
        seen = machine(said)
        self.assertIsNotNone(seen)
        self.assertEqual(seen["etc-links"], "0", "something was enabled under /etc (a first boot's preset pass?)")
        self.assertRegex(seen["id"], r"^[0-9a-f]{32}$")
        self.assertEqual(seen["id"], seen["kept"], "the machine ID is not the one kept on /var")
        if self.machine_id:
            self.assertEqual(seen["id"], self.machine_id, "the machine ID changed between boots")
        self.machine_id = seen["id"]
        print("boot proof: usrhash=%s /usr %s, / %s, /var %s, BootCurrent %s (%s), first-boot=%s" % (
            proof["roothash"][:16], proof["usr"], proof["root"], proof["var"], current, label, seen["first-boot"]), file=sys.stderr)
        # every boot is a first boot (/etc starts empty): systemd-firstboot runs, and asks nothing (the factory /etc
        # has the locale, the time zone and the accounts), nor does the preset pass enable anything (etc-links above)
        self.assertNotRegex(said, r"Please enter (?:system locale|timezone|a new root password|system keymap|hostname)|Please choose your|Please configure your system")
        firstboot = unit_states(said).get("systemd-firstboot.service")
        print("boot proof: systemd-firstboot.service %s" % (firstboot,), file=sys.stderr)
        no_shell_offered(self, said)
        no_shell(self, said)
        return proof

    def started(self, said, exporter="none"):
        """The image's own units, enabled under /usr, ran: the factory /etc, the system users, AppArmor with the KMS's
        profile, chronyd, node_exporter, and the KMS serving (regalia-kms-srke.1): the main process started AND is
        still running after it bound - the enrolment boot staged its minimal valid configuration on /var (the /etc
        link's target), and the serving line says it read it under the enforcing profile (its state, its listener,
        its live health endpoint, the journal's AppArmor lines for the profile empty). Not `systemctl is-enabled`:
        it counts links under /etc and /run only, and says "disabled" for a unit the image wants from /usr (measured
        on the first local run); started is the proof.
        `exporter` (regalia-kms-r1s.17): the per-host EnvironmentFile is on /var, so the exporter is configured
        (active, its main process started) or skipped (its ConditionPathExists says no)."""
        units = unit_states(said)
        self.assertIn("REGALIA-E2E-FACTORY assert=yes", said)
        for unit in ("regalia-etc-factory.service", "systemd-sysusers.service", "apparmor.service"):
            self.assertEqual((units[unit]["active"], units[unit]["result"]), ("active", "success"), (unit, units[unit]))
        self.assertEqual(units["chrony.service"]["active"], "active", units["chrony.service"])
        self.assertGreater(units["chrony.service"]["started"], 0, units["chrony.service"])
        if exporter == "configured":
            self.assertEqual(units["prometheus-node-exporter.service"]["active"], "active", units["prometheus-node-exporter.service"])
            self.assertGreater(units["prometheus-node-exporter.service"]["started"], 0, units["prometheus-node-exporter.service"])
        elif exporter == "skipped":
            self.exporter_skipped(said, units)
        self.assertGreater(units["regalia-kms.service"]["started"], 0, "regalia-kms.service's main process never started")
        # regalia-kms-srke.1: "started" is the weak half of this proof: a main process that starts and dies (its
        # configuration read refused on the /etc link's target, its unit in a restart loop) still "started". The
        # serving line says the daemon is still running AFTER it bound: its unit's state, the listener it holds,
        # its live health endpoint's answer, and the boot journal's AppArmor lines for the profile
        serving = kms_serving(said)
        self.assertIsNotNone(serving, "no REGALIA-E2E-KMS line: the report did not run")
        self.assertEqual(serving["state"], "active/running",
                         "regalia-kms.service is not still running after it bound (a refused configuration read leaves it in a restart loop): %r" % serving)
        self.assertEqual(serving["restarts"], "0",
                         "regalia-kms.service restarted (the daemon bounced before or after binding): %r" % serving)
        self.assertEqual(serving["listen"], self.KMS_LISTEN,
                         "the KMS listener is not bound (the daemon died before its net.Listen): %r" % serving)
        self.assertRegex(serving["probe"], r'^ok 200 \{"status":"ok"\}$',
                         "the daemon did not answer GET /v1/health/live on its listener: %r" % serving)
        self.assertEqual(serving["denied"], "0",
                         "the journal has an AppArmor DENIED line for regalia-kms (its configuration read, refused on the link's target): %r" % serving)
        # regalia-kms-36aj: os_probe judges the daemon's configuration against the start systemd recorded, and refuses a time
        # it cannot read to the microsecond. This is a real systemd's reply for regalia-kms.service (that its MainPID owns the listener is not yet checked: regalia-kms-0lux), read by os_probe's own
        # reader: a systemd that prints it another way would have the probe refuse every healthy host
        start = kms_start(said)
        self.assertIsNotNone(start, "no REGALIA-E2E-KMSSTART line for a KMS that serves")
        print("boot proof: %s says of regalia-kms.service %s" % (start["systemd"], start["show"]), file=sys.stderr)
        self.assertRegex(start["show"].get("MainPID", ""), r"^[1-9][0-9]*$", "systemd names no main process for regalia-kms.service: %r" % start)
        self.assertIsNotNone(os_probe._systemd_time_ns(start["show"].get("ExecMainStartTimestamp", "")),
                             "os_probe cannot read the start time this systemd prints: %r" % start)
        # regalia-kms-03t4: its PIN is sealed to PCR 11 as signed for the system phase, as in production, so it opens only once
        # systemd-pcrphase.service has extended "ready". The daemon serves with no restart (above), so the PIN opened at the
        # first start; and that start came after the phase by the unit's own ordering, not by luck
        order = kms_order(said)
        self.assertIsNotNone(order, "no REGALIA-E2E-KMSORDER line: the report did not run")
        print("boot proof: PCR 11 held the system phase at %(pcrphase)d us, regalia-kms.service began to start at %(kms)d us, ordered=%(ordered)s"
              % order, file=sys.stderr)
        self.assertEqual(order["ordered"], "yes", "systemd does not order regalia-kms.service after systemd-pcrphase.service: %r" % order)
        self.assertGreater(order["pcrphase"], 0, "systemd-pcrphase.service never became active: %r" % order)
        self.assertGreaterEqual(order["kms"], order["pcrphase"],
                                "regalia-kms.service began to start before PCR 11 held the system phase: %r" % order)
        self.per_host_started(said)
        self.assertRegex(said, r"REGALIA-E2E-APPARMOR enabled=Y regalia-kms=regalia-kms \(enforce\) etc-passwd=present")
        # chronyd confined by its profile in enforce mode while it reads /etc/chrony/regalia.conf through the link to /var
        self.assertRegex(said, r"REGALIA-E2E-CHRONYD confined=\S*chronyd\S* \(enforce\)")
        # the pcscd polkit rule is the image's (regalia-kms-r1s.9): on the verified /usr, byte for byte the shipped one,
        # root's and readable by polkitd, and no rules file under /etc (a tmpfs: nothing an operator put there survives)
        self.assertEqual(polkit_rule(said), {"sha256": os_probe.PCSCD_RULE_SHA256, "owner-mode": "0:0:644", "etc-rules": "0"},
                         "the image's pcscd rule, as the verity boot reads it")

    def exporter_skipped(self, said, units=None):
        """regalia-kms-r1s.17, AC1: the enabled exporter, with its per-host EnvironmentFile absent (the L+ link to
        /var dangling), is SKIPPED, not failed: its ConditionPathExists says no, its main process never started, it
        has retried nothing (no restarts, no start limit, its Result is not resources) and it holds no listener.
        A mutant that removes the guard makes the unit start, and a mutant that starts it on the package default
        makes it listen: both fail these lines by name. (The journal is the boot-scoped exporter's own words: a unit
        that has retried or failed names its cause there.)"""
        units = units or unit_states(said)
        state = exporter_state(said)
        self.assertIsNotNone(state, "no REGALIA-E2E-EXPORTER line: the report did not run")
        self.assertEqual(state["state"], "inactive/dead/no", "the exporter is not condition-skipped: %r" % state)
        self.assertEqual(state["result"], "success", state)
        self.assertEqual(state["restarts"], "0", "the exporter retried (a start limit would follow): %r" % state)
        self.assertNotRegex(state["journal"], r"Failed to load environment|Failed with result|Start request|limit",
                            "the exporter's journal says it failed or retried: %r" % state)
        # MEASURED: no exporter socket on any address (a package-default start would show :9100 on the wildcard)
        self.assertEqual(state["listen"], "none",
                         "the exporter holds a listener with no per-host configuration: %r" % state)
        # the /etc link is present (the factory copy). Its target on /var: the guard is on /var (the persistent
        # name), not /etc (always present). On AC1's boot (v2-unconfigured) the target is absent (the dangling
        # link that made build 8 fail); on the enrolment boot (v1) e2e-enrol writes it AFTER the condition was
        # already evaluated, so the target is present even though the unit is still skipped. The etctarget
        # assertion lives at the v2-unconfigured call site, not here.
        self.assertNotEqual(state["etclink"], "none", "no /etc link: the factory copy is missing: %r" % state)
        self.assertEqual(units["prometheus-node-exporter.service"]["started"], 0, units["prometheus-node-exporter.service"])
        self.assertNotEqual(units["prometheus-node-exporter.service"]["active"], "active", units["prometheus-node-exporter.service"])
        self.assertEqual(units["prometheus-node-exporter.service"]["result"], "success",
                         "the exporter is failed (the package's environment file is gone): %r" % units["prometheus-node-exporter.service"])
        # an unconfigured host has no failed units: the skipped exporter does not degrade it. A failed unit
        # (the build-8 shape: start limit, result resources) would show up here
        self.assertEqual(state["failed_units"], "0",
                         "the unconfigured host has failed units (the exporter's skip should not degrade it): %r" % state)
        print("boot proof: the skipped exporter: no listener, etctarget=%s, failed-units=%s, settled=%s" % (
            state["etctarget"], state["failed_units"], state["settled"]), file=sys.stderr)

    def exporter_configured(self, said):
        """regalia-kms-r1s.17, AC2: with the per-host ARGS and the mutual-TLS web.yml staged, the exporter is active,
        holds exactly the listener its ARGS configure (127.0.0.1:9100 in the test), and serves the metrics only to
        the client the monitoring CA authenticated: the report's probe cases, by name (a regression to the package
        default, every address with no TLS, fails the listen line and the probes alike)."""
        state = exporter_state(said)
        self.assertIsNotNone(state, "no REGALIA-E2E-EXPORTER line: the report did not run")
        self.assertEqual(state["state"], "active/running/yes", "the exporter did not start on its own configuration: %r" % state)
        self.assertEqual(state["restarts"], "0", state)
        self.assertNotRegex(state["journal"], r"Failed to load environment|Failed with result|limit", state)
        # the bind address is kept: the host's underlay IP (192.0.2.10 in the test) on 9100 only, not the wildcard
        # (a package-default regression would show *:9100 or 0.0.0.0:9100, and no TLS)
        listen_address = "%s:9100" % UNDERLAY["a"]
        self.assertEqual(state["listen"], listen_address,
                         "the exporter does not listen on exactly %s (the package default, every address, "
                         "would show more): %r" % (listen_address, state))
        # the server key's mode and owner: 0640 root:prometheus (the image's gid), as e2e-enrol and
        # MONITORING.md give it to the node. A world-readable key (0644 root:root, the runner's default
        # umask) would pass the test even if the exporter's group access to its key were broken
        self.assertEqual(state["key"], "root:prometheus:640",
                         "the server key is not 0640 root:prometheus (a looser mode would hide a broken "
                         "group access): %r" % state)
        probes = exporter_probes(said)
        self.assertIn("trusted", probes, "no trusted probe: the web material was not staged")
        # the trusted client (signed by the monitoring CA) gets 200 with positive node_ metrics
        self.assertRegex(probes["trusted"], r"^ok 200 \d+$",
                         "the trusted client's metrics (must be 200 with at least one node_ line): %r" % probes)
        self.assertGreater(int(probes["trusted"].split()[-1]), 0,
                           "the trusted client got no metrics: %r" % probes)
        # the no-cert case: the server's RequireAndVerifyClientCert rejects it at the TLS layer. The probe must
        # report an explicit TLS refusal (a client-certificate error), not a server-verification failure
        self.assertIn("missing", probes, "no missing-cert probe")
        self.assertTrue(probes["missing"].startswith("refused"),
                        "the missing-cert probe did not fail with an explicit TLS refusal: %r" % probes)
        self.assertIn("wrong", probes, "no wrong-CA probe")
        # the wrong-CA case: the client cert is from a CA the server's client_ca_file does not hold. The server
        # rejects it at the TLS layer (unknown CA), not at the HTTP layer
        self.assertTrue(probes["wrong"].startswith("refused"),
                        "the wrong-CA probe did not fail with an explicit TLS refusal: %r" % probes)
        # plaintext: the server is TLS 1.3 only; a non-TLS connection is refused (a regression to the package
        # default, which serves plaintext, would show "ok" here)
        self.assertIn("plaintext", probes, "no plaintext probe")
        self.assertTrue(probes["plaintext"].startswith("refused"),
                        "plaintext was accepted (the server is not TLS-only): %r" % probes)
        print("boot proof: the configured exporter on %s:9100, mTLS only: %r" % (UNDERLAY["a"], probes), file=sys.stderr)

    def write_slot_b(self, slot):
        """The updater's step, by hand: `slot`'s image into usr-b and usr-b-verity (partitions 4 and 5), their PARTUUIDs
        set to its root hash's halves, as the updater must (systemd-veritysetup-generator finds them by those)."""
        for number, name in ((4, "usr.erofs"), (5, "usr.verity")):
            with self.attached_partitions(number) as (_, part):
                done = run(["dd", "if=%s/usr-%s/%s" % (BOOT, slot, name), "of=" + part, "bs=4M", "conv=fsync", "status=none"], capture_output=True)
                self.assertEqual(done.returncode, 0, "HOST SLOT B WRITE FAILED: slot %s partition %d (%s): %r" % (slot, number, part, done.stderr))
        for number, key in ((4, "usr_partuuid"), (5, "usr_verity_partuuid")):
            done = run(["sfdisk", "--part-uuid", self.image, str(number), self.usr[slot][key]], capture_output=True)
            self.assertEqual(done.returncode, 0, done.stderr)
        # Reattach after the GPT writes so blkid reads the new partition table. Diagnose the fixture's on-disk pair
        # before QEMU starts, without activating dm-verity, formatting a tree, or repairing anything.
        record = self.usr[slot]
        with self.attached_partitions(4, 5) as (_, data, hashes):
            for number, part, key in ((4, data, "usr_partuuid"), (5, hashes, "usr_verity_partuuid")):
                probe = run(["blkid", "-p", "-s", "PART_ENTRY_UUID", "-o", "value", part], capture_output=True, text=True)
                self.assertEqual(probe.returncode, 0, "HOST SLOT B PARTUUID READ FAILED: slot %s partition %d (%s), rc=%d: %s" % (
                    slot, number, part, probe.returncode, probe.stderr))
                observed = probe.stdout.strip().lower()
                self.assertEqual(observed, record[key], "HOST SLOT B PARTUUID MISMATCH: slot %s partition %d (%s), expected %s, got %s" % (
                    slot, number, part, record[key], observed))
            verified = run(["veritysetup", "verify", data, hashes, record["roothash"]], capture_output=True, text=True)
            self.assertEqual(verified.returncode, 0, "HOST SLOT B VERITY VERIFY FAILED: slot %s data=%s hashes=%s roothash=%s rc=%d: %s" % (
                slot, data, hashes, record["roothash"], verified.returncode, verified.stderr))
            print("HOST SLOT B VERIFIED: slot %s data=%s hashes=%s roothash=%s PARTUUIDs=%s/%s" % (
                slot, data, hashes, record["roothash"], record["usr_partuuid"], record["usr_verity_partuuid"]), file=sys.stderr)

    def flip(self, number, offset):
        """One byte of partition `number` at `offset` inverted (run twice: put back)."""
        with self.attached_partitions(number) as (_, part):
            fd = os.open(part, os.O_RDWR)
            try:
                byte = os.pread(fd, 1, offset)
                os.pwrite(fd, bytes([byte[0] ^ 0xFF]), offset)
                os.fsync(fd)
            finally:
                os.close(fd)
        return byte[0]

    def test_the_verity_usr_boots(self):
        # boot v1, ENROLMENT, as OnQemu's boot 1, on a host's NVRAM kept from here on: the recovery key typed, the
        # credentials sealed, and the installer's firmware entry made on the running guest (install-host.sh's step 7,
        # through bootnext; its test mode makes none). First an entry carrying LOAD OPTIONS: refused, and deleted again
        local = os.urandom(32)
        image, mnt = self.enrolment_disk(local, self.keys["a", "boot"][0],
                                         extra={"esp-partuuid": self.installed["partuuids"]["esp"].encode(), "chrony.conf": self.CHRONY,
                                                **self.exporter_materials_ready(configured=False), **self.per_host_files()})
        said = self.boot("v1-enrolment", enrol_disk=image, recovery=True, nvram="host")
        self.assertIn("REGALIA-E2E-ENROLLED", said)
        self.assertIn("REGALIA-E2E-ROOT-UP root=yes", said)
        self.proven(said, "a", entry=False)          # (the firmware's own removable-media entry: none was installed yet)
        # main's v1 (c617e2402) asserts no unit states on the enrolment boot: the per-host files (chrony.conf,
        # node-exporter.default, the firewall ruleset, the audit config) are written by e2e-enrol AFTER
        # multi-user.target is reached, so every ConditionPathExists-gated unit (chrony, the exporter, the
        # shippers, nftables) has already been evaluated and skipped by the time e2e-enrol runs. started() is
        # main's later boots' (v2-control, v5, v6, v9). The one addition of this bead (regalia-kms-r1s.17):
        # the exporter is SKIPPED, by name — its per-host file is the package's own plain ARGS (main's fixture,
        # --web.listen-address=127.0.0.1:9100, no --web.config.file), and the guard's ConditionPathExists
        # keeps the unit held (inactive/dead/no, no restarts, no listener, failed-units=0, the journal the
        # condition line, UNFILTERED). The order is declared, not luck: regalia-e2e-enrol.service is
        # After=prometheus-node-exporter.service, so the guard is evaluated before e2e-enrol writes the
        # per-host file. (AC1's own boot is v2-unconfigured: the same disk with the file moved aside, so the
        # guard holds for its absence too.)
        self.exporter_skipped(said, unit_states(said))
        self.assertEqual(run(["mount", "-o", "loop,ro", image, mnt], capture_output=True).returncode, 0)
        def text(name):
            with open("%s/%s" % (mnt, name)) as f:
                return f.read()
        try:
            sealed = {name: "".join(text(name).split()) for name in ("unlock-local.cred", "wg-boot.cred")}
            pcrs = {str(i): "".join(text("pcr%d" % i).split()).lower() for i in (7, 11, 12)}
            options = (text("entry-options.rc").strip(), text("entry-options.log"))
            made = (text("entry.rc").strip(), text("entry.log"), text("entries.txt"))
        finally:
            self.assertEqual(run(["umount", mnt], capture_output=True).returncode, 0)
        print("boot v1: the entry with options: rc %s: %s" % (options[0], options[1].strip()[:400]), file=sys.stderr)
        print("boot v1: the installer's entry: rc %s: %s\n%s" % (made[0], made[1].strip()[:300], made[2].strip()[:600]), file=sys.stderr)
        self.assertEqual(options[0], "3", options[1])
        self.assertRegex(options[1], r"REFUSED Refused: Boot[0-9A-F]{4} carries load options \(optional data\): an installed entry passes none; "
                                     r"Boot[0-9A-F]{4}, just created, was deleted again")
        self.assertNotIn("e2e-options", made[2])
        self.assertEqual(made[0], "0", made[1])
        self.assertIn(self.LABEL, made[2])
        with open(BOOT + "/e2e.record.json") as f:
            record = json.load(f)
        self.assertEqual(record["usr_roothash"], self.usr["a"]["roothash"])
        self.assertEqual(pcrs["11"], record["pcr11"]["system"])
        records = {}
        for name in ("e2e-b", "e2e-c", "e2e-badhash"):
            with open("%s/%s.record.json" % (BOOT, name)) as f:
                records[name] = json.load(f)
        firmware = self.reference["tpm_firmware_version"]

        def reference(pcr12, images=(("e2e", record),)):
            return {"accepted": [{"label": label, "tpm_firmware_version": firmware,
                                  "pcrs": {"7": pcrs["7"], "12": pcr12}, "phases": {phase: {"11": built["pcr11"][phase]} for phase in attest.PHASES}}
                                 for label, built in images]}
        with self.attached_partitions(6) as (_, self.disk):
            for peer in ("b", "c"):
                enrolment = unlock.Enrolment("a")
                wrapped = unlock.contribute(self.contributions[peer], self.m1, peer, "a", enrolment.public, enrolment.fingerprint)
                epoch, secret = enrolment.open(wrapped, peer)
                unlock.enrol_path(self.disk, "a", peer, epoch, local, sealed["unlock-local.cred"], secret, tub.RECOVERY, run)
            del local, secret
            luks_uuid = run(["cryptsetup", "luksUUID", self.disk], check=True, capture_output=True, text=True).stdout.strip().lower()
        device = "/dev/disk/by-uuid/" + luks_uuid
        credentials = {"regalia.unlock-local": sealed["unlock-local.cred"].encode() + b"\n",
                       "regalia.wg-boot-key": sealed["wg-boot.cred"].encode() + b"\n",
                       "regalia.site": bootcreds.site_document(self.site("a"), device)}
        expected = espcreds.record({name + ".cred": content for name, content in credentials.items()})

        self.enrol_membership()

        # boot v2, THE UNCONFIGURED BOOT (regalia-kms-r1s.17, AC1): the same disk, but the exporter's per-host
        # EnvironmentFile moved aside on /var (its L+ link now dangles: the factory /etc's copy is the package's
        # own). The enabled exporter must be SKIPPED, not failed: no start, no restart, no start limit, no
        # listener, and the host's units settle the same way as the control's (the KMS's AssertPathExists holds:
        # its file is the ruleset's, not the exporter's)
        self.reference = reference(expected["pcr12"])
        self.var_rename([(self.EXPORTER_VAR, self.EXPORTER_VAR + ".aside")])
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("v2-unconfigured", credentials, nvram="host")
        unattended(self, said)
        self.proven(said, "a")
        self.started(said, exporter="skipped")
        # AC1's own: the per-host file is genuinely absent (moved aside on /var), so the /etc link dangles.
        # A mutant that removes the guard would start the unit here, and the etctarget line would still say
        # "present" (the file is on /var from v1's enrolment) — the state line catches it, not this one.
        self.assertEqual(exporter_state(said)["etctarget"], "absent",
                         "the /etc link resolves: the per-host file is on /var (the unit should have started): %r"
                         % exporter_state(said))
        # AC1 as written: on an otherwise healthy unconfigured image, systemctl is-system-running reports
        # running. The report is a oneshot of multi-user.target, so its own is-system-running reads "starting";
        # the settled state comes from the test's probe that runs after the target's last job (the report's
        # systemd-run --on-active=5s, outside the boot transaction)
        self.assertEqual(exporter_state(said)["settled"], "running",
                         "the unconfigured host did not settle to running (a failed unit would hold it degraded): %r"
                         % exporter_state(said))
        self.assertIn(("unlock", "a", "ALLOW"), [(e["event"], e["subject"], e["outcome"]) for e in self.events[since:]])

        # boot v2c, THE CONTROL (AC2): the per-host file back — the CONFIGURED one (v2-unconfigured moved the
        # package's plain ARGS aside as .aside; this writes the production rendering to the real name and keeps
        # the package's file as .enrol), unattended through a peer, from the installer's firmware entry; the
        # proof, and the image's units started from their enablement under /usr. The exporter is now ACTIVE:
        # its ConditionPathExists holds, it listens on the host's underlay address on 9100 only, and serves
        # metrics only to the client the monitoring CA authenticated (the report's probe cases, by name). The
        # disk has no chrony.conf (the test's guest's chronyd never starts: main's boot 1 shows it), so its
        # units run as main's v2 showed them
        self.var_rename([(self.EXPORTER_VAR + ".aside", self.EXPORTER_VAR + ".enrol")])
        materials = self.exporter_materials_ready()
        self.var_write(self.EXPORTER_VAR, materials["node-exporter.default"])
        # the web configuration and server material (the v2c exporter's --web.config.file and its TLS
        # certificates) must be on /var, under the image's /var name (/var/lib/regalia-etc/regalia/
        # node-exporter/, linked by /etc/regalia): the enrolment disk is only attached on v1, and
        # e2e-enrol writes them to /var only if they are on the disk. The v1 disk carries the plain
        # ARGS (configured=False), so the web material was never written. Without it the exporter
        # crashes on v2c (web.yml missing). The web.yml's /etc/regalia/node-exporter/ paths resolve
        # through the image's /etc/regalia link to these /var paths
        for name in ("web.yml", "server.pem"):
            self.var_write("lib/regalia-etc/regalia/node-exporter/" + name,
                           materials["node-exporter." + name])
        # the server key, 0640 root:prometheus (the image's gid), as e2e-enrol and MONITORING.md
        self.var_write("lib/regalia-etc/regalia/node-exporter/server.key",
                       materials["node-exporter.server.key"], mode=0o640, group="prometheus")
        # the probe inputs (the monitoring CA and the client certificates) must also be on /var: the
        # probes read from /var/lib/regalia-etc/regalia/node-exporter/ on v2c, where the disk is gone
        for name in ("monitoring-ca.pem", "node-exporter.client.crt", "node-exporter.client.key",
                     "node-exporter.client-wrong.crt", "node-exporter.client-wrong.key"):
            self.var_write("lib/regalia-etc/regalia/node-exporter/" + name, materials[name])
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("v2c-control", credentials, nvram="host")
        unattended(self, said)
        self.proven(said, "a")
        self.started(said, exporter="configured")
        self.exporter_configured(said)
        self.assertIn(("unlock", "a", "ALLOW"), [(e["event"], e["subject"], e["outcome"]) for e in self.events[since:]])

        # boot v2m, THE PER-HOST FILES GONE (regalia-kms-r1s.8): this host's ruleset and its collector configuration moved
        # aside on /var. Each gate holds by name: nftables.service and every shipper and prune timer are SKIPPED (their
        # ConditionPathExists=), and the KMS, which a skipped nftables would not stop (Requires= counts a skip as
        # success), REFUSES: its AssertPathExists= on the ruleset fails, its main process never starts, and no firewall
        # table is in the kernel. Then the files go back, and v5's control starts all of it again
        aside = [(self.RULESET_VAR, self.RULESET_VAR + ".aside"), (self.AUDIT_ENV_VAR, self.AUDIT_ENV_VAR + ".aside")]
        self.var_rename(aside)
        said = self.boot("v2m-per-host-missing", credentials, nvram="host")
        unattended(self, said)
        self.proven(said, "a")
        units = unit_states(said)
        print("boot v2m: %s" % {u: (s["active"], s["condition"], s["assert"], s["started"]) for u, s in units.items()
                                if u.startswith(("nftables", "regalia-kms", "regalia-audit-ship@sync"))}, file=sys.stderr)
        self.assertEqual((units["apparmor.service"]["active"], units["apparmor.service"]["result"]), ("active", "success"))
        nft = units["nftables.service"]
        self.assertEqual(nft["condition"], "no", nft)
        self.assertEqual(nft["started"], 0, nft)
        self.assertNotEqual(nft["active"], "active", nft)
        self.assertEqual(firewall_state(said), {"table": "absent", "input-policy": "none", "ruleset-file": "absent"})
        kms = units["regalia-kms.service"]
        self.assertEqual(kms["assert"], "no", "regalia-kms.service did not refuse on the missing ruleset: %r" % kms)
        self.assertEqual(kms["started"], 0, "regalia-kms.service started with no firewall: %r" % kms)
        self.assertNotEqual(kms["active"], "active", kms)
        for trail in trails.TRAILS:
            ship, prune = units["regalia-audit-ship@%s.service" % trail], units["regalia-audit-prune@%s.timer" % trail]
            self.assertEqual((ship["condition"], ship["started"]), ("no", 0), (trail, ship))
            self.assertEqual(prune["condition"], "no", (trail, prune))
            self.assertNotEqual(prune["active"], "active", (trail, prune))
        self.var_rename([(new, old) for old, new in aside])

        # boot v3, A WRONG USRHASH: a UKI signed by the same keys whose command line names a root hash one digit off A's
        # (its PARTUUIDs derived from it). No partition carries them: the initrd waits for its /usr, gives up, and reboots
        # (rd.emergency=reboot; -no-reboot ends the guest). No /usr, no system. Its PCR 11 is its own, never approved: no
        # peer gives a key (the client still asks in the initrd, and is refused by PCR 11: no ALLOW)
        self.assertNotEqual(records["e2e-badhash"]["usr_roothash"], self.usr["a"]["roothash"])
        self.assertEqual(sum(x != y for x, y in zip(records["e2e-badhash"]["usr_roothash"], self.usr["a"]["roothash"])), 1)
        self.peers_quiet()
        since = len(self.events)
        said = self.boot("v3-wrong-usrhash", credentials, image="e2e-badhash", nvram="host")
        print("boot v3: the peers' decisions: %s" % [(e.get("event"), e.get("peer"), e.get("outcome"), (e.get("reason") or "")[:120])
                                                     for e in self.events[since:]], file=sys.stderr)
        self.assertNotIn("REGALIA-E2E-ROOT-UP", said)
        self.assertNotIn("REGALIA-E2E-VERITY", said)
        self.assertNotIn("regalia-unlock: gave the key", said)
        self.assertNotIn("time limit", said, "the guest did not end by itself: it waited rather than failing closed")
        self.assertNotIn(("unlock", "ALLOW"), {(e["event"], e["outcome"]) for e in self.events[since:]})
        # ... and positive evidence that THIS UKI booted to its initrd (#722 review): a guest that never started would pass
        # every absence above. Its client asked, and a peer refused it on PCR 11, the badhash image's own and unapproved
        refused = [e for e in self.events[since:] if e.get("event") == "unlock" and e.get("outcome") == "DENY"]
        self.assertTrue(any("PCR" in (e.get("reason") or "") for e in refused),
                        "no peer refused the wrong-usrhash image's unlock on its PCRs: did its initrd run? %r" % self.events[since:])
        # ... and it failed BECAUSE of its /usr (#722 review): the partition its usrhash= names is not there, so the verity
        # device, then /usr, never came. An unrelated failure after the denial lacks these. MEASURED on the review's local
        # run: "Timed out waiting for device dev-disk-by\x2dpartuuid-<the changed half>.device", "Dependency failed for
        # systemd-veritysetup@usr.service", "Timed out waiting for device dev-mapper-usr.device", "Dependency failed for
        # sysroot-usr.mount"; then emergency.target, which rd.shell=0 and rd.emergency=reboot turn into a reboot
        self.assertEqual(usr_device_missing(said, records["e2e-badhash"]["usr_roothash"], self.usr["a"]["roothash"]), [],
                         "the wrong-usrhash boot did not fail on its missing /usr")
        no_shell_offered(self, said)
        no_shell(self, JOURNAL_LINE.sub("", said))
        rebooted_by_itself(self, said)

        # boot v4, A TAMPERED BLOCK: one byte of usr-a inverted at offset 1024 (the erofs superblock, read at mount). The
        # kernel's dm-verity finds the block corrupted and panics (panic-on-corruption): no /usr, no system
        before = self.flip(2, 1024)
        said = self.boot("v4-tampered", credentials, nvram="host")
        no_shell_offered(self, said)
        no_shell(self, said)
        self.assertIn("device-mapper: verity", said)
        self.assertIn("is corrupted", said)
        self.assertIn("Kernel panic", said)
        self.assertNotIn("REGALIA-E2E-ROOT-UP", said)
        self.assertNotIn("time limit", said)
        self.assertEqual(self.flip(2, 1024), before ^ 0xFF)          # put back

        # boot v5, THE CONTROL after both: the same disk, put back, boots unattended
        said = self.boot("v5-control", credentials, nvram="host")
        unattended(self, said)
        self.proven(said, "a")
        self.started(said)

        # boot v6, A/B: image B (another root hash) written to usr-b, and its UKI (approved beside A's) to the ESP, as the
        # updater leaves a host. B's /usr boots; then A's UKI back on the ESP (the fallback): A's /usr, untouched in its
        # slot, boots again. Each time the root hash dm-verity holds is the one its UKI names
        self.write_slot_b("b")
        self.reference = reference(expected["pcr12"], (("e2e", record), ("e2e-b", records["e2e-b"])))
        said = self.boot("v6-slot-b", credentials, image="e2e-b", nvram="host")
        unattended(self, said)
        self.proven(said, "b")
        self.started(said)
        said = self.boot("v7-fallback-a", credentials, nvram="host")
        unattended(self, said)
        self.proven(said, "a")
        self.started(said)

        # boot v8, A BROKEN FACTORY /etc (#723's runtime case): image C, the image with /usr/share/factory/etc taken out,
        # in slot B. regalia-etc-factory.service's assert fails; systemd-sysusers and apparmor.service require it and do
        # not run; regalia-kms.service requires apparmor.service and never starts: the KMS fails closed
        self.write_slot_b("c")
        self.reference = reference(expected["pcr12"], (("e2e", record), ("e2e-c", records["e2e-c"])))
        said = self.boot("v8-broken-factory", credentials, image="e2e-c", nvram="host")
        unattended(self, said)
        no_shell_offered(self, said)
        no_shell(self, said)
        proof = verity_proof(said)
        self.assertEqual((proof["usr"], proof["status"], proof["roothash"]), ("/dev/mapper/usr:erofs", "verified", self.usr["c"]["roothash"]))
        units = unit_states(said)
        print("boot v8: %s" % {u: (s["active"], s["result"], s["started"]) for u, s in units.items()}, file=sys.stderr)
        self.assertIn("REGALIA-E2E-FACTORY assert=no", said)
        self.assertEqual(units["regalia-etc-factory.service"]["started"], 0, units["regalia-etc-factory.service"])
        self.assertNotEqual(units["regalia-etc-factory.service"]["active"], "active", units["regalia-etc-factory.service"])
        # systemd-firstboot too (systemd-firstboot.service.d/regalia-etc.conf): measured before it, it ran on the empty /etc
        # and held the boot at "Please configure your system! -- Press any key to proceed --"
        self.assertNotIn("Please configure your system", said)
        for unit in ("systemd-firstboot.service", "systemd-sysusers.service", "apparmor.service", "regalia-kms.service"):
            self.assertEqual(units[unit]["started"], 0, "%s ran with no factory /etc" % unit)
            self.assertNotEqual(units[unit]["active"], "active", (unit, units[unit]))
        self.assertRegex(said, r"REGALIA-E2E-APPARMOR enabled=\S+ regalia-kms=none etc-passwd=absent")
        # ... and no firewall, which the KMS (not started, above) would have refused to run without anyway
        self.assertNotEqual(units["nftables.service"]["active"], "active", units["nftables.service"])

        # boot v9, THE CONTROL: A's UKI again, A's /usr, everything started
        said = self.boot("v9-control", credentials, nvram="host")
        unattended(self, said)
        self.proven(said, "a")
        self.started(said)


if __name__ == "__main__":
    unittest.main()
