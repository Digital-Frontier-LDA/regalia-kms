#!/usr/bin/env python3
"""Refuse SSH as a way into a production host, in every production runbook and tool (regalia-kms-fvg (d)).

A production KMS host runs no sshd, so a runbook step or a tool that needs one is a step nobody can take on the day it is
needed. Break-glass is the host's console (deploy/baremetal/README.md, "2a. Break-glass").

    python3 -Es -m tools.no_ssh_guard        # exit 1 on a finding; CI runs it (.github/workflows/ci.yml)

PRODUCTION is every tracked file except NOT_PRODUCTION below, so a new runbook, tool or directory is read from its first
commit. Comments and docstrings count: they are where a tool's operator is told how to run it.

A USE is a line that names ssh, sshd, scp, sftp, rsync (its remote form runs over ssh), another SSH server or client (dropbear,
tinyssh, lsh), a tool that runs ssh by itself (sshuttle, pssh, ansible) or an SSH library, in any case and as part of an
identifier (ssh_runner). What is left once IDENTITY is taken out of the line is what is judged: a public key's format, a host's key
in the manifest and the site file's port field are data, not a way in, and .Lsh( in Go's own spelling is big.Int's shift.

ALLOWED gives a file the exact NUMBER of lines it may have, with the reason. One more is a new use, and fails. One fewer, or a
file that is gone, is a stale entry, and fails too: the list can only shrink with the code.

The staging run sheet logs in to its host over SSH, and may only for what its opening says: never production. So the whole sheet is held:
  * no line names production but those of STAGING_PRODUCTION, which say what production refuses or how it differs;
  * no more lines than its ALLOWED number name SSH;
  * every title is in STAGING_SECTIONS: a heading of any level, underlined, in HTML, in a quote or a list item, a paragraph that
    starts in bold, and any bold that starts a line with a number;
  * the opening is STAGING_OPENING, word for word.

NOT SEEN: a use swapped for another in an allow-listed file (the count is the same); a command put together at run time; libssh2;
a camel-case name (sshClient, NewSSHClient); a method spelled like Go's shift (Lsh); a tool that runs ssh by itself and is not named
above (pdsh, clush); telnet, rsh, rlogin, rexec and shellinabox, which are not SSH (imagevariant.py refuses their servers, such as
rexecd, in.rexecd and shellinaboxd, in a production image); in one of the staging run sheet's own sections, a step for a production
host that names neither production nor SSH and is no title by the rule above.
Standard library only."""
import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

USE = re.compile(r"(?<![A-Za-z0-9])(?:sshd?|scp|sftp|rsync|paramiko|asyncssh|sshpass|sshfs|autossh|openssh|ssh2|libssh|sshj|fabric|jsch|plink|pscp|mosh"
                 r"|dropbear(?:multi)?|dbclient|tinysshd?|lsh[dg]?|lsftp|sshuttle|pssh|ansible)(?![A-Za-z0-9])", re.I)
IDENTITY = re.compile(r"(?i:(?:sk-)?ssh-(?:ed25519|rsa)(?![A-Za-z0-9])|(?:/etc/ssh/)?ssh_host_(?:pub|key|ed25519_key)|ssh-keygen|ssh_port|ssh host keys?)"
                      r"|(?<=[\w)\]])\.Lsh\(")            # Go's big.Int shift, called on a value: no other case, or it hides lsh

STAGING_SHEET = "deploy/baremetal/STAGING-RUN.md"
NEVER_PRODUCTION = "**TEST keys and bench tokens only, never production.**"
# All the text above the first section, its line breaks aside.
STAGING_OPENING = (
    "# Staging run: the first boot of the staging DL360 (regalia-kms-dx7.15) This is the run sheet for the first staging run: "
    "install the TEST staging image on the staging DL360 Gen9 and prove the evidence path \u2014 boot, verity, AppArmor, per-host "
    "/etc, the persistent journal read back offline, and the drivers after switch-root. **TEST keys and bench tokens only, never "
    "production.** The owner runs every step at the machine; nothing here is run remotely, and nothing in this file is a secret. "
    "Host-specific identity data (serials, addresses, PCRs, EK certificates) is recorded in the private run record only, never in "
    "this repository. The install set is prepared in advance by `deploy/baremetal/image/build-staging-artifacts.sh` (section 1), "
    "which this run adds and which itself invokes only the repository's existing builders. Every command below is from the "
    "repository's existing scripts, cited by file and line; a step whose command does not exist on main is marked **[NOT ON "
    "MAIN]** with what stands in for it. Each step gives the command, the expected output, a duration estimate and its STOP "
    "condition. A STOP means: stop the run, record the exact output in the private run record, and do not continue past it."
)
# Every title the sheet has, in every style it uses. A new one is added here only if it is for the staging host too; a production
# host's goes in a runbook, which has no SSH.
STAGING_SECTIONS = (
    "## 0. The set you bring to the machine",
    "**Not a production artifact.**",
    "**`install-host.sh` refuses this set, on three independent grounds, before anything is written.**",
    "## 1. Before the day (on a build machine)",
    "**1.1 Record the main commit.**",
    "**1.2 The build machine.**",
    "**1.3 The TEST root key.**",
    "**1.4 Build the set.**",
    "**1.5 Record the checksums.**",
    "**1.6 The per-host TEST inputs (off-box, on the build machine or the owner's laptop).**",
    "**1.7 Name the staging host (owner).**",
    "**1.8 The TEST lockout authorization, made and escrowed (owner).**",
    "**The value's file is never carried to the machine**",
    "**[NOT ON MAIN: no repository command makes this one value alone; both lines are standard Python.]**",
    "## 2. Day 1 (at the machine)",
    "**2.0 Confirm this is the staging host, before anything is changed (manual stop).**",
    "**2.1 Firmware, Secure Boot, TPM 2.0 (console and iLO).**",
    "**2.2 Boot the live ISO in UEFI (owner).**",
    "**2.3 Copy the set and the checkout; verify both.**",
    "**2.3a Confirm this is the staging host (manual stop).**",
    "**2.4 Install the image (owner-typed passphrase).**",
    "**2.5 Stage the per-host files onto /var, before the first boot (on the live ISO).**",
    "**2.6 First boot; the console on tty1.**",
    "**2.7 Staging sshd access; first-boot unit state.**",
    "**2.7a The TPM lockout policy, set and verified, before any further reboot (owner).**",
    "**2.8 The TEST config and the firewall, then the KMS.**",
    "**2.9 The complain-mode exercise, then restore enforcement.**",
    "## 3. Acceptance evidence to collect",
    "**3.1 Verity active, with the built root hash.**",
    "**3.2 Unit state.**",
    "**3.3 The audit prune instances, once each.**",
    "**3.4 Per-host /etc.**",
    "**3.5 AppArmor.**",
    "**3.6 Storage and NIC drivers, after switch-root.**",
    "**3.7 PCRs.**",
    "**3.8 Last: power off, then read the persistent journal offline from the live ISO.**",
    "## 4. What the owner must bring or do \u2014 and what this run cannot prove",
    "**The owner brings, or does by hand (nothing here is automated, and no secret passes through any tool or record but the private run record):**",
    "**What the owner does, at the machine, in order:**",
    "**What this run cannot prove without the real machine \u2014 and, with it, what stays out of scope:**",
    "**Commands this run sheet names that are not on main**",
    "## 5. After enrolment: etcd, the operational state and the first lease",
    "**5.1 The TEST config of an enrolled host.**",
    "**5.2 Start on enrolment's files.**",
    "**5.3 etcd, the daemon's group, the applied revision and the lease.**",
    "**5.4 The peer key, only when it no longer opens or must be replaced.**",
)
# Every line of the sheet that names production, NEVER_PRODUCTION aside: each says what production refuses, or how it differs from this
# run. Never a step to take on a production host. Each number is written 0, so a citation may move.
STAGING_PRODUCTION = (
    "**Not a production artifact.** Every artifact of the set carries `TEST-` in its file name, whatever `--name` says",
    "installer reads it (what each check reads, below). What the production path itself refuses:",
    "- **The TEST initrd, in a production signing.** It pins the TEST membership root, and `uki.py` refuses an initrd that",
    "signed by its own root (`cmd/regalia-unlock/render.go:0`, `0`), so a production chain is refused.",
    "(`host_probe.py:0-0`), but does not flag an extra one: never append the TEST certificate on a production host.",
    "- **Staging content.** A production build that holds any of it is refused (`imagevariant.py:0-0`, run by",
    "unreadable or malformed is refused, never read as production (`install-host.sh:0-0`, the check runs at",
    "that is not this set's \u2014 another set's, or a one-line production word beside these files \u2014 lists none of the",
    "`install-host.sh:0-0`). And the files say what they are, whatever the marker says: a production install (no",
    "`--staging`) takes no set whose rootfs record is not the production variant (`install-host.sh:0-0`) or whose",
    "key is the image's (`uki.py:0-0`). A production set's marker comes from that same `uki.py sign`, given the two",
    "that net. Do not put it in `admin_cidrs` (ping only; an overlap is refused, `sitecfg.py:0-0`). Render the production base the way the README does",
    "Then give the ruleset the one opening the production render has no room for, the staging sshd: the production",
    "firewall is its own TEST ruleset, \"not the production `firewall.py` output\" (`SSH.md:0-0`) \u2014 **[NOT ON",
    "Nothing else is changed: every other line is the production render's. Validate the result before carrying it:",
    "`--staging` (see \"Not a production artifact\" above), but the flag says which set is installed, not which host",
    "(README:0-0): render the production base with `firewall.py` to a temporary name in",
    "`/var/lib/regalia-etc/nftables.d`, add the section-0.0 staging sshd line (the production render admits no SSH,",
    "**0.0 Last: power off, then read the persistent journal offline from the live ISO.** This is the evidence path the production",
    "`Storage=persistent`; the production image keeps journald's volatile default), so a boot's units are readable",
    "recovery-key ceremony are proven on QEMU with a software TPM (`e0e/unlock-boot-qemu.sh`) and on production",
    "- **Production sshd.** The staging sshd is a staging-only deviation, recorded as such (the variant is",
    "refused out of the production image by `deploy/baremetal/imagevariant.py`; `image/staging/packages.txt`).",
    "The production question is decided, not open: q-0 is **ABSENT** (`deploy/baremetal/SSH.md`) \u2014 a production",
    "image holds no sshd and the production firewall admits none; this run's sshd is the staging variant's own,",
    "absent from main); the TEST firewall ruleset (0.0: the production `firewall.py` render plus the one staging",
    "sshd line \u2014 the staging host's own TEST ruleset, `SSH.md`, not the production output); the TEST config.json",
)
NAMES_PRODUCTION = re.compile(r"production|(?<![A-Za-z])prod(?![A-Za-z])", re.I)
INSIDE = r"(?:[ \t]*(?:>|(?:[-*+]|\d{1,9}[.)])[ \t]))*[ \t]*"              # any depth of quotes and list items
TITLE = re.compile(r"^" + INSIDE + r"#{1,6}(?:[ \t].*)?$"                  # ## Title
                   r"|^[ \t]*\S.*\n" + INSIDE + r"(?:=+|-+)[ \t]*$"       # a title underlined with = or -
                   r"|^.*<(?:h[1-6]|b|strong|summary)\b.*$"               # <h2>Title</h2>
                   r"|^" + INSIDE + r"(?:\*{1,3}|_{1,3})\d.*?(?:\*\*|__|$)"  # **1.1 Title.**
                   r"|^[ \t>]*\n[ \t>]*(?:\*\*|__)[\s\S]*?(?:\*\*|__|\n[ \t>]*\n|\Z)",  # a paragraph that starts in bold
                   re.M | re.I)

# What never tells anyone how to reach a production host. A path ending in "/" is the directory; the others are one file.
NOT_PRODUCTION = (
    "tests/", "e2e/", "lab/",               # fixtures, and the QEMU, namespace and bench harnesses
    ".github/",                             # the CI's own runners
    "docs/design/", "docs/reviews/",        # decision records and past reviews: what was thought then, not a procedure
    "deploy/baremetal/image/staging/",      # the staging variant's sources: imagevariant.py refuses them in a production build
    "deploy/baremetal/testgenesis.py",      # TEST genesis material, for a staging box only
    "TESTING.md",                           # how the tests are run
    "tools/no_ssh_guard.py",                # this file
)
NOT_PRODUCTION_NAME = re.compile(r"_test\.go$|(?:^|/)testdata/")

# The SSH that is left in the drills, for staging hosts only: drill.py refuses to use it without --staging, and redfish.py, which
# serves production too, opens none: its text names it for a staging host. regalia-kms-fvg (c) and regalia-kms-bpb replace it with
# drills run from the console: each entry goes with its code, and this dict with the last one. Neither bead closes before that.
DRILLS = {
    "deploy/baremetal/drill.py": (25, "regalia-kms-fvg (c) and regalia-kms-bpb: ssh_runner cuts and restores a staging server's network from the workstation; refused without --staging"),
    "deploy/baremetal/redfish.py": (1, "regalia-kms-fvg (c) and regalia-kms-bpb: the module text: a graceful restart is at the console, or over SSH on a staging host only; its code opens none"),
    "deploy/baremetal/image/packages.txt": (20, "regalia-kms-fvg (c) and regalia-kms-bpb: the drill runner's row, for staging hosts only; the others are the 18 servers os_probe.py proves absent, and ssh_trust's"),
}

# Administrator SSH, designed before production was decided to have no sshd (regalia-kms-r1s.12) and kept as a record: SSH.md
# opens with that decision and says why the rest stays. Nothing here opens a session, and no production host would answer one.
KEPT_DESIGN = {
    "deploy/baremetal/SSH.md": (46, "the decision that there is none, then the administrator SSH design, deployed on no production host"),
    "deploy/baremetal/ssh_trust.py": (32, "that design's known_hosts, written from the manifest; deployed on no production host"),
    "deploy/baremetal/sshd-regalia-kms.conf.example": (14, "that design's server side, installed by nothing and deployed on no production host"),
}

# The staging host's run sheet. That host's image is the one variant with an sshd (imagevariant.py).
STAGING = {
    STAGING_SHEET: (40, "the staging host's sshd and its key files; TEST keys only, never production, which staging_sheet_problems() holds the sheet to"),
}

# Lines that name it and are no way into a host.
NOT_ACCESS = {
    "CONFIGURATIONS.md": (1, "who expects Ed25519 signatures"),
    "LIMITATIONS.md": (3, "the SSH signing keys on the owner cards, which the card record names"),
    "OPENBAO-COMPATIBILITY.md": (1, "a secrets engine that is not claimed"),
    "OPENPGP-COMPATIBILITY.md": (1, "signature consumers"),
    "README.md": (1, "a signature type the service makes"),
    "THREE-SITE-THREAT-MODEL.md": (3, "says no host runs a remote login service, and that the administrator-SSH design is a record only"),
    "api/openapi.json": (2, "a signature format and its media type"),
    "cmd/regalia-unlock/bootcfg/bootcfg.go": (1, "says the boot configuration has no such port"),
    "deploy/baremetal/README.md": (23, "says there is none in the image, the firewall or the tunnels, how that is measured, how to find an old rule that still admits it, and TEST key files"),
    "deploy/baremetal/attest.py": (1, "a host key kept by someone never verifies"),
    "deploy/baremetal/bootnet.py": (1, "says the boot network admits none"),
    "deploy/baremetal/cardrecord.py": (12, "the owner cards' signing keys, in the card record"),
    "deploy/baremetal/chainbundle.py": (2, "says the bundles replaced it (regalia-kms-fvg (b))"),
    "deploy/baremetal/firewall.py": (5, "says it admits none, from any zone or tunnel"),
    "deploy/baremetal/host_probe.py": (1, "names the measurement that there is no server"),
    "deploy/baremetal/network_probe.py": (4, "checks that its port is closed from every zone"),
    "deploy/baremetal/os_probe.py": (23, "measures that the running host has no server: sshd_absent and the names it looks for"),
    "deploy/baremetal/sitecfg.py": (12, "reserves its port, so no service of the host can take it"),
    "deploy/baremetal/enrol.py": (7, "the host key as an identity in the manifest"),
    "deploy/baremetal/image/build-rootfs.sh": (12, "says a production image has none; the staging variant's sshd, and host keys removed from the image"),
    "deploy/baremetal/image/build-staging-artifacts.sh": (2, "the staging set's builder: the staging variant's sshd"),
    "deploy/baremetal/image/units-enabled.txt": (1, "why a mount is masked: the check that there is no server refuses it"),
    "deploy/baremetal/image/etc-inventory.txt": (4, "the host key's /etc path, and that no sshd reads it"),
    "deploy/baremetal/imagevariant.py": (25, "the check that refuses an SSH server in a production image, and the names it refuses"),
    "deploy/baremetal/units/00-regalia-etc.tmpfiles.conf": (3, "the host key's link to /var"),
    "tools/check_staging_candidate.py": (1, "the leak scan recognises one private-key container format by its magic bytes, so such a key in an image is refused; this check compares bytes only and opens no connection"),
    "tools/custody_manifest.py": (1, "a private key header it refuses in a manifest"),
}

ALLOWED = {**DRILLS, **KEPT_DESIGN, **STAGING, **NOT_ACCESS}


def is_production(name):
    return not (any(name.startswith(p) if p.endswith("/") else name == p for p in NOT_PRODUCTION) or NOT_PRODUCTION_NAME.search(name))


def tracked(root):
    """The checkout's tracked files, relative to root."""
    listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [name for name in listed.decode("utf-8").split("\0") if name]


def uses(root, name):
    """[(line number, line)] of the lines of a file that name a use."""
    # a byte that is not UTF-8 is replaced, never a reason to skip the file
    with open(os.path.join(str(root), name), encoding="utf-8", errors="replace") as f:
        return [(number, line.strip()) for number, line in enumerate(f, 1) if USE.search(IDENTITY.sub(" ", line))]


def staging_sheet_problems(root):
    """Where the staging run sheet is no longer all under its "never production"; an empty list is a pass."""
    try:
        with open(os.path.join(str(root), STAGING_SHEET), encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        return ["%s: cannot read it (%s)" % (STAGING_SHEET, e.strerror)]
    lines, wrong = text.split("\n"), {}                      # wrong: line number -> why, one finding a line
    sections, production = list(STAGING_SECTIONS), list(STAGING_PRODUCTION)

    def hold(number, what, known, why):
        if what in known:
            known.remove(what)                               # each one once
        else:
            wrong.setdefault(number, []).append(why)

    opening_ends = None
    for m in TITLE.finditer(text):
        title = m.group().lstrip(" \t\n>")
        start = m.end() - len(title)
        if not start:
            continue                                         # the sheet's own title, which is in its opening
        title = " ".join(title.split())
        if opening_ends is None and title == STAGING_SECTIONS[0]:
            opening_ends = start
        hold(text.count("\n", 0, start) + 1, title, sections, "a section that is not in STAGING_SECTIONS")
    if " ".join(text[:opening_ends].split()) != STAGING_OPENING:
        wrong.setdefault(1, []).append("its opening is not STAGING_OPENING, word for word")
    for number, line in enumerate(lines, 1):
        if NAMES_PRODUCTION.search(line.replace(NEVER_PRODUCTION, "")):
            hold(number, re.sub(r"[0-9]+", "0", " ".join(line.split())), production, "names production, and is not in STAGING_PRODUCTION")
    return (["%s:%d: %s: %s" % (STAGING_SHEET, number, "; ".join(why), lines[number - 1].strip()[:160]) for number, why in sorted(wrong.items())]
            + ["%s: STAGING_SECTIONS names a section it does not have: %s" % (STAGING_SHEET, title) for title in sections]
            + ["%s: STAGING_PRODUCTION names a line it does not have: %s" % (STAGING_SHEET, line) for line in production])


def problems(root, names, allowed):
    """What is wrong with these files under this allow-list; an empty list is a pass."""
    production = [name for name in names if is_production(name)]
    if not production:
        return ["no production file to read: the scan would prove nothing"]
    out, seen = staging_sheet_problems(root) if STAGING_SHEET in names else [], {}
    for name in production:
        try:
            found = uses(root, name)
        except OSError as e:
            out.append("%s: cannot read it (%s)" % (name, e.strerror))
            continue
        seen[name] = len(found)
        if name not in allowed:
            out += ["%s:%d: names SSH for a production host: %s" % (name, number, line[:160]) for number, line in found]
        elif len(found) > allowed[name][0]:
            out.append("%s: %d lines name SSH and its entry allows %d (lines %s)"
                       % (name, len(found), allowed[name][0], ", ".join(str(number) for number, _ in found)))
    for name, (count, _) in sorted(allowed.items()):
        if name not in production:
            out.append("stale allow-list entry: %s is not a tracked production file: remove it" % name)
        elif name in seen and seen[name] < count:
            out.append("stale allow-list entry: %s has %d such lines, not %d: %s" % (name, seen[name], count, "lower it" if seen[name] else "remove it"))
    return out


def main(argv=None):
    p = argparse.ArgumentParser(prog="python3 -Es -m tools.no_ssh_guard", description=__doc__.splitlines()[0])
    p.add_argument("--root", default=ROOT, help="the checkout to read (default: this one)")
    a = p.parse_args(argv)
    names = tracked(a.root)
    found = problems(a.root, names, ALLOWED)
    for line in found:
        print("no-ssh-guard: " + line, file=sys.stderr)
    if found:
        print("no-ssh-guard: a production host has no sshd: use its console (deploy/baremetal/README.md, 2a). ALLOWED in tools/no_ssh_guard.py holds "
              "the exceptions, each with its reason", file=sys.stderr)
        return 1
    print("no-ssh-guard: %d production files, no use of SSH outside the allow-list (%d entries)" % (sum(map(is_production, names)), len(ALLOWED)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
