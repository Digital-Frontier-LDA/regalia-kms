#!/usr/bin/env python3
"""Refuse SSH as a way into a production host, in every production runbook and tool (regalia-kms-fvg (d)).

A production KMS host runs no sshd, so a runbook step or a tool that needs one is a step nobody can take on the day it is
needed. Break-glass is the host's console (deploy/baremetal/README.md, "2a. Break-glass").

    python3 -Es -m tools.no_ssh_guard        # exit 1 on a finding; CI runs it (.github/workflows/ci.yml)

PRODUCTION is every tracked file except NOT_PRODUCTION below, so a new runbook, tool or directory is read from its first
commit. Comments and docstrings count: they are where a tool's operator is told how to run it.

A USE is a line that names ssh, sshd, scp, sftp, rsync (its remote form runs over ssh), another SSH server or client (dropbear,
tinyssh, lsh) or an SSH library, in any case and as part of an identifier (ssh_runner). What is left once IDENTITY is taken out
of the line is what is judged: a public key's format, a host's key in the manifest and the site file's port field are data, not a
way in, and Go's big.Int.Lsh( is a shift.

ALLOWED gives a file the exact NUMBER of lines it may have, with the reason. One more is a new use, and fails. One fewer, or a
file that is gone, is a stale entry, and fails too: the list can only shrink with the code.

The staging run sheet logs in to its host over SSH and is left out for what its opening says: never production. problems() holds the
whole sheet to that: the opening, and the sections after it, which are STAGING_SECTIONS and no other.

NOT SEEN: a use swapped for another in an allow-listed file (the count is the same); a command put together at run time; libssh2;
a camel-case name (sshClient, NewSSHClient); telnet, rsh and rlogin, which are not SSH (imagevariant.py refuses their servers in a
production image); a step for a production host written inside one of the staging run sheet's own sections.
Standard library only."""
import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

USE = re.compile(r"(?<![A-Za-z0-9])(?:sshd?|scp|sftp|rsync|paramiko|asyncssh|sshpass|sshfs|autossh|openssh|ssh2|libssh|sshj|fabric|jsch|plink|pscp|mosh"
                 r"|dropbear(?:multi)?|dbclient|tinysshd?|lsh[dg]?|lsftp)(?![A-Za-z0-9])", re.I)
IDENTITY = re.compile(r"(?:sk-)?ssh-(?:ed25519|rsa)(?![A-Za-z0-9])|(?:/etc/ssh/)?ssh_host_(?:pub|key|ed25519_key)|ssh-keygen|ssh_port|ssh host keys?|\.lsh\(", re.I)

STAGING_SHEET = "deploy/baremetal/STAGING-RUN.md"
STAGING_TITLE = "# Staging run: "
NEVER_PRODUCTION = "**TEST keys and bench tokens only, never production.**"
# Every section the sheet has. A new one is added here only if it is for the staging host too; a production host's goes in a runbook
# this guard reads.
STAGING_SECTIONS = (
    "## 0. The set you bring to the machine",
    "## 1. Before the day (on a build machine)",
    "## 2. Day 1 (at the machine)",
    "## 3. Acceptance evidence to collect",
    "## 4. What the owner must bring or do \u2014 and what this run cannot prove",
)
# a Markdown heading of any level: "## Title", or a title underlined with = or -
HEADING = re.compile(r"^ {0,3}#{1,6}(?:[ \t].*)?$|^.*\S.*\n {0,3}(?:=+|-+)[ \t]*$", re.M)

# What never tells anyone how to reach a production host. A path ending in "/" is the directory; the others are one file.
NOT_PRODUCTION = (
    "tests/", "e2e/", "lab/",               # fixtures, and the QEMU, namespace and bench harnesses
    ".github/",                             # the CI's own runners
    "docs/design/", "docs/reviews/",        # decision records and past reviews: what was thought then, not a procedure
    "deploy/baremetal/image/staging/",      # the staging variant's sources: imagevariant.py refuses them in a production build
    "deploy/baremetal/testgenesis.py",      # TEST genesis material, for a staging box only
    # the staging host's run sheet: TEST keys only, never production, and that host's image is the one variant with an sshd.
    # This one file: a run sheet for a production host is read (staging_sheet_problems() holds the sheet to saying so)
    STAGING_SHEET,
    "TESTING.md",                           # how the tests are run
    "tools/no_ssh_guard.py",                # this file
)
NOT_PRODUCTION_NAME = re.compile(r"_test\.go$|(?:^|/)testdata/")

# The SSH that is left in the drills, for staging hosts only: drill.py refuses to use it without --staging, and redfish.py, which
# serves production too, opens none: its text names it for a staging host. regalia-kms-fvg (c) replaces it with drills run from the
# console: each entry goes with its code, and this dict with the last one.
DRILLS = {
    "deploy/baremetal/drill.py": (25, "regalia-kms-fvg (c): ssh_runner cuts and restores a staging server's network from the workstation; refused without --staging"),
    "deploy/baremetal/redfish.py": (1, "regalia-kms-fvg (c): the module text: a graceful restart is at the console, or over SSH on a staging host only; its code opens none"),
    "deploy/baremetal/image/packages.txt": (20, "regalia-kms-fvg (c): the drill runner's row, for staging hosts only; the others are the 18 servers os_probe.py proves absent, and ssh_trust's"),
}

# Administrator SSH, designed before production was decided to have no sshd (regalia-kms-r1s.12) and kept as a record: SSH.md
# opens with that decision and says why the rest stays. Nothing here opens a session, and no production host would answer one.
KEPT_DESIGN = {
    "deploy/baremetal/SSH.md": (46, "the decision that there is none, then the administrator SSH design, deployed on no production host"),
    "deploy/baremetal/ssh_trust.py": (32, "that design's known_hosts, written from the manifest; deployed on no production host"),
    "deploy/baremetal/sshd-regalia-kms.conf.example": (14, "that design's server side, installed by nothing and deployed on no production host"),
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
    "tools/custody_manifest.py": (1, "a private key header it refuses in a manifest"),
}

ALLOWED = {**DRILLS, **KEPT_DESIGN, **NOT_ACCESS}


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
    sections = [(text.count("\n", 0, m.start()) + 1, m.start(), m.group().strip()) for m in HEADING.finditer(text) if m.start()]
    opening = " ".join(text[:sections[0][1] if sections else None].split())
    out, expected = [], list(STAGING_SECTIONS)
    if not (opening.startswith(STAGING_TITLE) and NEVER_PRODUCTION in opening):
        out.append("%s:1: its opening does not say %r under a title %r: it is left out of the scan only for that"
                   % (STAGING_SHEET, NEVER_PRODUCTION, STAGING_TITLE))
    for number, _, section in sections:
        if section in expected:
            expected.remove(section)
        else:
            out.append("%s:%d: a section that is not in STAGING_SECTIONS, and nothing in this file is scanned: %s" % (STAGING_SHEET, number, section[:160]))
    return out + ["%s: STAGING_SECTIONS names a section it does not have: %s" % (STAGING_SHEET, section) for section in expected]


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
