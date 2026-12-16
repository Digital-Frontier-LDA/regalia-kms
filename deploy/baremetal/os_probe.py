#!/usr/bin/env python3
"""The KMS host's OS-hardening probes, measured on the running system (ADR-0002 D21/D22).

Used by deploy/baremetal/host_probe.py. Each probe reads the host and returns (verdict, reason):

  core_dumps_disabled         the KMS unit's effective LimitCORE is 0, fs.suid_dumpable is 0, and a
                              core_pattern piped to systemd-coredump has Storage=none
  hibernation_disabled        no resume= on the kernel command line, and every hibernating sleep
                              target is masked, or sleep.conf forbids hibernation, hybrid sleep and
                              suspend-then-hibernate
  swap_disabled_or_encrypted  every active swap is zram (RAM) or a dm-crypt device
  kms_service_unprivileged    the unit runs as a non-root User= with NoNewPrivileges=yes

and pcscd_clients(): every process connected to pcscd runs the KMS binary (matched by socket inode,
identified by /proc/<pid>/exe, never by the name a process gives itself).

and the KMS unit's sandbox (#61):

  kms_service_sandboxed       the unit's effective ProtectSystem=strict, ProtectHome, PrivateTmp,
                              ProtectKernelTunables/Modules/Logs, ProtectControlGroups,
                              RestrictSUIDSGID and LockPersonality, as `systemctl show` reports them
  kms_capabilities_minimal    the unit's CapabilityBoundingSet and AmbientCapabilities hold nothing
                              beyond ALLOWED_CAPABILITIES (nothing: an unprivileged KMS on a high
                              port needs none), and so do the bounding, permitted, effective and
                              ambient sets the kernel reports for the running process
  kms_apparmor_enforced       AppArmor is enabled and the running KMS process is confined by
                              PROFILE in enforce mode (read from /proc/<MainPID>/attr, not from the
                              unit: AppArmorProfile=-name starts unconfined when the profile is missing).
                              Any other profile is refused, however strict. So is a stack, except
                              PROFILE stacked on unconfined: systemd 259 labels a User= service
                              'regalia-kms//&unconfined', and that still refuses what the profile denies
                              (regalia-kms#548)

and that the daemon needs a runtime lease to serve (#74):

  kms_runtime_admission_required  the configuration the unit starts the daemon with (the file after
                              -config in ExecStart) judges admissions against regalia-sync's chain
                              (membership_chain_path, #432) and states "runtime_admission": "required" with its
                              admission file, the lease service's user, this node's ID and the boot
                              session file. "disabled-for-lab" is a lab setting: a host carrying it is not
                              commissioned. And the lease service is not root (#191): regalia-admission.service
                              runs as that user (User=, NoNewPrivileges=yes, an empty capability bounding
                              set), and the kernel reports its running main process's real, effective,
                              saved and filesystem uids as that user's, none of them 0

and that the daemon's two token backends do not lock each other out (regalia#541):

  kms_opensc_leaves_piv_cards  when that same configuration names both a PKCS#11 module and YubiKey PIV
                              devices, the unit's Environment carries OPENSC_CONF and the file it names
                              has an ignored_readers entry that matches a YubiKey's reader. The PIV
                              backend needs the card to itself and OpenSC connects to every card it is
                              not told to ignore. With one backend or none there is nothing to check

and the host's kernel settings and its users (#61 K61V-6, regalia-kms-r1s.5):

  kernel_sysctl_baseline      every setting in SYSCTL_BASELINE (the image's /usr/lib/sysctl.d/90-regalia-kms.conf,
                              less fs.suid_dumpable, which core_dumps_disabled measures) has that value in /proc/sys on the running kernel. A value that differs, or that
                              cannot be read, fails the control. The file is not read: what counts is what the
                              kernel applies. A "*" key (net.ipv4.conf.*.rp_filter) holds on all, default and every
                              interface the kernel lists, and a conf directory without all and default fails it
  bootstrap_and_kms_users_separate
                              the KMS daemon (regalia-kms.service) and the bootstrap process (regalia-sync.service,
                              which serves booting peers their unlock contribution) each run as a user of their
                              own: two users, neither root, with different uids and different primary groups. This
                              is read from the units and from getent, and also from the kernel for each running
                              main process: real, effective, saved and filesystem uids are that user's, and so
                              are its four gids (its primary group is its user's own, whatever Group= says). Neither
                              process holds the other's primary group, as its gid or as a supplementary group.
                              Both must be running

and that the daemon, and only the daemon, may talk to pcscd (regalia#541, regalia-kms-r1s.20):

  kms_pcscd_access_rule       polkit plays no part in pcscd's authorization or activation
                              (polkit.service masked/inactive, pcscd.service carries no polkit
                              dependency and runs with --disable-polkit --auto-exit by socket
                              activation only: RefuseManualStart=yes, Requires=pcscd.socket,
                              /etc/init.d/pcscd absent). pcscd.socket is active with SocketUser=root,
                              SocketGroup=regalia-pcscd, SocketMode=0660, DirectoryMode=0750, and
                              live /run/pcscd (0750) and /run/pcscd/pcscd.comm (0660) are
                              root:regalia-pcscd (C1). No other user, group alias, systemd unit
                              or unit file carries regalia-pcscd's numeric GID (C2). Every
                              /dev/bus/usb node has no non-root write mode, udev uaccess tag,
                              or write POSIX ACL (C3)

Standard library only.
"""
import errno
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys

SERVICE = "regalia-kms.service"
PROFILE = "regalia-kms"            # deploy/baremetal/apparmor/usr.sbin.regalia-kms, the unit's AppArmorProfile=
MEASURED = ("core_dumps_disabled", "hibernation_disabled", "swap_disabled_or_encrypted", "kms_service_unprivileged",
            "kms_service_sandboxed", "kms_capabilities_minimal", "kms_apparmor_enforced", "kms_runtime_admission_required",
            "kms_opensc_leaves_piv_cards", "kms_pcscd_access_rule", "kernel_sysctl_baseline", "bootstrap_and_kms_users_separate")
# The kernel settings the image ships as /usr/lib/sysctl.d/90-regalia-kms.conf (deploy/baremetal/regalia-kms.sysctl.conf,
# with each value's reason there). Measured from /proc/sys on the running host, never from the file. A test holds this
# table and the shipped file together.
SYSCTL_FILE = "/usr/lib/sysctl.d/90-regalia-kms.conf"
SYSCTL_BASELINE = {
    "kernel.kptr_restrict": "2",
    "kernel.dmesg_restrict": "1",
    "kernel.perf_event_paranoid": "3",
    "kernel.kexec_load_disabled": "1",
    "kernel.unprivileged_bpf_disabled": "1",
    "net.core.bpf_jit_harden": "2",
    "vm.unprivileged_userfaultfd": "0",
    "dev.tty.ldisc_autoload": "0",
    "kernel.sysrq": "0",
    "kernel.randomize_va_space": "2",
    "kernel.yama.ptrace_scope": "2",
    "fs.protected_symlinks": "1",
    "fs.protected_hardlinks": "1",
    "fs.protected_fifos": "2",
    "fs.protected_regular": "2",
    "net.ipv4.ip_forward": "0",
    "net.ipv6.conf.all.forwarding": "0",
    "net.ipv4.conf.*.rp_filter": "1",
    "net.ipv4.conf.*.accept_redirects": "0",
    "net.ipv4.conf.*.secure_redirects": "0",
    "net.ipv6.conf.*.accept_redirects": "0",
    "net.ipv4.conf.*.send_redirects": "0",
    "net.ipv4.conf.*.accept_source_route": "0",
    "net.ipv6.conf.*.accept_source_route": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
}
# Settings the shipped file also sets that another control measures, so that one broken setting fails one control:
# fs.suid_dumpable is core_dumps_disabled's. The file is held to SYSCTL_BASELINE plus these.
SYSCTL_MEASURED_ELSEWHERE = {"fs.suid_dumpable": ("0", "core_dumps_disabled")}
# The process that holds a booting peer's half of the disk credential and serves it (unlock.serve), and that runs
# heartbeats and leases: regalia-sync (units/regalia-sync.service). It is the bootstrap side of #61's "bootstrap and
# KMS processes have separate users". Each user is declared in /usr/lib/sysusers.d: regalia-sync in
# units/regalia.sysusers.conf, regalia-kms in deploy/systemd/regalia-kms.sysusers.conf.
BOOTSTRAP_SERVICE = "regalia-sync.service"
# property -> the values that count as hardened (systemd 257: ProtectHome=tmpfs also hides the home
# directories, PrivateTmp=disconnected and ProtectControlGroups=strict are stricter than yes).
SANDBOX_PROPERTIES = {
    "ProtectSystem": ("strict",), "ProtectHome": ("yes", "tmpfs"), "PrivateTmp": ("yes", "disconnected"),
    "ProtectKernelTunables": ("yes",), "ProtectKernelModules": ("yes",), "ProtectKernelLogs": ("yes",),
    "ProtectControlGroups": ("yes", "strict"), "RestrictSUIDSGID": ("yes",), "LockPersonality": ("yes",),
}
# What the KMS may hold, as `systemctl show` spells it (cap_net_bind_service), with the kernel's bit
# number for each. Empty: it runs unprivileged, listens on a high port, and locks its PIN pages within
# LimitMEMLOCK. A capability added here is a recorded decision, not a default.
ALLOWED_CAPABILITIES = {}
HIBERNATING_TARGETS = ("hibernate.target", "hybrid-sleep.target", "suspend-then-hibernate.target")
TOKEN_CLIENTS = ("ykman", "yubico-piv-tool", "pkcs11-tool", "pkcs15-tool", "opensc-tool", "sc-hsm-tool",
                 "pcsc_scan", "scdaemon", "gpg-card", "yubikey-agent", "age-plugin-yubikey")
PCSCD_SOCKET = "/run/pcscd/pcscd.comm"
# A pcscd client is identified by the binary its pid runs, not by the name ss prints: a process
# name is whatever the process set it to.
ALLOWED_TOKEN_CLIENT_EXES = ("/usr/sbin/regalia-kms",)


# Distinct from None ("attribute absent"): Host.getxattr returns this when the xattr read itself
# failed, so a caller fails closed instead of seeing "no ACL".
READ_FAILED = object()


class Host:
    """Every read of the KMS host goes through here, so a test can stand in a fake host."""

    def read(self, path):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def listdir(self, path):
        try:
            return os.listdir(path)
        except OSError:
            return []

    def read_bytes(self, path):
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError:
            return None

    def run(self, argv):
        try:
            out = subprocess.run(argv, capture_output=True, text=True, timeout=20)
            return out.returncode, out.stdout
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""

    def which(self, tool):
        return shutil.which(tool)

    def readlink(self, path):
        try:
            return os.readlink(path)
        except OSError:
            return None

    def getxattr(self, path, name):
        # ENODATA: attribute absent. ENOTSUP/EOPNOTSUPP: ACLs unsupported. Any other OSError is a
        # real read error and must fail closed, so it yields READ_FAILED, not None.
        try:
            return os.getxattr(path, name)
        except OSError as e:
            if e.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                return None
            return READ_FAILED
        except AttributeError:
            return None


def unit_properties(host, *names, service=SERVICE):
    rc, out = host.run(["systemctl", "show", service, "-p", ",".join(names)])
    props = {}
    for line in out.splitlines():
        key, _, value = line.partition("=")
        props[key] = value
    return rc, props


def repeated_property_values(output, key):
    """Every value of a possibly repeated key in `systemctl show` output, in order:
    unit_properties() keeps only the last value, which would hide a second ExecStart line (C1)."""
    return [line.partition("=")[2] for line in output.splitlines() if line.startswith(key + "=")]


def config_value(text, section, key):
    """The last effective `key=` inside `[section]` in systemd-analyze cat-config output ('' if never
    set). A key outside its section is ignored by systemd, so it is ignored here: a misplaced
    `Storage=none` must not make the probe report a control systemd does not apply."""
    value, current = "", None
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            continue
        k, sep, v = line.partition("=")
        if sep and current == section and k.strip() == key:
            value = v.strip()
    return value


def core_dumps(host):
    rc, props = unit_properties(host, "LimitCORE", "LoadState")
    if props.get("LoadState") != "loaded":
        return False, f"{SERVICE} is not loaded, so its core limit cannot be read"
    if props.get("LimitCORE") != "0":
        return False, f"{SERVICE} LimitCORE={props.get('LimitCORE')!r}, not 0"
    suid = (host.read("/proc/sys/fs/suid_dumpable") or "").strip()
    if suid != "0":
        return False, f"fs.suid_dumpable={suid or 'unreadable'}, not 0"
    pattern = (host.read("/proc/sys/kernel/core_pattern") or "").strip()
    if pattern.startswith("|"):
        # The kernel IGNORES RLIMIT_CORE for a piped core_pattern: the handler receives the memory
        # whatever LimitCORE says. Only a handler whose storage is verifiably off is acceptable.
        handler = pattern[1:].split()[0] if pattern[1:].split() else ""
        if os.path.basename(handler) != "systemd-coredump":
            return False, f"core_pattern pipes to an unrecognised handler {handler!r}; LimitCORE does not stop a pipe"
        _, conf = host.run(["systemd-analyze", "cat-config", "systemd/coredump.conf"])
        storage = config_value(conf, "Coredump", "Storage")
        if storage.lower() != "none":
            return False, f"core_pattern pipes to systemd-coredump with Storage={storage or 'external (default)'}"
    return True, f"LimitCORE=0, suid_dumpable=0, core_pattern {pattern!r}"


def hibernation(host):
    cmdline = host.read("/proc/cmdline") or ""
    if re.search(r"(^|\s)resume=", cmdline):
        return False, "the kernel command line names a resume= device"
    masked = []
    for target in HIBERNATING_TARGETS:
        _, out = host.run(["systemctl", "is-enabled", target])
        if out.strip() == "masked":
            masked.append(target)
    if len(masked) == len(HIBERNATING_TARGETS):
        return True, "hibernate, hybrid-sleep and suspend-then-hibernate targets are masked"
    _, conf = host.run(["systemd-analyze", "cat-config", "systemd/sleep.conf"])
    allow = {k: config_value(conf, "Sleep", k).lower() for k in ("AllowHibernation", "AllowHybridSleep", "AllowSuspendThenHibernate")}
    if all(v == "no" for v in allow.values()):
        return True, "sleep.conf forbids hibernation, hybrid sleep and suspend-then-hibernate"
    unmasked = [t for t in HIBERNATING_TARGETS if t not in masked]
    return False, f"not masked: {', '.join(unmasked)}; sleep.conf allows: " + \
        ", ".join(k for k, v in allow.items() if v != "no")


def swap(host):
    text = host.read("/proc/swaps")
    if text is None:
        return False, "/proc/swaps is unreadable"
    devices = [line.split()[0] for line in text.splitlines()[1:] if line.strip()]
    if not devices:
        return True, "no swap is active"
    for device in devices:
        name = os.path.basename(os.path.realpath(device)) if device.startswith("/dev/") else ""
        if name.startswith("zram"):
            continue
        uuid = (host.read(f"/sys/class/block/{name}/dm/uuid") or "").strip() if name.startswith("dm-") else ""
        if not uuid.startswith("CRYPT-"):
            return False, f"swap on {device} is neither zram nor dm-crypt"
    return True, f"every active swap is zram or dm-crypt ({', '.join(devices)})"


def unprivileged(host):
    rc, props = unit_properties(host, "User", "NoNewPrivileges", "LoadState")
    if props.get("LoadState") != "loaded":
        return False, f"{SERVICE} is not loaded"
    user = props.get("User", "")
    if user in ("", "root", "0"):
        return False, f"{SERVICE} runs as {user or 'root (no User=)'}"
    if props.get("NoNewPrivileges") != "yes":
        return False, f"{SERVICE} has NoNewPrivileges={props.get('NoNewPrivileges')!r}"
    return True, f"User={user}, NoNewPrivileges=yes"


def sandboxed(host):
    rc, props = unit_properties(host, *SANDBOX_PROPERTIES, "LoadState")
    if props.get("LoadState") != "loaded":
        return False, f"{SERVICE} is not loaded"
    weak = [f"{name}={props.get(name, '')!r} (want {' or '.join(want)})"
            for name, want in SANDBOX_PROPERTIES.items() if props.get(name) not in want]
    if weak:
        return False, f"{SERVICE}: " + ", ".join(weak)
    return True, ", ".join(f"{name}={props[name]}" for name in SANDBOX_PROPERTIES)


def main_pid(host):
    """The pid systemd tracks as the unit's main process, or None when it is not running."""
    _, props = unit_properties(host, "MainPID")
    pid = props.get("MainPID", "")
    return pid if pid.isdigit() and pid != "0" else None


def capabilities(host):
    rc, props = unit_properties(host, "CapabilityBoundingSet", "AmbientCapabilities", "LoadState")
    if props.get("LoadState") != "loaded":
        return False, f"{SERVICE} is not loaded"
    for name in ("CapabilityBoundingSet", "AmbientCapabilities"):
        if name not in props:
            return False, f"{SERVICE}: {name} cannot be read"
        extra = sorted(set(props[name].split()) - set(ALLOWED_CAPABILITIES))
        if extra:
            # An unset bounding set is every capability the kernel knows: the list is long by design.
            return False, f"{SERVICE} {name} holds {len(extra)} capabilit{'y' if len(extra) == 1 else 'ies'} " \
                          f"beyond the allowed set: {' '.join(extra)}"
    # What the unit asks for is not what the process holds if the unit changed since it started.
    pid = main_pid(host)
    if pid is None:
        return False, f"{SERVICE} is not running, so the capabilities the kernel gave it cannot be read (start it first)"
    status = host.read(f"/proc/{pid}/status") or ""
    allowed_mask = sum(1 << bit for bit in ALLOWED_CAPABILITIES.values())
    for field in ("CapBnd", "CapPrm", "CapEff", "CapAmb"):
        found = re.search(rf"^{field}:\s*([0-9a-fA-F]+)\s*$", status, re.M)
        if not found:
            return False, f"/proc/{pid}/status has no {field}"
        if int(found.group(1), 16) & ~allowed_mask:
            return False, f"the running KMS (pid {pid}) has {field}={found.group(1)}, beyond the allowed set"
    allowed = " ".join(sorted(ALLOWED_CAPABILITIES)) or "none"
    return True, f"bounding set: {props['CapabilityBoundingSet'] or 'empty'}; ambient: " \
                 f"{props['AmbientCapabilities'] or 'empty'}; allowed: {allowed}; pid {pid} holds nothing beyond it"


def apparmor(host):
    if (host.read("/sys/module/apparmor/parameters/enabled") or "").strip() != "Y":
        return False, "AppArmor is not enabled in this kernel (/sys/module/apparmor/parameters/enabled)"
    pid = main_pid(host)
    if pid is None:
        return False, f"{SERVICE} is not running, so its confinement cannot be read (start it first)"
    # The process's own label: attr/apparmor/current where the kernel has it (5.8+), attr/current otherwise.
    label = host.read(f"/proc/{pid}/attr/apparmor/current")
    if label is None:
        label = host.read(f"/proc/{pid}/attr/current")
    label = (label or "").strip().rstrip("\x00")
    found = re.fullmatch(r"(\S.*) \((enforce|complain|kill|unconfined|mixed)\)", label)
    if not found:
        return False, f"the running KMS (pid {pid}) is {label or 'not labelled'}: no AppArmor profile confines it"
    profile, mode = found.groups()
    if mode != "enforce" or profile == "unconfined":
        return False, f"the running KMS (pid {pid}) is under {profile!r} in {mode} mode, not enforce"
    # A stack is "a//&b": confined by each. unconfined adds nothing to one, so PROFILE on unconfined
    # is PROFILE; anything else (another profile, a child "a//b", a namespace ":ns:a") is not.
    stack = set(profile.split("//&"))
    if PROFILE not in stack or stack - {PROFILE, "unconfined"}:
        return False, f"the running KMS (pid {pid}) is under {profile!r}, not {PROFILE!r}"
    return True, f"pid {pid} is confined by {profile!r} in enforce mode"


def daemon_config(host):
    """The configuration the unit starts the daemon with: (config, path, "") or (None, None, why). Read
    from the unit's own ExecStart, not from a path assumed here: what matters is the file the running
    service was given."""
    rc, props = unit_properties(host, "ExecStart", "LoadState")
    if props.get("LoadState") != "loaded":
        return None, None, f"{SERVICE} is not loaded"
    found = re.search(r"argv\[\]=(.*?) ;", props.get("ExecStart", ""))
    argv = found.group(1).split() if found else []
    paths = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a in ("-config", "--config")]
    paths += [a.split("=", 1)[1] for a in argv if a.startswith(("-config=", "--config="))]
    if len(paths) != 1 or not paths[0].startswith("/"):
        return None, None, f"{SERVICE} is not started with exactly one absolute -config file (ExecStart: {' '.join(argv) or 'unreadable'})"
    text = host.read(paths[0])
    if text is None:
        return None, None, f"cannot read the daemon's configuration {paths[0]}"
    try:
        config = json.loads(text)
    except ValueError:
        return None, None, f"{paths[0]} is not valid JSON"
    if not isinstance(config, dict):
        return None, None, f"{paths[0]} is not a JSON object"
    return config, paths[0], ""


MEMBERSHIP_CHAIN = "/var/lib/regalia-sync/chain.json"     # node.PUBLISHED in regalia-sync's state directory
SYNC_USER = "regalia-sync"


def runtime_admission(host):
    """The daemon is started with a configuration that REQUIRES a runtime lease."""
    config, path, why = daemon_config(host)
    if config is None:
        return False, why
    paths = [path]
    stated = config.get("runtime_admission")
    if stated == "disabled-for-lab":
        return False, f"{paths[0]} says runtime_admission \"disabled-for-lab\": this daemon serves with no runtime lease"
    if stated != "required":
        return False, f"{paths[0]} does not state runtime_admission \"required\" (it says {stated!r})"
    missing = [k for k in ("runtime_admission_path", "runtime_admission_owner", "node_id", "boot_session_path")
               if not (isinstance(config.get(k), str) and config[k])]
    if missing:
        return False, f"{paths[0]} requires runtime admission but lacks {', '.join(missing)}"
    # AN ADMISSION IS GOOD ONLY FOR THE EPOCH IT WAS JUDGED UNDER (#432): on a host, the daemon judges it against
    # regalia-sync's published chain. The setting is optional in the configuration (e2e and lab configs have no
    # chain), so a host states it, never assumes it (48 on #509)
    if config.get("membership_chain_path") != MEMBERSHIP_CHAIN or config.get("membership_chain_owner") != SYNC_USER:
        return False, (f"{paths[0]} does not judge admissions against the membership chain: membership_chain_path must be "
                       f"{MEMBERSHIP_CHAIN} and membership_chain_owner {SYNC_USER}")
    ok, why = lease_service_unprivileged(host, config["runtime_admission_owner"])
    if not ok:
        return False, why
    return True, (f"{paths[0]}: runtime_admission required, node {config['node_id']}, "
                  f"admission file {config['runtime_admission_path']}; {why}")


ADMISSION_SERVICE = "regalia-admission.service"


def lease_service_unprivileged(host, owner):
    """The lease service runs as `owner` (the daemon's runtime_admission_owner), which is not root: as the
    unit says, and as the kernel reports for its running main process (#191)."""
    if owner in ("root", "0"):
        return False, "runtime_admission_owner is root: the lease service, which parses what peers send, runs as root"
    rc, entry = host.run(["getent", "passwd", owner])
    fields = entry.strip().split(":") if rc == 0 else []
    if len(fields) < 3 or not fields[2].isdigit():
        return False, f"runtime_admission_owner {owner!r} is not a user on this host"
    uid = fields[2]
    if uid == "0":
        return False, f"runtime_admission_owner {owner!r} has uid 0"
    _, props = unit_properties(host, "User", "NoNewPrivileges", "CapabilityBoundingSet", "MainPID", "LoadState", service=ADMISSION_SERVICE)
    if props.get("LoadState") != "loaded":
        return False, f"{ADMISSION_SERVICE} is not loaded"
    if props.get("User") != owner:
        return False, f"{ADMISSION_SERVICE} runs as {props.get('User') or 'root (no User=)'}, not {owner}, the user the daemon trusts"
    if props.get("NoNewPrivileges") != "yes":
        return False, f"{ADMISSION_SERVICE} has NoNewPrivileges={props.get('NoNewPrivileges')!r}"
    if "CapabilityBoundingSet" not in props or props["CapabilityBoundingSet"].strip():
        return False, f"{ADMISSION_SERVICE} has a capability bounding set: {props.get('CapabilityBoundingSet', 'unreadable') or 'every capability'}"
    pid = props.get("MainPID", "")
    if not pid.isdigit() or pid == "0":
        return False, f"{ADMISSION_SERVICE} is not running, so the uid the kernel gave it cannot be read (start it first)"
    found = re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", host.read(f"/proc/{pid}/status") or "", re.M)
    if not found:
        return False, f"/proc/{pid}/status has no Uid line"
    if set(found.groups()) != {uid}:
        return False, f"the running lease service (pid {pid}) has uids {' '.join(found.groups())}, not {owner}'s {uid} throughout"
    return True, f"the lease service runs as {owner} (uid {uid}, pid {pid}), NoNewPrivileges=yes, no capability"


# What a YubiKey's CCID reader is called by pcscd ("Yubico YubiKey OTP+FIDO+CCID 00 00", "Yubico YubiKey
# CCID 00 00", ...): every model's name starts with this.
YUBIKEY_READER = "Yubico YubiKey"
# The application blocks opensc-pkcs11.so reads, in the order it prefers them.
OPENSC_APPS = ("opensc-pkcs11", "default")


def opensc_tokens(text):
    """An OpenSC configuration as tokens: quoted strings ("s", text), bare words ("w", text) and the
    punctuation { } = , ; ("p", char). `#` starts a comment except inside a string. Raises ValueError
    on a string that never ends."""
    tokens, at, size = [], 0, len(text)
    while at < size:
        c = text[at]
        if c in " \t\r\n":
            at += 1
        elif c == "#":
            while at < size and text[at] != "\n":
                at += 1
        elif c == '"':
            end, value = at + 1, []
            while end < size and text[end] != '"':
                if text[end] == "\\" and end + 1 < size and text[end + 1] in '"\\':
                    end += 1          # \" and \\ are the character itself; any other backslash is kept
                value.append(text[end])
                end += 1
            if end >= size:
                raise ValueError("a string is not closed")
            tokens.append(("s", "".join(value)))
            at = end + 1
        elif c in "{}=,;":
            tokens.append(("p", c))
            at += 1
        else:
            end = at
            while end < size and text[end] not in ' \t\r\n#"{}=,;':
                end += 1
            tokens.append(("w", text[at:end]))
            at = end
    return tokens


def ignored_readers(text):
    """The ignored_readers list opensc-pkcs11.so applies, or [] when it applies none. Raises ValueError
    for a file that is not well formed.

    READ AS OPENSC READS IT, not as a line of text, and STRICTLY. OpenSC takes the list from the
    application block it selected: `app opensc-pkcs11 { }` if the file has one, else `app default { }`;
    from the first such block at the top level, its first ignored_readers statement, as a direct item
    of the block. A line inside another application's block, inside a nested block, or at the top level
    is not applied, and neither is one in `app default` when an `app opensc-pkcs11` block exists: some
    OpenSC versions consult only the first block they selected, so only that one is counted here.

    A file OpenSC might not parse proves nothing about what it applies, so one is refused rather than
    guessed at: braces that do not balance, and an ignored_readers statement that is not `= value, value
    ... ;` (a missing semicolon would otherwise swallow the next statement's words into the list)."""
    tokens = opensc_tokens(text or "")
    depth = 0
    for kind, value in tokens:
        if (kind, value) == ("p", "{"):
            depth += 1
        elif (kind, value) == ("p", "}"):
            depth -= 1
            if depth < 0:
                raise ValueError("a } closes nothing")
    if depth != 0:
        raise ValueError("a block is not closed")

    def statement(at):
        """The values of `ignored_readers = v, v, ... ;` starting at tokens[at], and where it ends."""
        if at + 1 >= len(tokens) or tokens[at + 1] != ("p", "="):
            raise ValueError("ignored_readers is not followed by =")
        values, at, want_value = [], at + 2, True
        while at < len(tokens) and tokens[at] != ("p", ";"):
            kind, value = tokens[at]
            if want_value and kind in "ws":
                values.append(value)
            elif not want_value and (kind, value) == ("p", ","):
                pass
            else:
                raise ValueError("the ignored_readers list is not values separated by commas and ended by ;")
            want_value, at = not want_value, at + 1
        if at >= len(tokens) or (want_value and values):
            raise ValueError("the ignored_readers list is not ended by ;")
        return values, at + 1

    blocks, at, depth = {}, 0, 0   # app name -> the ignored_readers lists of its first top-level block
    while at < len(tokens):
        if tokens[at] == ("p", "{"):
            depth += 1
        elif tokens[at] == ("p", "}"):
            depth -= 1
        elif (depth == 0 and tokens[at] == ("w", "app") and at + 2 < len(tokens) and tokens[at + 1][0] in "ws"
              and tokens[at + 2] == ("p", "{")):
            name, inner, at = tokens[at + 1][1], 1, at + 3
            lists = []
            while inner:
                if tokens[at] == ("p", "{"):
                    inner += 1
                elif tokens[at] == ("p", "}"):
                    inner -= 1
                elif inner == 1 and tokens[at] == ("w", "ignored_readers") and tokens[at - 1] in (("p", "{"), ("p", "}"), ("p", ";")):
                    values, at = statement(at)
                    lists.append(values)
                    continue
                at += 1
            blocks.setdefault(name, lists)   # a second block of the same name is not the one selected
            continue
        at += 1
    for app in OPENSC_APPS:
        if app in blocks:
            return blocks[app][0] if blocks[app] else []
    return []


def unit_environment(host):
    """The unit's Environment as a dict, or (None, why). A unit with an EnvironmentFile is refused: what
    such a file sets is not in the Environment property, and it overrides it."""
    rc, props = unit_properties(host, "Environment", "EnvironmentFiles")
    if props.get("EnvironmentFiles", "").strip():
        return None, f"{SERVICE} has an EnvironmentFile, which can set or override OPENSC_CONF and is not read here: set it with Environment="
    environment = {}
    try:
        for item in shlex.split(props.get("Environment", "")):
            key, sep, value = item.partition("=")
            if sep:
                environment[key] = value   # a variable set twice: the last one counts, as for systemd
    except ValueError:
        return None, f"cannot read the Environment of {SERVICE}"
    return environment, ""


def opensc_leaves_piv_cards(host):
    """A daemon that holds both a PKCS#11 module and YubiKey PIV devices is started with an OpenSC
    configuration that ignores the YubiKey's reader. Without it the daemon's own PKCS#11 module holds the
    card the PIV backend must open exclusively. The daemon refuses to start when it sees that with the
    card attached; this says so before it is started, and with the card unplugged."""
    config, path, why = daemon_config(host)
    if config is None:
        return False, why
    module, devices = config.get("pkcs11_module_path"), config.get("yubikey_devices")
    if not (isinstance(module, str) and module.strip()) or not (isinstance(devices, dict) and devices):
        return True, f"{path}: not both a PKCS#11 module and YubiKey PIV devices, nothing to keep apart"
    environment, why = unit_environment(host)
    if environment is None:
        return False, why
    conf = environment.get("OPENSC_CONF", "")
    if not conf.startswith("/"):
        return False, (f"{path} names a PKCS#11 module and YubiKey PIV devices, and {SERVICE} does not set "
                       "OPENSC_CONF in its Environment: OpenSC's defaults connect to the YubiKey and lock the PIV backend out")
    text = host.read(conf)
    if text is None:
        return False, f"cannot read the OpenSC configuration {conf} named by OPENSC_CONF"
    try:
        entries = ignored_readers(text)
    except ValueError as problem:
        return False, f"{conf} cannot be read as an OpenSC configuration: {problem}"
    # OpenSC ignores a reader whose name CONTAINS an entry. An entry counts when it is a piece of what
    # every YubiKey reader is called AND names the YubiKey: "Yubico", "YubiKey", "Yubico YubiKey". A piece
    # such as " " or "i" would ignore the YubiKey too, and the HSM's reader with it.
    matching = [entry for entry in entries if "Yubi" in entry and entry in YUBIKEY_READER]
    if not matching:
        return False, (f"{conf}: the block opensc-pkcs11.so reads (app opensc-pkcs11, else app default) has no "
                       f"ignored_readers entry that names a YubiKey's reader (a piece of {YUBIKEY_READER!r} containing \"Yubi\")")
    return True, f"{conf}: ignored_readers {matching[0]!r} keeps OpenSC off the YubiKey"


PCSCD_SERVICE = "pcscd.service"
PCSCD_SOCKET_UNIT = "pcscd.socket"
PCSCD_DIR = "/run/pcscd"
PCSCD_GROUP = "regalia-pcscd"
PCSCD_INIT_SCRIPT = "/etc/init.d/pcscd"
POLKIT_SERVICE = "polkit.service"
USB_BUS_DIR = "/dev/bus/usb"
UNIT_FILE_ROOTS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system")


def _stat_path(host, path, expected_type, expected_gid, expected_mode):
    """Check `path` is `expected_type` (e.g. 'directory', 'socket'), owned by 0:expected_gid, with exact octal mode."""
    rc, out = host.run(["stat", "-c", "%F %u %g %a", path])
    fields = out.strip().split()
    mode = int(fields[3], 8) if rc == 0 and len(fields) == 4 and re.fullmatch(r"[0-7]{3,4}", fields[3]) else None
    if mode is None or fields[0] != expected_type or fields[1] != "0" or fields[2] != expected_gid or mode != expected_mode:
        return False, (f"{path} is not a root:{PCSCD_GROUP} (0:{expected_gid}) {expected_mode:04o} {expected_type} "
                       f"(got: {out.strip() or 'unreadable'})")
    return True, ""


def _no_named_acl_entries(host, path):
    """`path` may not carry a system.posix_acl_access xattr with a named user/group entry: the mode
    bits do not reflect those entries, so the _stat_path check alone cannot rule them out.
    xattr absent (None) is fine; a failed read (READ_FAILED) fails closed."""
    acl_data = host.getxattr(path, "system.posix_acl_access")
    if acl_data is READ_FAILED:
        return False, f"cannot read the POSIX ACL of {path} (xattr read failed)"
    if acl_data is not None:
        named = _acl_named_entry(acl_data)
        if named:
            return False, f"named ACL entry on {path} ({named})"
    return True, ""


def _posix_acl_nonroot_write(data):
    """Return a reason string if a Linux system.posix_acl_access xattr grants write to any non-root user/group/other."""
    if len(data) < 4 or (len(data) - 4) % 8 != 0:
        return "malformed POSIX ACL"
    (version,) = struct.unpack_from("<I", data, 0)
    if version != 2:
        return f"unsupported POSIX ACL version {version}"
    for off in range(4, len(data), 8):
        tag, perm, eid = struct.unpack_from("<HHI", data, off)
        if tag == 0x02 and eid != 0 and (perm & 0x02):
            return f"user {eid} write POSIX ACL"
        if tag == 0x08 and eid != 0 and (perm & 0x02):
            return f"group {eid} write POSIX ACL"
        if tag == 0x20 and (perm & 0x02):
            return "other write POSIX ACL"
    return None


def _acl_named_entry(data):
    """Return a reason string if the POSIX ACL xattr payload carries any named user (tag 0x02) or
    named group (tag 0x08) entry, whatever its permissions; None otherwise. Same struct layout as
    _posix_acl_nonroot_write. Named entries do not appear in the mode bits, so the _stat_path check
    alone cannot rule them out."""
    if len(data) < 4 or (len(data) - 4) % 8 != 0:
        return "malformed POSIX ACL"
    (version,) = struct.unpack_from("<I", data, 0)
    if version != 2:
        return f"unsupported POSIX ACL version {version}"
    for off in range(4, len(data), 8):
        tag, perm, eid = struct.unpack_from("<HHI", data, off)
        if tag == 0x02 and eid != 0:
            return f"user {eid} entry"
        if tag == 0x08 and eid != 0:
            return f"group {eid} entry"
    return None


def pcscd_access_rule(host):
    """polkit plays no part in pcscd authorization or activation (polkit.service masked/inactive, pcscd.service
    has no polkit dependency and runs --disable-polkit --auto-exit by socket activation only with
    RefuseManualStart=yes, Requires=pcscd.socket, /etc/init.d/pcscd absent), kernel unix-socket DAC restricts
    /run/pcscd (0750) and /run/pcscd/pcscd.comm (0660) to root:regalia-pcscd (C1), no other user, group alias,
    unit or unit file carries regalia-pcscd's numeric GID (C2), and /dev/bus/usb/... nodes have no non-root
    write mode, udev uaccess tag, or write POSIX ACL (C3)."""
    # MUST 1: polkit plays no part in pcscd authorization or activation
    _, polkit_props = unit_properties(host, "LoadState", "ActiveState", service=POLKIT_SERVICE)
    if polkit_props.get("LoadState") not in ("masked", "not-found") or polkit_props.get("ActiveState") != "inactive":
        return False, (f"{POLKIT_SERVICE} is not masked/inactive "
                       f"(LoadState={polkit_props.get('LoadState') or 'unreadable'}, "
                       f"ActiveState={polkit_props.get('ActiveState') or 'unreadable'}): "
                       "polkit must play no part in pcscd authorization or activation")
    # A masked unit does not stop a polkitd process started outside systemd; pgrep is the
    # independent check. rc 0: running, rc 1: no match, anything else: fail closed.
    rc, _ = host.run(["pgrep", "-x", "polkitd"])
    if rc == 0:
        return False, "a polkitd process is running: polkit must play no part in pcscd authorization or activation"
    if rc != 1:
        return False, (f"cannot determine whether polkitd is running (pgrep rc={rc}): "
                       "polkit must play no part in pcscd authorization or activation")

    # C1 / MUST 1 & 3: pcscd.service carries --disable-polkit --auto-exit, has no polkit dependency,
    # refuses manual start, requires pcscd.socket, and /etc/init.d/pcscd is absent
    pcscd_props = ("ExecStart", "LoadState", "UnitFileState", "RefuseManualStart",
                   "Requires", "Wants", "Requisite", "BindsTo", "After", "ExecMainStartTimestampMonotonic")
    _, show_out = host.run(["systemctl", "show", PCSCD_SERVICE, "-p", ",".join(pcscd_props)])
    _, svc = unit_properties(host, *pcscd_props, service=PCSCD_SERVICE)
    if svc.get("LoadState") != "loaded":
        return False, f"{PCSCD_SERVICE} is not loaded"
    if svc.get("UnitFileState") in ("enabled", "enabled-runtime"):
        return False, (f"{PCSCD_SERVICE} is enabled directly (UnitFileState={svc.get('UnitFileState')}): "
                       "pcscd must start only by socket activation")
    if svc.get("RefuseManualStart") != "yes":
        return False, f"{PCSCD_SERVICE} does not set RefuseManualStart=yes: direct systemd starts must be refused"
    if PCSCD_SOCKET_UNIT not in svc.get("Requires", "").split():
        return False, f"{PCSCD_SERVICE} does not set Requires={PCSCD_SOCKET_UNIT}"
    for dep_key in ("Requires", "Wants", "Requisite", "BindsTo", "After"):
        if POLKIT_SERVICE in svc.get(dep_key, "").split():
            return False, f"{PCSCD_SERVICE} {dep_key}= references {POLKIT_SERVICE}: polkit must play no part in pcscd activation"
    # A dangling link counts as present (it can be turned into a working script); absent only if
    # both tests say 1; any other rc (unreadable, launch error) fails closed.
    rc_e, _ = host.run(["test", "-e", PCSCD_INIT_SCRIPT])
    rc_l, _ = host.run(["test", "-L", PCSCD_INIT_SCRIPT])
    if rc_e == 0 or rc_l == 0:
        return False, f"{PCSCD_INIT_SCRIPT} is present: Debian's SysV init script can launch pcscd without {PCSCD_SOCKET_UNIT}"
    if rc_e != 1 or rc_l != 1:
        return False, f"cannot determine whether {PCSCD_INIT_SCRIPT} exists (test -e rc={rc_e}, test -L rc={rc_l})"
    exec_starts = repeated_property_values(show_out, "ExecStart")
    if len(exec_starts) != 1:
        return False, (f"{PCSCD_SERVICE} has {len(exec_starts)} ExecStart lines, not exactly one command "
                       f"carrying --disable-polkit (ExecStart: {' ; '.join(exec_starts) or 'unreadable'})")
    argvs = [m.split() for m in re.findall(r"argv\[\]=(.*?) ;", exec_starts[0])]
    if len(argvs) != 1 or "--disable-polkit" not in argvs[0]:
        return False, f"{PCSCD_SERVICE} ExecStart does not carry --disable-polkit (ExecStart: {svc.get('ExecStart') or 'unreadable'})"
    if "--auto-exit" not in argvs[0]:
        return False, f"{PCSCD_SERVICE} ExecStart does not carry --auto-exit (ExecStart: {svc.get('ExecStart') or 'unreadable'})"
    started = svc.get("ExecMainStartTimestampMonotonic", "").strip()
    if not started.isdigit() or int(started) == 0:
        return False, (f"{PCSCD_SERVICE} has not started yet (ExecMainStartTimestampMonotonic={started or 'unreadable'}): "
                       "live socket and directory modes must be checked after pcscd has started")

    # C1: pcscd.socket is active and configured for root:regalia-pcscd 0660 / 0750
    _, sock = unit_properties(host, "ActiveState", "LoadState", "SocketUser", "SocketGroup", "SocketMode", "DirectoryMode",
                              service=PCSCD_SOCKET_UNIT)
    if sock.get("LoadState") != "loaded":
        return False, f"{PCSCD_SOCKET_UNIT} is not loaded"
    if sock.get("ActiveState") != "active":
        return False, f"{PCSCD_SOCKET_UNIT} is not active (ActiveState={sock.get('ActiveState') or 'unreadable'})"
    if sock.get("SocketUser") != "root" or sock.get("SocketGroup") != PCSCD_GROUP:
        return False, (f"{PCSCD_SOCKET_UNIT} owner/group is {sock.get('SocketUser')}:{sock.get('SocketGroup')}, "
                       f"not root:{PCSCD_GROUP}")
    if sock.get("SocketMode") != "0660" or sock.get("DirectoryMode") != "0750":
        return False, (f"{PCSCD_SOCKET_UNIT} modes are SocketMode={sock.get('SocketMode')} "
                       f"DirectoryMode={sock.get('DirectoryMode')}, not 0660/0750")

    # C2 / MUST 5: group hygiene by name AND numeric GID across users, group aliases, and systemd units
    rc, group_out = host.run(["getent", "group", PCSCD_GROUP])
    gfields = group_out.strip().split(":") if rc == 0 else []
    if len(gfields) < 4 or not gfields[2].isdigit() or gfields[2] == "0":
        return False, f"group {PCSCD_GROUP!r} is missing or invalid ({group_out.strip() or 'unreadable'})"
    gid = gfields[2]
    if gfields[3].strip():
        return False, (f"getent group {PCSCD_GROUP} lists members ({gfields[3].strip()}): "
                       f"membership must come only from SupplementaryGroups={PCSCD_GROUP} on {SERVICE}")

    rc, all_groups = host.run(["getent", "group"])
    if rc != 0 or not all_groups.strip():
        return False, "cannot read group entries (getent group failed)"
    for line in all_groups.splitlines():
        gf = line.split(":")
        if len(gf) >= 4 and gf[2] == gid:
            if gf[0] != PCSCD_GROUP:
                return False, f"group alias {gf[0]!r} shares {PCSCD_GROUP}'s numeric gid {gid}"
            if gf[3].strip():
                return False, f"getent group {PCSCD_GROUP} lists members ({gf[3].strip()})"

    etc_group = host.read("/etc/group")
    if etc_group is None:
        return False, "/etc/group cannot be read"
    group_lines = []
    for line in etc_group.splitlines():
        ef = line.split(":")
        if len(ef) >= 4 and ef[0] == PCSCD_GROUP:
            group_lines.append(line)
        elif len(ef) >= 4 and ef[2] == gid:
            return False, f"/etc/group alias {ef[0]!r} shares {PCSCD_GROUP}'s numeric gid {gid}"
    if len(group_lines) != 1:
        return False, f"/etc/group has no entry for {PCSCD_GROUP}"
    ef = group_lines[0].split(":")
    if len(ef) < 4 or ef[2] != gid or ef[3].strip():
        return False, f"/etc/group entry for {PCSCD_GROUP} is invalid or lists members ({group_lines[0]!r}): /etc/group must list no members"

    etc_gshadow = host.read("/etc/gshadow")
    if etc_gshadow is None:
        return False, "/etc/gshadow cannot be read"
    gshadow_lines = [line for line in etc_gshadow.splitlines() if line.startswith(f"{PCSCD_GROUP}:")]
    if len(gshadow_lines) != 1:
        return False, f"/etc/gshadow has no entry for {PCSCD_GROUP}"
    gsf = gshadow_lines[0].split(":")
    if len(gsf) < 4 or gsf[1] not in ("!", "*", "!*"):
        return False, f"/etc/gshadow has a password or unlocked entry for {PCSCD_GROUP}: gshadow must have no password"
    if gsf[2].strip() or gsf[3].strip():
        return False, f"/etc/gshadow lists admins or members for {PCSCD_GROUP}: must be empty"

    rc, passwd_out = host.run(["getent", "passwd"])
    if rc != 0 or not passwd_out.strip():
        return False, "cannot read passwd entries (getent passwd failed)"
    for line in passwd_out.splitlines():
        pf = line.split(":")
        if len(pf) >= 4 and pf[3] == gid:
            return False, f"user {pf[0]!r} has {PCSCD_GROUP} (gid {gid}) as primary GID"

    rc, units_out = host.run(["systemctl", "show", "--all", "-p", "Id,Group,SupplementaryGroups", "*.service", "*.socket"])
    if rc != 0 or not units_out.strip():
        return False, "cannot inspect systemd units' SupplementaryGroups (systemctl show failed)"
    kms_found = False
    for block in units_out.strip().split("\n\n"):
        props = {}
        for line in block.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k] = v
        unit_id = props.get("Id", "")
        if not unit_id:
            continue
        grp_tokens = props.get("Group", "").split()
        supp_tokens = props.get("SupplementaryGroups", "").split()
        if unit_id == SERVICE:
            kms_found = True
            if PCSCD_GROUP not in supp_tokens:
                return False, f"{SERVICE} does not set SupplementaryGroups={PCSCD_GROUP} (got {props.get('SupplementaryGroups')!r})"
        else:
            if PCSCD_GROUP in grp_tokens or gid in grp_tokens:
                return False, f"unit {unit_id!r} carries {PCSCD_GROUP} (gid {gid}) in Group="
            if PCSCD_GROUP in supp_tokens or gid in supp_tokens:
                return False, f"unit {unit_id!r} carries {PCSCD_GROUP} (gid {gid}) in SupplementaryGroups="
    if not kms_found:
        return False, f"{SERVICE} is not loaded"

    # C2 / MUST 5: unit files, loaded or not: an installed but unloaded unit naming regalia-pcscd (or its
    # numeric gid) in Group=/SupplementaryGroups= would acquire the group on first start, so the files
    # themselves are checked, not only the loaded units. grep -R follows symlinks, so a unit linked in
    # from outside the roots (systemctl link) is read too. rc 0 lists the matches, rc 1 is "none found";
    # any other rc (unreadable file, missing root) fails closed
    token = "(%s|%s)" % (PCSCD_GROUP, gid)
    # systemd allows whitespace around '=' in unit files, so the key and '=' may be separated
    unit_file_re = ("^[[:space:]]*(Group|SupplementaryGroups)[[:space:]]*="
                    "([[:space:]]*" + token + "([[:space:]]|$)|.*[[:space:]]" + token + "([[:space:]]|$))")
    rc, unit_files_out = host.run(["grep", "-RlE", "--include=*.service", "--include=*.socket",
                                   "--include=*.conf", unit_file_re, *UNIT_FILE_ROOTS])
    if rc not in (0, 1):
        return False, (f"cannot inspect unit files under {', '.join(UNIT_FILE_ROOTS)} for "
                       f"{PCSCD_GROUP} assignments (grep failed, rc={rc})")
    for path in unit_files_out.splitlines():
        path = path.strip()
        if not path:
            continue
        if os.path.basename(path) != SERVICE and not path.endswith("/" + SERVICE + ".d/pcscd.conf"):
            return False, (f"unit file {path} grants {PCSCD_GROUP} (gid {gid}) in Group=/SupplementaryGroups=: "
                           f"only {SERVICE} (and its drop-in {SERVICE}.d/pcscd.conf) may carry this group")
    # systemd joins a line ending in a backslash with the next line(s) before parsing (comment lines in
    # between are skipped), so a continued Group=/SupplementaryGroups= line may name the group on a line the
    # first grep cannot see; flag any such line outside the allowed unit and fail closed rather than trust
    # the join
    unit_cont_re = ("^[[:space:]]*(Group|SupplementaryGroups)[[:space:]]*(=.*)?\\\\"
                    "[[:space:]]*$")
    rc, unit_cont_out = host.run(["grep", "-RlE", "--include=*.service", "--include=*.socket",
                                  "--include=*.conf", unit_cont_re, *UNIT_FILE_ROOTS])
    if rc not in (0, 1):
        return False, (f"cannot inspect unit files under {', '.join(UNIT_FILE_ROOTS)} for "
                       f"continued Group=/SupplementaryGroups= lines (grep failed, rc={rc})")
    for path in unit_cont_out.splitlines():
        path = path.strip()
        if not path:
            continue
        if os.path.basename(path) != SERVICE and not path.endswith("/" + SERVICE + ".d/pcscd.conf"):
            return False, (f"unit file {path} carries a continued Group=/SupplementaryGroups= line that "
                           f"cannot be verified line by line: only {SERVICE} (and its drop-in "
                           f"{SERVICE}.d/pcscd.conf) may carry this group")

    # C1 / MUST 2: live directory and socket ownership and modes; the mode bits hide named POSIX
    # ACL entries, so each path also gets the named-ACL check right after its stat check
    ok, why = _stat_path(host, PCSCD_DIR, "directory", gid, 0o750)
    if not ok:
        return False, why
    ok, why = _no_named_acl_entries(host, PCSCD_DIR)
    if not ok:
        return False, why
    ok, why = _stat_path(host, PCSCD_SOCKET, "socket", gid, 0o660)
    if not ok:
        return False, why
    ok, why = _no_named_acl_entries(host, PCSCD_SOCKET)
    if not ok:
        return False, why

    # C3 / MUST 6: reader USB nodes (/dev/bus/usb/...) have no non-root write mode, udev uaccess tag, or write POSIX ACL
    rc, _ = host.run(["test", "-d", USB_BUS_DIR])
    if rc not in (0, 1):
        return False, f"cannot determine whether {USB_BUS_DIR} exists (test -d rc={rc})"
    if rc == 0:
        rc, usb_out = host.run(["find", USB_BUS_DIR, "-type", "c", "-printf", "%U %G %m %p\\n"])
        if rc != 0:
            return False, f"cannot inspect USB device nodes under {USB_BUS_DIR}"
        for line in usb_out.splitlines():
            if not line.strip():
                continue
            parts = line.split(None, 3)
            if len(parts) != 4 or not parts[0].isdigit() or not parts[1].isdigit() or not re.fullmatch(r"[0-7]{3,4}", parts[2]):
                return False, f"unparseable USB node entry under {USB_BUS_DIR}: {line!r}"
            u_uid, u_gid, u_mode_str, u_path = parts
            u_mode = int(u_mode_str, 8)
            if u_uid != "0" or (u_mode & 0o002) or (u_gid != "0" and (u_mode & 0o020)):
                return False, (f"USB device node {u_path} is writable by a non-root user or group "
                               f"(uid={u_uid} gid={u_gid} mode={u_mode_str})")
            acl_data = host.getxattr(u_path, "system.posix_acl_access")
            if acl_data is READ_FAILED:
                return False, f"cannot read the POSIX ACL of USB device node {u_path} (xattr read failed)"
            if acl_data is not None:
                bad_acl = _posix_acl_nonroot_write(acl_data)
                if bad_acl:
                    return False, f"USB device node {u_path} grants non-root write access via {bad_acl}"
            rc, udev_out = host.run(["udevadm", "info", "--query=property", "--name", u_path])
            if rc != 0:
                return False, f"cannot inspect udev properties for USB device node {u_path}"
            for uline in udev_out.splitlines():
                if uline.startswith(("TAGS=", "CURRENT_TAGS=")) and "uaccess" in uline.split("=", 1)[1].split(":"):
                    return False, f"USB device node {u_path} carries udev uaccess tag ({uline})"

    return True, (f"{PCSCD_SOCKET_UNIT} active, {PCSCD_SERVICE} --disable-polkit --auto-exit, polkit disabled; "
                  f"{PCSCD_DIR} 0750 and {PCSCD_SOCKET} 0660 (root:{PCSCD_GROUP}); "
                  f"numeric gid {gid} exclusive to {SERVICE}; {USB_BUS_DIR} nodes root-only writable")


def pcscd_clients(host):
    """(True, "<n> pcscd client(s), all the KMS binary") when every process connected to pcscd runs the
    KMS binary; (False, why) otherwise. Shared with deploy/baremetal/host_probe.py."""
    # Who is connected to pcscd right now. `ss -xpn` prints each unix-socket endpoint on its own line:
    # the server side carries the socket path, the CLIENT side usually shows `*`. So match
    # endpoints by inode (the server line's peer inode is the client line's local inode), then
    # identify each client by the binary its pid runs.
    rc, out = host.run(["ss", "-xpn"])
    if rc != 0:
        return False, "cannot list unix-socket peers (ss failed), so other token clients cannot be ruled out"
    endpoints, client_inodes = {}, set()
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[5].isdigit() or not fields[7].isdigit():
            continue
        endpoints[fields[5]] = re.findall(r'\("([^"]*)",pid=(\d+),', line)
        if fields[4] == PCSCD_SOCKET and fields[7] != "0":   # peer 0: a listener, not a connection
            client_inodes.add(fields[7])
    others = []
    for inode in sorted(client_inodes):
        holders = endpoints.get(inode)
        if not holders:
            others.append(f"an unidentified client (inode {inode})")
            continue
        for name, pid in holders:
            exe = host.readlink(f"/proc/{pid}/exe")
            if exe not in ALLOWED_TOKEN_CLIENT_EXES:
                others.append(f"{name} (pid {pid}, {exe or 'exe unreadable'})")
    if others:
        return False, f"pcscd clients other than the KMS: {', '.join(others)}"
    return True, f"{len(client_inodes)} pcscd client(s), all the KMS binary"


def sysctl_paths(host, key):
    """[(name, /proc/sys path)] a baseline key covers. A "*" component is every entry of that directory as the kernel
    lists it now (net.ipv4.conf.*: all, default and each interface), named by the entry itself: an interface name may
    hold a dot, which a dotted key cannot say. A directory that does not list "all" and "default" is not the kernel's
    and gives one unreadable path, so the key fails."""
    parts = key.split(".")
    if "*" not in parts:
        return [(key, "/proc/sys/" + "/".join(parts))]
    at = parts.index("*")
    directory = "/proc/sys/" + "/".join(parts[:at])
    entries = sorted(host.listdir(directory))
    if not {"all", "default"} <= set(entries):
        return [(f"{key} (the entries of {directory})", None)]
    rest = "/".join(parts[at + 1:])
    return [(".".join(parts[:at]) + f".{entry}." + ".".join(parts[at + 1:]), f"{directory}/{entry}/{rest}") for entry in entries]


def sysctl_baseline(host):
    """Every SYSCTL_BASELINE setting has its value in /proc/sys, on every interface for a "*" key. All the
    differences are named, not only the first."""
    wrong = []
    for key, want in SYSCTL_BASELINE.items():
        for name, path in sysctl_paths(host, key):
            value = host.read(path) if path else None
            if value is None:
                wrong.append(f"{name} cannot be read (want {want})")
            elif " ".join(value.split()) != want:
                wrong.append(f"{name}={' '.join(value.split())!r} (want {want})")
    if wrong:
        return False, f"{len(wrong)} kernel setting(s) differ from the baseline {SYSCTL_FILE}: " + "; ".join(wrong)
    return True, f"all {len(SYSCTL_BASELINE)} settings of {SYSCTL_FILE} hold in /proc/sys"


def service_identity(host, service):
    """(user, uid, gid, process gids, "") for a running service whose kernel uids are its User='s, or
    (None, None, None, None, why)."""
    _, props = unit_properties(host, "User", "MainPID", "LoadState", service=service)
    if props.get("LoadState") != "loaded":
        return None, None, None, None, f"{service} is not loaded"
    user = props.get("User", "")
    if user in ("", "root", "0"):
        return None, None, None, None, f"{service} runs as {user or 'root (no User=)'}"
    rc, entry = host.run(["getent", "passwd", user])
    fields = entry.strip().split(":") if rc == 0 else []
    if len(fields) < 4 or not fields[2].isdigit() or not fields[3].isdigit():
        return None, None, None, None, f"{service}'s user {user!r} is not a user on this host"
    uid, gid = fields[2], fields[3]
    if uid == "0":
        return None, None, None, None, f"{service}'s user {user!r} has uid 0"
    pid = props.get("MainPID", "")
    if not pid.isdigit() or pid == "0":
        return None, None, None, None, f"{service} is not running, so the user the kernel gave it cannot be read (start it first)"
    status = host.read(f"/proc/{pid}/status") or ""
    uids = re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", status, re.M)
    gids = re.search(r"^Gid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", status, re.M)
    groups = re.search(r"^Groups:[ \t]*([\d \t]*)$", status, re.M)
    if not uids or not gids or not groups:
        return None, None, None, None, f"/proc/{pid}/status ({service}) has no Uid, Gid or Groups line"
    if set(uids.groups()) != {uid}:
        return None, None, None, None, (f"{service}'s running process (pid {pid}) has uids {' '.join(uids.groups())}, "
                                        f"not {user}'s {uid} throughout")
    # The running primary group is the user's own group, as the kernel reports it: a unit's Group= can give a process
    # another one, and two processes sharing it would share what that group may read
    if set(gids.groups()) != {gid}:
        return None, None, None, None, (f"{service}'s running process (pid {pid}) has gids {' '.join(gids.groups())}, "
                                        f"not {user}'s own group {gid} throughout")
    return user, uid, gid, {gid} | set(groups.group(1).split()), ""


def separate_users(host):
    """The KMS daemon and the bootstrap process run as two different unprivileged users, and neither process holds
    the other's primary group."""
    kms = service_identity(host, SERVICE)
    if kms[0] is None:
        return False, kms[4]
    boot = service_identity(host, BOOTSTRAP_SERVICE)
    if boot[0] is None:
        return False, boot[4]
    (k_user, k_uid, k_gid, k_groups, _), (b_user, b_uid, b_gid, b_groups, _) = kms, boot
    if k_user == b_user or k_uid == b_uid:
        return False, f"{SERVICE} and {BOOTSTRAP_SERVICE} run as the same user ({k_user}, uid {k_uid}, and {b_user}, uid {b_uid})"
    if k_gid == b_gid:
        return False, f"{k_user} and {b_user} share the primary group {k_gid}"
    if b_gid in k_groups:
        return False, f"the running KMS daemon holds {b_user}'s primary group {b_gid}"
    if k_gid in b_groups:
        return False, f"the running bootstrap process holds {k_user}'s primary group {k_gid}"
    return True, (f"{SERVICE} runs as {k_user} (uid {k_uid}, gid {k_gid}) and {BOOTSTRAP_SERVICE} as {b_user} "
                  f"(uid {b_uid}, gid {b_gid}); neither process holds the other's group")


PROBES = {"core_dumps_disabled": core_dumps, "hibernation_disabled": hibernation,
          "swap_disabled_or_encrypted": swap, "kms_service_unprivileged": unprivileged,
          "kms_service_sandboxed": sandboxed, "kms_capabilities_minimal": capabilities,
          "kms_apparmor_enforced": apparmor, "kms_runtime_admission_required": runtime_admission,
          "kms_opensc_leaves_piv_cards": opensc_leaves_piv_cards, "kms_pcscd_access_rule": pcscd_access_rule,
          "kernel_sysctl_baseline": sysctl_baseline, "bootstrap_and_kms_users_separate": separate_users}
