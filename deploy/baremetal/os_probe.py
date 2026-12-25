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

  kms_runtime_admission_required  the configuration the running daemon loaded (daemon_config, below) judges
                              admissions against regalia-sync's chain (membership_chain_path, #432) and
                              states "runtime_admission": "required" with its admission file, the lease
                              service's user, this node's ID and the boot session file. "disabled-for-lab"
                              is a lab setting: a host carrying it is not commissioned. It sets the
                              operational state (OPERATIONAL_STATE), without which the daemon publishes
                              nothing a lease can be issued on, and what those settings rest on holds: etcd's
                              configuration passes etcdconf.check under the topology profile of the manifest
                              this host's TPM records, regalia-etcd.service is active, and the running
                              daemon is in the one group etcd's socket admits (regalia-kms-2kmi). And the lease
                              service is not root (#191): regalia-admission.service runs as that user
                              (User=, NoNewPrivileges=yes, an empty capability bounding set), and the
                              kernel reports its running main process's real, effective, saved and
                              filesystem uids as that user's, none of them 0.
                              Which configuration that is, is settled by shape, not by parsing flags as the
                              daemon would: its command line is exactly /usr/sbin/regalia-kms -config P, and
                              the unit's one ExecStart command is that program with those same words. The
                              process is read twice, around the file, and must be one program image of one
                              process. P leads to itself or to this host's own /var file for it (hostpaths),
                              and that file's mtime and ctime are before the start systemd recorded for the
                              process. A stopped service fails. What it cannot see: file times or mounts
                              forged by root, a clock stepped back since the start, and quoting in the
                              unit's ExecStart, which systemd's print drops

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

and that the daemon, and only the daemon, may talk to pcscd (regalia#541):

  kms_pcscd_access_rule       /usr/share/polkit-1/rules.d/50-regalia-kms-pcscd.rules is the shipped rule
                              (deploy/polkit/; the image's, build-rootfs.sh installs it under the verity
                              /usr): pcscd's two polkit actions are granted to the KMS user
                              and root and refused to everyone else. Debian's pcscd lets in only users
                              with an active session, so without the grant the daemon reaches no token;
                              without the refusal any user with a console session reaches them all. The
                              file is compared byte for byte and must be readable by polkitd; the only
                              other rules files allowed are the distribution's, known by path and digest;
                              and pkcheck must say polkit admits the running daemon. That a user WITH a
                              console session is refused is not measured: it follows from the rule

and that a production KMS host runs no SSH server (q-20: ABSENT, ruled under owner delegation 2026-11-25;
regalia-kms-r1s.12). Administration goes through the console or the iLO and the owner-run flows:

  sshd_absent                 no remote-shell server on a production KMS host (regalia-kms-r1s.12):
                              (C1) no remote-shell server package (openssh-server, dropbear, tinyssh,
                              lsh-server, ...) in the host's dpkg database (/usr/lib/sysimage/dpkg/status) and no
                              remote-shell binary on the host; (C2) /usr is the verity-protected image (usrhash= on
                              /proc/cmdline matches veritysetup status usr, verified; the one mount at /usr, ro, of the
                              whole filesystem, on the device number device-mapper's own "usr" carries — the dev file
                              of the one /sys/class/block/dm-*/ whose dm/name is "usr" and whose dm/uuid starts with
                              CRYPT-VERITY-, refused when there is none, several, an unreadable file, another mount at
                              /sys, or any mount below it but under /sys/kernel/, /sys/fs/ and /sys/firmware/ —
                              not udev's /dev/mapper/usr, which root can repoint), nothing is
                              mounted under it, every other mount that is not a kernel pseudo-filesystem is noexec,
                              read-only or not (hugetlbfs is among the mounts held to it), and the probe sees PID 1's
                              mount namespace; (C3) ss -Hltnu (TCP and UDP, IPv4 and IPv6) and /proc/net/{tcp,udp}{,6}
                              show only the site.json allowlisted listeners, and the host has a single network
                              namespace (or every extra netns, read beside its ss through the kernel's own tables of
                              that namespace, has no listeners). Any read that does not answer fails closed. The
                              STAGING image variant carries a key-only operator sshd (image/staging/): it fails this
                              control by design and names the variant in its reason

Standard library only, but for the membership chain's verification (Host.anchored_manifest), which needs cryptography.
"""
import collections
import datetime
import errno
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys

SERVICE = "regalia-kms.service"
PROFILE = "regalia-kms"            # deploy/baremetal/apparmor/usr.sbin.regalia-kms, the unit's AppArmorProfile=
MEASURED = ("core_dumps_disabled", "hibernation_disabled", "swap_disabled_or_encrypted", "kms_service_unprivileged",
            "kms_service_sandboxed", "kms_capabilities_minimal", "kms_apparmor_enforced", "kms_runtime_admission_required",
            "kms_opensc_leaves_piv_cards", "kms_pcscd_access_rule", "kernel_sysctl_baseline", "bootstrap_and_kms_users_separate",
            "sshd_absent")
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


# Which file a path held, and when it last changed. The kernel sets ctime on every change of the content, the owner, the
# mode or the name, and no call sets it back.
FileStamp = collections.namedtuple("FileStamp", "device inode mtime_ns ctime_ns")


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

    def lookup(self, path):
        """("missing", None) only when the path is not there (ENOENT); ("present", kind) when lstat answers (a link that
        points nowhere is present); ("error", errno name) for anything else (EACCES, EIO, ENOTDIR, ...): that is not
        absence, and a check that passes on absence must not pass on it (host_probe.Host.missing, kms#644)."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return "missing", None
        except OSError as error:
            return "error", errno.errorcode.get(error.errno, str(error.errno))
        return "present", ("symbolic link" if stat.S_ISLNK(st.st_mode) else "regular file" if stat.S_ISREG(st.st_mode)
                           else "directory" if stat.S_ISDIR(st.st_mode) else "other")

    def entries(self, path):
        """A directory's names: [] when the directory is not there, None when it cannot be listed (fail closed)."""
        try:
            return sorted(os.listdir(path))
        except FileNotFoundError:
            return []
        except OSError:
            return None

    def namespace(self, path):
        """The identity of the namespace a /proc/<pid>/ns/ link leads to, (device, inode), or None when it cannot be read."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        return st.st_dev, st.st_ino

    def anchored_manifest(self, config):
        """(node.json, the current manifest) of the node of `config` (node.json). The chain file proves nothing by itself: root
        on the host can replace it. So its tip counts only as rollout.anchored_manifest accepts it: signed from the pinned
        root, and the manifest this host's TPM records. Raises."""
        from deploy.baremetal import node, rollout                          # here: few controls need a third-party module
        cfg = node.load(config)
        # the anchor the host boots by, in the host's own TPM: node.json may not send this check to another index or a simulator
        if int(cfg["nv_epoch"], 16) != ANCHOR_INDEX or not cfg["tcti"].startswith("device:"):
            raise ValueError("%s names the anchor %s on %s, not index 0x%x of the host's TPM" % (config, cfg["nv_epoch"], cfg["tcti"], ANCHOR_INDEX))
        return cfg, rollout.anchored_manifest(os.path.join(cfg["state_dir"], node.PUBLISHED), cfg["root_key"], cfg["nv_epoch"], cfg["tcti"], config)

    def etcd_configured(self, config):
        """The topology profile of the anchored manifest, once etcd's configuration on this host passes etcdconf.check under it:
        the profile is never read from the configuration it judges. Raises."""
        from deploy.baremetal import etcdconf, membership
        profile = membership.profile(self.anchored_manifest(config)[1])
        text = self.read(etcdconf.CONFIG_PATH)
        if text is None:
            raise ValueError("cannot read %s (enrolment writes it: ETCD.md)" % etcdconf.CONFIG_PATH)
        etcdconf.check(text, profile)
        return profile

    def approved_usrhashes(self, config):
        """(policy_version, {usr_roothash, ...}) approved for the node of `config` (node.json), by the measurements the anchored
        manifest commits to: root on the host can replace that document as well as the chain. Raises."""
        from deploy.baremetal import attest, measurements
        cfg, manifest = self.anchored_manifest(config)
        document = measurements.held(os.path.join(cfg["state_dir"], measurements.STORE_DIR), manifest)
        accepted = measurements.validate(document).get(cfg["node_id"], [])
        return manifest["policy_version"], {entry[attest.USR_KEY] for entry in accepted if attest.USR_KEY in entry}

    def realpath(self, path):
        return os.path.realpath(path)

    def file_stamp(self, path):
        """The FileStamp of the file at path, or None when it cannot be read. Not named stat: host_probe.Host has a stat of
        its own that answers (uid, gid, mode), and the production host is that class."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        return FileStamp(st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns)


def unit_properties(host, *names, service=SERVICE, options=()):
    rc, out = host.run(["systemctl", "show", service, "-p", ",".join(names), *options])
    props = {}
    for line in out.splitlines():
        key, _, value = line.partition("=")
        props[key] = value
    return rc, props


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


# `systemctl show -p ExecStart` prints one record per command, in the order systemd runs them:
# `{ path=... ; argv[]=... ; ignore_errors=... ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ;
# status=0/0 }` — argv[] is the command's words unquoted and space-joined, so a word that carried a space
# or a ` ; ` no longer shows as one word. The labels, in this order, are the shape this read must match;
# ignore_errors= and flags= are the one field whose spelling varies by systemd.
EXEC_START_FIELD_LABELS = (("path=",), ("argv[]=",), ("ignore_errors=", "flags="), ("start_time=[",),
                           ("stop_time=[",), ("pid=",), ("code=",), ("status=",))


def _exec_start_record(value):
    """The one command an `ExecStart=` value reports, as its words: (words, "") or (None, why). Exactly
    one record, closed by systemd (` }`), with its fields in order, and its words must round-trip the
    print: a word that carried whitespace the print shows as several would come back split, the split is
    then ambiguous, and this read refuses rather than judge a word the daemon does not have."""
    opening = value.find("{ path=")
    if opening < 0:
        return None, "has no ExecStart record, so what it starts cannot be read"
    closing = value.find(" }", opening)
    if closing < 0:
        # the record never closed: a command systemd printed after it would belong to a record that is not
        # there, so what runs cannot be read
        return None, "ExecStart record is not closed, so what it starts cannot be read"
    # the body runs from after `{ ` to before the closing ` }`: field 0 keeps its `path=` label
    fields = value[opening + 2:closing].split(" ; ")
    if len(fields) != len(EXEC_START_FIELD_LABELS) or any(
            not any(field.startswith(label) for label in labels)
            for field, labels in zip(fields, EXEC_START_FIELD_LABELS)):
        # a field is missing, out of order, or not one systemd prints (an argument swallowed a ` ; ` and
        # shifted the labels): the record is not the one systemd closed, so it does not say what runs
        return None, "ExecStart record is not in the shape systemd prints, so this read does not say what runs"
    argv_field = fields[1][len("argv[]="):]
    words = argv_field.split()
    if " ".join(words) != argv_field:
        # the print is space-joined: a field that differs from its re-join carried a run of whitespace the
        # join could not have made (a doubled space, or one at the ends), so the words are ambiguous
        return None, "an ExecStart word carried whitespace the print shows as several, so this read does not say what runs"
    if value[closing + 2:].strip():
        # a closed record is the whole value: a second command after it, even one this read could not
        # parse, means what runs is not one command
        return None, "has more than one ExecStart command, so what it starts cannot be read"
    if not words or fields[0] != "path=" + words[0]:
        # argv[0] is only a name (ExecStart=@ sets it apart from the program): path= is what systemd runs
        return None, "ExecStart runs a program that its own first word does not name, so its words do not say what runs"
    return words, ""


DAEMON_WORDS = (ALLOWED_TOKEN_CLIENT_EXES[0], "-config")    # and then P: the daemon's whole command line

# What is read of one running process, before and after its configuration is. auxv is what tells two program images apart:
# the kernel writes it at every execve, with that image's own randomised addresses (kernel.randomize_va_space=2 is in
# SYSCTL_BASELINE), so it changes even when the same binary is executed again with the same words. The start time does not:
# an execve keeps it, and it tells one process from another that was given the same pid.
ProcessImage = collections.namedtuple("ProcessImage", "cmdline auxv ticks exe")
PROCESS_IMAGE_READS = ProcessImage("command line", "program image (auxv)", "start time", "binary")


def _process_start_ticks(host, pid):
    """The running process's start time, the clock ticks the kernel dated it in (field 22 of
    /proc/<pid>/stat), or None when it cannot be read."""
    text = host.read(f"/proc/{pid}/stat") or ""
    tail = text.rsplit(")", 1)
    if len(tail) != 2:
        return None
    fields = tail[1].split()
    # the comm in parentheses is field 2; the field after the last ) is numbered from 3
    return fields[19] if len(fields) >= 20 and fields[19].isdigit() else None


def _process_image(host, pid):
    return ProcessImage(host.read_bytes(f"/proc/{pid}/cmdline"), host.read_bytes(f"/proc/{pid}/auxv"),
                        _process_start_ticks(host, pid), host.readlink(f"/proc/{pid}/exe"))


def _systemd_time_ns(text):
    """A `systemctl show --timestamp=us+utc` time ("Sat 2025-11-29 07:06:41.250000 UTC") in nanoseconds since the
    epoch, or None for anything else: a time without its microseconds would be up to a second early."""
    found = re.fullmatch(r"[A-Z][a-z]{2} ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}) UTC", text)
    if not found:
        return None
    try:
        moment = datetime.datetime.strptime(found.group(1), "%Y-%m-%d %H:%M:%S.%f")
    except ValueError:
        return None
    return (moment - datetime.datetime(1970, 1, 1)) // datetime.timedelta(microseconds=1) * 1000


def _main_process(host):
    """(pid, started) of the unit's main process: the pid, None when it is not running, and the time systemd started
    it, in nanoseconds since the epoch, None when systemd does not say. One reply carries both, so they are one
    process's. systemd takes that time just before it forks the process, so it is never later than the daemon's read
    of its configuration; and it is the clock's reading then, as a file's times are. A start worked out from
    /proc/stat's btime is neither: btime is in whole seconds, up to one early, and moves when the clock is stepped."""
    _, props = unit_properties(host, "MainPID", "ExecMainStartTimestamp", options=("--timestamp=us+utc",))
    pid = props.get("MainPID", "")
    if not pid.isdigit() or pid == "0":
        return None, None
    return pid, _systemd_time_ns(props.get("ExecMainStartTimestamp", ""))


def _running_daemon(host):
    """The running daemon as first read: (pid, started, image, words, "") or (None, None, None, None, why). The words are
    its command line's, AS BYTES from the kernel, which keeps each word NUL-terminated: a word that held a space is one
    word. The binary must be the daemon's as a live path (a process name is whatever a process set it to, an unreadable
    binary identifies nothing, and a deleted one is not the one the image installs). A service that is not running fails
    closed: what its unit would start is not what runs."""
    def refused(why):
        return None, None, None, None, why
    pid, started = _main_process(host)
    if pid is None:
        return refused(f"{SERVICE} is not running, so its configuration cannot be read (this check needs regalia-kms running: "
                       "a stopped service names no command line and the controls that read it, including "
                       "kms_opensc_leaves_piv_cards, fail while it is stopped)")
    if started is None:
        return refused(f"systemd does not say to the microsecond when it started the running daemon (pid {pid}, "
                       "ExecMainStartTimestamp), so whether its configuration changed since cannot be read")
    image = _process_image(host, pid)
    if image.cmdline is None:
        return refused(f"the running daemon's command line (/proc/{pid}/cmdline) cannot be read, so its configuration cannot be read")
    # Decoded strictly: a text read would replace an undecodable byte with U+FFFD (two different words could read
    # alike) and translate a \r. A word that is not UTF-8 is refused outright, named as bytes.
    try:
        words = image.cmdline.decode("utf-8").split("\x00")
    except UnicodeDecodeError:
        return refused(f"the running daemon's command line is not UTF-8 ({image.cmdline!r}), so its words cannot be read")
    if words[-1] == "":
        words = words[:-1]    # the final NUL ends the last word; it is not itself a word
    if not image.auxv or image.ticks is None:
        return refused(f"/proc/{pid}/auxv or the start time in /proc/{pid}/stat cannot be read, so the running daemon cannot be "
                       "told from another program or process that takes its pid")
    if image.exe not in ALLOWED_TOKEN_CLIENT_EXES:
        return refused(f"the running process (pid {pid}) runs {image.exe or 'an unreadable binary'}, not {ALLOWED_TOKEN_CLIENT_EXES[0]} "
                       "as a live path: the daemon cannot be identified (a deleted binary is not the one the image installs)")
    return pid, started, image, words, ""


def _still_the_same(host, pid, started, image):
    """Empty when the daemon read again is the one read first, else why not: a restart moves MainPID or systemd's start time,
    a process that took over the pid has another start time, and an execve, whatever it runs, another auxv. So all that was
    read between the two reads was read of one program image of one process."""
    again, started_again = _main_process(host)
    if again != pid:
        return (f"MainPID moved from {pid} to {again} between the two reads: the command line could be one daemon's and the "
                "identity another's, so the configuration that runs cannot be said")
    changed = ["start systemd recorded"] if started_again != started else []
    changed += [name for name, was, now in zip(PROCESS_IMAGE_READS, image, _process_image(host, pid)) if was != now]
    if changed:
        return (f"the running daemon's {' and '.join(changed)} changed between the two reads (pid {pid}): what was read could be "
                "one program's and the identity another's, so the configuration that runs cannot be said")
    return ""


def _config_path(words):
    """The P of a daemon command line: the path the shape DAEMON_WORDS + (P,) names, or (None, why).
    Anything else refuses. Go's flag package stops at "--" and at the first word that is no flag, so a -config found
    by searching the words may be one the daemon never took: it would then run on its built-in defaults."""
    if len(words) != 3 or tuple(words[:2]) != DAEMON_WORDS:
        return None, (f"is not started with exactly the words {' '.join(DAEMON_WORDS)} P (command line: "
                      f"{' '.join(words) or 'unreadable'})")
    path = words[2]
    if not path.startswith("/"):
        return None, f"is not started with an absolute -config file (command line: {' '.join(words)})"
    # isprintable is False for every control, format and separator character but the plain space, which is the
    # separator of the unit's print: a path holding one cannot be compared with what the unit says.
    if any(c == " " or not c.isprintable() for c in path):
        return None, f"names a -config file with whitespace or a control character that the print cannot say (command line: {' '.join(words)!r})"
    if ".." in path.split("/"):
        return None, f"names a -config file with a .. component (command line: {' '.join(words)})"
    return path, ""


def _config_file(host, path):
    """The file `path` leads to: (file, "") or (None, why). On the image /etc/regalia-kms is a link to this host's own
    directory on /var, made at every boot, so links are followed, but only there: a link turned to an older file
    elsewhere would show that file's times, all before the daemon's start."""
    from deploy.baremetal import hostpaths
    names = [path]
    try:
        names.append(hostpaths.persistent(path))
    except hostpaths.NotPerHost:
        pass
    real = host.realpath(path)
    if real not in names:
        return None, f"the daemon's configuration {path} leads to {real}, not to {' or '.join(names)}: what the daemon loaded cannot be said"
    return real, ""


def _seconds(ns):
    return f"{ns // 10**9}.{ns % 10**9:09d}"


def daemon_config(host):
    """The configuration the running daemon loaded: (config, path, "") or (None, None, why). Four things make
    the file read here the one the daemon loaded, and any of them missing refuses:

    - the daemon took this -config: its command line is exactly /usr/sbin/regalia-kms -config P (_config_path),
      so there is no other word for its flag parser to stop at or to prefer;
    - the unit starts the same: its one ExecStart command is that program with those same words, every one of
      them, so a word that held a space (printed as two) never passes for a shorter one. The print does not
      show quoting: a unit that quotes two of the three words as one prints the same;
    - one program: the process is read before and after the file, and is the same image of the same process;
    - the content is what was loaded: the file P leads to is P or this host's own file for it, is unchanged
      while it is read, and was last changed before systemd started the process. A time equal to the start is
      refused: the kernel rounds a file's times down, so such a change came at the start or after it."""
    rc, props = unit_properties(host, "ExecStart", "LoadState")
    if props.get("LoadState") != "loaded":
        return None, None, f"{SERVICE} is not loaded"
    # `systemctl show` reports every ExecStart command as its own record, in the order systemd runs them:
    # a drop-in can add one, and more than one command can each run the daemon. Exactly one closed record
    # whose words round-trip the print says what the unit starts; anything else is refused, not guessed.
    argv, why = _exec_start_record(props.get("ExecStart", ""))
    if argv is None:
        return None, None, f"{SERVICE} {why} (ExecStart: {props.get('ExecStart', '')!r})"
    pid, started, image, words, why = _running_daemon(host)
    if pid is None:
        return None, None, why
    path, why = _config_path(words)
    if path is None:
        return None, None, f"the running daemon (pid {pid}) {why}"
    if words != argv:
        return None, None, (f"the running daemon (pid {pid}) runs {' '.join(words)}, but {SERVICE} would start {' '.join(argv)} "
                            "at the next boot: the running daemon differs from what its unit starts (drift), so it does not pass")
    real, why = _config_file(host, path)
    if real is None:
        return None, None, why
    stamp = host.file_stamp(real)
    text = host.read(real)
    if stamp is None or text is None:
        return None, None, f"cannot read the daemon's configuration {path}"
    for what, when in (("was modified", stamp.mtime_ns), ("had its status changed", stamp.ctime_ns)):
        if when >= started:
            return None, None, (f"the daemon's configuration {path} {what} at {_seconds(when)}, not before the daemon (pid {pid}) "
                                f"started at {_seconds(started)}: the file is not what the daemon loaded (restart {SERVICE} to load it)")
    if host.file_stamp(real) != stamp or host.realpath(path) != real:
        return None, None, f"the daemon's configuration {path} changed while it was read"
    why = _still_the_same(host, pid, started, image)
    if why:
        return None, None, why
    try:
        config = json.loads(text)
    except ValueError:
        return None, None, f"{path} is not valid JSON"
    if not isinstance(config, dict):
        return None, None, f"{path} is not a JSON object"
    return config, path, ""


MEMBERSHIP_CHAIN = "/var/lib/regalia-sync/chain.json"     # node.PUBLISHED in regalia-sync's state directory
SYNC_USER = "regalia-sync"
# The daemon's operational state on a host: etcd's client socket (etcdconf.client_endpoint), and where the daemon publishes
# what the lease service reads (lease.APPLIED_PATH, lease.SESSION_KEY_PATH), in its unit's runtime directories
OPERATIONAL_STATE = {"operational_state_endpoint": "/run/regalia-etcd/client.sock:0", "operational_state_dir": "/run/regalia-state",
                     "session_key_dir": "/run/regalia-kms"}
ETCD_SERVICE, ETCD_CLIENT_GROUP = "regalia-etcd.service", "regalia-etcd-client"


def operational_state(host, config, path):
    """(True, what was found) when the daemon's configuration sets the operational state and everything it rests on holds, or
    (False, why). The settings alone are not enough (regalia-kms-2kmi): with no etcd to watch, or outside its socket's group,
    the daemon runs, publishes no applied revision, and the host never gets a lease."""
    wrong = [f"{key} must be {want} (it says {config.get(key)!r})" for key, want in OPERATIONAL_STATE.items() if config.get(key) != want]
    if wrong:
        return False, f"{path} does not set the operational state as this host has it: {'; '.join(wrong)}"
    try:
        profile = host.etcd_configured(NODE_CONFIG)
    except Exception as error:      # a refusal, a file or a TPM that does not answer: whatever it is, it is not shown to be right
        return False, f"etcd's configuration is not this host's: {error}"
    _, props = unit_properties(host, "ActiveState", "LoadState", service=ETCD_SERVICE)
    if props.get("LoadState") != "loaded":
        return False, f"{ETCD_SERVICE} is not loaded"
    if props.get("ActiveState") != "active":
        return False, f"{ETCD_SERVICE} is not active (it is {props.get('ActiveState')!r}), so the daemon has no operational state to watch"
    rc, entry = host.run(["getent", "group", ETCD_CLIENT_GROUP])
    fields = entry.strip().split(":") if rc == 0 else []
    if len(fields) < 3 or not fields[2].isdigit():
        return False, f"there is no group {ETCD_CLIENT_GROUP} on this host"
    _, props = unit_properties(host, "MainPID")
    pid = props.get("MainPID", "")
    groups = re.search(r"^Groups:[ \t]*([\d \t]*)$", host.read(f"/proc/{pid}/status") or "", re.M)
    if not groups or fields[2] not in groups.group(1).split():
        return False, (f"the running daemon (pid {pid}) is not in {ETCD_CLIENT_GROUP} (gid {fields[2]}), the one group etcd's socket admits: "
                       f"its unit's drop-in gives it (regalia-kms.service.d/etcd.conf), from the next start on")
    return True, (f"the operational state watched through {ETCD_SERVICE}, active on this host's {profile} configuration; "
                  f"the daemon (pid {pid}) is in {ETCD_CLIENT_GROUP}")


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
    state_ok, state = operational_state(host, config, paths[0])
    if not state_ok:
        return False, state
    ok, why = lease_service_unprivileged(host, config["runtime_admission_owner"])
    if not ok:
        return False, why
    return True, (f"{paths[0]}: runtime_admission required, node {config['node_id']}, "
                  f"admission file {config['runtime_admission_path']}; {why}; {state}")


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


# The image's (regalia-kms-r1s.9): build-rootfs.sh installs it under the verity /usr. /etc is a tmpfs made from the
# image at every boot, and a file of this name under /etc would shadow it, so one there fails the control below.
PCSCD_RULE_PATH = "/usr/share/polkit-1/rules.d/50-regalia-kms-pcscd.rules"
POLKIT_RULE_DIRECTORIES = ("/etc/polkit-1/rules.d", "/run/polkit-1/rules.d", "/usr/local/share/polkit-1/rules.d", "/usr/share/polkit-1/rules.d")
# sha256 of deploy/polkit/50-regalia-kms-pcscd.rules, and of the same file with ONLY_THE_KMS = false.
# tests/test_baremetal_os_probe.py holds these to the file. The file is compared byte for byte: what a
# JavaScript file does cannot be decided by reading it line by line.
PCSCD_RULE_SHA256 = "9a6f457125c7c1776ebb216f10f973160936dd868672b3fec6ee7096bd5db2d5"
PCSCD_RULE_BENCH_SHA256 = "5578734c4a238e67c79ec25e796a56ee3e885f5a130187df80ee11f3ed99b221"
PCSCD_ACTIONS = ("org.debian.pcsc-lite.access_pcsc", "org.debian.pcsc-lite.access_card")
# THE ONLY OTHER RULES FILES A KMS HOST MAY CARRY: the distribution's own, known by path and sha256
# (measured on Debian 13: polkitd 126-2, systemd 257.13, network-manager 1.52.1). Every rules file runs
# in one JavaScript context with the KMS rule and can grant before it or rewrite polkit's objects under
# it, and what a program does cannot be decided by reading it: a list of suspicious words was tried and
# an independent read found a dozen ways round it. So any other file fails the control, by name. A
# distribution update that changes one of these files fails it too, until the digest here is renewed.
KNOWN_RULES_FILES = {
    "/usr/share/polkit-1/rules.d/50-default.rules": "29f073ed9a8a6996b62f718e2bec962d5c84d311d23bb874830b4f9887eeabbf",
    "/usr/share/polkit-1/rules.d/org.freedesktop.NetworkManager.rules": "c9c419a58f716c4de1f469a362dbb00745c0d35ae3077857b03168bdd9b06ee0",
    "/usr/share/polkit-1/rules.d/systemd-networkd.rules": "f199e386a9297858331b00df07ed0b0ee5fcf4bea67f6c0bccc8a92b7e310bbd",
}


def rules_files(host, directory):
    """The *.rules file names in a polkit rules directory, or None when it exists and cannot be listed."""
    rc, _ = host.run(["test", "-d", directory])
    if rc != 0:
        return []
    # -H: a directory that is a symlink is followed, as polkitd's opendir follows it
    rc, out = host.run(["find", "-H", directory, "-mindepth", "1", "-maxdepth", "1", "-name", "*.rules", "-printf", "%f\\n"])
    if rc != 0:
        return None
    return sorted(line for line in out.splitlines() if line)


def pcscd_access_rule(host):
    """pcscd lets in the KMS user and root, and nobody else, by the shipped polkit rule; nothing on the host
    is seen to undo that; and polkit, asked about the running daemon, says yes.

    What it cannot measure: that a user with an active console session is refused. That follows from the
    rule and from no other file deciding first, which is checked here by reading the other files; a check
    by reading cannot be complete for a program, so the list of what it refuses is deliberately wide."""
    raw = host.read_bytes(PCSCD_RULE_PATH)
    if raw is None:
        return False, (f"{PCSCD_RULE_PATH} is missing or unreadable: pcscd admits only users with an active session, "
                       "so the KMS service user reaches no token (the image installs deploy/polkit/50-regalia-kms-pcscd.rules there: build-rootfs.sh)")
    digest = hashlib.sha256(raw).hexdigest()
    if digest == PCSCD_RULE_BENCH_SHA256:
        return False, f"{PCSCD_RULE_PATH} grants the KMS user and refuses nobody (ONLY_THE_KMS = false): a bench setting, not a KMS host's"
    if digest != PCSCD_RULE_SHA256:
        return False, f"{PCSCD_RULE_PATH} is not, byte for byte, the shipped rule (deploy/polkit/50-regalia-kms-pcscd.rules)"
    rc, out = host.run(["stat", "-c", "%u %a", PCSCD_RULE_PATH])
    fields = out.split()
    mode = int(fields[1], 8) if rc == 0 and len(fields) == 2 and re.fullmatch(r"[0-7]{3,4}", fields[1]) else None
    if mode is None or fields[0] != "0" or mode & 0o022:
        return False, f"{PCSCD_RULE_PATH} is not root's alone to change (owner and mode: {out.strip() or 'unreadable'})"
    if not mode & 0o004:
        return False, f"{PCSCD_RULE_PATH} is not readable by others (mode {fields[1]}): polkitd reads it as its own user and would not load it"
    for directory in POLKIT_RULE_DIRECTORIES:
        names = rules_files(host, directory)
        if names is None:
            return False, f"{directory} cannot be listed: what it grants is unknown"
        # Every directory polkitd reads, empty or not, and its parent: whoever can write either can add
        # a rules file, or rename one in, and polkitd loads it at once.
        rc, _ = host.run(["test", "-e", directory])
        for place in ((directory, os.path.dirname(directory)) if rc == 0 else ()):
            rc, out = host.run(["stat", "-L", "-c", "%u %a", place])
            fields = out.split()
            if rc != 0 or len(fields) != 2 or fields[0] != "0" or not re.fullmatch(r"[0-7]{3,4}", fields[1]) or int(fields[1], 8) & 0o022:
                return False, f"{place} is not root's alone to change (owner and mode: {out.strip() or 'unreadable'})"
        for name in names:
            path = f"{directory}/{name}"
            if path == PCSCD_RULE_PATH:
                continue
            if path not in KNOWN_RULES_FILES:
                return False, (f"{path} is a polkit rules file this host is not known to need: it runs beside the KMS rule and could "
                               "grant pcscd before it or rewrite polkit under it. A KMS host carries only the distribution's rules files and the KMS rule")
            other = host.read_bytes(path)
            if other is None:
                return False, f"{path} cannot be read: what it grants is unknown"
            if hashlib.sha256(other).hexdigest() != KNOWN_RULES_FILES[path]:
                return False, f"{path} is not the distribution's file as known (its digest differs): what it grants is unknown"
    # The effect, asked of polkit itself: the running daemon is admitted to both actions.
    rc, out = host.run(["systemctl", "show", SERVICE, "-p", "MainPID", "--value"])
    pid = out.strip()
    if rc != 0 or not pid.isdigit() or pid == "0":
        return False, f"{SERVICE} is not running: polkit cannot be asked whether it admits the daemon"
    for action in PCSCD_ACTIONS:
        rc, _ = host.run(["pkcheck", "--action-id", action, "--process", pid])
        if rc != 0:
            return False, f"polkit does not authorize the running KMS (pid {pid}) for {action}"
    return True, (f"{PCSCD_RULE_PATH}: the shipped rule; the only other rules files are the distribution's, known by digest; "
                  f"polkit authorizes the running KMS (pid {pid}) for pcscd")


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


# q-20: ABSENT, ruled under owner delegation 2026-11-25 (regalia-kms-r1s.12): no remote-shell server on a production KMS host.
SSHD_BINARIES = (
    "/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd", "/usr/local/bin/sshd",
    "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth", "/usr/libexec/openssh/sshd-session",
    "/usr/sbin/dropbear", "/usr/bin/dropbear",
    "/usr/sbin/tinysshd", "/usr/bin/tinysshd",
    "/usr/sbin/lshd",
    "/usr/bin/shellinaboxd",
    "/usr/sbin/in.telnetd", "/usr/sbin/telnetd",
    "/usr/sbin/in.rshd", "/usr/sbin/in.rlogind", "/usr/sbin/in.rexecd",
)
SSH_SERVER_NAMES = (
    "sshd", "sshd-session", "sshd-auth", "dropbear", "dropbearmulti", "tinysshd", "tinyssh", "lshd",
    "shellinaboxd", "telnetd", "in.telnetd", "rshd", "in.rshd", "rlogind", "in.rlogind", "rexecd", "in.rexecd",
)
REMOTE_SHELL_PACKAGES = (
    "openssh-server", "dropbear", "dropbear-bin", "dropbear-run", "dropbear-initramfs",
    "tinysshd", "tinyssh", "lsh-server", "shellinabox",
    "telnetd", "telnetd-ssl", "inetutils-telnetd", "krb5-telnetd",
    "rsh-server", "rsh-redone-server", "krb5-rsh-server",
)
DPKG_STATUS = "/usr/lib/sysimage/dpkg/status"        # build-rootfs.sh moves dpkg's db into verity /usr (q-18 = A)
VAR_DPKG_STATUS = "/var/lib/dpkg/status"              # unused on a verity host; checked if present
SITE_CONFIG = "/etc/regalia/site.json"
NODE_CONFIG = "/etc/regalia/node.json"
ANCHOR_INDEX = 0x1500016            # the membership anchor's NV index, the one the initrd reads (cmd/regalia-unlock HighWaterIndex)
# The inode of the first PID namespace, fixed by the kernel (PROC_PID_INIT_INO, include/linux/proc_ns.h). Any other PID
# namespace gets one from another range, so a process can tell by it that it is in the host's, whatever /proc shows.
INIT_PID_NS_INODE = 0xEFFFFFFC
MOUNTINFO = "/proc/self/mountinfo"
SSH_PORT = 22
NODE_EXPORTER_PORT = 9100
ETCD_PORTS = (2380,)                # etcd's peer port (etcdconf.PEER_PORT); its clients use a unix socket, so 2379 is nobody's
# Kernel pseudo-filesystems that cannot store user-written regular files (devtmpfs CAN hold regular files,
# so it is NOT skipped here and must be mounted noexec by the image). hugetlbfs is not in this set: it DOES
# hold regular files, written through mmap, so a hugetlbfs mount is held to noexec like any other. systemd's
# dev-hugepages.mount would mount one without noexec at every boot: the image masks that unit
# (image/units-enabled.txt, [masked]; nothing here uses huge pages), so a clean host has none.
PSEUDO_FS_TYPES = frozenset({
    "proc", "sysfs", "cgroup", "cgroup2", "devpts", "securityfs", "pstore", "efivarfs",
    "configfs", "debugfs", "tracefs", "bpf", "mqueue", "autofs", "fusectl", "binfmt_misc",
    "rpc_pipefs", "nsfs", "sockfs", "pipefs", "anon_inodefs", "selinuxfs",
})
# Where the kernel's own filesystems are mounted below /sys: securityfs, debugfs, tracefs and configfs under /sys/kernel,
# cgroup2, pstore, bpf, fusectl and selinuxfs under /sys/fs, efivarfs under /sys/firmware/efi. No other mount belongs there.
SYSFS_MOUNT_PLACES = ("/sys/kernel/", "/sys/fs/", "/sys/firmware/")
# the listeners as the kernel holds them, beside ss's answer: table -> protocol
PROC_NET_TABLES = {"/proc/net/tcp": "tcp", "/proc/net/tcp6": "tcp", "/proc/net/udp": "udp", "/proc/net/udp6": "udp"}
# each table's header: the kernel spells the remote column rem_address for IPv4 and remote_address for IPv6 (#791)
PROC_NET_HEADER = {"/proc/net/tcp": ("sl", "local_address", "rem_address", "st"),
                   "/proc/net/tcp6": ("sl", "local_address", "remote_address", "st"),
                   "/proc/net/udp": ("sl", "local_address", "rem_address", "st"),
                   "/proc/net/udp6": ("sl", "local_address", "remote_address", "st")}
# ss's netid -> protocol: an IPv6 socket's may be printed with or without the 6
SS_NETIDS = {"tcp": "tcp", "tcp6": "tcp", "udp": "udp", "udp6": "udp"}
# one row of an IPv4 table (8 hex digits of address) or an IPv6 one (32): "sl: local:port remote:port st ..."
PROC_NET_ROW = re.compile(r"\s*\d+: ([0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4}) "
                          r"(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):[0-9A-Fa-f]{4} ([0-9A-Fa-f]{2}) ")
STAGING_VARIANT = "/usr/lib/regalia-staging/VARIANT"   # build-rootfs.sh --variant staging writes it; imagevariant.py
                                                       # refuses a production image that holds it


def _is_remote_shell_package(name):
    return (name in REMOTE_SHELL_PACKAGES or name.startswith(("openssh-server", "dropbear", "tinyssh")))


def _parse_dpkg_status(text):
    """Installed (or partially installed) package names from a Debian dpkg status file, or None if empty/malformed."""
    packages, seen_any = [], False
    for stanza in re.split(r"\n\s*\n", (text or "").strip()):
        if not stanza.strip():
            continue
        pkg, status = None, None
        for line in stanza.splitlines():
            if line.startswith("Package:"):
                pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Status:"):
                status = line.split(":", 1)[1].strip()
        if not pkg or not status:
            return None
        seen_any = True
        state = status.split()[-1] if status.split() else ""
        if state not in ("not-installed", "config-files"):
            packages.append(pkg)
    return packages if seen_any else None


def _dpkg_remote_shells(host):
    """C1: no remote-shell server package in the host's dpkg database (fail closed if missing/malformed)."""
    found = []
    text = host.read(DPKG_STATUS)
    if text is None:
        found.append(f"{DPKG_STATUS} cannot be read")
    else:
        pkgs = _parse_dpkg_status(text)
        if pkgs is None:
            found.append(f"{DPKG_STATUS} is empty or malformed")
        else:
            for pkg in sorted(set(pkgs)):
                if _is_remote_shell_package(pkg):
                    found.append(f"dpkg ({DPKG_STATUS}) has remote-shell package {pkg}")
    state, detail = host.lookup(VAR_DPKG_STATUS)
    if state == "error":
        found.append(f"{VAR_DPKG_STATUS} cannot be checked ({detail})")
    elif state == "present":
        var_text = host.read(VAR_DPKG_STATUS)
        if var_text is None:
            found.append(f"{VAR_DPKG_STATUS} cannot be read")
        else:
            var_pkgs = _parse_dpkg_status(var_text)
            if var_pkgs is None:
                found.append(f"{VAR_DPKG_STATUS} is empty or malformed")
            else:
                for pkg in sorted(set(var_pkgs)):
                    if _is_remote_shell_package(pkg):
                        found.append(f"dpkg ({VAR_DPKG_STATUS}) has remote-shell package {pkg}")
    return found


def _unescape_mount(path):
    return path.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


Mount = collections.namedtuple("Mount", "mountpoint vfs_opts fstype source sb_opts device root")


def _parse_mountinfo(text):
    """List of Mount from /proc/self/mountinfo, or None if empty/malformed. device is "major:minor" and root the part of
    the filesystem that is mounted, both the kernel's; source is free text for a filesystem with no device behind it."""
    mounts = []
    for raw in (text or "").splitlines():
        if not raw.strip():
            continue
        left, sep, right = raw.partition(" - ")
        if not sep:
            return None
        lfields, rfields = left.split(), right.split()
        if len(lfields) < 6 or len(rfields) < 3 or not re.fullmatch(r"[0-9]+:[0-9]+", lfields[2]):
            return None
        mounts.append(Mount(
            mountpoint=_unescape_mount(lfields[4]),
            vfs_opts=set(lfields[5].split(",")),
            fstype=rfields[0],
            source=rfields[1],
            sb_opts=set(rfields[2].split(",")),
            device=lfields[2],
            root=_unescape_mount(lfields[3]),
        ))
    return mounts if mounts else None


def _approved_usrhashes(host):
    """(approved_set, policy_version, problems): the usr_roothash values the ceremony approved for this node, from the
    measurements document that the TPM-anchored tip of its membership chain commits to. Fails closed."""
    try:
        policy_version, hashes = host.approved_usrhashes(NODE_CONFIG)
    except Exception as error:      # a refusal, a file or a TPM that does not answer: whatever it is, nothing is approved
        return None, None, [f"the ceremony-approved usrhash cannot be established from {NODE_CONFIG}, the chain and the TPM: {error}"]
    if not hashes:
        return None, policy_version, [f"measurements {policy_version} approve no usr_roothash for this node"]
    return hashes, policy_version, []


def _not_the_hosts_mounts(host):
    """Why the mount table and the files this probe reads are not shown to be the host's, or []: in a mount namespace of
    its own, one private remount hides an executable mount the host has."""
    found = []
    self_ns, root_ns = host.namespace("/proc/self/ns/mnt"), host.namespace("/proc/1/ns/mnt")
    if self_ns is None:
        found.append("/proc/self/ns/mnt cannot be read (probe mount namespace unknown)")
    if root_ns is None:
        found.append("/proc/1/ns/mnt cannot be read (mount namespace unknown)")
    if self_ns is not None and root_ns is not None and self_ns != root_ns:
        found.append(f"probe is not in PID 1's mount namespace (/proc/self/ns/mnt is {self_ns}, /proc/1/ns/mnt is {root_ns})")
    return found


def _mounts_hiding_sysfs(mounts):
    """Why device-mapper's files in sysfs are not shown to be the host's, or []. They live in the one sysfs mount at /sys:
    any other mount at /sys, or one below it outside SYSFS_MOUNT_PLACES, may hide them — root, with a writable mount
    table, can plant the reference the probe would otherwise read. No mountpoint is compared with the paths the probe
    reads: /sys/class/block/dm-N is a symlink, and mountinfo names what it leads to, under /sys/devices."""
    on_sys = [m for m in mounts if m.mountpoint == "/sys"]
    if len(on_sys) != 1 or on_sys[0].fstype != "sysfs":
        return ["/sys is not one sysfs mount (there: %s), so device-mapper's own files in it cannot be trusted"
                % (", ".join(m.fstype for m in on_sys) or "nothing")]
    hiding = sorted({m.mountpoint for m in mounts
                     if m.mountpoint.startswith("/sys/") and not m.mountpoint.startswith(SYSFS_MOUNT_PLACES)})
    if hiding:
        return ["a mount below /sys that is not under /sys/kernel/, /sys/fs/ or /sys/firmware/: " + ", ".join(hiding)]
    return []


def _usr_verity_reference(host, mounts):
    """(device, problems): the number device-mapper itself reports for the name "usr" — the dev file of the one
    /sys/class/block/dm-*/ whose dm/name is "usr" and whose dm/uuid starts with CRYPT-VERITY- — or (None, why the
    reference cannot be established). The number is never taken from /dev/mapper/usr: that is a udev symlink in the
    writable devtmpfs, repointable by root, and whoever replaced /usr supplies it too.
    It fails closed on none, several, an unreadable file, or a mount that may hide them (_mounts_hiding_sysfs)."""
    if mounts is None:
        return None, [f"{MOUNTINFO} cannot be parsed, so whether a mount hides device-mapper's own files cannot be checked"]
    problems = _mounts_hiding_sysfs(mounts)
    if problems:
        return None, problems
    listing = host.entries("/sys/class/block")
    if listing is None:
        return None, ["/sys/class/block cannot be listed: device-mapper's devices are unknown"]
    dm_devices = [entry for entry in listing if re.fullmatch(r"dm-[0-9]+", entry)]
    candidates = []
    for name in dm_devices:
        base = f"/sys/class/block/{name}"
        dm_name = host.read(f"{base}/dm/name")
        if dm_name is None:
            return None, [f"{base}/dm/name cannot be read"]
        if dm_name.strip() != "usr":
            continue
        uuid = host.read(f"{base}/dm/uuid")
        if uuid is None:
            return None, [f"{base}/dm/uuid cannot be read"]
        if not uuid.strip().startswith("CRYPT-VERITY-"):
            continue
        dev = host.read(f"{base}/dev")
        if dev is None:
            return None, [f"{base}/dev cannot be read"]
        candidates.append((name, dev.strip()))
    if len(candidates) > 1:
        return None, ["two device-mapper devices claim to be usr: " + ", ".join(n for n, _ in candidates)]
    if not candidates:
        return None, ["no device-mapper device claims to be usr (dm/name and a CRYPT-VERITY- uuid)"]
    return candidates[0][1], []


def _usr_mount(host, usr_mounts, mounts):
    """Why the mounts at /usr are not the verity device and nothing else, or []. The device number decides: the source is
    a string whoever mounts a tmpfs chooses, and the reference is device-mapper's own report on the name "usr", not
    udev's name for it."""
    if not usr_mounts:
        return ["/usr is not mounted as its own verity filesystem"]
    if len(usr_mounts) > 1:
        return [f"{len(usr_mounts)} mounts at /usr ({', '.join(m.fstype for m in usr_mounts)}), not the verity device alone"]
    found, usr = [], usr_mounts[0]
    what = f"/usr mount ({usr.fstype} from {usr.source})"
    device, problems = _usr_verity_reference(host, mounts)
    found += problems
    if device is not None and usr.device != device:
        found.append(f"{what} is on device {usr.device}, not device-mapper's usr's {device}")
    if usr.root != "/":
        found.append(f"{what} shows {usr.root} of its filesystem, not the whole of it")
    if "ro" not in usr.vfs_opts or "ro" not in usr.sb_opts:
        found.append(f"{what} is not read-only")
    return found


def _usr_verity_and_mounts(host):
    """C2: /usr is the verity-protected image (usrhash= verified against veritysetup and the ceremony-approved
    measurements document) and every other mount, read-only or not, is noexec."""
    found = []
    cmdline = host.read("/proc/cmdline")
    expected_hash = None
    if cmdline is None:
        found.append("/proc/cmdline cannot be read (usrhash unknown)")
    else:
        words = [w for w in cmdline.split()
                 if w.split("=", 1)[0].casefold().replace("-", "_").removeprefix("rd.") == "usrhash"]
        if len(words) != 1 or not re.fullmatch(r"usrhash=[0-9a-f]{64}", words[0]):
            found.append("/proc/cmdline does not carry a single valid usrhash=<64 lowercase hex>")
        else:
            expected_hash = words[0].split("=", 1)[1]
    approved_hashes, policy_version, approved_problems = _approved_usrhashes(host)
    found += approved_problems
    if expected_hash and approved_hashes is not None and expected_hash not in approved_hashes:
        found.append(f"running /usr usrhash {expected_hash} does not match ceremony-approved measurements "
                     f"({policy_version}: {', '.join(sorted(approved_hashes))})")
    rc, out = host.run(["veritysetup", "status", "usr"])
    if rc != 0:
        found.append("veritysetup status usr failed: /usr is not an active dm-verity device")
    else:
        vstatus = re.search(r"^\s*status:\s*(\S+)", out, re.M)
        vhash = re.search(r"^\s*root hash:\s*([0-9a-fA-F]+)", out, re.M)
        if not vstatus or vstatus.group(1).lower() != "verified":
            found.append(f"/usr dm-verity status is {vstatus.group(1) if vstatus else 'unknown'!r}, not 'verified'")
        if not vhash:
            found.append("/usr dm-verity root hash cannot be read from veritysetup status usr")
        elif expected_hash and vhash.group(1).lower() != expected_hash:
            found.append(f"/usr dm-verity root hash {vhash.group(1).lower()} does not match cmdline usrhash {expected_hash}")
    text = host.read(MOUNTINFO)
    if text is None:
        found.append(f"{MOUNTINFO} cannot be read")
        return found
    mounts = _parse_mountinfo(text)
    if mounts is None:
        found.append(f"{MOUNTINFO} is empty or malformed")
        return found
    found += _usr_mount(host, [m for m in mounts if m.mountpoint == "/usr"], mounts)
    for mount in mounts:
        if mount.mountpoint == "/usr":
            continue                    # judged by _usr_mount: the one verified mount, or a finding
        if mount.mountpoint.startswith("/usr/"):
            found.append(f"mount {mount.mountpoint} ({mount.fstype}) sits under /usr")
        if mount.fstype not in PSEUDO_FS_TYPES and "noexec" not in mount.vfs_opts:
            # read-only is no excuse: it may be an alias of a writable filesystem, or hold what its maker put there
            access = "read-only" if "ro" in mount.vfs_opts or "ro" in mount.sb_opts else "writable"
            found.append(f"{access} mount {mount.mountpoint} ({mount.fstype}) lacks noexec")
    return found


def _valid_port(value, proto="tcp"):
    return (isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535
            and (proto != "tcp" or value != SSH_PORT))


def _allowlisted_listeners(host):
    """(allowed_set, problems): allowed (proto, port) listeners derived from /etc/regalia/site.json."""
    text = host.read(SITE_CONFIG)
    if text is None:
        return None, [f"{SITE_CONFIG} cannot be read (allowlisted listeners unknown)"]
    try:
        cfg = json.loads(text)
    except ValueError:
        return None, [f"{SITE_CONFIG} is not valid JSON"]
    if not isinstance(cfg, dict) or not _valid_port(cfg.get("kms_port"), "tcp"):
        return None, [f"{SITE_CONFIG} has no valid kms_port"]
    allowed = {("tcp", cfg["kms_port"]), ("tcp", NODE_EXPORTER_PORT)} | {("tcp", p) for p in ETCD_PORTS}
    boot = cfg.get("boot_mesh")
    if isinstance(boot, dict) and boot.get("peers"):
        if not (_valid_port(boot.get("unlock_port"), "tcp") and _valid_port(boot.get("listen_port"), "udp")):
            return None, [f"{SITE_CONFIG} boot_mesh has invalid ports"]
        allowed.add(("tcp", boot["unlock_port"]))
        allowed.add(("udp", boot["listen_port"]))
    service = cfg.get("service_mesh")
    if isinstance(service, dict):
        if not (_valid_port(service.get("sync_port"), "tcp") and _valid_port(service.get("listen_port"), "udp")):
            return None, [f"{SITE_CONFIG} service_mesh has invalid ports"]
        allowed.add(("tcp", service["sync_port"]))
        allowed.add(("udp", service["listen_port"]))
    return allowed, []


def _kernel_listeners(host, table, proto, allowed):
    """The rows of one kernel TCP or UDP table that listen on an unallowlisted port, or why the table is not a table. A TCP
    socket listens in state 0A; UDP has no such state, so any bound socket listens unless it is connected to a peer (01).
    A header with no rows is a valid empty address family; a blank or malformed table is not one."""
    text = host.read(table)
    if text is None:
        return ["%s cannot be read" % table]
    # the header is fixed by the table's kind (tcp/tcp6/udp/udp6), not by which namespace it lives in
    lines = text.splitlines()
    if not lines or tuple(lines[0].split()[:4]) != PROC_NET_HEADER["/proc/net/" + os.path.basename(table)]:
        return ["%s is not a kernel %s table (its header is %r)" % (table, proto.upper(), lines[0][:60] if lines else "")]
    found = []
    for number, line in enumerate(lines[1:], 2):
        if not line.strip():
            continue
        row = PROC_NET_ROW.match(line)
        if not row:
            found.append("%s line %d is not a kernel %s row (%r)" % (table, number, proto.upper(), line.strip()[:60]))
        elif (row.group(3).upper() == "0A") if proto == "tcp" else (row.group(3) != "01"):
            port = int(row.group(2), 16)
            if allowed is None or (proto, port) not in allowed:
                found.append("%s shows an unallowlisted listener on :%d (%s:%s)" % (table, port, row.group(1), row.group(2)))
    return found


def _check_listeners_and_netns(host):
    """C3: ss -Hltnu and the kernel's own tables (TCP and UDP, v4+v6) show only allowlisted listeners, and single netns (or
    every netns checked)."""
    allowed, found = _allowlisted_listeners(host)
    rc, out = host.run(["ss", "-Hltnu"])
    if rc != 0:
        found.append("the TCP/UDP listeners cannot be listed (ss -Hltnu failed)")
    else:
        for line in out.splitlines():
            if not line.strip():
                continue
            fields = line.split()
            if len(fields) < 5 or fields[0].lower() not in SS_NETIDS:
                found.append(f"cannot parse ss -Hltnu row ({line.strip()[:60]!r})")
                continue
            proto, local = SS_NETIDS[fields[0].lower()], fields[4]
            port_s = local.rpartition(":")[2]
            if not port_s.isdigit():
                found.append(f"cannot parse ss -Hltnu local address ({local!r})")
                continue
            port = int(port_s)
            if allowed is None or (proto, port) not in allowed:
                found.append(f"unallowlisted {proto.upper()} listener {local}")
    for table, proto in PROC_NET_TABLES.items():
        found += _kernel_listeners(host, table, proto, allowed)
    # Single network namespace assertion: no named netns, and any process in a non-root netns (e.g. PrivateNetwork=yes)
    # is inspected via nsenter and must have zero listeners.
    rc, out = host.run(["ip", "netns", "list"])
    if rc != 0:
        found.append("network namespaces cannot be listed (ip netns list failed)")
    else:
        named = [line.split()[0] for line in out.splitlines() if line.strip()]
        if named:
            found.append("extra named network namespace(s) exist: " + ", ".join(named))
    found += _not_the_hosts_procfs(host)
    root_ns, self_ns = host.namespace("/proc/1/ns/net"), host.namespace("/proc/self/ns/net")
    if self_ns is None:
        found.append("/proc/self/ns/net cannot be read (probe network namespace unknown)")
    elif root_ns is not None and self_ns != root_ns:
        found.append(f"probe is not in PID 1's network namespace (/proc/self/ns/net is {self_ns}, /proc/1/ns/net is {root_ns})")
    if root_ns is None:
        found.append("/proc/1/ns/net cannot be read (network namespace unknown)")
        return found
    procs = host.entries("/proc")
    if procs is None:
        found.append("/proc cannot be listed (network namespaces unknown)")
        return found
    extra_ns = {}
    for entry in procs:
        if not entry.isdigit():
            continue
        ns = host.namespace(f"/proc/{entry}/ns/net")
        if ns is None:
            state, _ = host.lookup(f"/proc/{entry}")
            if state != "missing":
                found.append(f"/proc/{entry}/ns/net cannot be read")
        elif ns != root_ns:
            extra_ns.setdefault(ns, entry)
    for ns, pid in sorted(extra_ns.items()):
        rc, out = host.run(["nsenter", f"--net=/proc/{pid}/ns/net", "ss", "-Hltnu"])
        if rc != 0:
            found.append(f"non-root network namespace {ns} (pid {pid}) cannot be inspected (nsenter failed)")
        else:
            found += [f"listener in non-root network namespace {ns} (pid {pid}): {line.strip()}" for line in out.splitlines() if line.strip()]
        # An ss there is one process's view of the namespace. The kernel's own tables of that namespace,
        # read through /proc/<pid>/net, are read beside it, as the host's are: an ss that exits 0 and prints
        # nothing is not silence. The site's allowlist is for the host's namespace, so here nothing is allowlisted.
        for table, proto in PROC_NET_TABLES.items():
            found += _kernel_listeners(host, f"/proc/{pid}/net/{os.path.basename(table)}", proto, set())
    return found


def _not_the_hosts_procfs(host):
    """Why /proc is not shown to be the host's, or []. Comparing /proc/self with /proc/1 is not enough: in a PID namespace of
    its own, with a procfs mounted there, a probe finds that namespace's PID 1, and the two agree. The kernel's fixed inode
    settles it: a probe in the first PID namespace reads /proc/self only through that namespace's own procfs (through
    another's, /proc/self leads nowhere), so /proc/1 is then the host's PID 1."""
    found = []
    self_pid_ns, root_pid_ns = host.namespace("/proc/self/ns/pid"), host.namespace("/proc/1/ns/pid")
    if self_pid_ns is None:
        found.append("/proc/self/ns/pid cannot be read (probe PID namespace unknown)")
    elif self_pid_ns[1] != INIT_PID_NS_INODE:
        found.append(f"probe is not in the host's PID namespace (/proc/self/ns/pid is inode {self_pid_ns[1]}, the host's is always {INIT_PID_NS_INODE})")
    if root_pid_ns is None:
        found.append("/proc/1/ns/pid cannot be read (PID namespace unknown)")
    elif self_pid_ns is not None and self_pid_ns != root_pid_ns:
        found.append(f"probe is not in PID 1's PID namespace (/proc/self/ns/pid is {self_pid_ns}, /proc/1/ns/pid is {root_pid_ns})")
    mounts = _parse_mountinfo(host.read(MOUNTINFO)) or []
    on_proc = [m.fstype for m in mounts if m.mountpoint == "/proc"]
    if on_proc != ["proc"]:
        found.append(f"/proc is not one procfs mount, so its namespaces are not shown to be the host's (mounted there: {', '.join(on_proc) or 'nothing'})")
    over = sorted(m.mountpoint for m in mounts if re.match(r"/proc/(self|thread-self|[0-9]+)(/|$)", m.mountpoint))
    if over:
        found.append("something is mounted over a process's entry in /proc: " + ", ".join(over))
    return found


def sshd_absent(host):
    """No remote-shell server on the host (rescoped q-20: C1 SBOM/dpkg + binaries, C2 verity /usr + every other
    mount noexec, C3 ss -ltnu and kernel tables allowlist + single/checked netns). Every problem is named, not the first only."""
    found = []
    # C1: no remote-shell binary on the host, and no remote-shell server package in dpkg
    for path in SSHD_BINARIES:
        state, detail = host.lookup(path)
        if state == "present":
            found.append(f"{path} is present ({detail})")
        elif state == "error":
            found.append(f"{path} cannot be checked ({detail})")
    for name in SSH_SERVER_NAMES:
        on_path = host.which(name)
        if on_path and on_path not in SSHD_BINARIES:
            found.append(f"{name} is on PATH as {on_path}")
    found += _dpkg_remote_shells(host)
    # C2: /usr is verity-protected (usrhash verified) and every other mount is noexec, in the host's own mount namespace
    found += _not_the_hosts_mounts(host)
    found += _usr_verity_and_mounts(host)
    # C3: ss -Hltnu and /proc/net/{tcp,udp}{,6} (TCP & UDP, v4+v6) show only allowlisted listeners, and single/checked netns
    found += _check_listeners_and_netns(host)
    if found:
        why = "this host is not shown to be free of a remote-shell server (a production KMS host has none, q-20): " + "; ".join(found)
        if host.read(STAGING_VARIANT) is not None:
            why += (f". This is the STAGING image variant ({STAGING_VARIANT}): its operator sshd is staging-only, and "
                    "a staging host is never a production host")
        return False, why
    return True, ("no remote-shell server package or binary, /usr is verity-verified and every other mount noexec, "
                  "only allowlisted TCP/UDP listeners in a single verified network namespace (q-20: absent)")


PROBES = {"core_dumps_disabled": core_dumps, "hibernation_disabled": hibernation,
          "swap_disabled_or_encrypted": swap, "kms_service_unprivileged": unprivileged,
          "kms_service_sandboxed": sandboxed, "kms_capabilities_minimal": capabilities,
          "kms_apparmor_enforced": apparmor, "kms_runtime_admission_required": runtime_admission,
          "kms_opensc_leaves_piv_cards": opensc_leaves_piv_cards, "kms_pcscd_access_rule": pcscd_access_rule,
          "kernel_sysctl_baseline": sysctl_baseline, "bootstrap_and_kms_users_separate": separate_users,
          "sshd_absent": sshd_absent}
