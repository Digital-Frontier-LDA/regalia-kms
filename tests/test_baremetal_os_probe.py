"""deploy/baremetal/os_probe.py: the KMS host's OS-hardening probes (core dumps, hibernation, swap, an
unprivileged service) and the pcscd client check, against a fake host. Moved here with the probes from
the Proxmox guest probe, since removed (ADR-0002 D22, #55)."""
import configparser
import hashlib
import json
import os
import pathlib
import re
import tempfile
import unittest
from pathlib import Path

from deploy.baremetal import os_probe


def measure(host):
    return {name: dict(zip(("value", "why"), os_probe.PROBES[name](host))) for name in os_probe.MEASURED}


SANDBOX = ("kms_service_sandboxed", "kms_capabilities_minimal", "kms_apparmor_enforced")


def measure_sandbox(host):
    measured = measure(host)
    return {name: measured[name] for name in SANDBOX}


ROOT = Path(__file__).resolve().parents[1]
SANDBOX_SHOW = ("systemctl", "show", os_probe.SERVICE, "-p", ",".join(os_probe.SANDBOX_PROPERTIES) + ",LoadState")
CAPS_SHOW = ("systemctl", "show", os_probe.SERVICE, "-p", "CapabilityBoundingSet,AmbientCapabilities,LoadState")
PID_SHOW = ("systemctl", "show", os_probe.SERVICE, "-p", "MainPID")
EXEC_SHOW = ("systemctl", "show", os_probe.SERVICE, "-p", "ExecStart,LoadState")
# The daemon's pid and the time systemd started it, in one reply; and that time, a quarter of a second into its second
MAIN_SHOW = ("systemctl", "show", os_probe.SERVICE, "-p", "MainPID,ExecMainStartTimestamp", "--timestamp=us+utc")
STARTED, STARTED_NS = "Sat 2025-11-29 07:06:41.250000 UTC", 1764400001250000000
CONFIG = "/etc/regalia-kms/config.json"
ADMISSION = {"listen_address": "0.0.0.0:8443", "runtime_admission": "required", "runtime_admission_path": "/run/regalia/admission/admission.json",
             "runtime_admission_owner": "regalia-admission", "node_id": "site-a", "boot_session_path": "/run/regalia/boot-session",
             "membership_chain_path": "/var/lib/regalia-sync/chain.json", "membership_chain_owner": "regalia-sync",
             "operational_state_endpoint": "/run/regalia-etcd/client.sock:0", "operational_state_dir": "/run/regalia-state",
             "session_key_dir": "/run/regalia-kms"}
# etcd, whose socket admits one group (regalia-kms-2kmi)
ETCD_SHOW = ("systemctl", "show", "regalia-etcd.service", "-p", "ActiveState,LoadState")
ETCD_GROUP = ("getent", "group", "regalia-etcd-client")
# What the lease service's unit and process look like when it runs as its own user (#191; systemd 257)
LEASE_SHOW = ("systemctl", "show", os_probe.ADMISSION_SERVICE, "-p", "User,NoNewPrivileges,CapabilityBoundingSet,MainPID,LoadState")
LEASE_USER = ("getent", "passwd", "regalia-admission")


RULE_STAT = ("stat", "-c", "%u %a", os_probe.PCSCD_RULE_PATH)
MAINPID_VALUE = ("systemctl", "show", os_probe.SERVICE, "-p", "MainPID", "--value")
SHIPPED_PCSCD_RULE = (Path(__file__).resolve().parent.parent / "deploy/polkit/50-regalia-kms-pcscd.rules").read_text()
# Debian's own rule file (polkitd 126): who is an administrator. It grants nothing by itself. The
# probe knows the distribution's files by digest; this stand-in's digest is put in its place below.
DEBIAN_DEFAULT_RULE = 'polkit.addAdminRule(function(action, subject) {\n    return ["unix-group:sudo"];\n});\n'
REAL_KNOWN_RULES_FILES = dict(os_probe.KNOWN_RULES_FILES)
os_probe.KNOWN_RULES_FILES["/usr/share/polkit-1/rules.d/50-default.rules"] = hashlib.sha256(DEBIAN_DEFAULT_RULE.encode()).hexdigest()


def exec_start(arguments="-config " + CONFIG, load="loaded"):
    """What `systemctl show -p ExecStart,LoadState` prints for the shipped unit (systemd 257)."""
    binary = "/usr/sbin/regalia-kms"
    return ("ExecStart={ path=%s ; argv[]=%s %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; "
            "code=(null) ; status=0/0 }\nLoadState=%s\n" % (binary, binary, arguments, load))


def exec_records(argvs, load="loaded"):
    """What `systemctl show -p ExecStart,LoadState` prints for a unit whose ExecStart is several
    commands (a drop-in adds one): one `{ path=... ; argv[]=... }` record per command, in order.
    `argvs` may also be the whole `ExecStart=` value verbatim (an unterminated record: one systemd
    could not close), with LoadState kept on its own line either way."""
    if isinstance(argvs, str):
        return argvs + "\nLoadState=" + load + "\n"
    binary = "/usr/sbin/regalia-kms"
    records = "".join("{ path=%s ; argv[]=%s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; "
                      "code=(null) ; status=0/0 } " % (binary, command) for command in argvs)
    return "ExecStart=" + records + "\nLoadState=" + load + "\n"
# What `systemctl show` prints for a unit that sets none of this (measured, systemd 257).
UNSET_BOUNDING_SET = ("cap_chown cap_dac_override cap_dac_read_search cap_fowner cap_fsetid cap_kill cap_setgid "
                      "cap_setuid cap_setpcap cap_linux_immutable cap_net_bind_service cap_net_broadcast cap_net_admin "
                      "cap_net_raw cap_ipc_lock cap_ipc_owner cap_sys_module cap_sys_rawio cap_sys_chroot cap_sys_ptrace "
                      "cap_sys_pacct cap_sys_admin cap_sys_boot cap_sys_nice cap_sys_resource cap_sys_time "
                      "cap_sys_tty_config cap_mknod cap_lease cap_audit_write cap_audit_control cap_setfcap "
                      "cap_mac_override cap_mac_admin cap_syslog cap_wake_alarm cap_block_suspend cap_audit_read "
                      "cap_perfmon cap_bpf cap_checkpoint_restore")


def show(**properties):
    return "".join(f"{k}={v}\n" for k, v in properties.items())


def hardened_sandbox(**changed):
    props = dict(ProtectSystem="strict", ProtectHome="yes", PrivateTmp="yes", ProtectKernelTunables="yes",
                 ProtectKernelModules="yes", ProtectKernelLogs="yes", ProtectControlGroups="yes",
                 RestrictSUIDSGID="yes", LockPersonality="yes", LoadState="loaded")
    props.update(changed)
    return show(**props)


def proc_status(**changed):
    caps = dict(CapInh="0000000000000000", CapPrm="0000000000000000", CapEff="0000000000000000",
                CapBnd="0000000000000000", CapAmb="0000000000000000")
    caps.update(changed)
    return ("Name:\tregalia-kms\nUid:\t995\t995\t995\t995\nGid:\t995\t995\t995\t995\nGroups:\t994 \n"
            + "".join(f"{k}:\t{v}\n" for k, v in caps.items()))


# The KMS daemon (pid 20) and the bootstrap process, regalia-sync (pid 40), each as its own user (regalia-kms-r1s.5)
KMS_IDENTITY = ("systemctl", "show", os_probe.SERVICE, "-p", "User,MainPID,LoadState")
SYNC_IDENTITY = ("systemctl", "show", os_probe.BOOTSTRAP_SERVICE, "-p", "User,MainPID,LoadState")
KMS_USER = ("getent", "passwd", "regalia-kms")
SYNC_USER = ("getent", "passwd", "regalia-sync")


def sync_status(uid="990", gid="990", groups="106 993"):
    return "Name:\tpython3\nUid:\t%s\t%s\t%s\t%s\nGid:\t%s\t%s\t%s\t%s\nGroups:\t%s \n" % ((uid,) * 4 + (gid,) * 4 + (groups,))


INTERFACES = ("all", "default", "lo", "eno1", "wg-svc")


def sysctl_paths(key, interface=None):
    """The /proc/sys files a baseline key names on the fake host: one, or with "*" one per interface (or only the one given)."""
    if "*" not in key:
        return ["/proc/sys/" + key.replace(".", "/")]
    head, tail = key.split(".*.")
    return ["/proc/sys/%s/%s/%s" % (head.replace(".", "/"), i, tail.replace(".", "/")) for i in INTERFACES if interface in (None, i)]


def sysctl_path(key):
    return sysctl_paths(key, "eno1")[0]


# sshd_absent (q-20: ABSENT; regalia-kms-r1s.12)
USR_HASH = "a" * 64
VERITY_STATUS = (
    "/dev/mapper/usr is active and is in use.\n"
    "  type:        VERITY\n"
    "  status:      verified\n"
    "  hash type:   1\n"
    "  data block:  4096\n"
    "  hash block:  4096\n"
    "  hash name:   sha256\n"
    "  mode:        readonly\n"
    f"  root hash:   {USR_HASH}\n"
)
# A clean production host's mounts: the image's own, and what systemd and the kernel mount on every boot. No hugetlbfs:
# the image masks systemd's dev-hugepages.mount (units-enabled.txt, [masked]). binfmt_misc's autofs has its own case.
MOUNTINFO_CLEAN = (
    "22 1 0:20 / / rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "23 22 254:0 / /usr ro,relatime - erofs /dev/mapper/usr ro\n"
    "24 22 254:1 / /var rw,noexec,nosuid,nodev - ext4 /dev/mapper/regalia-root rw\n"
    "25 22 0:21 / /run rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "26 22 0:22 / /tmp rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "28 22 0:5 / /dev rw,nosuid,noexec - devtmpfs udev rw\n"
    "31 28 0:26 / /dev/shm rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "29 22 0:24 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
    "30 22 0:25 / /sys rw,nosuid,nodev,noexec - sysfs sysfs rw\n"
    "32 28 0:27 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw\n"
    "33 28 0:28 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw\n"
    "34 25 0:29 / /run/lock rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw\n"  # Debian 13's own run-lock.mount: already noexec with a 5 MiB size, so the image ships nothing for it
    # (the probe does not read the size option, which is why the line shows none)
    "35 22 8:1 / /efi rw,nosuid,nodev,noexec,relatime - vfat /dev/sda1 rw\n"
    "36 30 0:6 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime - securityfs securityfs rw\n"
    "37 30 0:30 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw\n"
    "38 30 0:31 / /sys/fs/pstore rw,nosuid,nodev,noexec,relatime - pstore pstore rw\n"
    "39 30 0:32 / /sys/firmware/efi/efivars rw,nosuid,nodev,noexec,relatime - efivarfs efivarfs rw\n"
    "40 30 0:33 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime - bpf bpf rw\n"
    "41 30 0:7 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime - debugfs debugfs rw\n"
    "42 30 0:12 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime - tracefs tracefs rw\n"
    "43 30 0:34 / /sys/fs/fuse/connections rw,nosuid,nodev,noexec,relatime - fusectl fusectl rw\n"
    "44 30 0:35 / /sys/kernel/config rw,nosuid,nodev,noexec,relatime - configfs configfs rw\n"
)
DPKG_STATUS_CLEAN = (
    "Package: python3\nStatus: install ok installed\nVersion: 3.13.5-1\n\n"
    "Package: nftables\nStatus: install ok installed\nVersion: 1.1.3-1\n"
)
SITE_JSON_CLEAN = (ROOT / "deploy/baremetal/site.example.json").read_text(encoding="utf-8")
LISTENERS = ("ss", "-Hltnu")
LISTENERS_LTNU = LISTENERS
# (device, inode) of the namespaces, as stat on /proc/<pid>/ns/ gives them; the first PID namespace's inode is the kernel's constant
ROOT_NETNS = (4, 4026531840)
ROOT_PIDNS = (4, 4026531836)
ROOT_MNTNS = (4, 4026531841)
# device-mapper's own "usr", as sysfs holds it: the reference the /usr mount is compared with
USR_DM = "/sys/class/block/dm-0"
USR_DM_UUID = "CRYPT-VERITY-86660e1405580546b4e93197b6217a49c80a356a4d2c90057188b9c8d6d6e562"
APPROVED = "m1-" + "A" * 29
PROC_TCP_HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
# the same listeners as NO_SSH_LISTENING, as /proc/net/tcp holds them (192.0.2.10 is 0A0200C0 little-endian; 8443 is 20FB, 2380 is 094C)
PROC_TCP = (PROC_TCP_HEAD + "   0: 0A0200C0:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   995        0 101 1\n"
            "   1: 0A0200C0:238C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 102 1\n"
            "   2: 0100007F:094C 00000000:0000 0A 00000000:00000000 00:00000000 00000000   990        0 103 1\n"
            "   3: 0A0200C0:20FB 0B0200C0:D431 01 00000000:00000000 00:00000000 00000000   995        0 104 1\n")
# /proc/net/tcp6 names its remote column remote_address (net/ipv6/tcp_ipv6.c), not tcp's rem_address
PROC_TCP6_HEAD = ("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when "
                  "retrnsmt   uid  timeout inode\n")
PROC_TCP6 = PROC_TCP6_HEAD
# /proc/net/udp and udp6 (net/ipv4/udp.c, net/ipv6/udp.c): the TCP columns, then three more. State 07 is a bound socket
# that receives from anyone; 01 is one connected to a peer, as chronyd's to each time server: a clean host has those.
PROC_UDP_HEAD = ("   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref "
                 "pointer drops\n")
PROC_UDP = PROC_UDP_HEAD + ("  201: 0A0200C0:C001 0B0200C0:007B 01 00000000:00000000 00:00000000 00000000   989        0 201 2 "
                            "0000000000000000 0\n")
PROC_UDP6_HEAD = PROC_TCP6_HEAD.rstrip("\n") + " ref pointer drops\n"
PROC_UDP6 = PROC_UDP6_HEAD
NO_SSH_LISTENING = ("tcp   LISTEN 0      4096   192.0.2.10:8443   0.0.0.0:*\n"
                    "tcp   LISTEN 0      4096   192.0.2.10:9100   0.0.0.0:*\n"
                    "tcp   LISTEN 0      4096   127.0.0.1:2380    0.0.0.0:*\n")
NO_SSH_LISTENING_LTNU = NO_SSH_LISTENING


def stat_file(kind="regular file", path="/usr/sbin/sshd"):
    return lambda g: g.present.__setitem__(path, kind)


class FakeHost:
    """A hardened KMS host by default; each test breaks exactly one thing and asks for the verdict."""

    def __init__(self):
        self.files = {
            "/proc/sys/fs/suid_dumpable": "0\n",
            "/proc/sys/kernel/core_pattern": "|/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n",
            "/proc/cmdline": f"BOOT_IMAGE=/vmlinuz root=tmpfs usrhash={USR_HASH} ro quiet\n",
            "/proc/self/mountinfo": MOUNTINFO_CLEAN,
            "/usr/lib/sysimage/dpkg/status": DPKG_STATUS_CLEAN,
            "/etc/regalia/site.json": SITE_JSON_CLEAN,
            "/proc/swaps": "Filename\tType\tSize\tUsed\tPriority\n",
            "/sys/module/apparmor/parameters/enabled": "Y\n",
            "/proc/20/status": proc_status(),
            # The running daemon's own start time, as the kernel prints it (read() writes the ticks in: field 22)
            "/proc/20/stat": "20 (regalia-kms) S",
            "/proc/30/status": "Name:\tpython3\nUid:\t991\t991\t991\t991\nGid:\t991\t991\t991\t991\n",
            "/proc/20/attr/apparmor/current": "regalia-kms (enforce)\n",
            CONFIG: json.dumps(ADMISSION),
            os_probe.PCSCD_RULE_PATH: SHIPPED_PCSCD_RULE,
            "/usr/share/polkit-1/rules.d/50-default.rules": DEBIAN_DEFAULT_RULE,
            "/proc/40/status": sync_status(),
            "/proc/net/tcp": PROC_TCP,
            "/proc/net/tcp6": PROC_TCP6,
            "/proc/net/udp": PROC_UDP,
            "/proc/net/udp6": PROC_UDP6,
            "/sys/class/block/dm-0/dm/name": "usr\n",
            "/sys/class/block/dm-0/dm/uuid": USR_DM_UUID + "\n",
            "/sys/class/block/dm-0/dev": "254:0\n",
            # pid 99's own netns, for the tests that give it one: a connected TCP and a connected UDP socket, and no
            # listener. A test plants what it plants there.
            "/proc/99/net/tcp": (PROC_TCP_HEAD
                                 + "   0: 0A0200C0:20FB 0B0200C0:D431 01 00000000:00000000 00:00000000 00000000   995        0 104 1\n"),
            "/proc/99/net/tcp6": PROC_TCP6,
            "/proc/99/net/udp": PROC_UDP,
            "/proc/99/net/udp6": PROC_UDP6,
            # The running daemon's own process: its argv is what the kernel kept for it, NUL-separated
            # (the -config word is one word, space or no), and its binary is what its pid runs.
            "/proc/20/cmdline": "/usr/sbin/regalia-kms\x00-config\x00" + CONFIG + "\x00",
        }
        # the kernel as the image's sysctl.d leaves it (the kernel writes each value with a newline)
        for key, value in os_probe.SYSCTL_BASELINE.items():
            for path in sysctl_paths(key):
                self.files[path] = value + "\n"
        # the KMS rule is the image's, beside the distribution's (regalia-kms-r1s.9); /etc's rules directory is empty
        self.dirs = {"/etc/polkit-1/rules.d": [], "/usr/share/polkit-1/rules.d": ["50-default.rules", "50-regalia-kms-pcscd.rules"],
                     "/run/polkit-1/rules.d": [], "/usr/local/share/polkit-1/rules.d": [],
                     "/proc/sys/net/ipv4/conf": list(INTERFACES), "/proc/sys/net/ipv6/conf": list(INTERFACES),
                     "/proc": ["1", "20", "40", "self"],
                     "/sys/class/block": ["dm-0"]}      # device-mapper's one device: the /usr verity device
        self.unlistable = set()
        self.commands = {
            ("systemctl", "show", os_probe.SERVICE, "-p", "LimitCORE,LoadState"): "LimitCORE=0\nLoadState=loaded\n",
            ("systemctl", "show", os_probe.SERVICE, "-p", "User,NoNewPrivileges,LoadState"):
                "User=regalia-kms\nNoNewPrivileges=yes\nLoadState=loaded\n",
            SANDBOX_SHOW: hardened_sandbox(),
            CAPS_SHOW: show(CapabilityBoundingSet="", AmbientCapabilities="", LoadState="loaded"),
            PID_SHOW: "MainPID=20\n",
            RULE_STAT: "0 644\n",
            MAINPID_VALUE: "20\n",
            ("pkcheck", "--action-id", "org.debian.pcsc-lite.access_pcsc", "--process", "20"): "",
            ("pkcheck", "--action-id", "org.debian.pcsc-lite.access_card", "--process", "20"): "",
            EXEC_SHOW: exec_start(),
            LEASE_SHOW: show(User="regalia-admission", NoNewPrivileges="yes", CapabilityBoundingSet="", MainPID="30", LoadState="loaded"),
            LEASE_USER: "regalia-admission:x:991:991:Regalia KMS runtime admission:/var/lib/regalia-admission:/usr/sbin/nologin\n",
            KMS_IDENTITY: show(User="regalia-kms", MainPID="20", LoadState="loaded"),
            ETCD_SHOW: show(ActiveState="active", LoadState="loaded"),
            ETCD_GROUP: "regalia-etcd-client:x:994:\n",
            SYNC_IDENTITY: show(User="regalia-sync", MainPID="40", LoadState="loaded"),
            KMS_USER: "regalia-kms:x:995:995:Regalia KMS daemon:/var/lib/regalia-kms:/usr/sbin/nologin\n",
            SYNC_USER: "regalia-sync:x:990:990:Regalia KMS three-site transport:/var/lib/regalia-sync:/usr/sbin/nologin\n",
            ("systemd-analyze", "cat-config", "systemd/coredump.conf"): "[Coredump]\n#Storage=external\nStorage=none\n",
            ("systemd-analyze", "cat-config", "systemd/sleep.conf"): "[Sleep]\n",
            # The real layout (measured with pcsc_scan): the server endpoint carries the socket path,
            # the client endpoint shows `*` and is found by inode.
            ("ss", "-xpn"): 'u_str ESTAB 0 0 /run/pcscd/pcscd.comm 111 * 222 users:(("pcscd",pid=10,fd=5))\n'
                            'u_str ESTAB 0 0 * 222 * 111 users:(("regalia-kms",pid=20,fd=9))\n',
            # no remote-shell server: allowlisted listeners, verity /usr, single netns
            LISTENERS: NO_SSH_LISTENING,
            ("veritysetup", "status", "usr"): VERITY_STATUS,
            ("ip", "netns", "list"): "",
        }
        self.present = {}                           # path -> what lstat says it is
        self.lookup_errors = {}                     # path -> the errno its lstat fails with
        for directory in os_probe.POLKIT_RULE_DIRECTORIES:
            self.commands[("test", "-d", directory)] = ""
            self.commands[("test", "-e", directory)] = ""
            self.commands[("stat", "-L", "-c", "%u %a", directory)] = "0 755\n"
            self.commands[("stat", "-L", "-c", "%u %a", os.path.dirname(directory))] = "0 755\n"
        self.links = {"/proc/20/exe": "/usr/sbin/regalia-kms", "/proc/10/exe": "/usr/sbin/pcscd"}
        self.namespaces = {"/proc/1/ns/net": ROOT_NETNS, "/proc/self/ns/net": ROOT_NETNS,
                           "/proc/20/ns/net": ROOT_NETNS, "/proc/40/ns/net": ROOT_NETNS,
                           "/proc/1/ns/pid": ROOT_PIDNS, "/proc/self/ns/pid": ROOT_PIDNS,
                           "/proc/1/ns/mnt": ROOT_MNTNS, "/proc/self/ns/mnt": ROOT_MNTNS}
        # what the ceremony approved, or the exception its verification raises (the real one: tests/test_baremetal_approved_usrhash.py)
        self.approved = (APPROVED, {USR_HASH})
        # the anchored manifest's profile, etcd's configuration passing under it, or the exception (tests/test_baremetal_approved_usrhash.py)
        self.etcd_profile = "single-node"
        # When the configuration was last modified and last changed: long before the daemon started. And where each path
        # leads: to itself, unless a test makes it a link.
        self.config_times = [1763990000 * 10**9, 1763990000 * 10**9]
        self.realpaths = {}
        # When systemd says it started the daemon, and the program image's auxv, per read as the MainPID is
        self.started = STARTED
        self.auxv = b"\x19\x00\x00\x00\x00\x00\x00\x00\x39\xf1\xff\xff\xfc\x7f\x00\x00"
        for target in os_probe.HIBERNATING_TARGETS:
            self.commands[("systemctl", "is-enabled", target)] = "masked\n"
        self.installed = set()
        # The daemon's MainPID as each read of the unit sees it: one value, or a list that moves on each
        # read, so a read that asks twice sees the daemon restart between the two.
        self.pid = "20"
        # The daemon's command line as each read of /proc/<pid>/cmdline sees it: the bytes the kernel
        # holds by default, a str (encoded UTF-8) or bytes set by a test, or a list that moves on each
        # read, so a read that asks twice sees a re-exec between the two. Bytes are what the decode
        # path is tested on: b"\xff" is a word no UTF-8 can hold, which the host's str cannot name.
        self.cmdline = None
        # The daemon's start time as each read of /proc/<pid>/stat sees it, in clock ticks: one value,
        # or a list that moves on each read, so a read that asks twice sees a different process instance
        # than the one it paired the command line with. None is the field the kernel did not give.
        self.stat_ticks = "100"
        self._settled = {}

    def _next(self, value, name):
        """One scripted value, per read: a steady value, or a list that moves on each read and SETTLES
        on its last spent value once it is spent, so an extra read never raises: a probe that asks
        MainPID where this host has not scripted a move reads the last scripted value, and a test that
        broke the read count fails on the verdict, not on an IndexError."""
        if not isinstance(value, list):
            return value
        if value:
            self._settled[name] = value.pop(0)
        return self._settled[name]

    def _main_pid(self):
        return str(self._next(self.pid, "pid"))

    def read(self, path):
        if path == "/proc/20/stat" and path in self.files:
            # The daemon's start time, per read: the stored file is a placeholder for its shape, and
            # the ticks field (22, after the last ')') is what the test scripts, one per read. The
            # fields are numbered from 1 at the pid, so field 22 is the 20th token after the ')'.
            ticks = self._next(self.stat_ticks, "stat")
            if ticks is None:
                return None
            return ("20 (regalia-kms) S 1 20 20 0 -1 4194560 0 0 0 0 0 0 0 0 0 0 20 0 %s "
                    "0 1 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0\n" % ticks)
        return self.files.get(path)

    def listdir(self, path):
        return list(self.dirs.get(path, []))

    def read_bytes(self, path):
        if path.endswith("/cmdline"):
            # The kernel's bytes, per read: the same bytes each time, or one from a list that moves on
            # each read (a re-exec), or a single str naming bytes a str cannot hold (non-UTF-8). A
            # list settles on its last spent value, as the MainPID does, so an extra read never raises.
            value = self._next(self.cmdline if self.cmdline is not None else self.files.get(path), "cmdline")
            if value is None:
                return None
            return value.encode() if isinstance(value, str) else value
        if path == "/proc/20/auxv":
            return self._next(self.auxv, "auxv")
        text = self.files.get(path)
        return None if text is None else text.encode()

    def run(self, argv):
        if argv[:2] == ["find", "-H"] and argv[2] in self.dirs and argv[2] not in self.unlistable:
            return 0, "".join(name + "\n" for name in self.dirs[argv[2]] if name.endswith(".rules"))
        out = self.commands.get(tuple(argv))
        if tuple(argv) == PID_SHOW:
            # the unit's MainPID, per read: a daemon can restart between two reads of the same property
            return (0, out.replace("MainPID=20", "MainPID=" + self._main_pid())) if out is not None else (1, "")
        if tuple(argv) == MAIN_SHOW:
            # the same MainPID, with the start systemd recorded for it
            out = self.commands.get(PID_SHOW)
            return (0, out.replace("MainPID=20", "MainPID=" + self._main_pid())
                    + "ExecMainStartTimestamp=%s\n" % self._next(self.started, "started")) if out is not None else (1, "")
        return (0, out) if out is not None else (1, "")

    def which(self, tool):
        return f"/usr/bin/{tool}" if tool in self.installed else None

    def readlink(self, path):
        return self._next(self.links.get(path), "link " + path)

    def lookup(self, path):
        if path in self.lookup_errors:
            return "error", self.lookup_errors[path]
        if path in self.present:
            return "present", self.present[path]
        # a tool which() finds on PATH is a file there: the two views of one fake host must agree
        if path.startswith("/usr/bin/") and path[len("/usr/bin/"):] in self.installed:
            return "present", "regular file"
        return ("present", "regular file") if path in self.files else ("missing", None)

    def entries(self, path):
        return None if path in self.unlistable else sorted(self.dirs.get(path, []))

    def namespace(self, path):
        return self.namespaces.get(path)

    def approved_usrhashes(self, config):
        if isinstance(self.approved, Exception):
            raise self.approved
        return self.approved

    def etcd_configured(self, config):
        assert config == "/etc/regalia/node.json", config
        if isinstance(self.etcd_profile, Exception):
            raise self.etcd_profile
        return self.etcd_profile

    def realpath(self, path):
        return self.realpaths.get(path, path)

    def file_stamp(self, path):
        # the same file, with the times above, for every file this host carries; a list of times moves on each read
        if path not in self.files:
            return None
        times = self._next(self.config_times, "times") if isinstance(self.config_times[0], tuple) else self.config_times
        return os_probe.FileStamp(1, 2, *times)


def add_pcscd_client(host, inode, name, pid, exe):
    server = str(900 + inode)
    host.commands[("ss", "-xpn")] += (
        f'u_str ESTAB 0 0 /run/pcscd/pcscd.comm {server} * {inode} users:(("pcscd",pid=10,fd=7))\n'
        f'u_str ESTAB 0 0 * {inode} * {server} users:(("{name}",pid={pid},fd=3))\n')
    if exe:
        host.links[f"/proc/{pid}/exe"] = exe


class OSProbeTests(unittest.TestCase):
    def verdict(self, host, control):
        return measure(host)[control]["value"]

    def test_a_hardened_host_passes_every_measured_control(self):
        results = measure(FakeHost())
        self.assertEqual({k: v["value"] for k, v in results.items()}, {k: True for k in os_probe.MEASURED})

    def test_each_control_fails_on_the_one_thing_that_breaks_it(self):
        cases = {
            "core_dumps_disabled": [
                lambda g: g.commands.__setitem__(("systemctl", "show", os_probe.SERVICE, "-p", "LimitCORE,LoadState"),
                                                 "LimitCORE=infinity\nLoadState=loaded\n"),
                lambda g: g.files.__setitem__("/proc/sys/fs/suid_dumpable", "2\n"),
                lambda g: g.commands.__setitem__(("systemd-analyze", "cat-config", "systemd/coredump.conf"), "[Coredump]\n"),
                # A Storage=none systemd ignores, because it is outside [Coredump].
                lambda g: g.commands.__setitem__(("systemd-analyze", "cat-config", "systemd/coredump.conf"),
                                                 "[Coredump]\nStorage=external\n[Other]\nStorage=none\n"),
                # The kernel ignores LimitCORE for ANY pipe: an unknown handler gets the memory.
                lambda g: g.files.__setitem__("/proc/sys/kernel/core_pattern", "|/usr/share/apport/apport %p %s\n"),
                lambda g: g.commands.__setitem__(("systemctl", "show", os_probe.SERVICE, "-p", "LimitCORE,LoadState"),
                                                 "LimitCORE=0\nLoadState=not-found\n"),
            ],
            "hibernation_disabled": [
                lambda g: g.files.__setitem__("/proc/cmdline", g.files["/proc/cmdline"].strip() + " resume=/dev/sda2\n"),
                lambda g: g.commands.__setitem__(("systemctl", "is-enabled", "hybrid-sleep.target"), "static\n"),
            ],
            "swap_disabled_or_encrypted": [
                lambda g: g.files.__setitem__("/proc/swaps", "Filename\tType\n/dev/sda2 partition 1 0 -2\n"),
                lambda g: g.files.__setitem__("/proc/swaps", "Filename\tType\n/swapfile file 1 0 -2\n"),
                lambda g: g.files.pop("/proc/swaps"),
            ],
            "kms_service_unprivileged": [
                lambda g: g.commands.__setitem__(("systemctl", "show", os_probe.SERVICE, "-p", "User,NoNewPrivileges,LoadState"),
                                                 "User=\nNoNewPrivileges=yes\nLoadState=loaded\n"),
                lambda g: g.commands.__setitem__(("systemctl", "show", os_probe.SERVICE, "-p", "User,NoNewPrivileges,LoadState"),
                                                 "User=regalia-kms\nNoNewPrivileges=no\nLoadState=loaded\n"),
            ],
        }
        for control, breakers in cases.items():
            for index, breaker in enumerate(breakers):
                with self.subTest(control=control, case=index):
                    host = FakeHost()
                    breaker(host)
                    self.assertFalse(self.verdict(host, control), measure(host)[control]["why"])
                    # One broken thing breaks one control, not the whole report.
                    others = {k: v["value"] for k, v in measure(host).items() if k != control}
                    self.assertTrue(all(others.values()), others)

    def test_each_hardening_item_fails_its_own_control_and_no_other(self):
        """regalia-kms-r1s.5: one broken item, one failing control (the #89 pattern), and never a silent pass."""
        def setting(key, value):
            return lambda g: g.files.__setitem__(sysctl_path(key), value)

        def unit(command, **props):
            base = dict(User="regalia-kms", MainPID="20", LoadState="loaded") if command == KMS_IDENTITY else \
                dict(User="regalia-sync", MainPID="40", LoadState="loaded")
            base.update(props)
            return lambda g: g.commands.__setitem__(command, show(**base))

        sysctl = []
        for key, value in os_probe.SYSCTL_BASELINE.items():
            # each setting alone, at another value, and unreadable (a kernel without it)
            other = "1" if value == "0" else "0"
            sysctl += [setting(key, other + "\n"), (lambda k: lambda g: g.files.pop(sysctl_path(k)))(key)]
            if "*" in key:
                # an interface that already existed keeps what it was made with: "all" and "default" right is not enough
                sysctl += [(lambda k, o: lambda g: g.files.__setitem__(sysctl_paths(k, "lo")[0], o + "\n"))(key, other),
                           (lambda k, o: lambda g: g.files.__setitem__(sysctl_paths(k, "all")[0], o + "\n"))(key, other)]
        # a conf directory that does not list "all" and "default" is not the kernel's: nothing was measured
        sysctl += [lambda g: g.dirs.__setitem__("/proc/sys/net/ipv4/conf", []),
                   lambda g: g.dirs.__setitem__("/proc/sys/net/ipv6/conf", ["lo", "eno1"])]
        cases = {
            "kernel_sysctl_baseline": sysctl,
            "bootstrap_and_kms_users_separate": [
                # the two services as one user, by name or by uid
                # (the kernel agreeing with each: these fail on the users, not on a process that is not theirs)
                lambda g: (unit(SYNC_IDENTITY, User="regalia-kms", MainPID="40")(g),
                           g.files.__setitem__("/proc/40/status", sync_status(uid="995", gid="995", groups=""))),
                lambda g: (g.commands.__setitem__(SYNC_USER, "regalia-sync:x:995:990::/:/usr/sbin/nologin\n"),
                           g.files.__setitem__("/proc/40/status", sync_status(uid="995"))),
                # one primary group for both
                lambda g: g.commands.__setitem__(SYNC_USER, "regalia-sync:x:990:995::/:/usr/sbin/nologin\n"),
                # each process holding the other's group
                lambda g: g.files.__setitem__("/proc/20/status", proc_status().replace("Groups:\t994 \n", "Groups:\t990 994 \n")),
                lambda g: g.files.__setitem__("/proc/40/status", sync_status(groups="106 995")),
                # either one as root, or with no user, or a user the host does not know
                unit(SYNC_IDENTITY, User=""), unit(SYNC_IDENTITY, User="root"), unit(KMS_IDENTITY, User="root"),
                lambda g: g.commands.pop(SYNC_USER),
                lambda g: g.commands.__setitem__(SYNC_USER, "regalia-sync:x:0:990::/:/usr/sbin/nologin\n"),
                # either one not loaded or not running: its user cannot be read from the kernel
                unit(SYNC_IDENTITY, LoadState="not-found"), unit(SYNC_IDENTITY, MainPID="0"), unit(KMS_IDENTITY, MainPID=""),
                # the kernel's uids are not the unit's user (started before the unit changed, or setuid)
                lambda g: g.files.__setitem__("/proc/40/status", sync_status(uid="995")),
                lambda g: g.files.__setitem__("/proc/40/status", sync_status().replace("Uid:\t990\t990\t990\t990", "Uid:\t990\t0\t990\t990")),
                lambda g: g.files.__setitem__("/proc/40/status", "Name:\tpython3\nUid:\t990\t990\t990\t990\n"),
                # both started under one Group= other than their users' own (the accounts stay 995 and 990): the kernel's
                # gids decide, not passwd
                lambda g: (g.files.__setitem__("/proc/20/status", proc_status().replace("Gid:\t995\t995\t995\t995", "Gid:\t123\t123\t123\t123")),
                           g.files.__setitem__("/proc/40/status", sync_status(gid="123"))),
                # one of them only, or a saved gid left behind
                lambda g: g.files.__setitem__("/proc/40/status", sync_status(gid="123")),
                lambda g: g.files.__setitem__("/proc/40/status", sync_status().replace("Gid:\t990\t990\t990\t990", "Gid:\t990\t990\t995\t990")),
            ],
        }
        for control, breakers in cases.items():
            for index, breaker in enumerate(breakers):
                with self.subTest(control=control, case=index):
                    host = FakeHost()
                    breaker(host)
                    results = measure(host)
                    self.assertFalse(results[control]["value"], results[control]["why"])
                    others = {k: v["value"] for k, v in results.items() if k != control}
                    self.assertTrue(all(others.values()), others)
        # every difference is named, not the first one only
        host = FakeHost()
        host.files[sysctl_path("kernel.kptr_restrict")] = "0\n"
        host.files.pop(sysctl_path("kernel.kexec_load_disabled"))
        value, why = os_probe.PROBES["kernel_sysctl_baseline"](host)
        self.assertFalse(value)
        self.assertIn("kernel.kptr_restrict='0' (want 2)", why)
        host.files[sysctl_paths("net.ipv4.conf.*.accept_redirects", "wg-svc")[0]] = "1\n"
        self.assertIn("net.ipv4.conf.wg-svc.accept_redirects='1' (want 0)", os_probe.PROBES["kernel_sysctl_baseline"](host)[1])
        self.assertIn("kernel.kexec_load_disabled cannot be read", why)
        # a value is compared as the kernel prints it: tabs between the numbers of a multi-value setting are one space
        self.assertEqual(os_probe.SYSCTL_BASELINE["kernel.yama.ptrace_scope"], "2")

    def test_the_alternatives_that_are_also_hardened(self):
        host = FakeHost()
        for target in os_probe.HIBERNATING_TARGETS:
            host.commands[("systemctl", "is-enabled", target)] = "static\n"
        host.commands[("systemd-analyze", "cat-config", "systemd/sleep.conf")] = \
            "[Sleep]\nAllowHibernation=no\nAllowHybridSleep=no\nAllowSuspendThenHibernate=no\n"
        self.assertTrue(self.verdict(host, "hibernation_disabled"))
        host.commands[("systemd-analyze", "cat-config", "systemd/sleep.conf")] = \
            "[Sleep]\n[Other]\nAllowHibernation=no\nAllowHybridSleep=no\nAllowSuspendThenHibernate=no\n"
        self.assertFalse(self.verdict(host, "hibernation_disabled"), "keys outside [Sleep] are ignored by systemd")

        host = FakeHost()
        host.files["/proc/sys/kernel/core_pattern"] = "core\n"
        host.commands.pop(("systemd-analyze", "cat-config", "systemd/coredump.conf"))
        self.assertTrue(self.verdict(host, "core_dumps_disabled"), "a non-piped pattern relies on LimitCORE=0")

        host = FakeHost()
        host.files["/proc/swaps"] = "Filename\tType\n/dev/dm-3 partition 1 0 -2\n"
        host.files["/sys/class/block/dm-3/dm/uuid"] = "CRYPT-PLAIN-swap\n"
        self.assertTrue(self.verdict(host, "swap_disabled_or_encrypted"))
        host.files["/sys/class/block/dm-3/dm/uuid"] = "LVM-abcdef\n"
        self.assertFalse(self.verdict(host, "swap_disabled_or_encrypted"), "a plain LVM volume is not encrypted")

    def test_a_hardened_unit_passes_every_sandbox_control(self):
        results = measure_sandbox(FakeHost())
        self.assertEqual({k: v["value"] for k, v in results.items()}, {k: True for k in SANDBOX}, results)
        self.assertIn("allowed: none", results["kms_capabilities_minimal"]["why"])
        self.assertIn("'regalia-kms' in enforce mode", results["kms_apparmor_enforced"]["why"])

    def test_the_profile_stacked_on_unconfined_is_the_profile(self):
        # systemd 259 (ubuntu-26.04) labels a User= service this way; enforce still refuses what the
        # profile denies (regalia-kms#548)
        for label in ("regalia-kms//&unconfined (enforce)\n", "unconfined//&regalia-kms (enforce)\n"):
            with self.subTest(label=label):
                host = FakeHost()
                host.files["/proc/20/attr/apparmor/current"] = label
                results = measure_sandbox(host)
                self.assertTrue(results["kms_apparmor_enforced"]["value"], results["kms_apparmor_enforced"]["why"])

    def test_each_sandbox_control_fails_on_the_one_thing_that_breaks_it(self):
        def sandbox(**changed):
            return lambda g: g.commands.__setitem__(SANDBOX_SHOW, hardened_sandbox(**changed))

        def caps(**changed):
            props = dict(CapabilityBoundingSet="", AmbientCapabilities="", LoadState="loaded")
            props.update(changed)
            return lambda g: g.commands.__setitem__(CAPS_SHOW, show(**props))

        def label(text):
            return lambda g: g.files.__setitem__("/proc/20/attr/apparmor/current", text)

        cases = {
            "kms_service_sandboxed": [
                # Each property alone, at the value a unit that never set it reports.
                sandbox(ProtectSystem="no"), sandbox(ProtectHome="no"), sandbox(PrivateTmp="no"),
                sandbox(ProtectKernelTunables="no"), sandbox(ProtectKernelModules="no"),
                sandbox(ProtectKernelLogs="no"), sandbox(ProtectControlGroups="no"),
                sandbox(RestrictSUIDSGID="no"), sandbox(LockPersonality="no"),
                # Weaker settings that still read as "set".
                sandbox(ProtectSystem="full"), sandbox(ProtectSystem="yes"), sandbox(ProtectHome="read-only"),
                sandbox(LoadState="not-found"),
                # A systemd too old to know a property prints nothing for it.
                lambda g: g.commands.__setitem__(SANDBOX_SHOW, hardened_sandbox().replace("LockPersonality=yes\n", "")),
            ],
            "kms_capabilities_minimal": [
                caps(CapabilityBoundingSet=UNSET_BOUNDING_SET),
                caps(CapabilityBoundingSet="cap_net_bind_service"),
                caps(AmbientCapabilities="cap_net_bind_service"),
                caps(LoadState="not-found"),
                lambda g: g.commands.__setitem__(CAPS_SHOW, "AmbientCapabilities=\nLoadState=loaded\n"),
                # The unit file is right but the process was started before it was: the kernel's view wins.
                lambda g: g.files.__setitem__("/proc/20/status", proc_status(CapBnd="000001ffffffffff")),
                lambda g: g.files.__setitem__("/proc/20/status", proc_status(CapEff="0000000000000400")),
                lambda g: g.files.__setitem__("/proc/20/status", proc_status(CapAmb="0000000000000400")),
                lambda g: g.files.__setitem__("/proc/20/status", "".join(
                    line + "\n" for line in proc_status().splitlines() if not line.startswith("Cap"))),
                lambda g: g.files.pop("/proc/20/status"),
            ],
            "kms_apparmor_enforced": [
                lambda g: g.files.__setitem__("/sys/module/apparmor/parameters/enabled", "N\n"),
                lambda g: g.files.pop("/sys/module/apparmor/parameters/enabled"),
                label("unconfined\n"), label("regalia-kms (complain)\n"), label("regalia-kms (kill)\n"),
                label("unconfined (enforce)\n"), label(""),
                # in enforce mode, but not the profile: another, a stack with another, a child, a namespace's
                label("lax (enforce)\n"), label("regalia-kms//&lax (enforce)\n"), label("lax//&unconfined (enforce)\n"),
                label("regalia-kms//null-1 (enforce)\n"), label(":e2e:regalia-kms (enforce)\n"),
                label("regalia-kms//&unconfined (complain)\n"), label("regalia-kms//&unconfined (mixed)\n"),
                lambda g: g.files.pop("/proc/20/attr/apparmor/current"),
            ],
        }
        for control, breakers in cases.items():
            for index, breaker in enumerate(breakers):
                with self.subTest(control=control, case=index):
                    host = FakeHost()
                    breaker(host)
                    results = measure_sandbox(host)
                    self.assertFalse(results[control]["value"], results[control]["why"])
                    others = {k: v["value"] for k, v in results.items() if k != control}
                    self.assertTrue(all(others.values()), others)
                    # And nothing here touches the host-role controls measured beside them, except that a KMS
                    # process status the kernel does not give also hides the daemon's user and its groups.
                    shared = {"bootstrap_and_kms_users_separate", "kms_runtime_admission_required"} if "/proc/20/status" not in host.files else set()
                    self.assertTrue(all(v["value"] for k, v in measure(host).items() if k not in set(SANDBOX) | shared))

    def test_the_daemon_s_own_configuration_must_require_a_runtime_lease(self):
        """kms_runtime_admission_required reads the file the running daemon was started with, which its unit must also name (#74)."""
        results = measure(FakeHost())
        self.assertTrue(results["kms_runtime_admission_required"]["value"])
        self.assertIn("runtime_admission required, node site-a, admission file /run/regalia/admission/admission.json; "
                      "the lease service runs as regalia-admission (uid 991, pid 30)", results["kms_runtime_admission_required"]["why"])
        self.assertIn("the operational state watched through regalia-etcd.service, active on this host's single-node configuration; "
                      "the daemon (pid 20) is in regalia-etcd-client", results["kms_runtime_admission_required"]["why"])

        def config(**changed):
            document = dict(ADMISSION)
            for key, value in changed.items():
                if value is None:
                    document.pop(key)
                else:
                    document[key] = value
            return lambda g: g.files.__setitem__(CONFIG, json.dumps(document))

        def started(arguments, load="loaded"):
            return lambda g: g.commands.__setitem__(EXEC_SHOW, exec_start(arguments, load))
        cases = (
            ("the lab value", 'says runtime_admission "disabled-for-lab": this daemon serves with no runtime lease', config(runtime_admission="disabled-for-lab")),
            ("the setting left out", "does not state runtime_admission \"required\" (it says None)", config(runtime_admission=None)),
            ("another word", "does not state runtime_admission \"required\" (it says 'optional')", config(runtime_admission="optional")),
            ("true instead of the word", "does not state runtime_admission \"required\" (it says True)", config(runtime_admission=True)),
            ("no admission file", "requires runtime admission but lacks runtime_admission_path", config(runtime_admission_path=None)),
            ("an empty node ID", "requires runtime admission but lacks node_id", config(node_id="")),
            ("no boot session file", "requires runtime admission but lacks boot_session_path", config(boot_session_path=None)),
            # #432 (48 on #509): a host judges every admission against regalia-sync's chain, stated, never assumed
            ("no membership chain", "does not judge admissions against the membership chain", config(membership_chain_path=None)),
            ("another chain", "does not judge admissions against the membership chain", config(membership_chain_path="/tmp/chain.json")),
            ("no chain owner", "does not judge admissions against the membership chain", config(membership_chain_owner=None)),
            ("another chain owner", "does not judge admissions against the membership chain", config(membership_chain_owner="root")),
            # regalia-kms-2kmi: with no operational state the daemon publishes no session key and no applied revision, so the
            # lease service never issues a lease: the settings, and what they rest on, on every host
            *(("no " + key, "does not set the operational state as this host has it: %s must be %s" % (key, ADMISSION[key]), config(**{key: None}))
              for key in ("operational_state_endpoint", "operational_state_dir", "session_key_dir")),
            ("a socket etcd does not make", "operational_state_endpoint must be /run/regalia-etcd/client.sock:0",
             config(operational_state_endpoint="/run/regalia-etcd/client.sock")),
            ("a state directory nobody reads", "operational_state_dir must be /run/regalia-state", config(operational_state_dir="/run/other")),
            ("etcd never configured", "etcd's configuration is not this host's: cannot read /etc/regalia/etcd.conf.yml",
             lambda g: setattr(g, "etcd_profile", ValueError("cannot read /etc/regalia/etcd.conf.yml"))),
            ("etcd not started", "regalia-etcd.service is not active (it is 'inactive')",
             lambda g: g.commands.__setitem__(ETCD_SHOW, show(ActiveState="inactive", LoadState="loaded"))),
            ("etcd still starting", "regalia-etcd.service is not active (it is 'activating')",
             lambda g: g.commands.__setitem__(ETCD_SHOW, show(ActiveState="activating", LoadState="loaded"))),
            ("no etcd unit", "regalia-etcd.service is not loaded",
             lambda g: g.commands.__setitem__(ETCD_SHOW, show(ActiveState="inactive", LoadState="not-found"))),
            ("no client group", "there is no group regalia-etcd-client on this host", lambda g: g.commands.pop(ETCD_GROUP)),
            ("a daemon outside the client group", "the running daemon (pid 20) is not in regalia-etcd-client (gid 994)",
             lambda g: g.files.__setitem__("/proc/20/status", proc_status().replace("Groups:\t994 \n", "Groups:\t\n"))),
            ("a daemon in another group", "the running daemon (pid 20) is not in regalia-etcd-client (gid 994)",
             lambda g: g.files.__setitem__("/proc/20/status", proc_status().replace("Groups:\t994 \n", "Groups:\t99 1994 \n"))),
            # #191: the lease service is its own user, as the unit says and as the kernel reports
            ("no lease service user", "requires runtime admission but lacks runtime_admission_owner", config(runtime_admission_owner=None)),
            ("the lease service as root", "runtime_admission_owner is root", config(runtime_admission_owner="root")),
            ("a user this host does not have", "runtime_admission_owner 'regalia-admission' is not a user on this host", lambda g: g.commands.pop(LEASE_USER)),
            ("a user with uid 0", "runtime_admission_owner 'regalia-admission' has uid 0",
             lambda g: g.commands.__setitem__(LEASE_USER, "regalia-admission:x:0:0::/:/usr/sbin/nologin\n")),
            ("the unit runs as root", "regalia-admission.service runs as root, not regalia-admission",
             lambda g: g.commands.__setitem__(LEASE_SHOW, g.commands[LEASE_SHOW].replace("User=regalia-admission", "User=root"))),
            ("the unit names no user", "regalia-admission.service runs as root (no User=)",
             lambda g: g.commands.__setitem__(LEASE_SHOW, g.commands[LEASE_SHOW].replace("User=regalia-admission", "User="))),
            ("the unit lets it gain privileges", "regalia-admission.service has NoNewPrivileges='no'",
             lambda g: g.commands.__setitem__(LEASE_SHOW, g.commands[LEASE_SHOW].replace("NoNewPrivileges=yes", "NoNewPrivileges=no"))),
            ("the unit keeps a capability", "regalia-admission.service has a capability bounding set: cap_net_admin",
             lambda g: g.commands.__setitem__(LEASE_SHOW, g.commands[LEASE_SHOW].replace("CapabilityBoundingSet=", "CapabilityBoundingSet=cap_net_admin"))),
            ("the unit not loaded", "regalia-admission.service is not loaded",
             lambda g: g.commands.__setitem__(LEASE_SHOW, g.commands[LEASE_SHOW].replace("LoadState=loaded", "LoadState=not-found"))),
            ("the lease service not running", "regalia-admission.service is not running",
             lambda g: g.commands.__setitem__(LEASE_SHOW, g.commands[LEASE_SHOW].replace("MainPID=30", "MainPID=0"))),
            ("its process status unreadable", "/proc/30/status has no Uid line", lambda g: g.files.pop("/proc/30/status")),
            ("its process saved uid root", "the running lease service (pid 30) has uids 991 991 0 991",
             lambda g: g.files.__setitem__("/proc/30/status", "Uid:\t991\t991\t0\t991\n")),
            ("its process another user", "the running lease service (pid 30) has uids 992 992 992 992",
             lambda g: g.files.__setitem__("/proc/30/status", "Uid:\t992\t992\t992\t992\n")),
            ("a node ID that is not text", "requires runtime admission but lacks node_id", config(node_id=7)),
            ("a configuration that cannot be read", "cannot read the daemon's configuration " + CONFIG, lambda g: g.files.pop(CONFIG)),
            ("not JSON", CONFIG + " is not valid JSON", lambda g: g.files.__setitem__(CONFIG, "{")),
            ("not an object", CONFIG + " is not a JSON object", lambda g: g.files.__setitem__(CONFIG, "[]")),
            # The unit's words are what the daemon must equal, word for word: a unit whose words are not
            # the daemon's own three words drifts from the daemon, whatever its -config looks like.
            ("no -config", "differs from what its unit starts (drift)", started("-listen 127.0.0.1:8443")),
            ("a relative -config", "differs from what its unit starts (drift)", started("-config config.json")),
            ("two -config", "differs from what its unit starts (drift)", started("-config /etc/a.json -config " + CONFIG)),
            ("-config last, with no value", "differs from what its unit starts (drift)", started("-check-config -config")),
            ("the unit not loaded", "regalia-kms.service is not loaded", started("-config " + CONFIG, "not-found")),
            ("systemctl answers nothing", "regalia-kms.service is not loaded", lambda g: g.commands.pop(EXEC_SHOW)),
            ("the unit would start another file than the daemon runs", "differs from what its unit starts (drift)", started("-config /etc/other.json")),
        )
        for label, reason, breaker in cases:
            with self.subTest(label):
                host = FakeHost()
                breaker(host)
                results = measure(host)
                self.assertFalse(results["kms_runtime_admission_required"]["value"])
                self.assertIn(reason, results["kms_runtime_admission_required"]["why"])
                # The other control read from that same file: where the file cannot be read at all, it
                # fails for the same reason (what the daemon is started with is unknown, so nothing can
                # be said about its token backends); where the file is readable and only its admission
                # setting is wrong, it is not affected.
                from_the_config = ("kms_runtime_admission_required", "kms_opensc_leaves_piv_cards")
                opensc = results["kms_opensc_leaves_piv_cards"]
                self.assertEqual(opensc["value"], reason not in opensc["why"], opensc["why"])
                self.assertTrue(all(v["value"] for k, v in results.items() if k not in from_the_config))
        # the other spellings of the flag: the unit's words must be the daemon's OWN words, word for
        # word. The daemon here runs -config CONFIG, so a unit that spells the flag another way (or
        # adds a flag) drifts from it and fails: the file it would start is not the file the daemon runs.
        for arguments in ("--config " + CONFIG, "-config=" + CONFIG, "--config=" + CONFIG, "-listen 0.0.0.0:8443 -config " + CONFIG):
            with self.subTest(arguments=arguments):
                host = FakeHost()
                host.commands[EXEC_SHOW] = exec_start(arguments)
                result = measure(host)["kms_runtime_admission_required"]
                self.assertFalse(result["value"], result["why"])
                self.assertIn("differs from what its unit starts (drift)", result["why"])
        host = FakeHost()
        host.files["/etc/other.json"] = json.dumps(dict(ADMISSION, runtime_admission="disabled-for-lab"))
        host.commands[EXEC_SHOW] = exec_start("-config /etc/other.json")
        host.files["/proc/20/cmdline"] = "/usr/sbin/regalia-kms\x00-config\x00/etc/other.json\x00"
        result = measure(host)["kms_runtime_admission_required"]
        self.assertFalse(result["value"])
        self.assertIn('says runtime_admission "disabled-for-lab"', result["why"])

    def test_the_exec_start_must_name_exactly_one_command_that_systemd_could_not_have_rewritten(self):
        """daemon_config reads the configuration from the unit's ExecStart, but `systemctl show` reports
        EVERY ExecStart command as its own `{ path=... ; argv[]=... ; ... }` record, argv[] unquoted and
        space-joined: a drop-in can add a command, and an argument that carried ` ; ` comes back with the
        record's fields shifted. The probe reads the record's shape — its labels, in order, closed, exactly
        one — and the words must round-trip the print, or it cannot tell what runs. Each of those is a
        refusal, not a guess, and the one that breaks it says so. A unit started by one command is still
        read as before."""
        cases = (
            # The readable, valid configuration is the FIRST command: a read of this output that takes the
            # first record's words judges this file and passes, so the refusal shows in the value.
            ("two commands, each with its own -config",
             ("/usr/sbin/regalia-kms -config " + CONFIG, "/usr/sbin/regalia-kms -config /etc/other.json"),
             "more than one ExecStart command"),
            ("-config only in the second command",
             ("/usr/sbin/regalia-kms -listen 127.0.0.1:8443", "/usr/sbin/regalia-kms -config " + CONFIG),
             "more than one ExecStart command"),
            # An argument that carried ` ; ` comes back inside argv[], and the words after it are the
            # record's own labels, shifted: nine fields, not eight in order. The read of the old kind stops
            # at the first ` ; ` and judges the valid configuration before it, so it admits (value True);
            # this read sees the shifted shape and refuses, so the case is red on the value, not the message.
            ("an argument that carried ` ; `",
             ("/usr/sbin/regalia-kms -config " + CONFIG + " ; x.json",),
             "this read does not say what runs"),
            # An argument that held a run of spaces: the print's single spaces survive a split-and-join, but
            # the doubled space does not, so the words are ambiguous and this read refuses. A read of the old
            # kind joins them and judges the valid configuration before the run, so it admits (value True).
            # (A single interior space would survive the split-and-join too, and cannot be told from two
            # arguments, so it is not what this check catches; the run of spaces is.)
            ("an argument that held a run of spaces",
             ("/usr/sbin/regalia-kms -config " + CONFIG + "  x.json",),
             "carried whitespace"),
            ("no record at all",
             (),
             "no ExecStart record"),
            # The record never closed: its argv runs on to the end of the value, and the command after it,
            # if systemd printed one, would belong to a record that is not there.
            ("an unterminated record",
             "ExecStart={ path=/usr/sbin/regalia-kms ; argv[]=/usr/sbin/regalia-kms -config " + CONFIG,
             "ExecStart record is not closed"),
        )
        for label, records, reason in cases:
            with self.subTest(label):
                host = FakeHost()
                host.commands[EXEC_SHOW] = exec_records(records)
                results = measure(host)
                self.assertFalse(results["kms_runtime_admission_required"]["value"])
                self.assertIn(reason, results["kms_runtime_admission_required"]["why"])
                # The other control reads the same file: when ExecStart cannot be judged it fails for the
                # same reason, and nothing else is affected.
                self.assertEqual(results["kms_opensc_leaves_piv_cards"]["value"], reason not in results["kms_opensc_leaves_piv_cards"]["why"])
                self.assertTrue(all(v["value"] for k, v in results.items()
                                    if k not in ("kms_runtime_admission_required", "kms_opensc_leaves_piv_cards")))
        # The one command the unit runs, closed, still passes — but only when its words are the
        # daemon's own: the daemon here runs -config CONFIG, so the unit must name those exact words.
        # The other spellings of the flag are still one closed record (the shape this test measures),
        # and the record is read, but its words drift from the daemon's, so the control fails.
        host = FakeHost()
        host.commands[EXEC_SHOW] = exec_start("-config " + CONFIG)
        self.assertTrue(measure(host)["kms_runtime_admission_required"]["value"])
        for arguments in ("--config " + CONFIG, "-config=" + CONFIG, "--config=" + CONFIG):
            with self.subTest(arguments=arguments):
                host = FakeHost()
                host.commands[EXEC_SHOW] = exec_start(arguments)
                result = measure(host)["kms_runtime_admission_required"]
                self.assertFalse(result["value"], result["why"])
                self.assertIn("differs from what its unit starts (drift)", result["why"])

    def test_the_daemon_runs_with_the_config_its_cmdline_names_and_its_unit_must_name_it_too(self):
        """daemon_config takes the path from /proc/<MainPID>/cmdline: the argv the kernel kept for the
        running process, NUL-separated. The command line must be exactly /usr/sbin/regalia-kms -config P
        — three words, P absolute, with no whitespace or control character, no .. component, UTF-8 — and
        the unit's ExecStart, read by its one closed record, must name exactly those same words: a word
        that held a space, or the daemon's own parser's way of not taking a flag, the words no longer
        agree and the check refuses. The process is read twice, around the file, with no retry: MainPID and
        the start systemd recorded, the cmdline, the auxv, the kernel's start time and the binary; any of
        them that differs is a restart, a re-exec or a reused pid, and it pairs one program's command line
        with another's identity, so it fails. The file must be older than the process: the daemon loaded it
        at start, and a rewrite since is not the configuration it runs with."""
        def started(arguments, load="loaded"):
            return lambda g: g.commands.__setitem__(EXEC_SHOW, exec_start(arguments, load))

        def cmdline(words):
            """The kernel's view of the daemon's argv: each word the process was given, NUL-separated."""
            return lambda g: g.files.__setitem__("/proc/20/cmdline", "\x00".join(words) + "\x00")

        def pids(value):
            """The unit's MainPID, per read: one value, or a list that moves on each read."""
            def set_pid(g):
                g.pid = value
            return set_pid

        def reexec(before, after):
            """The daemon's command line, per read: a list of byte strings that moves on each read, so
            the first read of the process and the second are of different words. The list
            alternates for the three daemon_config reads a case makes (the direct one, and the two
            controls inside measure): each of the three pairs must be a move for all three to fail the
            same check."""
            def set_cmdline(g):
                g.cmdline = [before, after] * 3
            return set_cmdline

        def moves(name, first, second):
            """One of the fake's per-read values, as two that alternate: once per read of the process, for each of
            the three daemon_config reads a case makes (above)."""
            return lambda g: setattr(g, name, [first, second] * 3)

        # A configuration whose times are after the start names the check by the value it fails on.
        start_newer_mtime = lambda g: g.config_times.__setitem__(0, STARTED_NS + 650000000)
        start_newer_ctime = lambda g: g.config_times.__setitem__(1, STARTED_NS + 650000000)

        cases = (
            # Go's flag parser stops at the first non-flag word and at --: the -config after either is
            # never parsed, so the daemon runs on its built-in defaults and never opens the file — while
            # a read that searched every word for the flag would judge it. The exact-shape check sees a
            # fourth word, refuses, and the control fails on the value.
            ("-- before the -config: the parser never reaches it",
             (cmdline(["/usr/sbin/regalia-kms", "--", "-config", CONFIG]),),
             "is not started with exactly the words"),
            ("a positional word before the -config: the parser stops at it",
             (cmdline(["/usr/sbin/regalia-kms", "serve", "-config", CONFIG]),),
             "is not started with exactly the words"),
            ("-config= spelled as one word: not the three words the daemon runs",
             (cmdline(["/usr/sbin/regalia-kms", "-config=" + CONFIG]),),
             "is not started with exactly the words"),
            ("a fourth word the daemon was started with",
             (cmdline(["/usr/sbin/regalia-kms", "-config", CONFIG, "-listen", "0.0.0.0:8443"]),),
             "is not started with exactly the words"),
            # The F3 gap: the unit's -config is one word that holds a single interior space. Its
            # space-joined print round-trips that word as two, so a read that took the unit's first
            # -config value saw /etc/a, and the daemon runs /etc/a, so the old drift check saw the same
            # file in both and passed, judging a file the unit would not start at the next boot. The
            # word-for-word check sees the unit's four words against the daemon's three and refuses.
            ("a -config whose one word held a single interior space",
             (started("-config /etc/a b.json"), cmdline(["/usr/sbin/regalia-kms", "-config", "/etc/a"]),
              lambda g: g.files.__setitem__("/etc/a", json.dumps(ADMISSION))),
             "differs from what its unit starts (drift)"),
            # The unit's own print is ambiguous: two commands (a drop-in adds one), the refusal kept. The
            # daemon runs the exact shape and its identity is the daemon's: what fails is the unit, not
            # the process.
            ("the unit runs two commands, the daemon one",
             (lambda g: g.commands.__setitem__(EXEC_SHOW, exec_records(("/usr/sbin/regalia-kms -config " + CONFIG,
                                                                       "/usr/sbin/regalia-kms -config /etc/other.json"))),
              cmdline(["/usr/sbin/regalia-kms", "-config", CONFIG])),
             "more than one ExecStart command"),
            # The unit names a flag the daemon does not hold, but the SAME -config file: the old check
            # extracted the -config from each and saw the same file, so it passed. The check is
            # word-for-word, not file-for-file: the unit's words are not the daemon's words, and it
            # fails. The daemon runs the default shape (three words), the unit carries an extra flag.
            ("the unit's words differ from the daemon's",
             (started("-listen 0.0.0.0:8443 -config " + CONFIG),),
             "differs from what its unit starts (drift)"),
            # A re-exec: the same MainPID, the same binary, but the words of the first read and of the
            # second are different program images'. The pair of reads is what fails it, on the
            # value: the old check compared only the MainPID, which a re-exec does not move.
            ("a re-exec: the command line differs between the two reads",
             (reexec(("/usr/sbin/regalia-kms\x00-config\x00" + CONFIG + "\x00").encode(),
                     ("/usr/sbin/regalia-kms\x00-config\x00/etc/other.json\x00").encode()),
              lambda g: g.files.__setitem__("/etc/other.json", json.dumps(ADMISSION))),
             "changed between the two reads"),
            # The same, with the words steady and the start time moved: a reused pid holding the same
            # command line. The start time is read on both sides and compared, and a move between them
            # names another instance.
            ("a reused pid: the start time differs between the two reads",
             (moves("stat_ticks", "100", "101"),
              cmdline(["/usr/sbin/regalia-kms", "-config", CONFIG])),
             "start time changed between the two reads"),
            # A re-exec with the same words, and even of the same binary: the pid, the words and the start time
            # all stay, and only the new image's auxv tells it.
            ("a re-exec with the same words",
             (moves("auxv", b"\x19" + b"\x00" * 7 + b"\x39" * 8, b"\x19" + b"\x00" * 7 + b"\x49" * 8),),
             "program image (auxv) changed between the two reads"),
            ("a re-exec of another binary, after the binary was read",
             (lambda g: g.links.__setitem__("/proc/20/exe", ["/usr/sbin/regalia-kms", "/tmp/regalia-kms"] * 3),),
             "binary changed between the two reads"),
            ("the daemon restarted under the same pid",
             (moves("started", STARTED, "Sat 2025-11-29 07:06:41.250001 UTC"),),
             "start systemd recorded changed between the two reads"),
            # Words the unit prints as the daemon holds them, so nothing but the word's own shape refuses
            ("a space in the daemon's -config",
             (started("-config /etc/a b.json"), cmdline(["/usr/sbin/regalia-kms", "-config", "/etc/a b.json"]),
              lambda g: g.files.__setitem__("/etc/a b.json", json.dumps(ADMISSION))),
             "whitespace or a control character"),
            ("a control character in the daemon's -config",
             (started("-config /etc/a\x01b.json"), cmdline(["/usr/sbin/regalia-kms", "-config", "/etc/a\x01b.json"]),
              lambda g: g.files.__setitem__("/etc/a\x01b.json", json.dumps(ADMISSION))),
             "whitespace or a control character"),
            ("a control character beyond ASCII",
             (started("-config /etc/a\x9bb.json"), cmdline(["/usr/sbin/regalia-kms", "-config", "/etc/a\x9bb.json"]),
              lambda g: g.files.__setitem__("/etc/a\x9bb.json", json.dumps(ADMISSION))),
             "whitespace or a control character"),
            ("an invisible format character",
             (started("-config /etc/a\u200bb.json"), cmdline(["/usr/sbin/regalia-kms", "-config", "/etc/a\u200bb.json"]),
              lambda g: g.files.__setitem__("/etc/a\u200bb.json", json.dumps(ADMISSION))),
             "whitespace or a control character"),
            # ExecStart=@: the words are the daemon's own, and the program systemd would run is another
            ("the unit runs another program under the daemon's name",
             (lambda g: g.commands.__setitem__(EXEC_SHOW, exec_start().replace("{ path=/usr/sbin/regalia-kms ;", "{ path=/tmp/regalia-kms ;")),),
             "a program that its own first word does not name"),
            # A link turned after the start shows its new target's times, which can be as old as one likes
            ("the -config leads to a file that is not this host's own",
             (lambda g: g.realpaths.__setitem__(CONFIG, "/var/tmp/config.json"),
              lambda g: g.files.__setitem__("/var/tmp/config.json", json.dumps(ADMISSION))),
             "leads to /var/tmp/config.json"),
            ("the configuration changed while it was read",
             (lambda g: setattr(g, "config_times", [(1763990000 * 10**9,) * 2, (1763990001 * 10**9,) * 2] * 3),),
             "changed while it was read"),
            # A binary removed from the host is not the one the image installs: the live path names the
            # deletion, and the read of the exe refuses a path it cannot hold.
            ("the binary was deleted after the start",
             (lambda g: g.links.__setitem__("/proc/20/exe", "/usr/sbin/regalia-kms (deleted)"),),
             "not /usr/sbin/regalia-kms as a live path"),
            ("the pid runs another binary",
             (lambda g: g.links.__setitem__("/proc/20/exe", "/tmp/regalia-kms"),),
             "not /usr/sbin/regalia-kms as a live path"),
            ("the pid's binary cannot be read",
             (lambda g: g.links.pop("/proc/20/exe"),),
             "not /usr/sbin/regalia-kms as a live path"),
            # The daemon runs a file its unit would not start at the next boot: the unit names the
            # default file, the daemon runs another. It fails: a drift is not a pass.
            ("the unit would start another -config",
             (cmdline(["/usr/sbin/regalia-kms", "-config", "/etc/other.json"]),
              lambda g: g.files.__setitem__("/etc/other.json", json.dumps(ADMISSION))),
             "differs from what its unit starts (drift)"),
            # The daemon loaded its configuration at its start: a file changed since, by its mtime or by
            # its ctime, is not the configuration it runs with, whatever its content says now.
            ("the configuration changed after the daemon loaded it",
             (start_newer_mtime,),
             "not what the daemon loaded"),
            ("the configuration's status changed after the daemon loaded it",
             (start_newer_ctime,),
             "not what the daemon loaded"),
            # The kernel rounds a file's times down: one that equals the start is a change at the start or after it.
            ("the configuration's times equal the daemon's start",
             (lambda g: setattr(g, "config_times", [STARTED_NS, STARTED_NS]),),
             "not what the daemon loaded"),
            # No daemon, no measurement: this check needs regalia-kms running, and it never passes on a
            # unit alone.
            ("the daemon is not running",
             (pids("0"),),
             "needs regalia-kms running"),
            ("the daemon is not running, no MainPID",
             (pids(""),),
             "needs regalia-kms running"),
            # The running command line is not a read of the unit's: it is the kernel's, and the exact
            # shape is the whole check.
            ("the daemon runs with no -config",
             (cmdline(["/usr/sbin/regalia-kms", "-listen", "0.0.0.0:8443"]),),
             "is not started with exactly the words"),
            ("the daemon's -config is relative",
             (cmdline(["/usr/sbin/regalia-kms", "-config", "config.json"]),),
             "absolute -config file"),
            # The unit and the daemon name the same ..-climbing file, and the file is there: the old
            # check saw the same file in both, read it, and passed. The exact shape refuses a ..
            # component: it is a file the unit's words do not name plainly.
            ("the daemon's -config climbs out of its directory",
             (started("-config /etc/regalia-kms/../secrets.json"),
              cmdline(["/usr/sbin/regalia-kms", "-config", "/etc/regalia-kms/../secrets.json"]),
              lambda g: g.files.__setitem__("/etc/regalia-kms/../secrets.json", json.dumps(ADMISSION))),
             "a .. component"),
            # A word the kernel's bytes hold that UTF-8 does not: the decode is strict, and the refusal
            # names the bytes as the kernel held them.
            ("a command line word that is not UTF-8",
             (lambda g: setattr(g, "cmdline", b"/usr/sbin/regalia-kms\x00-config\x00/etc/regalia-kms/conf\xff.json\x00"),),
             "is not UTF-8"),
            # The process is not the one measured: its command line unreadable, its start time
            # unreadable, its identity cannot be asked.
            ("the daemon's cmdline cannot be read",
             (lambda g: g.files.pop("/proc/20/cmdline"),),
             "cannot be read"),
            ("the daemon's start time cannot be read",
             (lambda g: g.files.pop("/proc/20/stat"),),
             "cannot be read"),
            ("the daemon's auxv cannot be read",
             (lambda g: setattr(g, "auxv", None),),
             "cannot be read"),
            ("the daemon's auxv is empty, as a process with no program has it",
             (lambda g: setattr(g, "auxv", b""),),
             "cannot be read"),
            ("systemd gives no start time",
             (lambda g: setattr(g, "started", ""),),
             "does not say to the microsecond"),
            # What systemctl prints without --timestamp=us+utc: up to a second before the start
            ("systemd gives the start to the second",
             (lambda g: setattr(g, "started", "Sat 2025-11-29 07:06:41 UTC"),),
             "does not say to the microsecond"),
            ("systemd gives a start that is no date",
             (lambda g: setattr(g, "started", "Sat 2025-13-29 07:06:41.250000 UTC"),),
             "does not say to the microsecond"),
            # The unit's MainPID moved between the two reads: the command line is one daemon's, the
            # identity another's. The MainPID is read, in order: the direct daemon_config (the move,
            # 20 then 31), capabilities (20), apparmor (20), then the two daemon_config reads inside
            # measure (each the move). Eight reads, and the list settles on its last value if a probe
            # ever reads a ninth: the test fails on the verdict then, not on an exhausted list.
            ("MainPID moved between the two reads",
             (pids(["20", "31", "20", "20", "20", "31", "20", "31"]),
              cmdline(["/usr/sbin/regalia-kms", "-config", CONFIG])),
             "between the two reads"),
        )
        for label, breaks, reason in cases:
            with self.subTest(label):
                host = FakeHost()
                for break_case in breaks:
                    break_case(host)
                config, path, why = os_probe.daemon_config(host)
                self.assertIsNone(config, why)
                self.assertIsNone(path)
                self.assertIn(reason, why)
                # The two controls that read the daemon's configuration fail for the same reason. Where
                # the daemon is not running, the two controls that read the daemon's own process fail on
                # the same absence; where it is running, every control but those is untouched.
                results = measure(host)
                for control in ("kms_runtime_admission_required", "kms_opensc_leaves_piv_cards"):
                    self.assertFalse(results[control]["value"], results[control]["why"])
                    self.assertIn(reason, results[control]["why"])
                if "needs regalia-kms running" in reason:
                    for control in ("kms_capabilities_minimal", "kms_apparmor_enforced"):
                        self.assertFalse(results[control]["value"], results[control]["why"])
                        self.assertIn("not running", results[control]["why"])
                    others = ("kms_runtime_admission_required", "kms_opensc_leaves_piv_cards",
                              "kms_capabilities_minimal", "kms_apparmor_enforced")
                else:
                    others = ("kms_runtime_admission_required", "kms_opensc_leaves_piv_cards")
                self.assertTrue(all(v["value"] for k, v in results.items() if k not in others),
                                {k: v["why"] for k, v in results.items() if k not in others and not v["value"]})
        # The ordinary case: the exact shape, the same words the unit names, a file older than the
        # process, passes — and the shape the read takes is the (config, path, why) the controls hold.
        host = FakeHost()
        config, path, why = os_probe.daemon_config(host)
        self.assertEqual(path, CONFIG)
        self.assertEqual(config, ADMISSION)
        self.assertEqual(why, "")
        # A configuration written just before the start, in the start's own second, is what the daemon loaded:
        # the start is known to the microsecond, not rounded down to a time before the write.
        host = FakeHost()
        host.config_times = [STARTED_NS - 1000, STARTED_NS - 1000]
        self.assertEqual(os_probe.daemon_config(host)[1], CONFIG)
        # The image's layout: /etc/regalia-kms is a link to this host's own directory on /var, and the file is there.
        host = FakeHost()
        host.realpaths[CONFIG] = "/var/lib/regalia-etc/regalia-kms/config.json"
        host.files["/var/lib/regalia-etc/regalia-kms/config.json"] = host.files.pop(CONFIG)
        self.assertEqual(os_probe.daemon_config(host), (ADMISSION, CONFIG, ""))
        # Every flag spelling but the one the daemon runs is the daemon's own word: the unit must name
        # the exact words, so a unit that spells the flag another way drifts from the daemon's own argv.
        for arguments in ("--config " + CONFIG, "-config=" + CONFIG, "--config=" + CONFIG):
            with self.subTest(arguments=arguments):
                host = FakeHost()
                host.commands[EXEC_SHOW] = exec_start(arguments)
                config, path, why = os_probe.daemon_config(host)
                self.assertIsNone(config, why)
                self.assertIsNone(path)
                self.assertIn("differs from what its unit starts (drift)", why)

    def test_a_stopped_service_cannot_prove_its_capabilities_or_its_confinement(self):
        for pid in ("MainPID=0\n", "MainPID=\n", ""):
            with self.subTest(pid=pid):
                host = FakeHost()
                host.commands[PID_SHOW] = pid
                results = measure_sandbox(host)
                self.assertTrue(results["kms_service_sandboxed"]["value"])
                for control in ("kms_capabilities_minimal", "kms_apparmor_enforced"):
                    self.assertFalse(results[control]["value"])
                    self.assertIn("not running", results[control]["why"])

    def test_the_sandbox_alternatives_that_are_also_hardened(self):
        host = FakeHost()
        host.commands[SANDBOX_SHOW] = hardened_sandbox(ProtectHome="tmpfs", PrivateTmp="disconnected", ProtectControlGroups="strict")
        self.assertTrue(measure_sandbox(host)["kms_service_sandboxed"]["value"])
        # A kernel older than 5.8 has only attr/current.
        host = FakeHost()
        host.files["/proc/20/attr/current"] = host.files.pop("/proc/20/attr/apparmor/current")
        self.assertTrue(measure_sandbox(host)["kms_apparmor_enforced"]["value"])

    def test_the_failure_names_the_capabilities_beyond_the_allowed_set(self):
        host = FakeHost()
        host.commands[CAPS_SHOW] = show(CapabilityBoundingSet="cap_net_bind_service cap_sys_admin", AmbientCapabilities="", LoadState="loaded")
        why = measure_sandbox(host)["kms_capabilities_minimal"]["why"]
        self.assertIn("2 capabilities beyond the allowed set: cap_net_bind_service cap_sys_admin", why)

    def test_an_allowed_capability_is_allowed_in_the_unit_and_in_the_kernel(self):
        host = FakeHost()
        host.commands[CAPS_SHOW] = show(CapabilityBoundingSet="cap_net_bind_service", AmbientCapabilities="", LoadState="loaded")
        host.files["/proc/20/status"] = proc_status(CapBnd="0000000000000400")
        allowed = os_probe.ALLOWED_CAPABILITIES
        try:
            os_probe.ALLOWED_CAPABILITIES = {"cap_net_bind_service": 10}
            self.assertTrue(measure_sandbox(host)["kms_capabilities_minimal"]["value"])
            host.files["/proc/20/status"] = proc_status(CapBnd="0000000000200400")   # + cap_sys_admin
            self.assertFalse(measure_sandbox(host)["kms_capabilities_minimal"]["value"])
        finally:
            os_probe.ALLOWED_CAPABILITIES = allowed

    def test_the_shipped_drop_in_states_every_measured_sandbox_setting(self):
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.optionxform = str
        parser.read(ROOT / "deploy" / "baremetal" / "regalia-kms-hardening.conf.example", encoding="utf-8")
        service = parser["Service"]
        for name, want in os_probe.SANDBOX_PROPERTIES.items():
            self.assertIn(service.get(name), want, name)
        # An empty assignment is the empty set; a missing line is every capability.
        self.assertEqual(service.get("CapabilityBoundingSet"), " ".join(sorted(os_probe.ALLOWED_CAPABILITIES)))
        self.assertEqual(service.get("AmbientCapabilities"), "")
        # No "-" prefix: with one, systemd starts the service unconfined when the profile is missing.
        self.assertRegex(service.get("AppArmorProfile", ""), r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$")

    def test_pcscd_clients_must_all_be_the_kms_binary(self):
        self.assertTrue(os_probe.pcscd_clients(FakeHost())[0])
        for breaker in (lambda g: add_pcscd_client(g, 444, "pcsc_scan", 30, "/usr/bin/pcsc_scan"),
                        lambda g: add_pcscd_client(g, 555, "regalia-kms", 31, "/tmp/regalia-kms"),
                        lambda g: g.commands.pop(("ss", "-xpn"))):
            with self.subTest():
                host = FakeHost()
                breaker(host)
                self.assertFalse(os_probe.pcscd_clients(host)[0])


ENV_SHOW = ("systemctl", "show", os_probe.SERVICE, "-p", "Environment,EnvironmentFiles")
OPENSC = "/etc/regalia-kms/opensc.conf"
BOTH_TOKENS = dict(ADMISSION, pkcs11_module_path="/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", yubikey_devices={"yubikey-site-a": "35718625"})
IGNORE_YUBIKEY = (pathlib.Path(__file__).resolve().parent.parent / "deploy/opensc/ignore-yubikey.conf").read_text()


class SshdAbsent(unittest.TestCase):
    """sshd_absent: a production KMS host runs no SSH server (q-20: ABSENT, ruled under owner delegation 2026-11-25;
    regalia-kms-r1s.12). Each fake host breaks one thing: a binary, a unit, a listener. It fails sshd_absent and no
    other control, and every other control still passes."""

    control = "sshd_absent"

    def judged(self, host):
        results = measure(host)
        others = {k: v["value"] for k, v in results.items() if k != self.control}
        self.assertTrue(all(others.values()), others)
        return results[self.control]["value"], results[self.control]["why"]

    def assert_fails(self, breakers, *reasons):
        for index, breaker in enumerate(breakers):
            with self.subTest(case=index):
                host = FakeHost()
                breaker(host)
                value, why = self.judged(host)
                self.assertFalse(value, why)
                for reason in reasons:
                    self.assertIn(reason, why)

    def test_a_host_with_no_ssh_server_passes(self):
        value, why = self.judged(FakeHost())
        self.assertTrue(value, why)
        self.assertIn("allowlisted TCP/UDP listeners", why)

    def test_an_sshd_binary_fails_it(self):
        """(a) a remote-shell server binary on the host, whatever else is absent."""
        def on_path(name, where):
            def breaker(g):
                g.which = lambda tool: where if tool == name else None
            return breaker
        self.assert_fails([stat_file(), stat_file(path="/usr/lib/openssh/sshd-session"), stat_file(path="/usr/sbin/dropbear"),
                           stat_file(path="/usr/bin/tinysshd"), stat_file(path="/usr/local/sbin/sshd"), stat_file("symbolic link"),
                           on_path("sshd", "/opt/openssh/sbin/sshd"), on_path("dropbear", "/opt/bin/dropbear"),
                           on_path("tinysshd", "/opt/sbin/tinysshd")])
        host = FakeHost()
        stat_file()(host)
        self.assertIn("/usr/sbin/sshd is present (regular file)", self.judged(host)[1])

    def test_a_listener_on_port_22_fails_it(self):
        """(b) anything on TCP :22, on any address: no binary, no package."""
        def listening(local):
            return lambda g: g.commands.__setitem__(LISTENERS, NO_SSH_LISTENING + "tcp   LISTEN 0 128 %s 0.0.0.0:*\n" % local)
        self.assert_fails([listening("0.0.0.0:22"), listening("[::]:22"), listening("192.0.2.10%eno1:22"), listening("*:22"),
                           listening("127.0.0.1:22")], "unallowlisted")

    def test_a_read_that_does_not_answer_fails_it(self):
        """Fail closed: a host that cannot be read is not a host with no remote-shell server."""
        self.assert_fails([lambda g: g.commands.pop(LISTENERS)], "the TCP/UDP listeners cannot be listed")
        self.assert_fails([lambda g: g.commands.pop(("veritysetup", "status", "usr"))], "veritysetup status usr failed")
        self.assert_fails([lambda g: g.commands.pop(("ip", "netns", "list"))], "network namespaces cannot be listed")

    def test_a_listener_the_kernel_holds_fails_it_even_when_ss_shows_none(self):
        """An ss that exits 0 and prints nothing read as "nothing listening". The kernel's tables are read
        beside it, so an unallowlisted listener is found either way, on IPv4 or IPv6, on any address; an established
        connection is not a listener."""
        def kernel(table, row):
            return lambda g: (g.commands.__setitem__(LISTENERS, ""),
                              g.files.__setitem__(table, g.files[table] + row))
        v4 = "   9: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 109 1\n"
        v4_one_address = "   9: 0A0200C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 109 1\n"
        v6 = ("   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A "
              "00000000:00000000 00:00000000 00000000     0        0 110 1\n")
        self.assert_fails([kernel("/proc/net/tcp", v4), kernel("/proc/net/tcp", v4_one_address)], "/proc/net/tcp shows an unallowlisted listener on :22")
        self.assert_fails([kernel("/proc/net/tcp6", v6)], "/proc/net/tcp6 shows an unallowlisted listener on :22")
        host = FakeHost()
        host.files["/proc/net/tcp"] += "  10: 0A0200C0:0016 0B0200C0:D431 01 00000000:00000000 00:00000000 00000000 0 0 111 1\n"  # established, not listening
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_a_kernel_table_that_cannot_be_read_fails_it(self):
        self.assert_fails([lambda g: g.files.pop("/proc/net/tcp"), lambda g: g.files.pop("/proc/net/tcp6")], "cannot be read")

    def test_a_blank_or_malformed_kernel_table_fails_it(self):
        """The table must be the kernel's: a header, then rows of its shape. A blank
        table, one with another header, or a row that is not a TCP row fails the control; a header with no rows (an
        address family with no sockets) is a valid empty table."""
        def table(text, name="/proc/net/tcp"):
            return lambda g: g.files.__setitem__(name, text)
        self.assert_fails([table(""), table("\n"), table("garbage\n"), table("", "/proc/net/tcp6")], "is not a kernel TCP table")
        self.assert_fails([table(PROC_TCP_HEAD + "   0: 00000000:0016 0A\n"), table(PROC_TCP_HEAD + "nonsense row\n"),
                           table(PROC_TCP_HEAD + "   0: 0000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 0 0 0 1\n")],
                          "is not a kernel TCP row")
        host = FakeHost()
        host.files["/proc/net/tcp"] = PROC_TCP_HEAD
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_the_ipv6_table_has_its_own_header(self):
        """The kernel spells tcp6's remote column remote_address, tcp's rem_address. Each table passes
        with its own header and fails with the other's."""
        host = FakeHost()
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])           # the fixture's tcp6 is the kernel's real header
        self.assert_fails([lambda g: g.files.__setitem__("/proc/net/tcp6", PROC_TCP_HEAD),
                           lambda g: g.files.__setitem__("/proc/net/tcp", PROC_TCP6_HEAD)], "is not a kernel TCP table")

    def test_a_lookup_that_fails_other_than_missing_fails_it(self):
        """Only "no such file" (ENOENT) is absence. One binary path whose lookup fails
        with EACCES, EIO or ENOTDIR, while every other path is plainly missing, fails the control by name."""
        def error(path, name):
            return lambda g: g.lookup_errors.__setitem__(path, name)
        self.assert_fails([error("/usr/local/sbin/sshd", "EACCES"), error("/usr/local/bin/sshd", "EIO"),
                           error("/usr/sbin/sshd", "ENOTDIR")], "cannot be checked")
        host = FakeHost()
        error("/usr/local/sbin/sshd", "EACCES")(host)
        self.assertIn("/usr/local/sbin/sshd cannot be checked (EACCES)", self.judged(host)[1])

    def test_the_real_lookup_tells_missing_from_unreadable(self):
        """os_probe.Host.lookup itself: ENOENT is missing, a dangling link is present, a path under a file is an error."""
        real = os_probe.Host()
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(real.lookup(os.path.join(d, "absent")), ("missing", None))
            os.symlink(os.path.join(d, "nowhere"), os.path.join(d, "dangling"))
            self.assertEqual(real.lookup(os.path.join(d, "dangling")), ("present", "symbolic link"))
            pathlib.Path(d, "file").write_text("x")
            self.assertEqual(real.lookup(os.path.join(d, "file", "below")), ("error", "ENOTDIR"))
            self.assertEqual(real.entries(os.path.join(d, "absent")), [])
            self.assertIsNone(real.entries(os.path.join(d, "file")))

    def test_every_problem_is_named(self):
        host = FakeHost()
        stat_file()(host)
        host.files["/usr/lib/sysimage/dpkg/status"] += "\nPackage: openssh-server\nStatus: install ok installed\nVersion: 1\n"
        host.commands[LISTENERS] = NO_SSH_LISTENING + "tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        value, why = self.judged(host)
        self.assertFalse(value)
        for reason in ("/usr/sbin/sshd is present", "openssh-server", "unallowlisted TCP listener 0.0.0.0:22", "q-20"):
            self.assertIn(reason, why)

    def test_the_staging_variant_fails_it_and_says_so(self):
        """The staging image's operator sshd (image/staging/) is not a production host's: it fails the control, booted with
        regalia.staging=1 or not, and the reason names the variant. A production image never holds the marker
        (imagevariant.STAGING_PATHS)."""
        from deploy.baremetal import imagevariant
        self.assertIn("." + os_probe.STAGING_VARIANT, imagevariant.STAGING_PATHS)
        self.assertIn("./usr/sbin/sshd", imagevariant.STAGING_PATHS)

        def staging(booted):
            def breaker(g):
                g.files[os_probe.STAGING_VARIANT] = "staging\n"
                stat_file()(g)
                g.files["/usr/lib/sysimage/dpkg/status"] += "\nPackage: openssh-server\nStatus: install ok installed\nVersion: 1\n"
                if booted:
                    g.files["/proc/cmdline"] = f"BOOT_IMAGE=/vmlinuz root=tmpfs usrhash={USR_HASH} ro quiet regalia.staging=1\n"
                    g.commands[LISTENERS] = NO_SSH_LISTENING + "tcp   LISTEN 0 128 192.0.2.10:22 0.0.0.0:*\n"
            return breaker
        self.assert_fails([staging(False), staging(True)], "STAGING image variant", "openssh-server")
        # without the marker, the same sshd reads as what it is on a production host: no word of staging
        host = FakeHost()
        stat_file()(host)
        self.assertNotIn("STAGING", self.judged(host)[1])

    def test_the_staging_unit_is_still_gated_as_it_was(self):
        """The decision keeps the staging sshd as it is: refused without regalia.staging=1 and the staging install's /var
        keys, and never in a production image."""
        unit = configparser.ConfigParser(strict=False, interpolation=None)
        unit.read_string((ROOT / "deploy/baremetal/image/staging/regalia-staging-sshd.service").read_text())
        self.assertEqual(unit["Unit"]["ConditionKernelCommandLine"], "regalia.staging=1")
        self.assertEqual(unit["Unit"]["ConditionPathExists"], "/var/lib/regalia-staging/authorized_keys")
        packages = (ROOT / "deploy/baremetal/image/packages.txt").read_text()
        self.assertNotIn("openssh-server", packages)

    def test_ssh_md_records_the_ruling(self):
        ssh_md = (ROOT / "deploy/baremetal/SSH.md").read_text(encoding="utf-8")
        self.assertIn("q-20: ABSENT, ruled under owner delegation 2026-11-25", ssh_md)
        # the open question and the admit-from-admin_cidrs sentence are gone
        self.assertNotIn("Whether there is an sshd at all is open", ssh_md)
        self.assertNotIn("admit it from `admin_cidrs`", ssh_md)
        self.assertIn("sshd_absent", ssh_md)


def _rescoped_host():
    return FakeHost()


def _mesh_site():
    """The example site with both meshes: TCP 7443 (unlock) and 7444 (sync), UDP 51820 and 51821 (WireGuard)."""
    site = json.loads(SITE_JSON_CLEAN)
    site["boot_mesh"] = {
        "node_id": "site-a", "interface": "wg-unlock", "listen_port": 51820,
        "address": "10.200.0.1", "unlock_port": 7443, "nic_mac": "aa:bb:cc:dd:ee:ff",
        "prefix": 24, "gateway": "192.0.2.1",
        "peers": [{"node_id": "site-b", "address": "10.200.0.2", "underlay": "198.51.100.2"}],
    }
    site["service_mesh"] = {"interface": "wg-svc", "listen_port": 51821, "sync_port": 7444}
    return json.dumps(site)


class SshdAbsentRescope(unittest.TestCase):
    """sshd_absent, control by control (regalia-kms-r1s.12):
    C1 SBOM/package set (packages.txt + dpkg on host) & binaries;
    C2 /usr verity-protected (usrhash verified) + every writable mount noexec;
    C3 ss -ltnu (TCP & UDP, v4+v6) allowlisted listeners + single netns (or every netns checked)."""

    def test_c1_packages_txt_has_no_remote_shell_server(self):
        packages = (ROOT / "deploy/baremetal/image/packages.txt").read_text(encoding="utf-8")
        section, listed = None, set()
        for raw in packages.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
            elif section == "packages":
                listed.add(line.split("|", 1)[0].strip())
        for pkg in ("openssh-server", "dropbear", "dropbear-bin", "dropbear-run", "tinysshd", "tinyssh", "lsh-server",
                    "shellinabox", "telnetd", "telnetd-ssl", "inetutils-telnetd", "rsh-server", "rsh-redone-server"):
            self.assertNotIn(pkg, listed)

    def test_c1_dpkg_remote_shell_package_fails_and_unreadable_fails_closed(self):
        for pkg in ("openssh-server", "dropbear", "dropbear-bin", "tinysshd", "tinyssh", "lsh-server",
                    "shellinabox", "telnetd", "telnetd-ssl", "inetutils-telnetd", "rsh-server",
                    "rsh-redone-server", "krb5-telnetd", "krb5-rsh-server"):
            with self.subTest(package=pkg):
                host = _rescoped_host()
                host.files["/usr/lib/sysimage/dpkg/status"] = (
                    DPKG_STATUS_CLEAN + f"\nPackage: {pkg}\nStatus: install ok installed\nVersion: 1.0\n"
                )
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn(pkg, why)
        for name in ("shellinaboxd", "in.telnetd", "telnetd", "in.rshd", "in.rlogind", "rshd", "rlogind", "in.rexecd"):
            with self.subTest(binary=name):
                host = _rescoped_host()
                host.installed.add(name)
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn(name, why)
        # /var/lib/dpkg/status checked too if present
        host = _rescoped_host()
        host.files["/var/lib/dpkg/status"] = "Package: dropbear\nStatus: install ok installed\nVersion: 1.0\n"
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("dropbear", why)
        # unreadable or empty dpkg status fails closed
        for bad in (None, "", "not a dpkg stanza\n"):
            with self.subTest(bad=bad):
                host = _rescoped_host()
                if bad is None:
                    host.files.pop("/usr/lib/sysimage/dpkg/status")
                else:
                    host.files["/usr/lib/sysimage/dpkg/status"] = bad
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn("/usr/lib/sysimage/dpkg/status", why)

    def test_c2_usr_verity_verified_and_writable_mounts_noexec(self):
        ok, why = os_probe.sshd_absent(_rescoped_host())
        self.assertTrue(ok, why)
        # missing usrhash= on cmdline fails
        host = _rescoped_host()
        host.files["/proc/cmdline"] = "BOOT_IMAGE=/vmlinuz root=tmpfs ro quiet\n"
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("usrhash", why)
        # veritysetup status mismatch or unverified fails
        host = _rescoped_host()
        host.commands[("veritysetup", "status", "usr")] = VERITY_STATUS.replace(USR_HASH, "b" * 64)
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("root hash", why)
        host = _rescoped_host()
        host.commands[("veritysetup", "status", "usr")] = VERITY_STATUS.replace("verified", "corrupted")
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("verified", why)
        # /usr mounted rw fails
        host = _rescoped_host()
        host.files["/proc/self/mountinfo"] = MOUNTINFO_CLEAN.replace(
            "23 22 254:0 / /usr ro,relatime - erofs /dev/mapper/usr ro",
            "23 22 254:0 / /usr rw,relatime - ext4 /dev/sda2 rw",
        )
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("is not read-only", why)          # the /usr check's own words, not the noexec loop's
        # any writable mount (/var, /etc overlay, /run, /tmp, /home, /dev devtmpfs, /dev/shm) without noexec fails;
        # /home is not among the clean host's mounts (no fstab line, no unit, no mount-extra), so it is appended,
        # like /etc
        for label, line in (
            ("/var", "24 22 254:1 / /var rw,nosuid,nodev - ext4 /dev/mapper/regalia-root rw"),
            ("/etc overlay", "31 22 0:30 / /etc rw,relatime - overlay overlay rw"),
            ("/run", "25 22 0:21 / /run rw,nosuid,nodev - tmpfs tmpfs rw"),
            ("/tmp", "26 22 0:22 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw"),
            ("/home", "45 22 0:31 / /home rw,nosuid,nodev - tmpfs tmpfs rw"),
            ("/dev", "28 22 0:5 / /dev rw,nosuid - devtmpfs udev rw"),
            ("/dev/shm", "31 28 0:26 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw"),
        ):
            with self.subTest(mount=label):
                host = _rescoped_host()
                if label in ("/etc overlay", "/home"):
                    host.files["/proc/self/mountinfo"] = MOUNTINFO_CLEAN + line + "\n"
                else:
                    target = label
                    host.files["/proc/self/mountinfo"] = "\n".join(
                        line if f" {target} " in row else row for row in MOUNTINFO_CLEAN.splitlines()
                    ) + "\n"
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn("noexec", why)

    def refused(self, breaker, *reasons):
        host = _rescoped_host()
        breaker(host)
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        for reason in reasons:
            self.assertIn(reason, why)

    # At 687c65bf every case below passes the probe: a mount that was read-only, in its own options or its
    # filesystem's, was exempt from noexec, and only a writable one was refused under /usr/.
    def test_c2_a_read_only_mount_that_can_execute_fails(self):
        """Read-only is not harmless: an alias of a writable filesystem runs what was written through the other mount, and
        a foreign filesystem holds whatever its maker put there. Only the verified /usr may lack noexec."""
        def mounted(line):
            return lambda g: g.files.__setitem__("/proc/self/mountinfo", MOUNTINFO_CLEAN + line + "\n")
        for label, line, reason in (
            ("a read-only alias of a writable filesystem", "43 22 254:1 / /mnt ro,relatime - ext4 /dev/mapper/root rw",
             "read-only mount /mnt (ext4) lacks noexec"),
            ("a foreign read-only filesystem", "44 22 7:0 / /mnt ro,relatime - squashfs /dev/loop0 ro",
             "read-only mount /mnt (squashfs) lacks noexec"),
            ("the same under /usr", "44 23 7:0 / /usr/local/sbin ro,relatime - squashfs /dev/loop0 ro",
             "mount /usr/local/sbin (squashfs) sits under /usr"),
            ("under /usr, noexec or not", "44 23 7:0 / /usr/local/sbin ro,noexec,relatime - squashfs /dev/loop0 ro",
             "mount /usr/local/sbin (squashfs) sits under /usr"),
            ("a pseudo-filesystem under /usr", "44 23 0:60 / /usr/local rw,relatime - autofs systemd-1 rw",
             "mount /usr/local (autofs) sits under /usr"),
        ):
            with self.subTest(label):
                self.refused(mounted(line), reason)
        # the same alias mounted noexec is what the image could have made: it passes
        host = _rescoped_host()
        mounted("43 22 254:1 / /mnt ro,noexec,relatime - ext4 /dev/mapper/root rw")(host)
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)

    def test_c2_an_executable_hugetlbfs_mount_fails(self):
        """hugetlbfs holds regular files (written through mmap), so it is no exempt pseudo-filesystem: it is held to noexec
        as systemd's dev-hugepages.mount would mount it (nosuid,nodev and no noexec), and refused under /usr either way."""
        for label, line, reason in (
            ("as systemd's own unit mounts it", "46 28 0:61 / /dev/hugepages rw,nosuid,nodev,relatime - hugetlbfs hugetlbfs rw,pagesize=2M",
             "writable mount /dev/hugepages (hugetlbfs) lacks noexec"),
            ("under /usr", "47 23 0:62 / /usr/hugepages rw,relatime - hugetlbfs hugetlbfs rw,pagesize=2M",
             "mount /usr/hugepages (hugetlbfs) sits under /usr"),
        ):
            with self.subTest(label):
                self.refused(lambda g: g.files.__setitem__("/proc/self/mountinfo", MOUNTINFO_CLEAN + line + "\n"), reason)

    # At edd4b1dc this fails: nothing masks the unit, which systemd wants from sysinit.target, so every clean host has a
    # hugetlbfs mount without noexec and fails the case above.
    def test_c2_the_image_masks_systemds_hugetlbfs_mount(self):
        section, masked = None, set()
        for raw in (ROOT / "deploy/baremetal/image/units-enabled.txt").read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
            elif section == "masked" and line and not line.startswith("#"):
                masked.add(line.split("|")[0].strip())
        self.assertIn("dev-hugepages.mount", masked)
        self.assertNotIn("hugetlbfs", MOUNTINFO_CLEAN)      # the clean host modelled here is the one that mask makes

    # Guard: a /run/lock WITHOUT noexec fails the probe. Debian 13's own run-lock.mount already mounts it noexec
    # (5 MiB), so every clean host passes here at 25ebf4aa and still passes; only a host whose /run/lock lost noexec
    # would fail, and this keeps the probe's eyes open on it.
    def test_c2_a_run_lock_mount_without_noexec_fails(self):
        """Debian's own run-lock.mount tmpfs at /run/lock is a writable non-pseudo-filesystem: a host whose /run/lock
        lacks noexec fails sshd_absent here. Clean hosts pass: Debian's unit already gives it noexec with a
        5 MiB size, and the image ships nothing for it."""
        host = _rescoped_host()
        host.files["/proc/self/mountinfo"] = MOUNTINFO_CLEAN.replace(
            "34 25 0:29 / /run/lock rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw",
            "34 25 0:29 / /run/lock rw,nosuid,nodev,relatime - tmpfs tmpfs rw")
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("writable mount /run/lock (tmpfs) lacks noexec", why)

    # The image must ship NO drop-in for run-lock.mount: a drop-in's Options= is one assignment, not an append —
    # it would replace Debian's whole option string and lose the 5 MiB size, so any local user could fill the
    # mode-1777 /run/lock up to the kernel's default of half of RAM.
    def test_c2_b_the_image_ships_no_run_lock_drop_in(self):
        """Debian 13's run-lock.mount already mounts /run/lock noexec with a 5 MiB size; a drop-in's Options= would
        replace those options and lose the size limit, so the image ships nothing under run-lock.mount.d."""
        self.assertFalse((ROOT / "deploy/baremetal/units/run-lock.mount.d").exists())

    # At 687c65bf every refused case below passes the probe: /usr was the LAST mount there, known by the source text
    # alone, and neither the device number nor the root was kept. The last case (a true device under another source
    # text) fails there, for the same reason.
    def test_c2_usr_is_known_by_its_device_not_by_its_source_text(self):
        """mountinfo's source is free text for a filesystem with no device behind it. /usr is the one mount there, of the
        whole filesystem, on the device number device-mapper's own "usr" carries, not udev's name for it."""
        usr = "23 22 254:0 / /usr ro,relatime - erofs /dev/mapper/usr ro\n"
        fake = "45 22 0:50 / /usr ro,relatime - tmpfs /dev/mapper/usr ro\n"
        self.assertIn(usr, MOUNTINFO_CLEAN)

        def mounts(text):
            return lambda g: g.files.__setitem__("/proc/self/mountinfo", text)
        for label, breaker, reason in (
            ("a tmpfs over /usr that names the device", mounts(MOUNTINFO_CLEAN + fake), "2 mounts at /usr"),
            ("that tmpfs alone", mounts(MOUNTINFO_CLEAN.replace(usr, fake)), "is on device 0:50, not device-mapper's usr's 254:0"),
            ("a second mount of the same device", mounts(MOUNTINFO_CLEAN + usr.replace("23 22", "45 23")), "2 mounts at /usr"),
            ("a directory of the device, not its root", mounts(MOUNTINFO_CLEAN.replace("254:0 / /usr", "254:0 /old /usr")), "shows /old of its filesystem"),
            ("a row with no device number", mounts(MOUNTINFO_CLEAN.replace("254:0 / /usr", "dm-0 / /usr")), "is empty or malformed"),
        ):
            with self.subTest(label):
                self.refused(breaker, reason)
        host = _rescoped_host()
        mounts(MOUNTINFO_CLEAN.replace("erofs /dev/mapper/usr", "erofs /dev/dm-0"))(host)
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)

    # At 0be008bc the mount's number was compared with os.stat("/dev/mapper/usr"), a udev symlink in the writable
    # devtmpfs: with that link repointed, the first case below passed the probe, and device-mapper's own
    # sysfs was never read. Every one fails here: the reference comes from the one
    # /sys/class/block/dm-*/ whose dm/name is "usr" and whose dm/uuid starts with CRYPT-VERITY-, and that
    # reference itself is refused when it cannot be read, is not one, or is hidden by a mount.
    def test_c2_usr_is_known_by_the_device_mappers_device_not_by_a_repointable_udev_link(self):
        """/usr is judged against the device number device-mapper itself reports, not against a name in /dev:
        whoever replaces /usr also supplies the udev tree the probe would otherwise take its reference from."""
        usr = "23 22 254:0 / /usr ro,relatime - erofs /dev/mapper/usr ro\n"

        def mounts(text):
            return lambda g: g.files.__setitem__("/proc/self/mountinfo", text)
        # a foreign read-only filesystem on /dev/loop0 (7:0) alone at /usr, the real mapping still active and verified:
        # wherever /dev/mapper/usr points, device-mapper's own "usr" says 254:0, so the mount at 7:0 is not /usr
        foreign = "45 22 7:0 / /usr ro,relatime - erofs /dev/loop0 ro\n"
        self.refused(mounts(MOUNTINFO_CLEAN.replace(usr, foreign)), "is on device 7:0, not device-mapper's usr's 254:0")
        for label, breaker, reason in (
            ("the verity device does not name itself usr (a loop)",
             lambda g: g.files.__setitem__(USR_DM + "/dm/name", "regalia-root\n"),
             "no device-mapper device claims to be usr"),
            ("usr names itself, but its uuid is not CRYPT-VERITY- (a plain mapping)",
             lambda g: g.files.__setitem__(USR_DM + "/dm/uuid", "regalia-usr\n"),
             "no device-mapper device claims to be usr"),
            ("two device-mapper devices named usr, both CRYPT-VERITY-",
             lambda g: (g.dirs["/sys/class/block"].append("dm-1"),
                        g.files.__setitem__("/sys/class/block/dm-1/dm/name", "usr\n"),
                        g.files.__setitem__("/sys/class/block/dm-1/dm/uuid", "CRYPT-VERITY-" + "d" * 64 + "\n"),
                        g.files.__setitem__("/sys/class/block/dm-1/dev", "254:1\n")),
             "two device-mapper devices claim to be usr"),
            ("the reference's name file cannot be read",
             lambda g: g.files.pop(USR_DM + "/dm/name"),
             "cannot be read"),
            ("the reference's uuid file cannot be read",
             lambda g: g.files.pop(USR_DM + "/dm/uuid"),
             "cannot be read"),
            ("the reference's dev file cannot be read",
             lambda g: g.files.pop(USR_DM + "/dev"),
             "cannot be read"),
            ("something is mounted over /sys",
             mounts(MOUNTINFO_CLEAN + "50 22 0:50 / /sys ro,nosuid,nodev - tmpfs tmpfs rw\n"),
             "/sys is not one sysfs mount"),
        ):
            with self.subTest(label):
                self.refused(breaker, reason)
        # the reference under another block name and number: the name and the uuid decide, not the block file's name
        # (dm-0 becomes the root device; dm-1, whose dev says 254:7, is device-mapper's usr)
        self.refused(lambda g: (g.dirs["/sys/class/block"].append("dm-1"),
                                g.files.__setitem__(USR_DM + "/dm/name", "root\n"),
                                g.files.__setitem__(USR_DM + "/dm/uuid", "regalia-root\n"),
                                g.files.__setitem__("/sys/class/block/dm-1/dm/name", "usr\n"),
                                g.files.__setitem__("/sys/class/block/dm-1/dm/uuid", USR_DM_UUID + "\n"),
                                g.files.__setitem__("/sys/class/block/dm-1/dev", "254:7\n")),
                     "is on device 254:0, not device-mapper's usr's 254:7")
        # the real device, named by device-mapper, in any source text: it passes
        host = _rescoped_host()
        mounts(MOUNTINFO_CLEAN.replace("erofs /dev/mapper/usr", "erofs /dev/dm-0"))(host)
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)

    # At edd4b1dc the probe passes every refused case below but /sys/class and /sys/class/block (refused there in other
    # words): mountpoints were compared with /sys/class/block/dm-0/... as text, and the kernel records the path that
    # symlink leads to, under /sys/devices.
    def test_c2_a_mount_below_sys_outside_the_kernel_filesystems_places_fails(self):
        """/sys/class/block/dm-N is a symlink to /sys/devices/virtual/block/dm-N, and mountinfo names the resolved path. So
        no mount below /sys is accepted but under /sys/kernel/, /sys/fs/ and /sys/firmware/."""
        bind = "50 30 0:21 /dev /sys/devices/virtual/block/dm-0/dev rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"

        def tmpfs(where):
            return "50 30 0:51 / %s rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n" % where
        for row, where in (
            (bind, "/sys/devices/virtual/block/dm-0/dev"),
            (tmpfs("/sys/devices/virtual/block/dm-0/dm"), "/sys/devices/virtual/block/dm-0/dm"),
            (tmpfs("/sys/devices/virtual/block"), "/sys/devices/virtual/block"),
            (tmpfs("/sys/devices"), "/sys/devices"),
            (tmpfs("/sys/dev"), "/sys/dev"),
            (tmpfs("/sys/kernel"), "/sys/kernel"),               # the place itself, not a mount under it
            (tmpfs("/sys/fsx"), "/sys/fsx"),                     # a name that only starts like one
            (tmpfs("/sys/class"), "/sys/class"),
            (tmpfs("/sys/class/block"), "/sys/class/block"),
        ):
            with self.subTest(where):
                self.refused(lambda g: g.files.__setitem__("/proc/self/mountinfo", MOUNTINFO_CLEAN + row),
                             "a mount below /sys that is not under /sys/kernel/, /sys/fs/ or /sys/firmware/: " + where)

        # the whole substitution: a foreign /usr on 7:0, and a dev file bound over dm-0's that says 7:0 too
        def substituted(g):
            g.files["/proc/self/mountinfo"] = MOUNTINFO_CLEAN.replace(
                "23 22 254:0 / /usr ro,relatime - erofs /dev/mapper/usr ro", "45 22 7:0 / /usr ro,relatime - erofs /dev/loop0 ro") + bind
            g.files[USR_DM + "/dev"] = "7:0\n"
        self.refused(substituted, "a mount below /sys that is not under")
        # a clean host mounts the kernel's filesystems in those places, and passes
        for where in ("/sys/kernel/security", "/sys/fs/cgroup", "/sys/fs/pstore", "/sys/fs/bpf", "/sys/firmware/efi/efivars"):
            self.assertIn(" / %s rw," % where, MOUNTINFO_CLEAN)
        ok, why = os_probe.sshd_absent(_rescoped_host())
        self.assertTrue(ok, why)

    # At 687c65bf every case below passes the probe: nothing read either ns/mnt link.
    def test_c2_probe_must_run_in_pid1_mount_namespace(self):
        """The mount table, the binaries and site.json are read in the probe's own mount namespace: it must be PID 1's, by
        device and inode, or a private remount hides what the host has."""
        for label, path, identity, reason in (
            ("a different one", "/proc/self/ns/mnt", (4, 4026539999), "not in PID 1's mount namespace"),
            ("the same inode on another device", "/proc/self/ns/mnt", (5, ROOT_MNTNS[1]), "not in PID 1's mount namespace"),
            ("unreadable self", "/proc/self/ns/mnt", None, "/proc/self/ns/mnt cannot be read"),
            ("unreadable pid 1", "/proc/1/ns/mnt", None, "/proc/1/ns/mnt cannot be read"),
        ):
            with self.subTest(label):
                self.refused(lambda g: g.namespaces.__setitem__(path, identity), reason)

    def test_c2_the_image_mounts_every_writable_filesystem_noexec(self):
        """Image hardening matches C2: /var in uki.py, /efi in its generator, mount drop-ins for /run, /dev/shm,
        /dev and /tmp (NOT /run/lock: Debian 13's own run-lock.mount already mounts it noexec with a 5 MiB size,
        and a drop-in's Options= would replace those options and lose the size), and the early-boot remount unit
        enabled in units-enabled.txt."""
        from deploy.baremetal import uki
        self.assertIn(",noexec", uki.VAR_MOUNT)
        for rel in (
            "deploy/baremetal/units/run.mount.d/noexec.conf",
            "deploy/baremetal/units/dev-shm.mount.d/noexec.conf",
            "deploy/baremetal/units/dev.mount.d/noexec.conf",
            "deploy/baremetal/units/tmp.mount.d/noexec.conf",       # Debian 13's own tmpfs: the remount of / does not reach it
        ):
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            options = [line for line in path.read_text(encoding="utf-8").splitlines() if line.startswith("Options=")]
            self.assertEqual(len(options), 1, rel)
            self.assertIn("noexec", options[0].split("=", 1)[1].split(","), rel)
        esp = (ROOT / "deploy/baremetal/generators/regalia-boot-esp").read_text(encoding="utf-8")
        self.assertIn("Options=rw,nosuid,nodev,noexec,", esp)
        remount = ROOT / "deploy/baremetal/units/regalia-mount-noexec.service"
        self.assertTrue(remount.is_file(), "missing regalia-mount-noexec.service")
        remount_text = remount.read_text(encoding="utf-8")
        for mp in ("/", "/run", "/dev/shm", "/dev"):
            self.assertIn(f"remount,noexec {mp}", remount_text)
        enabled = (ROOT / "deploy/baremetal/image/units-enabled.txt").read_text(encoding="utf-8")
        self.assertIn("regalia-mount-noexec.service", enabled)

    def test_c3_ss_ltnu_allowlist_and_single_netns(self):
        # unexpected TCP or UDP listener (v4 or v6) fails
        for row in (
            "tcp   LISTEN 0      128   0.0.0.0:22     0.0.0.0:*\n",
            "tcp   LISTEN 0      128   0.0.0.0:2222   0.0.0.0:*\n",
            "tcp   LISTEN 0      128   [::]:8080      [::]:*\n",
            "udp   UNCONN 0      0     0.0.0.0:5353   0.0.0.0:*\n",
            "udp   UNCONN 0      0     [::]:2222      [::]:*\n",
        ):
            with self.subTest(listener=row.strip()):
                host = _rescoped_host()
                host.commands[LISTENERS_LTNU] = NO_SSH_LISTENING_LTNU + row
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn("unallowlisted", why)
        # mesh listeners allowed when configured in site.json
        host = _rescoped_host()
        site = json.loads(SITE_JSON_CLEAN)
        site["boot_mesh"] = {
            "node_id": "site-a", "interface": "wg-unlock", "listen_port": 51820,
            "address": "10.200.0.1", "unlock_port": 7443, "nic_mac": "aa:bb:cc:dd:ee:ff",
            "prefix": 24, "gateway": "192.0.2.1",
            "peers": [{"node_id": "site-b", "address": "10.200.0.2", "underlay": "198.51.100.2"}],
        }
        site["service_mesh"] = {"interface": "wg-svc", "listen_port": 51821, "sync_port": 7444}
        host.files["/etc/regalia/site.json"] = json.dumps(site)
        host.commands[LISTENERS_LTNU] = (
            NO_SSH_LISTENING_LTNU
            + "tcp   LISTEN 0      4096  10.200.0.1:7443  0.0.0.0:*\n"
            + "tcp   LISTEN 0      4096  [fd00::1]:7444   [::]:*\n"
            + "udp   UNCONN 0      0     0.0.0.0:51820    0.0.0.0:*\n"
            + "udp   UNCONN 0      0     [::]:51821       [::]:*\n"
        )
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)
        # named netns fails
        host = _rescoped_host()
        host.commands[("ip", "netns", "list")] = "hidden-ssh\n"
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("network namespace", why)
        # process in extra netns with a listener fails; PrivateNetwork=yes with no listeners passes
        host = _rescoped_host()
        host.dirs["/proc"].append("99")
        host.namespaces["/proc/99/ns/net"] = (4, 4026532999)
        host.commands[("nsenter", "--net=/proc/99/ns/net", "ss", "-Hltnu")] = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("network namespace", why)
        host.commands[("nsenter", "--net=/proc/99/ns/net", "ss", "-Hltnu")] = ""
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)

    # At 687c65bf the allowlist held TCP 2379, so both rows below pass the probe.
    def test_c3_etcds_client_port_is_not_a_listener_of_this_host(self):
        """etcd serves its clients on a unix socket (etcdconf.CLIENT_URL): only its peer port, 2380, is TCP."""
        self.refused(lambda g: g.commands.__setitem__(LISTENERS, NO_SSH_LISTENING + "tcp   LISTEN 0 4096 127.0.0.1:2379 0.0.0.0:*\n"),
                     "unallowlisted TCP listener 127.0.0.1:2379")
        row = "   9: 0100007F:094B 00000000:0000 0A 00000000:00000000 00:00000000 00000000   990        0 109 1\n"
        self.refused(lambda g: g.files.__setitem__("/proc/net/tcp", PROC_TCP + row), "/proc/net/tcp shows an unallowlisted listener on :2379")

    # At 687c65bf the last assertion fails: ETCD_PORTS was (2379, 2380). The other two already held there.
    def test_c3_the_probe_and_the_site_config_name_the_same_ports(self):
        """Each module has its own constants. etcdconf needs a third-party package, so its port is read from its source."""
        from deploy.baremetal import sitecfg
        self.assertEqual(os_probe.SSH_PORT, sitecfg.SSH_PORT)
        self.assertEqual(os_probe.NODE_EXPORTER_PORT, sitecfg.NODE_EXPORTER_PORT)
        source = (ROOT / "deploy/baremetal/etcdconf.py").read_text(encoding="utf-8")
        self.assertEqual([str(port) for port in os_probe.ETCD_PORTS], re.findall(r"^PEER_PORT = ([0-9]+)$", source, re.M))

    # At 687c65bf each of these rows is "cannot parse ss -Hltnu row", so the allowlisted ones fail a clean host and the
    # others are refused without being named as listeners.
    def test_c3_the_ipv6_netids_are_tcp_and_udp(self):
        """ss may print an IPv6 socket's netid as tcp or udp (the rows above) or as tcp6 or udp6: the same listener."""
        host = _rescoped_host()
        host.files["/etc/regalia/site.json"] = _mesh_site()
        host.commands[LISTENERS] = (NO_SSH_LISTENING + "tcp6  LISTEN 0      4096  [fd00::1]:7444   [::]:*\n"
                                    "udp6  UNCONN 0      0     [::]:51821       [::]:*\n")
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)
        for row, reason in (("tcp6  LISTEN 0 128 [::]:22 [::]:*\n", "unallowlisted TCP listener [::]:22"),
                            ("udp6  UNCONN 0 0 [::]:2222 [::]:*\n", "unallowlisted UDP listener [::]:2222")):
            with self.subTest(row=row.strip()):
                self.refused(lambda g: g.commands.__setitem__(LISTENERS, NO_SSH_LISTENING + row), reason)

    # At 687c65bf no UDP table was read: every refused case below passes the probe.
    def test_c3_the_kernels_udp_tables_are_read_beside_ss(self):
        """An ss that exits 0 and prints nothing hides no UDP listener either. A socket connected to a peer (state 01, in
        the clean fixture) is not a listener, as in ss -l; any other bound one is."""
        v4 = "  300: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 301 2 0000000000000000 0\n"
        v6 = ("  300: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 "
              "00000000:00000000 00:00000000 00000000     0        0 302 2 0000000000000000 0\n")

        def table(name, text):
            return lambda g: (g.commands.__setitem__(LISTENERS, ""), g.files.__setitem__(name, text))
        for label, breaker, reason in (
            ("bound on IPv4", table("/proc/net/udp", PROC_UDP + v4), "/proc/net/udp shows an unallowlisted listener on :5353"),
            ("bound on IPv6", table("/proc/net/udp6", PROC_UDP6 + v6), "/proc/net/udp6 shows an unallowlisted listener on :5353"),
            ("bound on a port only TCP may use", table("/proc/net/udp", PROC_UDP + v4.replace("14E9", "20FB")), "/proc/net/udp shows an unallowlisted listener on :8443"),
            ("unreadable", lambda g: g.files.pop("/proc/net/udp"), "/proc/net/udp cannot be read"),
            ("unreadable, IPv6", lambda g: g.files.pop("/proc/net/udp6"), "/proc/net/udp6 cannot be read"),
            ("blank", table("/proc/net/udp", ""), "/proc/net/udp is not a kernel UDP table"),
            ("another header", table("/proc/net/udp", "garbage\n"), "/proc/net/udp is not a kernel UDP table"),
            ("the other family's header", table("/proc/net/udp6", PROC_UDP_HEAD), "/proc/net/udp6 is not a kernel UDP table"),
            ("a row that is not one", table("/proc/net/udp", PROC_UDP + "nonsense row\n"), "is not a kernel UDP row"),
        ):
            with self.subTest(label):
                self.refused(breaker, reason)
        # WireGuard's own ports (51820 is CA6C, 51821 is CA6D) are bound in the kernel's tables too, and allowlisted
        host = _rescoped_host()
        host.files["/etc/regalia/site.json"] = _mesh_site()
        host.files["/proc/net/udp"] += v4.replace("14E9", "CA6C")
        host.files["/proc/net/udp6"] += v6.replace("14E9", "CA6D")
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)

    # At 0be008bc every refused case below passes the probe: an extra network namespace was judged by
    # nsenter+ss alone, and an ss there that exits 0 and prints nothing is silence. The host namespace is
    # already read beside its ss against the kernel's own tables (the UDP test above); the extra one is not.
    def test_c3_an_extra_network_namespace_is_read_beside_its_ss_too(self):
        """An ss in another netns is one process's view of it. That netns's own kernel tables, read through
        /proc/<pid>/net, are read beside it, for TCP and UDP, v4 and v6. The site's allowlist is the host namespace's: in
        another one any listener fails."""
        # 8443, the KMS's port, allowlisted in the host's namespace (at edd4b1dc this case passes the probe)
        kms = "   9: 0A0200C0:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   995        0 101 1\n"
        v4 = "   9: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 109 1\n"
        v4_udp = "  300: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 301 2 0000000000000000 0\n"
        v6 = ("   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A "
              "00000000:00000000 00:00000000 00000000     0        0 110 1\n")

        def quiet(g):
            g.dirs["/proc"].append("99")
            g.namespaces["/proc/99/ns/net"] = (4, 4026532999)
            g.commands[("nsenter", "--net=/proc/99/ns/net", "ss", "-Hltnu")] = ""
        def table(name, text):
            return lambda g: g.files.__setitem__(name, g.files[name] + text)
        def after(outer, inner):
            return lambda g: (outer(g), inner(g))
        for label, breaker, reason in (
            ("an ss that prints nothing, a TCP listener in its table", after(quiet, table("/proc/99/net/tcp", v4)),
             "/proc/99/net/tcp shows an unallowlisted listener on :22"),
            ("an ss that prints nothing, a listener on a port the host's allowlist holds", after(quiet, table("/proc/99/net/tcp", kms)),
             "/proc/99/net/tcp shows an unallowlisted listener on :8443"),
            ("an ss that prints nothing, an unallowlisted UDP socket in its table", after(quiet, table("/proc/99/net/udp", v4_udp)),
             "/proc/99/net/udp shows an unallowlisted listener on :5353"),
            ("an ss that prints nothing, a TCP6 listener in its table", after(quiet, table("/proc/99/net/tcp6", v6)),
             "/proc/99/net/tcp6 shows an unallowlisted listener on :22"),
            ("an ss that prints nothing, its table unreadable", after(quiet, lambda g: g.files.pop("/proc/99/net/tcp")),
             "/proc/99/net/tcp cannot be read"),
            ("an ss that prints nothing, its table not the kernel's", after(quiet, lambda g: g.files.__setitem__("/proc/99/net/udp6", "garbage\n")),
             "/proc/99/net/udp6 is not a kernel UDP table"),
        ):
            with self.subTest(label):
                self.refused(breaker, reason)
        # the quiet netns whose tables hold no listener (the fixture's: a connected TCP and a connected UDP socket)
        host = _rescoped_host()
        quiet(host)
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)
        # the quiet netns with no tables of its own at all: unreadable, so refused
        host = _rescoped_host()
        quiet(host)
        for name in ("tcp", "tcp6", "udp", "udp6"):
            host.files.pop(f"/proc/99/net/{name}")
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("cannot be read", why)

    def test_c1_the_probe_and_the_image_check_name_the_same_servers(self):
        """os_probe and imagevariant each hold the lists: a name added to one alone fails here. They already agreed at
        687c65bf, so this holds them together and passes there."""
        from deploy.baremetal import imagevariant
        self.assertEqual(sorted(os_probe.REMOTE_SHELL_PACKAGES), sorted(imagevariant.REMOTE_SHELL_PACKAGES))
        self.assertEqual(sorted(os_probe.SSH_SERVER_NAMES), sorted(imagevariant.REMOTE_SHELL_BINARIES))
        self.assertEqual(sorted({os.path.basename(path) for path in os_probe.SSHD_BINARIES} - set(imagevariant.REMOTE_SHELL_BINARIES)), [])

    def test_c3_wireguard_on_udp_22_passes_while_tcp_22_still_fails(self):
        """sitecfg.py allows WireGuard listen_port=22 (UDP); port 22 is reserved for TCP only."""
        for mesh_key in ("boot_mesh", "service_mesh"):
            with self.subTest(mesh=mesh_key):
                host = _rescoped_host()
                site = json.loads(SITE_JSON_CLEAN)
                site["boot_mesh"] = {
                    "node_id": "site-a", "interface": "wg-unlock",
                    "listen_port": 22 if mesh_key == "boot_mesh" else 51820,
                    "address": "10.200.0.1", "unlock_port": 7443, "nic_mac": "aa:bb:cc:dd:ee:ff",
                    "prefix": 24, "gateway": "192.0.2.1",
                    "peers": [{"node_id": "site-b", "address": "10.200.0.2", "underlay": "198.51.100.2"}],
                }
                site["service_mesh"] = {
                    "interface": "wg-svc",
                    "listen_port": 22 if mesh_key == "service_mesh" else 51821,
                    "sync_port": 7444,
                }
                host.files["/etc/regalia/site.json"] = json.dumps(site)
                host.commands[LISTENERS_LTNU] = (
                    NO_SSH_LISTENING_LTNU
                    + "udp   UNCONN 0      0     0.0.0.0:22       0.0.0.0:*\n"
                )
                ok, why = os_probe.sshd_absent(host)
                self.assertTrue(ok, why)
                # TCP 22 must still fail even when UDP 22 is allowlisted
                host.commands[LISTENERS_LTNU] += "tcp   LISTEN 0      128   0.0.0.0:22       0.0.0.0:*\n"
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn("unallowlisted TCP listener", why)

    def test_c2_running_usrhash_must_be_an_approved_one(self):
        """The running /usr's usrhash must be one the ceremony approved for this node. Another one, none at all, or an
        approval that cannot be established (tests/test_baremetal_approved_usrhash.py: the real verification) fails closed."""
        host = _rescoped_host()
        host.approved = (APPROVED, {"c" * 64, USR_HASH})              # CURRENT and NEXT: either one
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)
        for label, approved, reason in (
            ("another image", (APPROVED, {"b" * 64}), "does not match ceremony-approved measurements"),
            ("no image names its /usr", (APPROVED, set()), "approve no usr_roothash"),
            ("the chain is refused", RuntimeError("CONFLICT"), "cannot be established"),
            ("a file cannot be read", FileNotFoundError("chain.json"), "cannot be established"),
        ):
            with self.subTest(label):
                host = _rescoped_host()
                host.approved = approved
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn(reason, why)

    def test_c3_probe_must_run_in_pid1_net_and_pid_namespaces(self):
        """/proc/self/ns/net and /proc/self/ns/pid must be PID 1's, by device and inode."""
        for label, path, identity in (
            ("different net ns", "/proc/self/ns/net", (4, 4026539999)),
            ("the same inode on another device", "/proc/self/ns/net", (5, ROOT_NETNS[1])),
            ("unreadable self net ns", "/proc/self/ns/net", None),
            ("unreadable pid 1 net ns", "/proc/1/ns/net", None),
            ("different pid ns", "/proc/self/ns/pid", (4, 4026539999)),
            ("unreadable self pid ns", "/proc/self/ns/pid", None),
            ("unreadable pid 1 pid ns", "/proc/1/ns/pid", None),
        ):
            with self.subTest(label):
                host = _rescoped_host()
                host.namespaces[path] = identity
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn("namespace", why)

    def test_c3_a_procfs_that_is_not_the_hosts_fails(self):
        """In a PID and network namespace of its own, with a procfs of its own, a probe finds that namespace's PID 1: self
        and PID 1 agree on both namespaces, and ss shows none of the host's listeners. Only the inode the kernel fixes for
        the first PID namespace tells the two apart."""
        host = _rescoped_host()
        for who in ("1", "self", "20", "40"):
            host.namespaces["/proc/%s/ns/net" % who] = (4, 4026533001)
            host.namespaces["/proc/%s/ns/pid" % who] = (4, 4026533000)
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("not in the host's PID namespace", why)
        proc = "29 22 0:24 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        self.assertIn(proc, MOUNTINFO_CLEAN)
        for label, mounts, reason in (
            ("a second procfs over the first", MOUNTINFO_CLEAN + proc.replace("29 22 0:24", "40 29 0:40"), "not one procfs mount"),
            ("something else on /proc", MOUNTINFO_CLEAN.replace("- proc proc rw", "- tmpfs tmpfs rw"), "not one procfs mount"),
            ("nothing on /proc", MOUNTINFO_CLEAN.replace(proc, ""), "not one procfs mount"),
            ("a file bound over PID 1's namespace", MOUNTINFO_CLEAN + "41 29 0:4 net:[4026533001] /proc/1/ns/net rw,noexec - nsfs nsfs rw\n",
             "mounted over a process's entry"),
        ):
            with self.subTest(label):
                host = _rescoped_host()
                host.files["/proc/self/mountinfo"] = mounts
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn(reason, why)
        # what systemd mounts below /proc/sys is not a process's entry
        host = _rescoped_host()
        host.files["/proc/self/mountinfo"] = MOUNTINFO_CLEAN + "42 29 0:41 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw\n"
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)

    def test_the_real_namespace_identity_is_a_device_and_an_inode(self):
        real = os_probe.Host()
        with tempfile.TemporaryDirectory() as d:
            here = pathlib.Path(d, "ns")
            here.write_text("x")
            self.assertEqual(real.namespace(str(here)), (here.stat().st_dev, here.stat().st_ino))
            self.assertIsNone(real.namespace(os.path.join(d, "absent")))

    def test_ssh_md_states_supply_chain_and_point_in_time_scope(self):
        """SSH.md documents the supply-chain control for renamed /usr daemons and the point-in-time /
        runtime-root boundary, and the probe's limits: the memfd limit of noexec, the listener
        check's bound, the private mount namespaces it never reads, and that a replaced /usr
        supplies the probe's own programs. Both state which mounts below /sys are refused and that the
        image masks systemd's hugetlbfs mount (neither did at edd4b1dc), and that Debian 13's own run-lock.mount
        already mounts /run/lock noexec with a 5 MiB size, so the image ships nothing for it (true at 25ebf4aa).
        The README states the noexec limits and the listener check's bound too (neither did at 687c65bf)."""
        ssh_md = " ".join((ROOT / "deploy/baremetal/SSH.md").read_text(encoding="utf-8").split())
        for needle in ("reproducible build", "usrhash", "point-in-time", "runtime root",
                       "an interpreter runs a script", "mount namespace cloned before",
                       "memfd", "SCTP", "outbound connection",
                       "supplies the probe's own programs", "final against root",
                       "device-mapper", "dm/uuid", "CRYPT-VERITY-",
                       "failing closed on none", "dev-hugepages.mount", "run-lock.mount",
                       "with a 5 MiB size", "the image ships nothing for it",
                       "no mount below `/sys` but under `/sys/kernel/`, `/sys/fs/` and `/sys/firmware/`"):
            self.assertIn(needle, ssh_md)
        readme = " ".join((ROOT / "deploy/baremetal/README.md").read_text(encoding="utf-8").split())
        for needle in ("an interpreter runs a script", "mount namespace cloned before",
                       "memfd", "outbound connection", "device-mapper", "CRYPT-VERITY-", "dev-hugepages.mount",
                       "run-lock.mount", "with a 5 MiB size", "the image ships nothing for it",
                       "mount below `/sys` but under `/sys/kernel/`, `/sys/fs/` and `/sys/firmware/`"):
            self.assertIn(needle, readme)


class ShippedHardening(unittest.TestCase):
    """What the image ships for the sysctl baseline and the users is what os_probe measures (regalia-kms-r1s.5)."""

    SYSCTL = ROOT / "deploy" / "baremetal" / "regalia-kms.sysctl.conf"

    def settings(self, text):
        """[(key, value, paragraph)]: the settings in sysctl.d syntax, each with the comments of its paragraph."""
        found, paragraph = [], []
        for line in text.splitlines() + [""]:
            stripped = line.strip()
            if not stripped:
                paragraph = []
                continue
            if stripped.startswith(("#", ";")):
                paragraph.append(stripped)
                continue
            key, sep, value = stripped.partition("=")
            self.assertTrue(sep, "not a setting: %r" % line)
            found.append((key.strip(), value.strip(), list(paragraph)))
        return found

    def test_the_shipped_file_is_the_measured_baseline(self):
        found = self.settings(self.SYSCTL.read_text(encoding="utf-8"))
        keys = [k for k, _, _ in found]
        self.assertEqual(len(keys), len(set(keys)), "a key set twice: the last wins and the first misleads")
        elsewhere = {k: value for k, (value, control) in os_probe.SYSCTL_MEASURED_ELSEWHERE.items()}
        self.assertEqual({k: v for k, v, _ in found}, dict(os_probe.SYSCTL_BASELINE, **elsewhere))
        for key, (value, control) in os_probe.SYSCTL_MEASURED_ELSEWHERE.items():
            self.assertIn(control, os_probe.MEASURED)
            self.assertNotIn(key, os_probe.SYSCTL_BASELINE)
        for key, _, comments in found:
            # every value carries its reason: a comment in its own paragraph
            self.assertTrue(comments, "%s has no reason above it" % key)
            # no "-" prefix: with one, systemd-sysctl ignores a key it cannot set, and the probe would be the only witness
            self.assertFalse(key.startswith("-"), key)

    def test_the_image_installs_it_under_usr_lib_sysctl_d(self):
        build = (ROOT / "deploy" / "baremetal" / "image" / "build-rootfs.sh").read_text(encoding="utf-8")
        self.assertIn('install -D -m 0644 "$SRC/deploy/baremetal/regalia-kms.sysctl.conf" "$ROOT%s"' % os_probe.SYSCTL_FILE, build)
        self.assertTrue(os_probe.SYSCTL_FILE.startswith("/usr/lib/sysctl.d/"), "under /usr: verity covers it, /etc is the factory copy")

    def sysusers(self):
        """{user or group name: (type, file)} over every sysusers file the image installs."""
        declared = {}
        files = sorted((ROOT / "deploy" / "baremetal" / "units").glob("*.sysusers.conf")) + \
            sorted((ROOT / "deploy" / "systemd").glob("*.sysusers.conf"))
        members = []
        for path in files:
            for line in path.read_text(encoding="utf-8").splitlines():
                words = line.split()
                if not words or words[0].startswith("#"):
                    continue
                if words[0] == "m":
                    members.append((words[1], words[2]))
                elif words[0] in ("u", "u!"):
                    declared[words[1]] = ("u", path.name)
        return declared, members

    def unit_settings(self, path):
        settings = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep and not key.startswith("#"):
                settings.setdefault(key.strip(), []).append(value.strip())
        return settings

    def test_the_bootstrap_and_kms_users_are_separate_in_sysusers(self):
        declared, members = self.sysusers()
        kms = self.unit_settings(ROOT / "deploy" / "systemd" / "regalia-kms.service")
        sync = self.unit_settings(ROOT / "deploy" / "baremetal" / "units" / os_probe.BOOTSTRAP_SERVICE)
        self.assertEqual(kms["User"], ["regalia-kms"])
        self.assertEqual(sync["User"], ["regalia-sync"])
        self.assertEqual(declared.get("regalia-kms"), ("u", "regalia-kms.sysusers.conf"))
        self.assertEqual(declared.get("regalia-sync"), ("u", "regalia.sysusers.conf"))
        # "u name -" gives each its own group, of its own name; nothing adds either user to the other's group
        self.assertNotIn(("regalia-kms", "regalia-sync"), members)
        self.assertNotIn(("regalia-sync", "regalia-kms"), members)
        self.assertNotIn("regalia-sync", " ".join(kms.get("SupplementaryGroups", [])).split())
        self.assertNotIn("regalia-kms", " ".join(sync.get("SupplementaryGroups", [])).split())
        self.assertEqual(kms.get("Group"), ["regalia-kms"])
        self.assertEqual(sync.get("Group"), ["regalia-sync"])


class OpenSCLeavesThePIVCards(unittest.TestCase):
    """kms_opensc_leaves_piv_cards: a daemon with a PKCS#11 module AND YubiKey PIV devices is started with
    an OpenSC configuration that ignores the YubiKey's reader (regalia#541)."""

    control = "kms_opensc_leaves_piv_cards"

    def host(self, config=BOTH_TOKENS, environment="OPENSC_CONF=" + OPENSC, conf=IGNORE_YUBIKEY, environment_files=""):
        host = FakeHost()
        host.files[CONFIG] = json.dumps(config)
        if environment is not None:
            host.commands[ENV_SHOW] = "Environment=%s\nEnvironmentFiles=%s\n" % (environment, environment_files)
        if conf is not None:
            host.files[OPENSC] = conf
        return host

    def verdict(self, host):
        result = measure(host)[self.control]
        return result["value"], result["why"]

    def test_the_shipped_unit_and_the_shipped_configuration_pass(self):
        unit = (pathlib.Path(__file__).resolve().parent.parent / "deploy/systemd/regalia-kms.service").read_text()
        stated = [line.split("=", 1)[1] for line in unit.splitlines() if line.startswith("Environment=")]
        self.assertEqual(stated, ["OPENSC_CONF=" + OPENSC], "the shipped unit must name the daemon's own OpenSC configuration")
        value, why = self.verdict(self.host(environment=" ".join(stated)))
        self.assertTrue(value, why)
        self.assertIn("ignored_readers 'Yubico'", why)
        # and nothing else on the host is disturbed by the measurement
        self.assertTrue(all(v["value"] for v in measure(self.host()).values()))

    def test_one_backend_or_none_has_nothing_to_keep_apart(self):
        for name, config in {"neither": ADMISSION,
                             "only the module": dict(ADMISSION, pkcs11_module_path="/usr/lib/opensc-pkcs11.so"),
                             "only the cards": dict(ADMISSION, yubikey_devices={"yubikey-site-a": "35718625"}),
                             "an empty device map": dict(BOTH_TOKENS, yubikey_devices={}),
                             "an empty module path": dict(BOTH_TOKENS, pkcs11_module_path="")}.items():
            with self.subTest(name):
                value, why = self.verdict(self.host(config=config, environment=None, conf=None))
                self.assertTrue(value, why)
                self.assertIn("nothing to keep apart", why)

    def test_both_backends_need_the_unit_to_name_a_configuration_that_ignores_the_yubikey(self):
        broken = {
            "the unit sets no Environment": (dict(environment=None), "does not set OPENSC_CONF"),
            "the unit sets another variable only": (dict(environment="SOFTHSM2_CONF=/etc/softhsm2.conf"), "does not set OPENSC_CONF"),
            "OPENSC_CONF is not absolute": (dict(environment="OPENSC_CONF=opensc.conf"), "does not set OPENSC_CONF"),
            "the named file is missing": (dict(conf=None), "cannot read the OpenSC configuration " + OPENSC),
            "the file ignores nothing": (dict(conf="app default {\n}\n"), "no ignored_readers entry"),
            "the line is commented out": (dict(conf='app default {\n  # ignored_readers = "Yubico";\n}\n'), "no ignored_readers entry"),
            "it ignores another reader": (dict(conf='app default {\n  ignored_readers = "ACS ACR40U";\n}\n'), "no ignored_readers entry"),
            "an empty entry matches nothing": (dict(conf='app default {\n  ignored_readers = "";\n}\n'), "no ignored_readers entry"),
            "the applet configuration, which asks OpenSC to drive the card": (dict(conf=(
                pathlib.Path(__file__).resolve().parent.parent / "deploy/opensc/yubikey-openpgp.conf").read_text()), "no ignored_readers entry"),
            # where OpenSC would not apply the line
            "the line is in another application's block": (dict(conf='app opensc-tool {\n  ignored_readers = "Yubico";\n}\n'), "no ignored_readers entry"),
            "the line is at the top level": (dict(conf='ignored_readers = "Yubico";\napp default {\n}\n'), "no ignored_readers entry"),
            "the line is in a nested block": (dict(conf='app default {\n  reader_driver pcsc {\n    ignored_readers = "Yubico";\n  }\n}\n'), "no ignored_readers entry"),
            "an opensc-pkcs11 block exists and the line is only in default": (dict(
                conf='app opensc-pkcs11 {\n  pkcs11 {\n    max_virtual_slots = 32;\n  }\n}\napp default {\n  ignored_readers = "Yubico";\n}\n'), "no ignored_readers entry"),
            "a second statement in the block, where the first names another reader": (dict(
                conf='app default {\n  ignored_readers = "ACS";\n  ignored_readers = "Yubico";\n}\n'), "no ignored_readers entry"),
            "a # inside a comment hides the rest of the line": (dict(conf='app default {\n  debug = 0; # ignored_readers = "Yubico";\n}\n'), "no ignored_readers entry"),
            # entries that would take the HSM's reader too
            "an entry that matches every reader": (dict(conf='app default {\n  ignored_readers = " ";\n}\n'), "no ignored_readers entry"),
            "a single letter": (dict(conf='app default {\n  ignored_readers = "i";\n}\n'), "no ignored_readers entry"),
            "a second app default block has it, the first does not": (dict(
                conf='app default {\n}\napp default {\n  ignored_readers = "Yubico";\n}\n'), "no ignored_readers entry"),
            "the app block is inside another block": (dict(
                conf='reader_driver pcsc {\n  app default {\n    ignored_readers = "Yubico";\n  }\n}\n'), "no ignored_readers entry"),
            "a backslash before the name": (dict(conf='app default {\n  ignored_readers = "\\Yubico";\n}\n'), "no ignored_readers entry"),
            # what OpenSC might not parse proves nothing
            "a missing semicolon swallows the next statement": (dict(
                conf='app default {\n  ignored_readers = "ACS"\n  foo = "Yubico";\n}\n'), "cannot be read as an OpenSC configuration"),
            "braces round the value": (dict(conf='app default {\n  ignored_readers = { "Yubico" };\n}\n'), "cannot be read as an OpenSC configuration"),
            "a block that is not closed": (dict(conf='app default {\n  ignored_readers = "Yubico";\n'), "cannot be read as an OpenSC configuration"),
            "a } that closes nothing, after": (dict(conf='app default {\n  ignored_readers = "Yubico";\n}\n}\n'), "cannot be read as an OpenSC configuration"),
            "a } that closes nothing, before": (dict(conf='}\napp default {\n  ignored_readers = "Yubico";\n}\n'), "cannot be read as an OpenSC configuration"),
            "two values with no comma": (dict(conf='app default {\n  ignored_readers = "ACS" "Yubico";\n}\n'), "cannot be read as an OpenSC configuration"),
            "a list ending in a comma": (dict(conf='app default {\n  ignored_readers = "Yubico",;\n}\n'), "cannot be read as an OpenSC configuration"),
            # what cannot be read
            "a string that never ends": (dict(conf='app default {\n  ignored_readers = "Yubico;\n}\n'), "cannot be read as an OpenSC configuration"),
            "the unit has an EnvironmentFile": (dict(environment_files="/etc/default/regalia-kms (ignore_errors=no)"), "has an EnvironmentFile"),
            "the Environment cannot be parsed": (dict(environment='OPENSC_CONF="/etc/regalia-kms/opensc.conf'), "cannot read the Environment"),
            "OPENSC_CONF is set twice and the last one is not a path": (dict(environment="OPENSC_CONF=" + OPENSC + " OPENSC_CONF=relative.conf"), "does not set OPENSC_CONF"),
        }
        for name, (change, reason) in broken.items():
            with self.subTest(name):
                host = self.host(**change)
                value, why = self.verdict(host)
                self.assertFalse(value, why)
                self.assertIn(reason, why)
                self.assertTrue(all(v["value"] for k, v in measure(host).items() if k != self.control))

    def test_an_entry_counts_when_openSC_would_match_it_against_the_reader_name(self):
        for entry in ("Yubico", "YubiKey", "Yubico YubiKey", "Yubi"):
            with self.subTest(entry):
                value, why = self.verdict(self.host(conf='app default {\n  ignored_readers = "ACS", "%s";\n}\n' % entry))
                self.assertTrue(value, why)

    def test_the_configuration_is_read_as_openSC_reads_it(self):
        accepted = {
            "a list over several lines": 'app default {\n  ignored_readers = "ACS",\n    "Yubico";\n}\n',
            "a block on one line": 'app default { ignored_readers = "Yubico"; }\n',
            "after another statement on the line": 'app default {\n  debug = 0; ignored_readers = "Yubico";\n}\n',
            "an unquoted value": 'app default {\n  ignored_readers = Yubico;\n}\n',
            "a # inside an earlier string": 'app default {\n  ignored_readers = "A#1", "Yubico";\n}\n',
            "in the opensc-pkcs11 block, which is the one preferred": 'app default {\n}\napp opensc-pkcs11 {\n  ignored_readers = "Yubico";\n}\n',
            "the first of two app default blocks has it": 'app default {\n  ignored_readers = "Yubico";\n}\napp default {\n}\n',
            "the application name quoted": 'app "default" {\n  ignored_readers = "Yubico";\n}\n',
            "no space before the brace, CRLF line ends": 'app default{\r\n  ignored_readers = "Yubico";\r\n}\r\n',
            "after a nested block in the same application block": 'app default {\n  reader_driver pcsc {\n    max_send_size = 255;\n  }\n  ignored_readers = "Yubico";\n}\n',
        }
        for name, conf in accepted.items():
            with self.subTest(name):
                value, why = self.verdict(self.host(conf=conf))
                self.assertTrue(value, why)

    def test_a_variable_set_twice_counts_as_the_last(self):
        value, why = self.verdict(self.host(environment="OPENSC_CONF=/etc/other.conf OPENSC_CONF=" + OPENSC))
        self.assertTrue(value, why)

    def test_a_module_path_of_spaces_is_no_module(self):
        value, why = self.verdict(self.host(config=dict(BOTH_TOKENS, pkcs11_module_path="  "), environment=None, conf=None))
        self.assertTrue(value, why)
        self.assertIn("nothing to keep apart", why)

    def test_a_daemon_configuration_that_cannot_be_read_fails_the_control(self):
        host = self.host()
        host.files[CONFIG] = "{"
        value, why = self.verdict(host)
        self.assertFalse(value)
        self.assertIn("not valid JSON", why)



class OnlyTheKMSReachesPcscd(unittest.TestCase):
    """kms_pcscd_access_rule: the shipped polkit rule is installed byte for byte and readable by polkitd,
    nothing else on the host is seen to speak about pcscd or grant first, and polkit admits the running
    daemon (regalia#541)."""

    control = "kms_pcscd_access_rule"

    def verdict(self, host):
        result = measure(host)[self.control]
        return result["value"], result["why"]

    def test_the_probe_s_digests_are_the_shipped_rule_s(self):
        self.assertEqual(hashlib.sha256(SHIPPED_PCSCD_RULE.encode()).hexdigest(), os_probe.PCSCD_RULE_SHA256,
                         "deploy/polkit/50-regalia-kms-pcscd.rules changed: update os_probe.PCSCD_RULE_SHA256")
        bench = SHIPPED_PCSCD_RULE.replace("var ONLY_THE_KMS = true;", "var ONLY_THE_KMS = false;")
        self.assertNotEqual(bench, SHIPPED_PCSCD_RULE, "the shipped rule must have the setting to switch")
        self.assertEqual(hashlib.sha256(bench.encode()).hexdigest(), os_probe.PCSCD_RULE_BENCH_SHA256)
        # The setting is inside a function: another rules file, sharing the context, cannot reach it.
        self.assertTrue(SHIPPED_PCSCD_RULE.split("(function () {", 1)[0].count("ONLY_THE_KMS =") == 1
                        and "(function () {\n    var ONLY_THE_KMS = true;" in SHIPPED_PCSCD_RULE)

    def test_the_rule_is_read_where_the_image_installs_it(self):
        """regalia-kms-r1s.9: the image installs the rule under /usr/share/polkit-1/rules.d (build-rootfs.sh), on the verity
        /usr; /etc is a tmpfs, and an operator installs nothing there."""
        self.assertEqual(os_probe.PCSCD_RULE_PATH, "/usr/share/polkit-1/rules.d/50-regalia-kms-pcscd.rules")
        self.assertIn("50-regalia-kms-pcscd.rules", FakeHost().dirs["/usr/share/polkit-1/rules.d"])

    def test_the_shipped_rule_installed_as_shipped_passes(self):
        value, why = self.verdict(FakeHost())
        self.assertTrue(value, why)
        self.assertIn("polkit authorizes the running KMS (pid 20) for pcscd", why)

    def test_what_fails_it(self):
        def other(name, text, directory="/etc/polkit-1/rules.d"):
            def breaker(host):
                host.dirs.setdefault(directory, []).append(name)
                if text is not None:
                    host.files[directory + "/" + name] = text
            return breaker
        def installed(text):
            return lambda h: h.files.update({os_probe.PCSCD_RULE_PATH: text})
        qubes = 'polkit.addRule(function(action,subject) { if (subject.isInGroup("qubes")) return polkit.Result.YES; });\n'
        harmless = 'polkit.addRule(function(action, s) { if (action.id == "org.freedesktop.udisks2.filesystem-mount" && s.user == "backup") return polkit.Result.YES; });\n'
        cases = {
            "the rule is not installed": (lambda h: h.files.pop(os_probe.PCSCD_RULE_PATH), "missing or unreadable"),
            "the bench variant, which refuses nobody": (installed(SHIPPED_PCSCD_RULE.replace("ONLY_THE_KMS = true", "ONLY_THE_KMS = false")), "refuses nobody"),
            "another user is granted": (installed(SHIPPED_PCSCD_RULE.replace('subject.user == "root"', 'subject.user == "operator"')), "byte for byte"),
            "code after the rule": (installed(SHIPPED_PCSCD_RULE + 'polkit.addRule(function(a, s) { return "yes"; });\n'), "byte for byte"),
            "code before the rule": (installed("polkit.Result.NO=null;\n" + SHIPPED_PCSCD_RULE), "byte for byte"),
            "a form feed that turns the refusal into a comment": (installed(SHIPPED_PCSCD_RULE.replace('        return ONLY_THE_KMS', '        //\x0c return ONLY_THE_KMS')), "byte for byte"),
            "comments changed": (installed(SHIPPED_PCSCD_RULE.replace("// pcscd access", "// PCSCD access")), "byte for byte"),
            "an empty file": (installed(""), "byte for byte"),
            "the file is another user's": (lambda h: h.commands.update({RULE_STAT: "1000 644\n"}), "not root's alone to change"),
            "the file is group-writable": (lambda h: h.commands.update({RULE_STAT: "0 664\n"}), "not root's alone to change"),
            "the file is world-writable": (lambda h: h.commands.update({RULE_STAT: "0 646\n"}), "not root's alone to change"),
            "the file cannot be stat'ed": (lambda h: h.commands.pop(RULE_STAT), "not root's alone to change"),
            "stat prints something else": (lambda h: h.commands.update({RULE_STAT: "0 644 extra\n"}), "not root's alone to change"),
            "root-only (polkitd would not load it)": (lambda h: h.commands.update({RULE_STAT: "0 600\n"}), "not readable by others"),
            "root and group only": (lambda h: h.commands.update({RULE_STAT: "0 640\n"}), "not readable by others"),
            # Any other rules file is refused by name, whatever it says: the bypasses an independent
            # read found in a word list, and a file that is harmless, alike.
            "a group allowed everything, as Qubes ships": (other("00-qubes-allow-all.rules", qubes), "not known to need"),
            "results rewritten without spaces": (other("60-x.rules", "polkit.Result.NO=null;\n"), "not known to need"),
            "results rewritten by index": (other("60-x.rules", 'polkit.Result["NO"] = null;\n'), "not known to need"),
            "results rewritten by defineProperty": (other("60-x.rules", "Object.defineProperty(polkit.Result, 'NO', {value: null});\n"), "not known to need"),
            "the rule runner replaced": (other("60-x.rules", 'polkit._runRules = function(a,s){ return "y"+"es"; };\n'), "not known to need"),
            "a grant exempted by an unrelated action.id": (other("10-x.rules", 'if (action.id == "org.foo.bar") {} if (subject.isInGroup("sudo")) return polkit.Result.YES;\n'), "not known to need"),
            "a grant spelled in pieces": (other("10-x.rules", 'polkit.addRule(function(a, s) { return "y" + "es"; });\n'), "not known to need"),
            "spawn spelled differently": (other("10-x.rules", 'polkit.addRule(function(a, s) { return polkit["spawn"](["/bin/x"]); });\n'), "not known to need"),
            "a harmless rule for another action": (other("10-backup.rules", harmless), "not known to need"),
            "the same in the distribution's directory": (other("00-allow.rules", qubes, "/usr/share/polkit-1/rules.d"), "not known to need"),
            "the same in /usr/local": (other("00-allow.rules", qubes, "/usr/local/share/polkit-1/rules.d"), "not known to need"),
            "the same in /run": (other("00-allow.rules", qubes, "/run/polkit-1/rules.d"), "not known to need"),
            # polkitd reads a file in /etc in place of the same name in /usr/share: the image's rule would be shadowed
            "a file of the same name in /etc": (other("50-regalia-kms-pcscd.rules", SHIPPED_PCSCD_RULE, "/etc/polkit-1/rules.d"), "not known to need"),
            "a file of the same name in /usr/local": (other("50-regalia-kms-pcscd.rules", SHIPPED_PCSCD_RULE, "/usr/local/share/polkit-1/rules.d"), "not known to need"),
            "the distribution's file, changed": (lambda h: h.files.update({"/usr/share/polkit-1/rules.d/50-default.rules": DEBIAN_DEFAULT_RULE + qubes}), "digest differs"),
            "the distribution's file, unreadable": (lambda h: h.files.pop("/usr/share/polkit-1/rules.d/50-default.rules"), "cannot be read"),
            "a rules directory that cannot be listed": (lambda h: h.unlistable.add("/usr/share/polkit-1/rules.d"), "cannot be listed"),
            "a rules directory another user can change": (lambda h: h.commands.update({("stat", "-L", "-c", "%u %a", "/usr/share/polkit-1/rules.d"): "0 777\n"}), "not root's alone to change"),
            "an EMPTY rules directory anyone can write": (lambda h: h.commands.update({("stat", "-L", "-c", "%u %a", "/usr/local/share/polkit-1/rules.d"): "1000 777\n"}), "not root's alone to change"),
            "the parent of a rules directory anyone can write": (lambda h: h.commands.update({("stat", "-L", "-c", "%u %a", "/run/polkit-1"): "0 777\n"}), "not root's alone to change"),
            "a rules directory that is not root's": (lambda h: h.commands.update({("stat", "-L", "-c", "%u %a", "/etc/polkit-1/rules.d"): "1000 755\n"}), "not root's alone to change"),
            "the daemon is not running": (lambda h: h.commands.update({MAINPID_VALUE: "0\n"}), "is not running"),
            "polkit refuses the daemon access_pcsc": (lambda h: h.commands.pop(("pkcheck", "--action-id", "org.debian.pcsc-lite.access_pcsc", "--process", "20")), "does not authorize the running KMS"),
            "polkit refuses the daemon access_card": (lambda h: h.commands.pop(("pkcheck", "--action-id", "org.debian.pcsc-lite.access_card", "--process", "20")), "does not authorize the running KMS"),
        }
        for name, (breaker, reason) in cases.items():
            with self.subTest(name):
                host = FakeHost()
                breaker(host)
                value, why = self.verdict(host)
                self.assertFalse(value, why)
                self.assertIn(reason, why)
                self.assertTrue(all(v["value"] for k, v in measure(host).items() if k != self.control))

    def test_a_rules_directory_that_does_not_exist_needs_no_stat(self):
        host = FakeHost()
        for key in (("test", "-d", "/run/polkit-1/rules.d"), ("test", "-e", "/run/polkit-1/rules.d"),
                    ("stat", "-L", "-c", "%u %a", "/run/polkit-1/rules.d"), ("stat", "-L", "-c", "%u %a", "/run/polkit-1")):
            host.commands.pop(key)
        host.dirs.pop("/run/polkit-1/rules.d")
        value, why = self.verdict(host)
        self.assertTrue(value, why)
        self.assertIn("the only other rules files are the distribution's", why)

    def test_the_known_digests_are_debian_13_s_files(self):
        """The real check, on this machine: see known_rules_check. CI's job known-polkit-rules-debian13 runs it in a
        debian:13 container with the named packages and REGALIA_EXPECT_DEBIAN13_RULES=1."""
        status, why = known_rules_check(REAL_KNOWN_RULES_FILES, os_release(), lambda path: Path(path).read_bytes(),
                                        os.environ.get("REGALIA_EXPECT_DEBIAN13_RULES") == "1")
        if status == "skip":
            self.skipTest(why)
        self.assertEqual(status, "ok", why)


    def test_a_flipped_known_digest_fails_on_this_machine_s_files(self):
        """The control for the check above, on the same real files: with a known digest changed, it fails. It runs
        wherever Debian 13 has any of the files, so CI's job known-polkit-rules-debian13 cannot pass it by a skip even
        without REGALIA_EXPECT_DEBIAN13_RULES (tests/test_known_polkit_rules_job.py holds the job to setting it)."""
        status, why, flipped = flipped_digest_control(REAL_KNOWN_RULES_FILES, os_release(), lambda path: Path(path).read_bytes(),
                                                      os.environ.get("REGALIA_EXPECT_DEBIAN13_RULES") == "1")
        if status == "skip":
            self.skipTest(why)
        self.assertEqual(status, "ok", why)
        self.assertTrue(flipped)


def flipped_digest_control(known, release, read, expect):
    """known_rules_check with each known digest that this machine has a file for changed in turn: every one must fail,
    naming its path. As ("ok" | "fail" | "skip", why, the paths flipped); it skips where known_rules_check would, and fails
    where the unchanged check already does."""
    status, why = known_rules_check(known, release, read, expect)
    if status != "ok":
        # a skip where the check skips; a check that already fails has nothing to control
        return status, why, []
    present = []
    for path in sorted(known):
        try:
            read(path)
        except OSError:
            continue
        present.append(path)
    for path in present:
        flipped_status, flipped_why = known_rules_check(dict(known, **{path: "0" * 64}), release, read, expect)
        if flipped_status != "fail" or path not in flipped_why:
            return "fail", "with %s's digest changed the check still says %s: %s" % (path, flipped_status, flipped_why), present
    return "ok", "each of %d flipped digests fails" % len(present), present


def os_release(path="/etc/os-release"):
    """(ID, VERSION_ID) from os-release, or (None, None) when it cannot be read."""
    fields = {}
    try:
        for line in Path(path).read_text().splitlines():
            key, sep, value = line.partition("=")
            if sep:
                fields[key] = value.strip().strip('"')
    except OSError:
        return None, None
    return fields.get("ID"), fields.get("VERSION_ID")


def known_rules_check(known, release, read, expect):
    """Whether this machine's polkit rules files are the ones os_probe knows, as ("ok" | "fail" | "skip", why).

    os_probe.KNOWN_RULES_FILES are Debian 13's (its comment names the packages), and a KMS host is Debian 13. On any
    other system the files say nothing about them: build-test's runner is Ubuntu, whose systemd 259.9-0ubuntu0.1 ships
    another systemd-networkd.rules (682272c7…, regalia-9qj), and adding that digest would let a KMS host carry it. So
    it compares only on Debian 13 and otherwise skips, naming the system. With `expect` (CI's job
    known-polkit-rules-debian13, the named packages installed) it never skips and every file must be present."""
    if release != ("debian", "13"):
        system = " ".join(part for part in release if part) or "of unknown kind (no /etc/os-release)"
        why = ("this machine is %s, not Debian 13: its polkit rules files say nothing about the Debian 13 files "
               "os_probe knows; CI's job known-polkit-rules-debian13 checks those" % system)
        return ("fail" if expect else "skip"), why
    wrong, missing = [], []
    for path, digest in sorted(known.items()):
        try:
            data = read(path)
        except OSError:
            missing.append(path)
            continue
        if hashlib.sha256(data).hexdigest() != digest:
            wrong.append("%s is %s on this machine, not the %s the probe knows" % (path, hashlib.sha256(data).hexdigest(), digest))
    if expect and missing:
        wrong += ["%s is missing, which the named packages install" % path for path in missing]
    if wrong:
        return "fail", "; ".join(wrong)
    if len(missing) == len(known):
        return "skip", "Debian 13, but no polkit rules file the probe knows is readable here"
    return "ok", "%d of %d known files agree" % (len(known) - len(missing), len(known))


class KnownRulesCheck(unittest.TestCase):
    """known_rules_check, with a stand-in os-release and files: it compares on Debian 13, says so loudly elsewhere,
    and fails closed where CI expects the files (regalia-9qj)."""

    KNOWN = {"/usr/share/polkit-1/rules.d/a.rules": hashlib.sha256(b"a").hexdigest(),
             "/usr/share/polkit-1/rules.d/b.rules": hashlib.sha256(b"b").hexdigest()}
    FILES = {"/usr/share/polkit-1/rules.d/a.rules": b"a", "/usr/share/polkit-1/rules.d/b.rules": b"b"}

    def read(self, files):
        def read(path):
            if path not in files:
                raise FileNotFoundError(path)
            return files[path]
        return read

    def test_on_debian_13_it_compares(self):
        self.assertEqual(known_rules_check(self.KNOWN, ("debian", "13"), self.read(self.FILES), False)[0], "ok")
        status, why = known_rules_check(self.KNOWN, ("debian", "13"), self.read(dict(self.FILES, **{"/usr/share/polkit-1/rules.d/b.rules": b"B"})), False)
        self.assertEqual(status, "fail")
        self.assertIn("b.rules is %s on this machine" % hashlib.sha256(b"B").hexdigest(), why)

    def test_a_flipped_known_digest_fails(self):
        """The mutant TEAMLEAD-grafana asked for: one digest the probe knows, changed, is red where the files are real."""
        known = dict(self.KNOWN, **{"/usr/share/polkit-1/rules.d/a.rules": "0" * 64})
        self.assertEqual(known_rules_check(known, ("debian", "13"), self.read(self.FILES), True)[0], "fail")

    def test_elsewhere_it_skips_naming_the_system_and_the_job(self):
        status, why = known_rules_check(self.KNOWN, ("ubuntu", "26.04"), self.read(self.FILES), False)
        self.assertEqual(status, "skip")
        self.assertIn("ubuntu 26.04, not Debian 13", why)
        self.assertIn("known-polkit-rules-debian13", why)
        self.assertEqual(known_rules_check(self.KNOWN, ("debian", "12"), self.read(self.FILES), False)[0], "skip")
        status, why = known_rules_check(self.KNOWN, (None, None), self.read(self.FILES), False)
        self.assertEqual(status, "skip")
        self.assertIn("of unknown kind (no /etc/os-release), not Debian 13", why)

    def test_where_ci_expects_the_files_it_never_skips(self):
        self.assertEqual(known_rules_check(self.KNOWN, ("ubuntu", "26.04"), self.read(self.FILES), True)[0], "fail")
        status, why = known_rules_check(self.KNOWN, ("debian", "13"), self.read({"/usr/share/polkit-1/rules.d/a.rules": b"a"}), True)
        self.assertEqual(status, "fail")
        self.assertIn("b.rules is missing", why)
        self.assertEqual(known_rules_check(self.KNOWN, ("debian", "13"), self.read({}), True)[0], "fail")

    def test_without_ci_a_missing_file_is_left_out_and_none_is_a_skip(self):
        self.assertEqual(known_rules_check(self.KNOWN, ("debian", "13"), self.read({"/usr/share/polkit-1/rules.d/a.rules": b"a"}), False),
                         ("ok", "1 of 2 known files agree"))
        self.assertEqual(known_rules_check(self.KNOWN, ("debian", "13"), self.read({}), False)[0], "skip")

    def test_the_control_runs_on_debian_13_without_the_variable(self):
        """regalia-9qj review: a control that skips reads as success; without the variable it still runs on Debian 13."""
        status, why, flipped = flipped_digest_control(self.KNOWN, ("debian", "13"), self.read(self.FILES), False)
        self.assertEqual((status, flipped), ("ok", sorted(self.FILES)), why)
        status, _, flipped = flipped_digest_control(self.KNOWN, ("debian", "13"), self.read({"/usr/share/polkit-1/rules.d/a.rules": b"a"}), False)
        self.assertEqual((status, flipped), ("ok", ["/usr/share/polkit-1/rules.d/a.rules"]))

    def test_the_control_fails_when_a_flip_is_not_seen(self):
        blind = lambda known, release, read, expect: ("ok", "blind")
        original = globals()["known_rules_check"]
        globals()["known_rules_check"] = lambda known, release, read, expect: (
            original(known, release, read, expect) if known == self.KNOWN else blind(known, release, read, expect))
        try:
            status, why, _ = flipped_digest_control(self.KNOWN, ("debian", "13"), self.read(self.FILES), False)
        finally:
            globals()["known_rules_check"] = original
        self.assertEqual(status, "fail")
        self.assertIn("still says ok", why)

    def test_the_control_skips_only_where_the_check_does(self):
        self.assertEqual(flipped_digest_control(self.KNOWN, ("ubuntu", "26.04"), self.read(self.FILES), False)[0], "skip")
        self.assertEqual(flipped_digest_control(self.KNOWN, ("ubuntu", "26.04"), self.read(self.FILES), True)[0], "fail")
        self.assertEqual(flipped_digest_control(self.KNOWN, ("debian", "13"), self.read({}), False)[0], "skip")
        self.assertEqual(flipped_digest_control(self.KNOWN, ("debian", "13"), self.read({}), True)[0], "fail")
        changed = dict(self.FILES, **{"/usr/share/polkit-1/rules.d/b.rules": b"B"})
        self.assertEqual(flipped_digest_control(self.KNOWN, ("debian", "13"), self.read(changed), False)[0], "fail")

    def test_os_release_is_read_quoted_or_not(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "os-release")
            Path(path).write_text('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n')
            self.assertEqual(os_release(path), ("debian", "13"))
            self.assertEqual(os_release(os.path.join(d, "absent")), (None, None))

if __name__ == "__main__":
    unittest.main()
