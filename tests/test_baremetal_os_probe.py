"""deploy/baremetal/os_probe.py: the KMS host's OS-hardening probes (core dumps, hibernation, swap, an
unprivileged service) and the pcscd client check, against a fake host. Moved here with the probes from
the Proxmox guest probe, since removed (ADR-0002 D22, #55)."""
import configparser
import json
import os
import pathlib
import struct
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
CONFIG = "/etc/regalia-kms/config.json"
ADMISSION = {"listen_address": "0.0.0.0:8443", "runtime_admission": "required", "runtime_admission_path": "/run/regalia/admission/admission.json",
             "runtime_admission_owner": "regalia-admission", "node_id": "site-a", "boot_session_path": "/run/regalia/boot-session",
             "membership_chain_path": "/var/lib/regalia-sync/chain.json", "membership_chain_owner": "regalia-sync"}
# What the lease service's unit and process look like when it runs as its own user (#191; systemd 257)
LEASE_SHOW = ("systemctl", "show", os_probe.ADMISSION_SERVICE, "-p", "User,NoNewPrivileges,CapabilityBoundingSet,MainPID,LoadState")
LEASE_USER = ("getent", "passwd", "regalia-admission")


PCSCD_SVC_SHOW = ("systemctl", "show", "pcscd.service", "-p",
                  "ExecStart,LoadState,UnitFileState,RefuseManualStart,Requires,Wants,Requisite,BindsTo,After,ExecMainStartTimestampMonotonic")
PCSCD_SOCK_SHOW = ("systemctl", "show", "pcscd.socket", "-p",
                   "ActiveState,LoadState,SocketUser,SocketGroup,SocketMode,DirectoryMode")
POLKIT_SVC_SHOW = ("systemctl", "show", "polkit.service", "-p", "LoadState,ActiveState")
POLKIT_PGREP = ("pgrep", "-x", "polkitd")
PCSCD_JOURNAL = ("journalctl", "-b", "-u", "pcscd.service", "--no-pager", "-o", "cat")
ALL_UNITS_GROUPS = ("systemctl", "show", "--all", "-p", "Id,Group,SupplementaryGroups", "*.service", "*.socket")
PCSCD_DIR_STAT = ("stat", "-c", "%F %u %g %a", "/run/pcscd")
PCSCD_SOCK_STAT = ("stat", "-c", "%F %u %g %a", os_probe.PCSCD_SOCKET)
PCSCD_GROUP_GETENT = ("getent", "group", "regalia-pcscd")
ALL_GROUPS_GETENT = ("getent", "group")
PASSWD_GETENT = ("getent", "passwd")
USB_TEST = ("test", "-d", "/dev/bus/usb")
USB_FIND = ("find", "/dev/bus/usb", "-type", "c", "-printf", "%U %G %m %p\\n")
USB_UDEV_1 = ("udevadm", "info", "--query=property", "--name", "/dev/bus/usb/001/001")
USB_UDEV_2 = ("udevadm", "info", "--query=property", "--name", "/dev/bus/usb/001/002")
UNIT_FILE_RE = ("^[[:space:]]*(Group|SupplementaryGroups)[[:space:]]*="
                "([[:space:]]*(regalia-pcscd|994)([[:space:]]|$)|.*[[:space:]](regalia-pcscd|994)([[:space:]]|$))")
UNIT_FILES_GREP = ("grep", "-RlE", "--include=*.service", "--include=*.socket", "--include=*.conf",
                   UNIT_FILE_RE, "/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system")
UNIT_CONT_RE = ("^[[:space:]]*(Group|SupplementaryGroups)[[:space:]]*(=.*)?\\\\"
                "[[:space:]]*$")
UNIT_CONT_GREP = ("grep", "-RlE", "--include=*.service", "--include=*.socket", "--include=*.conf",
                  UNIT_CONT_RE, "/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system")


def posix_acl_xattr(*entries):
    """Build a Linux system.posix_acl_access xattr payload from (tag, perm, id) tuples."""
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, eid) for tag, perm, eid in entries)


def pcscd_exec_start(args="--foreground --auto-exit --disable-polkit"):
    return ("{ path=/usr/sbin/pcscd ; argv[]=/usr/sbin/pcscd %s ; ignore_errors=no ; start_time=[n/a] ; "
            "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }" % args)


def exec_start(arguments="-config " + CONFIG, load="loaded"):
    """What `systemctl show -p ExecStart,LoadState` prints for the shipped unit (systemd 257)."""
    binary = "/usr/sbin/regalia-kms"
    return ("ExecStart={ path=%s ; argv[]=%s %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; "
            "code=(null) ; status=0/0 }\nLoadState=%s\n" % (binary, binary, arguments, load))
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
    return ("Name:\tregalia-kms\nUid:\t995\t995\t995\t995\nGid:\t995\t995\t995\t995\nGroups:\t\n"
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


class FakeHost:
    """A hardened KMS host by default; each test breaks exactly one thing and asks for the verdict."""

    def __init__(self):
        self.files = {
            "/proc/sys/fs/suid_dumpable": "0\n",
            "/proc/sys/kernel/core_pattern": "|/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n",
            "/proc/cmdline": "BOOT_IMAGE=/vmlinuz root=/dev/mapper/root ro quiet\n",
            "/proc/swaps": "Filename\tType\tSize\tUsed\tPriority\n",
            "/sys/module/apparmor/parameters/enabled": "Y\n",
            "/proc/20/status": proc_status(),
            "/proc/30/status": "Name:\tpython3\nUid:\t991\t991\t991\t991\nGid:\t991\t991\t991\t991\n",
            "/proc/20/attr/apparmor/current": "regalia-kms (enforce)\n",
            CONFIG: json.dumps(ADMISSION),
            "/etc/group": "root:x:0:\nregalia-kms:x:995:\nregalia-pcscd:x:994:\n",
            "/etc/gshadow": "root:*::\nregalia-kms:!::\nregalia-pcscd:!::\n",
            "/proc/40/status": sync_status(),
        }
        # the kernel as the image's sysctl.d leaves it (the kernel writes each value with a newline)
        for key, value in os_probe.SYSCTL_BASELINE.items():
            for path in sysctl_paths(key):
                self.files[path] = value + "\n"
        self.dirs = {"/proc/sys/net/ipv4/conf": list(INTERFACES), "/proc/sys/net/ipv6/conf": list(INTERFACES)}
        self.commands = {
            ("systemctl", "show", os_probe.SERVICE, "-p", "LimitCORE,LoadState"): "LimitCORE=0\nLoadState=loaded\n",
            ("systemctl", "show", os_probe.SERVICE, "-p", "User,NoNewPrivileges,LoadState"):
                "User=regalia-kms\nNoNewPrivileges=yes\nLoadState=loaded\n",
            SANDBOX_SHOW: hardened_sandbox(),
            CAPS_SHOW: show(CapabilityBoundingSet="", AmbientCapabilities="", LoadState="loaded"),
            PID_SHOW: "MainPID=20\n",
            PCSCD_SVC_SHOW: show(ExecStart=pcscd_exec_start(), LoadState="loaded", UnitFileState="static",
                                 RefuseManualStart="yes", Requires="pcscd.socket", Wants="", Requisite="",
                                 BindsTo="", After="pcscd.socket", ExecMainStartTimestampMonotonic="23456789"),
            PCSCD_SOCK_SHOW: show(ActiveState="active", LoadState="loaded", SocketUser="root",
                                  SocketGroup="regalia-pcscd", SocketMode="0660", DirectoryMode="0750"),
            POLKIT_SVC_SHOW: show(LoadState="masked", ActiveState="inactive"),
            UNIT_CONT_GREP: (1, ""),
            POLKIT_PGREP: (1, ""),
            PCSCD_JOURNAL: ("Started pcscd.service - PC/SC Smart Card Daemon.\n"
                            "pcscd.service: Deactivated successfully.\n"
                            "Started pcscd.service - PC/SC Smart Card Daemon.\n"),
            ALL_UNITS_GROUPS: (f"Id={os_probe.SERVICE}\nGroup=regalia-kms\nSupplementaryGroups=regalia-pcscd\n\n"
                               "Id=pcscd.service\nGroup=\nSupplementaryGroups=\n\n"
                               "Id=chrony.service\nGroup=_chrony\nSupplementaryGroups=\n"),
            PCSCD_DIR_STAT: "directory 0 994 750\n",
            PCSCD_SOCK_STAT: "socket 0 994 660\n",
            PCSCD_GROUP_GETENT: "regalia-pcscd:x:994:\n",
            ALL_GROUPS_GETENT: "root:x:0:\nregalia-kms:x:995:\nregalia-pcscd:x:994:\n",
            PASSWD_GETENT: ("root:x:0:0:root:/root:/bin/bash\n"
                            "regalia-kms:x:995:995:Regalia KMS daemon:/var/lib/regalia-kms:/usr/sbin/nologin\n"
                            "regalia-sync:x:990:990:Regalia KMS three-site transport:/var/lib/regalia-sync:/usr/sbin/nologin\n"),
            USB_TEST: "",
            USB_FIND: "0 0 664 /dev/bus/usb/001/001\n0 0 600 /dev/bus/usb/001/002\n",
            USB_UDEV_1: "DEVNAME=/dev/bus/usb/001/001\nTAGS=:seat:\nCURRENT_TAGS=:seat:\n",
            USB_UDEV_2: "DEVNAME=/dev/bus/usb/001/002\nID_SMARTCARD_READER=1\nTAGS=:\nCURRENT_TAGS=:\n",
            EXEC_SHOW: exec_start(),
            LEASE_SHOW: show(User="regalia-admission", NoNewPrivileges="yes", CapabilityBoundingSet="", MainPID="30", LoadState="loaded"),
            LEASE_USER: "regalia-admission:x:991:991:Regalia KMS runtime admission:/var/lib/regalia-admission:/usr/sbin/nologin\n",
            KMS_IDENTITY: show(User="regalia-kms", MainPID="20", LoadState="loaded"),
            SYNC_IDENTITY: show(User="regalia-sync", MainPID="40", LoadState="loaded"),
            KMS_USER: "regalia-kms:x:995:995:Regalia KMS daemon:/var/lib/regalia-kms:/usr/sbin/nologin\n",
            SYNC_USER: "regalia-sync:x:990:990:Regalia KMS three-site transport:/var/lib/regalia-sync:/usr/sbin/nologin\n",
            ("systemd-analyze", "cat-config", "systemd/coredump.conf"): "[Coredump]\n#Storage=external\nStorage=none\n",
            ("systemd-analyze", "cat-config", "systemd/sleep.conf"): "[Sleep]\n",
            # The real layout (measured with pcsc_scan): the server endpoint carries the socket path,
            # the client endpoint shows `*` and is found by inode.
            ("ss", "-xpn"): 'u_str ESTAB 0 0 /run/pcscd/pcscd.comm 111 * 222 users:(("pcscd",pid=10,fd=5))\n'
                            'u_str ESTAB 0 0 * 222 * 111 users:(("regalia-kms",pid=20,fd=9))\n',
        }
        self.links = {"/proc/20/exe": "/usr/sbin/regalia-kms", "/proc/10/exe": "/usr/sbin/pcscd"}
        for target in os_probe.HIBERNATING_TARGETS:
            self.commands[("systemctl", "is-enabled", target)] = "masked\n"
        self.installed = set()
        self.xattrs = {}
        self.xattr_errors = set()
        self.errors = set()

    def getxattr(self, path, name):
        if (path, name) in self.xattr_errors:
            return os_probe.READ_FAILED
        return self.xattrs.get((path, name))

    def read(self, path):
        return self.files.get(path)

    def listdir(self, path):
        return list(self.dirs.get(path, []))

    def read_bytes(self, path):
        text = self.files.get(path)
        return None if text is None else text.encode()

    def run(self, argv):
        if tuple(argv) in self.errors:
            return (2, "")
        out = self.commands.get(tuple(argv))
        if out is None:
            return (1, "")
        if isinstance(out, tuple):
            return out
        return (0, out)

    def which(self, tool):
        return f"/usr/bin/{tool}" if tool in self.installed else None

    def readlink(self, path):
        return self.links.get(path)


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
                lambda g: g.files.__setitem__("/proc/cmdline", "root=/dev/sda1 resume=/dev/sda2\n"),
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
                lambda g: g.files.__setitem__("/proc/20/status", proc_status().replace("Groups:\t\n", "Groups:\t990\n")),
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
                    # process status the kernel does not give also hides the daemon's user.
                    shared = {"bootstrap_and_kms_users_separate"} if "/proc/20/status" not in host.files else set()
                    self.assertTrue(all(v["value"] for k, v in measure(host).items() if k not in set(SANDBOX) | shared))

    def test_the_daemon_s_own_configuration_must_require_a_runtime_lease(self):
        """kms_runtime_admission_required reads the file the unit starts the daemon with (#74)."""
        results = measure(FakeHost())
        self.assertTrue(results["kms_runtime_admission_required"]["value"])
        self.assertIn("runtime_admission required, node site-a, admission file /run/regalia/admission/admission.json; "
                      "the lease service runs as regalia-admission (uid 991, pid 30)", results["kms_runtime_admission_required"]["why"])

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
            ("no -config", "is not started with exactly one absolute -config file", started("-listen 127.0.0.1:8443")),
            ("a relative -config", "is not started with exactly one absolute -config file", started("-config config.json")),
            ("two -config", "is not started with exactly one absolute -config file", started("-config /etc/a.json -config " + CONFIG)),
            ("-config last, with no value", "is not started with exactly one absolute -config file", started("-check-config -config")),
            ("the unit not loaded", "regalia-kms.service is not loaded", started("-config " + CONFIG, "not-found")),
            ("systemctl answers nothing", "regalia-kms.service is not loaded", lambda g: g.commands.pop(EXEC_SHOW)),
            ("another file than the one the unit names", "cannot read the daemon's configuration /etc/other.json", started("-config /etc/other.json")),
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
        # the other spellings of the flag are read too, and it is the file the unit names that counts
        for arguments in ("--config " + CONFIG, "-config=" + CONFIG, "--config=" + CONFIG, "-listen 0.0.0.0:8443 -config " + CONFIG):
            with self.subTest(arguments=arguments):
                host = FakeHost()
                host.commands[EXEC_SHOW] = exec_start(arguments)
                self.assertTrue(measure(host)["kms_runtime_admission_required"]["value"])
        host = FakeHost()
        host.files["/etc/other.json"] = json.dumps(dict(ADMISSION, runtime_admission="disabled-for-lab"))
        host.commands[EXEC_SHOW] = exec_start("-config /etc/other.json")
        self.assertFalse(measure(host)["kms_runtime_admission_required"]["value"])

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
    """kms_pcscd_access_rule (regalia-kms-r1s.20): polkit plays no part in pcscd authorization or activation
    (polkit.service masked/inactive, pcscd.service has no polkit dependency and runs --disable-polkit --auto-exit),
    pcscd starts only by socket activation (RefuseManualStart=yes, Requires=pcscd.socket, /etc/init.d/pcscd absent),
    kernel unix-socket DAC restricts /run/pcscd (0750) and /run/pcscd/pcscd.comm (0660) to root:regalia-pcscd (C1),
    no other user, group alias, unit or unit file carries regalia-pcscd's numeric GID (C2), and /dev/bus/usb/...
    nodes have no non-root write mode, udev uaccess tag, or write POSIX ACL (C3)."""

    control = "kms_pcscd_access_rule"

    def verdict(self, host):
        result = measure(host)[self.control]
        return result["value"], result["why"]

    def test_socket_dac_host_passes(self):
        value, why = self.verdict(FakeHost())
        self.assertTrue(value, why)
        self.assertIn("pcscd.socket active", why)
        self.assertIn("--disable-polkit", why)
        self.assertIn("polkit disabled", why)
        self.assertIn("root:regalia-pcscd", why)

    def test_polkitd_binary_on_disk_still_passes_when_polkit_service_masked(self):
        """Debian trixie's pcscd depends on polkitd, so the binary remains installed on the image; the probe
        passes as long as polkit.service is masked/inactive and pcscd.service drops polkit."""
        host = FakeHost()
        host.installed.add("polkitd")
        host.commands[("test", "-e", "/usr/lib/polkit-1/polkitd")] = ""
        value, why = self.verdict(host)
        self.assertTrue(value, why)

    def test_usb_bus_absent_passes(self):
        host = FakeHost()
        host.commands.pop(USB_TEST)
        host.commands.pop(USB_FIND)
        value, why = self.verdict(host)
        self.assertTrue(value, why)

    def test_readonly_posix_acl_on_usb_node_passes(self):
        host = FakeHost()
        # ACL_USER (0x02) uid=1000 read-only (0x04)
        host.xattrs[("/dev/bus/usb/001/002", "system.posix_acl_access")] = posix_acl_xattr((0x02, 0x04, 1000))
        value, why = self.verdict(host)
        self.assertTrue(value, why)

    def test_no_journal_at_all_still_passes(self):
        """Round A: state-only rule; an empty, rotated or missing journal must not fail it."""
        host = FakeHost()
        host.commands.pop(PCSCD_JOURNAL)
        value, why = self.verdict(host)
        self.assertTrue(value, why)

    def test_kms_own_unit_file_and_dropin_pass(self):
        """Only regalia-kms.service and its drop-in pcscd.conf may name the group in a unit file."""
        host = FakeHost()
        host.commands[UNIT_FILES_GREP] = ("/etc/systemd/system/regalia-kms.service\n"
                                          "/etc/systemd/system/regalia-kms.service.d/pcscd.conf\n")
        value, why = self.verdict(host)
        self.assertTrue(value, why)

    def test_kms_wants_symlink_passes(self):
        """grep -R lists the KMS unit's own wants symlink too; the basename rule allows it."""
        host = FakeHost()
        host.commands[UNIT_FILES_GREP] = "/etc/systemd/system/multi-user.target.wants/regalia-kms.service\n"
        value, why = self.verdict(host)
        self.assertTrue(value, why)

    def test_kms_dropin_continued_line_passes(self):
        """A continued Group=/SupplementaryGroups= line in the KMS drop-in pcscd.conf is allowed by
        the same basename/drop-in rule as the direct-assignment scan."""
        host = FakeHost()
        host.commands[UNIT_CONT_GREP] = "/etc/systemd/system/regalia-kms.service.d/pcscd.conf\n"
        value, why = self.verdict(host)
        self.assertTrue(value, why)

    def test_what_fails_it(self):
        def pcscd_svc(**changed):
            props = dict(ExecStart=pcscd_exec_start(), LoadState="loaded", UnitFileState="static",
                         RefuseManualStart="yes", Requires="pcscd.socket", Wants="", Requisite="",
                         BindsTo="", After="pcscd.socket", ExecMainStartTimestampMonotonic="23456789")
            props.update(changed)
            return lambda h: h.commands.__setitem__(PCSCD_SVC_SHOW, show(**props))

        def pcscd_sock(**changed):
            props = dict(ActiveState="active", LoadState="loaded", SocketUser="root",
                         SocketGroup="regalia-pcscd", SocketMode="0660", DirectoryMode="0750")
            props.update(changed)
            return lambda h: h.commands.__setitem__(PCSCD_SOCK_SHOW, show(**props))

        cases = {
            # MUST 1: polkit plays no part in pcscd authorization or activation
            "polkit.service loaded": (
                lambda h: h.commands.__setitem__(POLKIT_SVC_SHOW, show(LoadState="loaded", ActiveState="inactive")),
                "polkit.service"),
            "polkit.service active": (
                lambda h: h.commands.__setitem__(POLKIT_SVC_SHOW, show(LoadState="masked", ActiveState="active")),
                "polkit.service"),
            "polkit.service ActiveState missing": (
                lambda h: h.commands.__setitem__(POLKIT_SVC_SHOW, show(LoadState="masked")),
                "ActiveState=unreadable"),
            "polkit.service ActiveState deactivating": (
                lambda h: h.commands.__setitem__(POLKIT_SVC_SHOW, show(LoadState="masked", ActiveState="deactivating")),
                "deactivating"),
            "a polkitd process runs outside the unit": (
                lambda h: h.commands.__setitem__(POLKIT_PGREP, "1234\n"),
                "a polkitd process is running"),
            "pgrep polkitd fails (rc 2, fails closed)": (
                lambda h: h.errors.add(POLKIT_PGREP),
                "cannot determine whether polkitd is running"),
            "pgrep polkitd cannot launch (rc 127, fails closed)": (
                lambda h: setattr(h, "run", lambda argv: (127, "") if tuple(argv) == POLKIT_PGREP
                                  else FakeHost.run(h, argv)),
                "cannot determine whether polkitd is running"),
            "pcscd.service Requires=polkit.service": (
                pcscd_svc(Requires="pcscd.socket polkit.service"),
                "polkit.service"),
            "pcscd.service Wants=polkit.service": (
                pcscd_svc(Wants="polkit.service"),
                "polkit.service"),
            # MUST 3 / C1: pcscd.service ExecStart and socket-activation only
            "pcscd.service not loaded": (pcscd_svc(LoadState="not-found"), "pcscd.service is not loaded"),
            "pcscd.service enabled directly": (pcscd_svc(UnitFileState="enabled"), "enabled directly"),
            "pcscd.service enabled at runtime": (
                pcscd_svc(UnitFileState="enabled-runtime"), "UnitFileState=enabled-runtime"),
            "pcscd.service allows manual start": (
                pcscd_svc(RefuseManualStart="no"),
                "RefuseManualStart=yes"),
            "pcscd.service missing Requires=pcscd.socket": (
                pcscd_svc(Requires=""),
                "Requires=pcscd.socket"),
            "/etc/init.d/pcscd init script present": (
                lambda h: h.commands.__setitem__(("test", "-e", "/etc/init.d/pcscd"), ""),
                "/etc/init.d/pcscd"),
            "/etc/init.d/pcscd dangling symlink (test -L rc 0)": (
                lambda h: h.commands.__setitem__(("test", "-L", "/etc/init.d/pcscd"), ""),
                "/etc/init.d/pcscd is present"),
            "init script test cannot launch (rc 127, fails closed)": (
                lambda h: setattr(h, "run", lambda argv: (127, "")
                                  if tuple(argv) == ("test", "-e", "/etc/init.d/pcscd")
                                  else FakeHost.run(h, argv)),
                "cannot determine whether /etc/init.d/pcscd exists"),
            "pcscd.service without --disable-polkit": (
                pcscd_svc(ExecStart=pcscd_exec_start("--foreground --auto-exit")),
                "--disable-polkit"),
            "pcscd.service without --auto-exit": (
                pcscd_svc(ExecStart=pcscd_exec_start("--foreground --disable-polkit")),
                "--auto-exit"),
            "pcscd.service has two ExecStart lines": (
                lambda h: h.commands.__setitem__(
                    PCSCD_SVC_SHOW,
                    f"ExecStart={pcscd_exec_start('--foreground --auto-exit')}\n"
                    f"ExecStart={pcscd_exec_start()}\n"
                    "LoadState=loaded\nUnitFileState=static\nRefuseManualStart=yes\n"
                    "Requires=pcscd.socket\nWants=\nRequisite=\nBindsTo=\nAfter=pcscd.socket\n"
                    "ExecMainStartTimestampMonotonic=23456789\n"),
                "--disable-polkit"),
            "pcscd.service has never started": (
                pcscd_svc(ExecMainStartTimestampMonotonic="0"),
                "has not started yet"),
            # C1: pcscd.socket active and configured for root:regalia-pcscd 0660 / 0750
            "pcscd.socket not loaded": (pcscd_sock(LoadState="not-found"), "pcscd.socket is not loaded"),
            "pcscd.socket not active": (pcscd_sock(ActiveState="inactive"), "pcscd.socket is not active"),
            "pcscd.socket wrong SocketGroup": (pcscd_sock(SocketGroup="root"), "not root:regalia-pcscd"),
            "pcscd.socket wrong SocketUser": (pcscd_sock(SocketUser="pcscd"), "not root:regalia-pcscd"),
            "pcscd.socket wrong SocketMode": (pcscd_sock(SocketMode="0666"), "not 0660/0750"),
            "pcscd.socket wrong DirectoryMode": (pcscd_sock(DirectoryMode="0755"), "not 0660/0750"),
            # C1 / MUST 2: live socket and directory modes
            "/run/pcscd wrong mode 0755": (
                lambda h: h.commands.__setitem__(PCSCD_DIR_STAT, "directory 0 994 755\n"),
                "/run/pcscd is not a root:regalia-pcscd"),
            "/run/pcscd wrong group (root:root)": (
                lambda h: h.commands.__setitem__(PCSCD_DIR_STAT, "directory 0 0 750\n"),
                "/run/pcscd is not a root:regalia-pcscd"),
            "/run/pcscd unreadable": (
                lambda h: h.commands.pop(PCSCD_DIR_STAT),
                "/run/pcscd is not a root:regalia-pcscd"),
            "/run/pcscd/pcscd.comm wrong mode 0666": (
                lambda h: h.commands.__setitem__(PCSCD_SOCK_STAT, "socket 0 994 666\n"),
                "/run/pcscd/pcscd.comm is not a root:regalia-pcscd"),
            "/run/pcscd/pcscd.comm wrong group": (
                lambda h: h.commands.__setitem__(PCSCD_SOCK_STAT, "socket 0 0 660\n"),
                "/run/pcscd/pcscd.comm is not a root:regalia-pcscd"),
            "/run/pcscd/pcscd.comm not a socket": (
                lambda h: h.commands.__setitem__(PCSCD_SOCK_STAT, "regular file 0 994 660\n"),
                "/run/pcscd/pcscd.comm is not a root:regalia-pcscd"),
            "named group POSIX ACL entry on /run/pcscd/pcscd.comm": (
                lambda h: h.xattrs.__setitem__((os_probe.PCSCD_SOCKET, "system.posix_acl_access"),
                                              posix_acl_xattr((0x08, 0x00, 991))),
                "named ACL entry on /run/pcscd/pcscd.comm"),
            "named user POSIX ACL entry on /run/pcscd": (
                lambda h: h.xattrs.__setitem__((os_probe.PCSCD_DIR, "system.posix_acl_access"),
                                              posix_acl_xattr((0x02, 0x04, 1000))),
                "named ACL entry on /run/pcscd"),
            "/run/pcscd POSIX ACL unreadable (fails closed)": (
                lambda h: h.xattr_errors.add((os_probe.PCSCD_DIR, "system.posix_acl_access")),
                "cannot read the POSIX ACL"),
            # C2 / MUST 5: group hygiene by name AND numeric GID across users, group aliases, and units
            "regalia-pcscd group missing": (
                lambda h: h.commands.pop(PCSCD_GROUP_GETENT),
                "group 'regalia-pcscd' is missing"),
            "regalia-pcscd group has gid 0": (
                lambda h: h.commands.__setitem__(PCSCD_GROUP_GETENT, "regalia-pcscd:x:0:\n"),
                "group 'regalia-pcscd' is missing or invalid"),
            "getent group regalia-pcscd lists a member": (
                lambda h: h.commands.__setitem__(PCSCD_GROUP_GETENT, "regalia-pcscd:x:994:regalia-kms\n"),
                "lists members"),
            "getent group has alias sharing numeric GID 994": (
                lambda h: h.commands.__setitem__(
                    ALL_GROUPS_GETENT,
                    h.commands[ALL_GROUPS_GETENT] + "pcscd-alias:x:994:rogue\n"),
                "gid 994"),
            "/etc/group unreadable": (
                lambda h: h.files.pop("/etc/group"),
                "/etc/group cannot be read"),
            "/etc/group missing regalia-pcscd": (
                lambda h: h.files.__setitem__("/etc/group", "root:x:0:\n"),
                "/etc/group has no entry for regalia-pcscd"),
            "/etc/group lists a member of regalia-pcscd": (
                lambda h: h.files.__setitem__("/etc/group", "root:x:0:\nregalia-pcscd:x:994:regalia-kms\n"),
                "/etc/group must list no members"),
            "/etc/group has alias sharing numeric GID 994": (
                lambda h: h.files.__setitem__("/etc/group", "root:x:0:\nregalia-pcscd:x:994:\nshadow-alias:x:994:\n"),
                "gid 994"),
            "/etc/gshadow unreadable": (
                lambda h: h.files.pop("/etc/gshadow"),
                "/etc/gshadow cannot be read"),
            "/etc/gshadow missing regalia-pcscd": (
                lambda h: h.files.__setitem__("/etc/gshadow", "root:*::\n"),
                "/etc/gshadow has no entry for regalia-pcscd"),
            "/etc/gshadow has a password hash for regalia-pcscd": (
                lambda h: h.files.__setitem__("/etc/gshadow", "root:*::\nregalia-pcscd:$6$salt$hash::\n"),
                "gshadow must have no password"),
            "/etc/gshadow has an empty (unlocked) password field": (
                lambda h: h.files.__setitem__("/etc/gshadow", "root:*::\nregalia-pcscd:::\n"),
                "gshadow must have no password"),
            "/etc/gshadow lists an admin or member": (
                lambda h: h.files.__setitem__("/etc/gshadow", "root:*::\nregalia-pcscd:!::regalia-kms\n"),
                "lists admins or members"),
            "a user has regalia-pcscd as primary GID": (
                lambda h: h.commands.__setitem__(
                    PASSWD_GETENT,
                    h.commands[PASSWD_GETENT] + "rogue:x:1001:994:rogue:/nonexistent:/usr/sbin/nologin\n"),
                "primary GID"),
            "regalia-kms.service missing SupplementaryGroups=regalia-pcscd": (
                lambda h: h.commands.__setitem__(
                    ALL_UNITS_GROUPS,
                    f"Id={os_probe.SERVICE}\nGroup=regalia-kms\nSupplementaryGroups=\n"),
                "SupplementaryGroups=regalia-pcscd"),
            "another unit carries regalia-pcscd by name": (
                lambda h: h.commands.__setitem__(
                    ALL_UNITS_GROUPS,
                    h.commands[ALL_UNITS_GROUPS] + "\nId=rogue.service\nGroup=nobody\nSupplementaryGroups=regalia-pcscd\n"),
                "rogue.service"),
            "another unit carries numeric GID 994 in SupplementaryGroups": (
                lambda h: h.commands.__setitem__(
                    ALL_UNITS_GROUPS,
                    h.commands[ALL_UNITS_GROUPS] + "\nId=rogue.service\nGroup=nobody\nSupplementaryGroups=994\n"),
                "rogue.service"),
            "another unit carries numeric GID 994 in Group": (
                lambda h: h.commands.__setitem__(
                    ALL_UNITS_GROUPS,
                    h.commands[ALL_UNITS_GROUPS] + "\nId=rogue.service\nGroup=994\nSupplementaryGroups=\n"),
                "rogue.service"),
            # C2 / MUST 5: unit files, loaded or not (regalia-kms-r1s.20 round A)
            "unloaded unit file names regalia-pcscd in SupplementaryGroups": (
                lambda h: h.commands.__setitem__(UNIT_FILES_GREP, "/etc/systemd/system/rogue.service\n"),
                "rogue.service"),
            "unloaded unit file names the numeric GID 994": (
                lambda h: h.commands.__setitem__(UNIT_FILES_GREP, "/usr/lib/systemd/system/rogue-gid.service\n"),
                "rogue-gid.service"),
            "drop-in .conf of another unit grants the group": (
                lambda h: h.commands.__setitem__(UNIT_FILES_GREP, "/etc/systemd/system/other.service.d/extra.conf\n"),
                "other.service.d/extra.conf"),
            "unit file inspection fails (grep rc 2, fails closed)": (
                lambda h: h.errors.add(UNIT_FILES_GREP),
                "cannot inspect unit files"),
            "linked-in unit file names the group": (
                lambda h: h.commands.__setitem__(UNIT_FILES_GREP, "/etc/systemd/system/rogue-linked.service\n"),
                "rogue-linked.service"),
            "unit file inspection fails rc 3 (fails closed)": (
                lambda h: setattr(h, "run", lambda argv: (3, "") if tuple(argv) == UNIT_FILES_GREP
                                  else FakeHost.run(h, argv)),
                "cannot inspect unit files"),
            # backslash-continued Group=/SupplementaryGroups= lines (round E)
            "unloaded unit file carries a continued Group=/SupplementaryGroups= line": (
                lambda h: h.commands.__setitem__(UNIT_CONT_GREP, "/etc/systemd/system/rogue-continued.service\n"),
                "continued Group=/SupplementaryGroups= line"),
            "continued line inspection fails (grep rc 2, fails closed)": (
                lambda h: h.errors.add(UNIT_CONT_GREP),
                "cannot inspect unit files"),
            "continued line inspection fails rc 3 (fails closed)": (
                lambda h: setattr(h, "run", lambda argv: (3, "") if tuple(argv) == UNIT_CONT_GREP
                                  else FakeHost.run(h, argv)),
                "cannot inspect unit files"),
            # C3 / MUST 6: /dev/bus/usb/... not writable by any non-root user, group, uaccess tag, or POSIX ACL
            "USB node group-writable by non-root group (libccid udev rule)": (
                lambda h: h.commands.__setitem__(USB_FIND, "0 994 660 /dev/bus/usb/001/002\n"),
                "writable by a non-root user or group"),
            "USB node world-writable": (
                lambda h: h.commands.__setitem__(USB_FIND, "0 0 666 /dev/bus/usb/001/002\n"),
                "writable by a non-root user or group"),
            "USB node owned by non-root user": (
                lambda h: h.commands.__setitem__(USB_FIND, "1000 0 600 /dev/bus/usb/001/002\n"),
                "writable by a non-root user or group"),
            "USB node carries udev uaccess tag": (
                lambda h: h.commands.__setitem__(USB_UDEV_2, "DEVNAME=/dev/bus/usb/001/002\nTAGS=:uaccess:seat:\nCURRENT_TAGS=:uaccess:seat:\n"),
                "uaccess"),
            "USB node grants non-root user write POSIX ACL": (
                lambda h: h.xattrs.__setitem__(("/dev/bus/usb/001/002", "system.posix_acl_access"),
                                               posix_acl_xattr((0x02, 0x06, 1000))),
                "POSIX ACL"),
            "USB node grants non-root group write POSIX ACL": (
                lambda h: h.xattrs.__setitem__(("/dev/bus/usb/001/002", "system.posix_acl_access"),
                                               posix_acl_xattr((0x08, 0x06, 1000))),
                "POSIX ACL"),
            "USB node udevadm fails": (
                lambda h: h.commands.pop(USB_UDEV_2),
                "udev"),
            "USB bus find fails": (
                lambda h: h.commands.pop(USB_FIND),
                "cannot inspect USB device nodes"),
            "USB bus test cannot launch (rc 127, fails closed)": (
                lambda h: setattr(h, "run", lambda argv: (127, "") if tuple(argv) == USB_TEST
                                  else FakeHost.run(h, argv)),
                "cannot determine whether /dev/bus/usb exists"),
            "USB node POSIX ACL unreadable (fails closed)": (
                lambda h: h.xattr_errors.add(("/dev/bus/usb/001/002", "system.posix_acl_access")),
                "cannot read the POSIX ACL"),
        }
        for name, (breaker, reason) in cases.items():
            with self.subTest(name):
                host = FakeHost()
                breaker(host)
                value, why = self.verdict(host)
                self.assertFalse(value, why)
                self.assertIn(reason, why)
                self.assertTrue(all(v["value"] for k, v in measure(host).items() if k != self.control))

    def test_unit_file_regex_catches_spaced_assignment(self):
        """D1-e: systemd accepts whitespace around '=', so 'SupplementaryGroups = regalia-pcscd' in
        an unloaded unit file must be caught. FakeHost's grep stub only returns paths and never
        evaluates the ERE, so the regex itself is exercised here: translate the POSIX class
        [[:space:]] to \\s and match real unit-file lines."""
        import re

        python_re = re.compile(UNIT_FILE_RE.replace("[[:space:]]", "\\s"))
        self.assertRegex("  SupplementaryGroups = regalia-pcscd\n", python_re)
        self.assertRegex("SupplementaryGroups=regalia-pcscd\n", python_re)
        self.assertRegex("Group = 994\n", python_re)
        self.assertNotRegex("SupplementaryGroups = regalia-sync\n", python_re)
        self.assertNotRegex("SupplementaryGroups=regalia-pcscd-alias\n", python_re)

    def test_unit_cont_regex_catches_backslash_continuation(self):
        """systemd joins a line ending in a backslash with the next line before parsing, so a
        continued Group=/SupplementaryGroups= line in an unloaded unit file must be flagged. Same
        approach as the spaced-assignment test: translate the POSIX class [[:space:]] to \\s and
        match real unit-file lines."""
        import re

        python_re = re.compile(UNIT_CONT_RE.replace("[[:space:]]", "\\s"))
        self.assertRegex("SupplementaryGroups=\\\n", python_re)
        self.assertRegex("  SupplementaryGroups = foo \\  ", python_re)
        self.assertRegex("Group \\", python_re)
        self.assertNotRegex("SupplementaryGroups=regalia-pcscd", python_re)
        self.assertNotRegex("ExecStart=/bin/true \\", python_re)
        self.assertNotRegex("# SupplementaryGroups=\\", python_re)


if __name__ == "__main__":
    unittest.main()
