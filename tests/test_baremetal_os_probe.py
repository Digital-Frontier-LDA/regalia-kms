"""deploy/baremetal/os_probe.py: the KMS host's OS-hardening probes (core dumps, hibernation, swap, an
unprivileged service) and the pcscd client check, against a fake host. Moved here with the probes from
the Proxmox guest probe, since removed (ADR-0002 D22, #55)."""
import configparser
import fnmatch
import hashlib
import json
import os
import pathlib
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
CONFIG = "/etc/regalia-kms/config.json"
ADMISSION = {"listen_address": "0.0.0.0:8443", "runtime_admission": "required", "runtime_admission_path": "/run/regalia/admission/admission.json",
             "runtime_admission_owner": "regalia-admission", "node_id": "site-a", "boot_session_path": "/run/regalia/boot-session",
             "membership_chain_path": "/var/lib/regalia-sync/chain.json", "membership_chain_owner": "regalia-sync"}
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


# sshd_absent (q-20: ABSENT, GA ruling under owner delegation 2026-11-25; regalia-kms-r1s.12): the unit files an SSH server
# would bring, listed with the KMS unit (systemd 257 prints "name state preset"), and the TCP listeners (ss -Hltn)
UNIT_FILES = ("systemctl", "list-unit-files", "--no-legend", "--no-pager", os_probe.SERVICE, *os_probe.SSH_UNIT_PATTERNS)
LISTENERS = ("ss", "-Hltn")
KMS_UNIT_FILE = "regalia-kms.service enabled enabled\n"
PROC_TCP_HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
# the same listeners as NO_SSH_LISTENING, as /proc/net/tcp holds them (192.0.2.10 is 0A0200C0 little-endian; 8443 is 20FB)
PROC_TCP = (PROC_TCP_HEAD + "   0: 0A0200C0:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   995        0 101 1\n"
            "   1: 0A0200C0:238C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 102 1\n"
            "   2: 0100007F:094B 00000000:0000 0A 00000000:00000000 00:00000000 00000000   990        0 103 1\n"
            "   3: 0A0200C0:20FB 0B0200C0:D431 01 00000000:00000000 00:00000000 00000000   995        0 104 1\n")
# /proc/net/tcp6 names its remote column remote_address (net/ipv6/tcp_ipv6.c), not tcp's rem_address
PROC_TCP6_HEAD = ("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when "
                  "retrnsmt   uid  timeout inode\n")
PROC_TCP6 = PROC_TCP6_HEAD
NO_SSH_LISTENING = ("LISTEN 0      4096   192.0.2.10:8443   0.0.0.0:*\n"
                    "LISTEN 0      4096   192.0.2.10:9100   0.0.0.0:*\n"
                    "LISTEN 0      4096   127.0.0.1:2379    0.0.0.0:*\n")


KMS_UNIT_PATH = "/usr/lib/systemd/system/regalia-kms.service"


def stat_file(kind="regular file", path="/usr/sbin/sshd"):
    return lambda g: g.present.__setitem__(path, kind)


def unit_file(directory, name, text, program=None, program_bytes=None):
    """A unit file in one of systemd's directories, and (optionally) the program its Exec line names, with its bytes."""
    def breaker(g):
        g.dirs.setdefault(directory, []).append(name)
        g.files[directory + "/" + name] = text
        if program:
            g.files[program] = program_bytes
    return breaker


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
            os_probe.PCSCD_RULE_PATH: SHIPPED_PCSCD_RULE,
            "/usr/share/polkit-1/rules.d/50-default.rules": DEBIAN_DEFAULT_RULE,
            "/proc/40/status": sync_status(),
            "/proc/net/tcp": PROC_TCP,
            "/proc/net/tcp6": PROC_TCP6,
        }
        # the kernel as the image's sysctl.d leaves it (the kernel writes each value with a newline)
        for key, value in os_probe.SYSCTL_BASELINE.items():
            for path in sysctl_paths(key):
                self.files[path] = value + "\n"
        # the KMS rule is the image's, beside the distribution's (regalia-kms-r1s.9); /etc's rules directory is empty
        self.dirs = {"/etc/polkit-1/rules.d": [], "/usr/share/polkit-1/rules.d": ["50-default.rules", "50-regalia-kms-pcscd.rules"],
                     "/run/polkit-1/rules.d": [], "/usr/local/share/polkit-1/rules.d": [],
                     "/proc/sys/net/ipv4/conf": list(INTERFACES), "/proc/sys/net/ipv6/conf": list(INTERFACES)}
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
            SYNC_IDENTITY: show(User="regalia-sync", MainPID="40", LoadState="loaded"),
            KMS_USER: "regalia-kms:x:995:995:Regalia KMS daemon:/var/lib/regalia-kms:/usr/sbin/nologin\n",
            SYNC_USER: "regalia-sync:x:990:990:Regalia KMS three-site transport:/var/lib/regalia-sync:/usr/sbin/nologin\n",
            ("systemd-analyze", "cat-config", "systemd/coredump.conf"): "[Coredump]\n#Storage=external\nStorage=none\n",
            ("systemd-analyze", "cat-config", "systemd/sleep.conf"): "[Sleep]\n",
            # The real layout (measured with pcsc_scan): the server endpoint carries the socket path,
            # the client endpoint shows `*` and is found by inode.
            ("ss", "-xpn"): 'u_str ESTAB 0 0 /run/pcscd/pcscd.comm 111 * 222 users:(("pcscd",pid=10,fd=5))\n'
                            'u_str ESTAB 0 0 * 222 * 111 users:(("regalia-kms",pid=20,fd=9))\n',
            # no SSH server: nothing on :22 (the unit files are self.unit_files below; every SSH server's path is missing)
            LISTENERS: NO_SSH_LISTENING,
        }
        # the KMS unit, as the image ships it, is the one unit file; the KMS program's bytes are not an SSH server's
        self.files[KMS_UNIT_PATH] = "[Service]\nExecStart=/usr/sbin/regalia-kms --config /etc/regalia-kms/config.json\n"
        self.files["/usr/sbin/regalia-kms"] = "\x7fELF the regalia-kms daemon\n"
        self.dirs["/usr/lib/systemd/system"] = ["regalia-kms.service"]
        self.unit_files = [KMS_UNIT_FILE.strip()]   # what systemctl list-unit-files knows; None: it fails
        self.unit_files_rc = 0
        self.present = {}                           # path -> what lstat says it is
        self.lookup_errors = {}                     # path -> the errno its lstat fails with
        self.realpaths = {}
        for directory in os_probe.POLKIT_RULE_DIRECTORIES:
            self.commands[("test", "-d", directory)] = ""
            self.commands[("test", "-e", directory)] = ""
            self.commands[("stat", "-L", "-c", "%u %a", directory)] = "0 755\n"
            self.commands[("stat", "-L", "-c", "%u %a", os.path.dirname(directory))] = "0 755\n"
        self.links = {"/proc/20/exe": "/usr/sbin/regalia-kms", "/proc/10/exe": "/usr/sbin/pcscd"}
        for target in os_probe.HIBERNATING_TARGETS:
            self.commands[("systemctl", "is-enabled", target)] = "masked\n"
        self.installed = set()

    def read(self, path):
        return self.files.get(path)

    def listdir(self, path):
        return list(self.dirs.get(path, []))

    def read_bytes(self, path):
        text = self.files.get(path)
        return None if text is None else text.encode()

    def run(self, argv):
        if argv[:2] == ["find", "-H"] and argv[2] in self.dirs and argv[2] not in self.unlistable:
            return 0, "".join(name + "\n" for name in self.dirs[argv[2]] if name.endswith(".rules"))
        if argv[:4] == ["systemctl", "list-unit-files", "--no-legend", "--no-pager"]:
            # systemctl applies the globs it is given: a glob the probe stops asking for stops finding its units
            if self.unit_files is None:
                return 1, ""
            return self.unit_files_rc, "".join(line + "\n" for line in self.unit_files
                                               if any(fnmatch.fnmatchcase(line.split()[0], g) for g in argv[4:]))
        out = self.commands.get(tuple(argv))
        return (0, out) if out is not None else (1, "")

    def which(self, tool):
        return f"/usr/bin/{tool}" if tool in self.installed else None

    def readlink(self, path):
        return self.links.get(path)

    def lookup(self, path):
        if path in self.lookup_errors:
            return "error", self.lookup_errors[path]
        if path in self.present:
            return "present", self.present[path]
        return ("present", "regular file") if path in self.files else ("missing", None)

    def entries(self, path):
        return None if path in self.unlistable else sorted(self.dirs.get(path, []))

    def realpath(self, path):
        return self.realpaths.get(path, path)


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


class SshdAbsent(unittest.TestCase):
    """sshd_absent: a production KMS host runs no SSH server (q-20: ABSENT, GA ruling under owner delegation 2026-11-25;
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
        self.assertIn("nothing listening on TCP :22", why)
        # a port that only ends in 22, or only contains it, is not SSH's
        host = FakeHost()
        host.commands[LISTENERS] = NO_SSH_LISTENING + "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*\nLISTEN 0 128 [::]:8422 [::]:*\n"
        self.assertTrue(self.judged(host)[0])

    def test_an_sshd_binary_fails_it(self):
        """(a) an SSH server binary on the host, whatever else is absent: no unit, nothing listening."""
        def on_path(name, where):
            def breaker(g):
                g.which = lambda tool: where if tool == name else None
            return breaker
        self.assert_fails([stat_file(), stat_file(path="/usr/lib/openssh/sshd-session"), stat_file(path="/usr/sbin/dropbear"),
                           stat_file(path="/usr/local/sbin/sshd"), stat_file("symbolic link"),
                           on_path("sshd", "/opt/openssh/sbin/sshd"), on_path("dropbear", "/opt/bin/dropbear"),
                           on_path("tinysshd", "/usr/sbin/tinysshd")])
        host = FakeHost()
        stat_file()(host)
        self.assertIn("/usr/sbin/sshd is present (regular file)", self.judged(host)[1])

    def test_an_ssh_unit_fails_it(self):
        """(b) a unit file an SSH server brings, enabled or not, masked or generated: no binary, nothing listening."""
        def unit(line):
            return lambda g: g.unit_files.append(line)
        self.assert_fails([unit("ssh.service enabled enabled"), unit("ssh.socket disabled enabled"),
                           unit("ssh@.service static -"), unit("sshd.service disabled disabled"),
                           unit("sshd-vsock.socket generated -"), unit("ssh.service masked enabled"),
                           unit("regalia-staging-sshd.service enabled enabled"), unit("dropbear.service enabled enabled")],
                          "the unit ")
        host = FakeHost()
        unit("ssh.service enabled enabled")(host)
        self.assertIn("the unit ssh.service exists (enabled)", self.judged(host)[1])

    def test_each_unit_glob_finds_a_unit_no_other_glob_finds(self):
        """#791 independent review (MUST 1): with the fake answering list-unit-files by the globs it is asked for, every
        glob in SSH_UNIT_PATTERNS is load-bearing: dropping any one of them lets its unit through this check."""
        only = {"ssh.*": "ssh.socket", "ssh@*": "ssh@.service", "*sshd*": "sshd-unix-local.socket", "dropbear*": "dropbear.service"}
        self.assertEqual(set(only), set(os_probe.SSH_UNIT_PATTERNS))
        for glob, name in only.items():
            with self.subTest(glob=glob):
                self.assertEqual([g for g in os_probe.SSH_UNIT_PATTERNS if fnmatch.fnmatchcase(name, g)], [glob])
                host = FakeHost()
                host.unit_files.append(name + " disabled enabled")
                value, why = self.judged(host)
                self.assertFalse(value)
                self.assertIn("the unit %s exists" % name, why)

    def test_a_renamed_ssh_service_or_socket_fails_it_masked_or_not(self):
        """#791 independent review (MUST 1): an SSH server is found by what its units run and listen on, not by their
        names: a service under any name whose Exec line runs an SSH server's program (by path, by name, or renamed and
        recognised by its bytes), a socket under any name on TCP :22, a drop-in that swaps the program, and the vendor
        file under a mask (systemctl does not list a renamed unit, and a masked one is still installed)."""
        lib, etc = "/usr/lib/systemd/system", "/etc/systemd/system"
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        cases = [
            unit_file(lib, "remote-admin.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n"),
            unit_file(lib, "remote-admin.service", "[Service]\nExecStart=-/opt/x/bin/sshd-session -i\n"),
            unit_file(lib, "remote-admin.service", "[Service]\nExecStart=/usr/libexec/admin-shell -D\n",
                      "/usr/libexec/admin-shell", openssh),
            unit_file(lib, "remote-admin.service", "[Service]\nExecStart=/opt/db -F -R\n", "/opt/db", "\x7fELF dropbear_2025.88\n"),
            unit_file(lib, "remote-admin@.service", "[Service]\nExecStart=@/usr/sbin/dropbear dropbear -i\n"),
            unit_file(lib, "remote-admin.socket", "[Socket]\nListenStream=22\nAccept=yes\n"),
            unit_file(lib, "remote-admin.socket", "[Socket]\nListenStream=[::]:22\n"),
        ]
        # a drop-in that changes the KMS unit's program to an sshd
        def drop_in(g):
            g.dirs.setdefault(etc, []).append("regalia-kms.service.d")
            g.dirs[etc + "/regalia-kms.service.d"] = ["override.conf"]
            g.files[etc + "/regalia-kms.service.d/override.conf"] = "[Service]\nExecStart=\nExecStart=/usr/sbin/sshd -D\n"
        # a masked unit: /etc's name is a link to /dev/null (it reads empty), the vendor file is still under /usr/lib
        def masked(g):
            unit_file(etc, "remote-admin.service", "")(g)
            unit_file(lib, "remote-admin.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n")(g)
        self.assert_fails(cases + [drop_in, masked], "the ")
        host = FakeHost()
        cases[2](host)
        self.assertIn("is an SSH server's program by its contents (OpenSSH_)", self.judged(host)[1])
        host = FakeHost()
        cases[5](host)
        self.assertIn("the socket remote-admin.socket", self.judged(host)[1])
        # the KMS's own unit, a unit whose program is not installed, and a socket on another port are not SSH
        host = FakeHost()
        unit_file(lib, "other.service", "[Service]\nExecStart=/usr/lib/x/not-installed --flag\n")(host)
        unit_file(lib, "other.socket", "[Socket]\nListenStream=2222\n")(host)
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_a_program_or_unit_that_cannot_be_read_fails_it(self):
        """Fail closed: a unit directory that cannot be listed, a unit file or a program that is there but cannot be read
        is not shown to be free of an SSH server."""
        lib = "/usr/lib/systemd/system"

        def unlistable(g):
            g.unlistable.add("/etc/systemd/system")

        def unit_unreadable(g):
            g.dirs[lib].append("remote-admin.service")
            g.present[lib + "/remote-admin.service"] = "regular file"

        def program_unreadable(g):
            unit_file(lib, "remote-admin.service", "[Service]\nExecStart=/usr/libexec/admin-shell\n")(g)
            g.present["/usr/libexec/admin-shell"] = "regular file"
        self.assert_fails([unlistable], "cannot be listed")
        self.assert_fails([unit_unreadable], "the unit file %s/remote-admin.service cannot be read" % lib)
        self.assert_fails([program_unreadable], "/usr/libexec/admin-shell cannot be read")

    def test_a_listener_on_port_22_fails_it(self):
        """(c) anything on TCP :22, on any address: no binary, no unit (a netcat, a container's sshd, a forwarder)."""
        def listening(local):
            return lambda g: g.commands.__setitem__(LISTENERS, NO_SSH_LISTENING + "LISTEN 0 128 %s 0.0.0.0:*\n" % local)
        self.assert_fails([listening("0.0.0.0:22"), listening("[::]:22"), listening("192.0.2.10%eno1:22"), listening("*:22"),
                           listening("127.0.0.1:22")], "is listening")

    def test_a_read_that_does_not_answer_fails_it(self):
        """Fail closed: a host that cannot be read is not a host with no SSH server."""
        self.assert_fails([lambda g: g.commands.pop(LISTENERS)], "the TCP listeners cannot be listed")
        self.assert_fails([lambda g: setattr(g, "unit_files", None), lambda g: setattr(g, "unit_files", [])],
                          "the unit files cannot be listed")

    def test_a_systemctl_that_fails_part_way_fails_it(self):
        """#791 independent review (MUST 3): systemctl exiting non-zero after printing the KMS unit (a partial
        inventory) is not an answer, even when what it printed shows no SSH unit."""
        def partial(g):
            g.unit_files_rc = 1
        self.assert_fails([partial], "the unit files cannot be listed (systemctl list-unit-files exit 1)")

    def test_a_listener_the_kernel_holds_fails_it_even_when_ss_shows_none(self):
        """#791 review: an ss that exits 0 and prints nothing read as "nothing on :22". The kernel's tables are read
        beside it, so a listener on :22 is found either way, on IPv4 or IPv6, on any address; a connection that is not
        listening, or a port that only contains 22, is not SSH's."""
        def kernel(table, row):
            return lambda g: (g.commands.__setitem__(LISTENERS, ""),
                              g.files.__setitem__(table, g.files[table] + row))
        v4 = "   9: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 109 1\n"
        v4_one_address = "   9: 0A0200C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 109 1\n"
        v6 = ("   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A "
              "00000000:00000000 00:00000000 00000000     0        0 110 1\n")
        self.assert_fails([kernel("/proc/net/tcp", v4), kernel("/proc/net/tcp", v4_one_address)], "/proc/net/tcp shows a listener on :22")
        self.assert_fails([kernel("/proc/net/tcp6", v6)], "/proc/net/tcp6 shows a listener on :22")
        host = FakeHost()
        host.files["/proc/net/tcp"] += ("  10: 0A0200C0:0016 0B0200C0:D431 01 00000000:00000000 00:00000000 00000000 0 0 111 1\n"   # established, not listening
                                        "  11: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 112 1\n")  # :2222
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_a_kernel_table_that_cannot_be_read_fails_it(self):
        self.assert_fails([lambda g: g.files.pop("/proc/net/tcp"), lambda g: g.files.pop("/proc/net/tcp6")], "cannot be read")

    def test_a_blank_or_malformed_kernel_table_fails_it(self):
        """#791 independent review (MUST 3): the table must be the kernel's: a header, then rows of its shape. A blank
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
        """#791 CodeRabbit: the kernel spells tcp6's remote column remote_address, tcp's rem_address. Each table passes
        with its own header and fails with the other's."""
        host = FakeHost()
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])           # the fixture's tcp6 is the kernel's real header
        self.assert_fails([lambda g: g.files.__setitem__("/proc/net/tcp6", PROC_TCP_HEAD),
                           lambda g: g.files.__setitem__("/proc/net/tcp", PROC_TCP6_HEAD)], "is not a kernel TCP table")

    def test_a_transient_control_or_attached_unit_fails_it(self):
        """#791 CodeRabbit: systemd 257 also loads units from /run/systemd/transient (systemd-run), the system.control
        directories (set-property) and the system.attached ones (portable services). A renamed SSH server there, outside
        PATH and on another port, fails the control by its bytes."""
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        directories = ("/run/systemd/transient", "/etc/systemd/system.control", "/run/systemd/system.control",
                       "/etc/systemd/system.attached", "/run/systemd/system.attached")
        self.assertTrue(set(directories) <= set(os_probe.UNIT_DIRECTORIES))
        self.assert_fails([unit_file(d, "remote-admin.service", "[Service]\nExecStart=/opt/remote-shell -D -p 2222\n",
                                     "/opt/remote-shell", openssh) for d in directories], "the unit remote-admin.service")

    def test_every_exec_key_systemd_runs_is_checked(self):
        """#791 CodeRabbit + council: systemd runs ExecStop= and ExecStopPost= too (systemd.service(5)), and a socket's
        ExecStopPre= (systemd.socket(5)). A renamed SSH server named only there fails the control by its own bytes; the
        same keys naming an unrelated program pass. An Exec key the probe does not know fails it (fail closed); the path
        lists ExecSearchPath= and ExecPaths= are not commands and pass."""
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        self.assertEqual(set(os_probe.UNIT_EXEC_KEYS), {"ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost",
                                                        "ExecReload", "ExecStop", "ExecStopPost", "ExecStopPre"})
        for kind, key in (("service", "ExecStop"), ("service", "ExecStopPost"), ("socket", "ExecStopPre"),
                          ("socket", "ExecStopPost")):
            with self.subTest(key=key, kind=kind):
                text = "[%s]\nExecStart=/usr/bin/true\n%s=/opt/remote-shell -D -p 2222\n" % (kind.capitalize(), key)
                if kind == "socket":
                    text = "[Socket]\nListenStream=8443\n%s=/opt/remote-shell -D -p 2222\n" % key
                self.assert_fails([unit_file("/etc/systemd/system", "remote-admin." + kind, text, "/opt/remote-shell", openssh)],
                                  "the unit remote-admin.%s" % kind, "/opt/remote-shell is an SSH server's program")
                host = FakeHost()
                unit_file("/etc/systemd/system", "remote-admin." + kind, text, "/opt/remote-shell", "\x7fELF ... a backup tool ...\n")(host)
                self.assertTrue(self.judged(host)[0], self.judged(host)[1])
        self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                     "[Service]\nExecStart=/usr/bin/true\nExecTeleport=/opt/remote-shell -D\n")],
                          "ExecTeleport=, an Exec key this probe does not know")
        host = FakeHost()
        unit_file("/etc/systemd/system", "kms-helper.service",
                  "[Service]\nExecStart=/usr/bin/true\nExecSearchPath=/usr/local/bin\nExecPaths=/usr/lib/regalia\n")(host)
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_every_command_of_an_exec_line_is_checked(self):
        """#791 CodeRabbit: systemd runs each command a ";" word divides in one Exec*= value (config_parse_exec, systemd
        257), each with its own prefixes, and takes a first word's quotes off before its prefixes. A renamed SSH server
        that is a later command fails the control. A quoted or escaped ";" word is a separator too (systemd takes it as
        one in first-word position; here everywhere, fail closed); a ";" inside a quoted argument, or glued to a word,
        divides nothing."""
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        for line in ("ExecStop=/usr/bin/true ; /opt/remote-shell -D -p 2222",
                     "ExecStartPost=/usr/bin/true --quiet ; -/opt/remote-shell -D",
                     "ExecStart=/usr/bin/true ; /usr/bin/true ; @/opt/remote-shell admin -D",
                     'ExecStop=/usr/bin/true ";" /opt/remote-shell -D',
                     'ExecStop="-/opt/remote-shell" -D'):
            with self.subTest(line=line):
                self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service", "[Service]\n%s\n" % line,
                                             "/opt/remote-shell", openssh)],
                                  "the unit remote-admin.service", "/opt/remote-shell is an SSH server's program")
        self.assertEqual(os_probe._exec_programs('/usr/bin/true ; -/opt/a x ; @/opt/b b-name ; "/opt/c d" e'),
                         (["/usr/bin/true", "/opt/a", "/opt/b", "/opt/c d"], []))
        self.assertEqual(os_probe._exec_programs('/usr/bin/logger "a ; /opt/remote-shell" x;/opt/remote-shell'),
                         (["/usr/bin/logger"], []))
        self.assertEqual(os_probe._exec_programs(""), ([], []))
        self.assertEqual(os_probe._exec_programs("; ; /opt/a ; ; - /opt/b"), (["/opt/a", "/opt/b"], []))
        for line in ('ExecStart=/usr/bin/logger "starting ; /opt/remote-shell -D"',
                     "ExecStart=/usr/bin/logger x;/opt/remote-shell"):
            with self.subTest(passes=line):
                host = FakeHost()
                unit_file("/etc/systemd/system", "kms-helper.service", "[Service]\n%s\n" % line, "/opt/remote-shell", openssh)(host)
                self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_a_specifier_in_a_command_name_fails_it(self):
        """#791 CodeRabbit: systemd expands specifiers in the executable's path (load-fragment.c, systemd 257), so
        ExecStart=/opt/%p in remote-admin.service runs /opt/remote-admin, not the literal /opt/%p: an OpenSSH-marked
        program at the expanded path fails the control even when the literal path holds nothing, and so does a bare
        name that carries one. A command name that holds no specifier, one in an argument only, passes."""
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                     "[Service]\nExecStart=/opt/%p -D -p 2222\n", "/opt/remote-admin", openssh)],
                          "the unit remote-admin.service")
        for line in ("ExecStartPre=/usr/lib/%i", "ExecStop=/opt/%n", "ExecStart=%p-sshd", "ExecStartPost=/opt/%j"):
            with self.subTest(line=line):
                self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service", "[Service]\n%s\n" % line)],
                                  "the unit remote-admin.service")
        host = FakeHost()
        unit_file("/etc/systemd/system", "kms-helper.service", "[Service]\nExecStart=/usr/bin/true --name %p\n")(host)
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_an_escaped_command_path_is_decoded_before_lookup(self):
        """#791 CodeRabbit: systemd decodes cunescape sequences in Exec= arguments (load-fragment.c, EXTRACT_CUNESCAPE),
        so "/opt/remote\\x2dshell" runs /opt/remote-shell: an OpenSSH-marked program at the decoded path fails the
        control, quoted or unquoted; \\055 octal decodes the same way; an escape systemd does not define cannot be
        decoded, so the control fails rather than judging a literal path. A plain path is still judged as it is."""
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                     '[Service]\nExecStart="/opt/remote\\x2dshell" -D -p 2222\n',
                                     "/opt/remote-shell", openssh)],
                          "the unit remote-admin.service", "/opt/remote-shell is an SSH server's program")
        self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                     "[Service]\nExecStart=/opt/remote\\x2dshell -D\n", "/opt/remote-shell", openssh)],
                          "the unit remote-admin.service", "/opt/remote-shell is an SSH server's program")
        self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                     '[Service]\nExecStart="/opt/remote\\055shell"\n', "/opt/remote-shell", openssh)],
                          "the unit remote-admin.service")
        self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                     '[Service]\nExecStart="/opt/remote\\qshell"\n')],
                          "the unit remote-admin.service")
        host = FakeHost()
        unit_file("/etc/systemd/system", "kms-helper.service", "[Service]\nExecStart=/usr/sbin/regalia-kms\n")(host)
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_the_exec_word_decoder_decodes_systemd_escapes(self):
        """The word systemd runs, from what the unit file holds: the quotes come off (a double-quoted word decoded,
        a single-quoted one literal, C quoting), and cunescape's \\a \\b \\f \\n \\r \\t \\v \\\\ \\s, \\xHH and \\NNN
        octal decode; a backslash before anything else, or with nothing after it, is not a systemd escape, so the word
        is not decoded (the control then fails it)."""
        d = os_probe._decode_exec_word
        self.assertEqual(d('"/opt/remote\\x2dshell"'), "/opt/remote-shell")
        self.assertEqual(d("/opt/remote\\x2dshell"), "/opt/remote-shell")
        self.assertEqual(d('"/opt/remote\\055shell"'), "/opt/remote-shell")
        self.assertEqual(d('"/a\\n/t"'), "/a\n/t")
        self.assertEqual(d('"/opt/c d"'), "/opt/c d")
        self.assertEqual(d("'/opt/remote\\x2dshell'"), "/opt/remote\\x2dshell")
        self.assertEqual(d("-/opt/x\\x2dsshd"), "-/opt/x-sshd")
        self.assertIsNone(d('"/opt/remote\\qshell"'))
        self.assertIsNone(d('"/opt/remote\\x2"'))
        self.assertIsNone(d("/opt/remote\\"))
        self.assertEqual(os_probe._exec_programs('"/opt/remote\\x2dshell" -D'), (["/opt/remote-shell"], []))
        programs, problems = os_probe._exec_programs('"/opt/remote\\qshell"')
        self.assertEqual(programs, [])
        self.assertEqual(len(problems), 1)

    def test_a_bare_command_is_looked_for_where_systemd_finds_it(self):
        """#791 CodeRabbit: systemd finds a command given by bare name in the unit's ExecSearchPath= directories, or in
        its own compiled path, not on this probe's PATH (src/core/exec-invoke.c: use_path_envvar false). A renamed SSH
        server found there fails the control, wherever the ExecSearchPath= is set; an entry this cannot resolve (a
        specifier, a relative path) fails it too; the same names resolving to unrelated programs pass."""
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                     "[Service]\nExecSearchPath=/opt/admin\nExecStop=remote-shell -D -p 2222\n",
                                     "/opt/admin/remote-shell", openssh)],
                          "the unit remote-admin.service", "/opt/admin/remote-shell is an SSH server's program")
        host = FakeHost()
        unit_file("/etc/systemd/system", "remote-admin.service", "[Service]\nExecStart=remote-shell -D\n")(host)
        unit_file("/etc/systemd/system/remote-admin.service.d", "50-path.conf", "[Service]\nExecSearchPath=/srv/x:/opt/admin\n",
                  "/opt/admin/remote-shell", openssh)(host)
        host.dirs["/etc/systemd/system"].append("remote-admin.service.d")
        self.assertFalse(self.judged(host)[0])
        self.assertIn("/opt/admin/remote-shell is an SSH server's program", self.judged(host)[1])
        for directory in os_probe.SYSTEMD_COMMAND_PATH:
            with self.subTest(directory=directory):
                self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                             "[Service]\nExecStart=remote-shell -D -p 2222\n", directory + "/remote-shell", openssh)],
                                  "%s/remote-shell is an SSH server's program" % directory)
        for entry in ("%h/bin", "bin", "/opt/%i"):
            with self.subTest(entry=entry):
                self.assert_fails([unit_file("/etc/systemd/system", "remote-admin.service",
                                             "[Service]\nExecSearchPath=%s\nExecStart=/usr/bin/true\n" % entry)],
                                  "sets ExecSearchPath= to %s, a directory this probe cannot resolve" % entry)
        host = FakeHost()
        unit_file("/etc/systemd/system", "kms-helper.service",
                  "[Service]\nExecSearchPath=/opt/admin\nExecStart=helper --once\n", "/opt/admin/helper",
                  "\x7fELF ... a backup tool ...\n")(host)
        unit_file("/etc/systemd/system", "kms-other.service", "[Service]\nExecStart=other\n", "/usr/local/bin/other",
                  "\x7fELF ... a log shipper ...\n")(host)
        self.assertTrue(self.judged(host)[0], self.judged(host)[1])

    def test_a_type_wide_drop_in_fails_it(self):
        """#791 CodeRabbit: service.d/*.conf applies to every service (socket.d to every socket), so an ExecStartPost
        there runs on the KMS unit too; a prefix drop-in (regalia-.service.d) applies to every regalia- unit."""
        openssh = "\x7fELF ... OpenSSH_10.0p2 Debian ... sshd_config ...\n"
        def drop_in(directory, name, text):
            def breaker(g):
                g.dirs.setdefault(directory, []).append(name)
                g.dirs[directory + "/" + name] = ["50-admin.conf"]
                g.files[directory + "/" + name + "/50-admin.conf"] = text
                g.files["/opt/remote-shell"] = openssh
            return breaker
        post = "[Service]\nExecStartPost=/opt/remote-shell -D -p 2222\n"
        self.assert_fails([drop_in("/etc/systemd/system", "service.d", post), drop_in("/usr/lib/systemd/system", "service.d", post),
                           drop_in("/run/systemd/system", "regalia-.service.d", post),
                           drop_in("/etc/systemd/system", "socket.d", "[Socket]\nListenStream=22\n")], "the ")
        host = FakeHost()
        drop_in("/etc/systemd/system", "service.d", post)(host)
        self.assertIn("the unit service (/etc/systemd/system/service.d/50-admin.conf)", self.judged(host)[1])

    def test_a_lookup_that_fails_other_than_missing_fails_it(self):
        """#791 independent review (MUST 2): only "no such file" (ENOENT) is absence. One binary path whose lookup fails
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
        host.unit_files.append("ssh.service enabled enabled")
        host.commands[LISTENERS] = NO_SSH_LISTENING + "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        value, why = self.judged(host)
        self.assertFalse(value)
        for reason in ("/usr/sbin/sshd is present", "the unit ssh.service exists", "0.0.0.0:22 is listening", "q-20"):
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
                g.unit_files.append("regalia-staging-sshd.service enabled enabled")
                if booted:
                    g.files["/proc/cmdline"] = "BOOT_IMAGE=/vmlinuz root=/dev/mapper/root ro quiet regalia.staging=1\n"
                    g.commands[LISTENERS] = NO_SSH_LISTENING + "LISTEN 0 128 192.0.2.10:22 0.0.0.0:*\n"
            return breaker
        self.assert_fails([staging(False), staging(True)], "STAGING image variant", "regalia-staging-sshd.service")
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
        self.assertIn("q-20: ABSENT, GA ruling under owner delegation 2026-11-25", ssh_md)
        # the open question and the admit-from-admin_cidrs sentence are gone
        self.assertNotIn("Whether there is an sshd at all is open", ssh_md)
        self.assertNotIn("admit it from `admin_cidrs`", ssh_md)
        self.assertIn("sshd_absent", ssh_md)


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
MOUNTINFO_CLEAN = (
    "22 1 0:20 / / rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "23 22 254:0 / /usr ro,relatime - erofs /dev/mapper/usr ro\n"
    "24 22 254:1 / /var rw,noexec,nosuid,nodev - ext4 /dev/mapper/regalia-root rw\n"
    "25 22 0:21 / /run rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "26 22 0:22 / /tmp rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "27 22 0:23 / /home rw,noexec,nosuid,nodev - tmpfs tmpfs rw\n"
    "28 22 0:5 / /dev rw,nosuid - devtmpfs udev rw\n"
    "29 22 0:24 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
    "30 22 0:25 / /sys rw,nosuid,nodev,noexec - sysfs sysfs rw\n"
)
DPKG_STATUS_CLEAN = (
    "Package: python3\nStatus: install ok installed\nVersion: 3.13.5-1\n\n"
    "Package: nftables\nStatus: install ok installed\nVersion: 1.1.3-1\n"
)
SITE_JSON_CLEAN = (ROOT / "deploy/baremetal/site.example.json").read_text(encoding="utf-8")
LISTENERS_LTNU = ("ss", "-Hltnu")
NO_SSH_LISTENING_LTNU = (
    "tcp   LISTEN 0      4096   192.0.2.10:8443   0.0.0.0:*\n"
    "tcp   LISTEN 0      4096   192.0.2.10:9100   0.0.0.0:*\n"
    "tcp   LISTEN 0      4096   127.0.0.1:2379    0.0.0.0:*\n"
)
ROOT_NETNS = "net:[4026531840]"


def _rescoped_host():
    host = FakeHost()
    host.files["/proc/cmdline"] = f"BOOT_IMAGE=/vmlinuz root=tmpfs usrhash={USR_HASH} ro quiet\n"
    host.files["/proc/self/mountinfo"] = MOUNTINFO_CLEAN
    host.files["/usr/lib/sysimage/dpkg/status"] = DPKG_STATUS_CLEAN
    host.files["/etc/regalia/site.json"] = SITE_JSON_CLEAN
    host.commands[("veritysetup", "status", "usr")] = VERITY_STATUS
    host.commands[LISTENERS_LTNU] = NO_SSH_LISTENING_LTNU
    host.commands[("ip", "netns", "list")] = ""
    host.dirs["/proc"] = ["1", "20", "40", "self"]
    host.links["/proc/1/ns/net"] = ROOT_NETNS
    host.links["/proc/20/ns/net"] = ROOT_NETNS
    host.links["/proc/40/ns/net"] = ROOT_NETNS
    return host


class SshdAbsentRescope(unittest.TestCase):
    """Council rescope (design:791-q20, PASS-design-COND, regalia-kms-r1s.12):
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
        for pkg in ("openssh-server", "dropbear", "dropbear-bin", "dropbear-run", "tinysshd", "tinyssh", "lsh-server"):
            self.assertNotIn(pkg, listed)

    def test_c1_dpkg_remote_shell_package_fails_and_unreadable_fails_closed(self):
        for pkg in ("openssh-server", "dropbear", "dropbear-bin", "tinysshd", "tinyssh", "lsh-server"):
            with self.subTest(package=pkg):
                host = _rescoped_host()
                host.files["/usr/lib/sysimage/dpkg/status"] = (
                    DPKG_STATUS_CLEAN + f"\nPackage: {pkg}\nStatus: install ok installed\nVersion: 1.0\n"
                )
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn(pkg, why)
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
        self.assertIn("/usr", why)
        # any writable mount (/var, /etc overlay, /run, /tmp, /home) without noexec fails
        for label, line in (
            ("/var", "24 22 254:1 / /var rw,nosuid,nodev - ext4 /dev/mapper/regalia-root rw"),
            ("/etc overlay", "31 22 0:30 / /etc rw,relatime - overlay overlay rw"),
            ("/run", "25 22 0:21 / /run rw,nosuid,nodev - tmpfs tmpfs rw"),
            ("/tmp", "26 22 0:22 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw"),
            ("/home", "27 22 0:23 / /home rw,nosuid,nodev - tmpfs tmpfs rw"),
        ):
            with self.subTest(mount=label):
                host = _rescoped_host()
                if label == "/etc overlay":
                    host.files["/proc/self/mountinfo"] = MOUNTINFO_CLEAN + line + "\n"
                else:
                    target = label
                    host.files["/proc/self/mountinfo"] = "\n".join(
                        line if f" {target} " in row else row for row in MOUNTINFO_CLEAN.splitlines()
                    ) + "\n"
                ok, why = os_probe.sshd_absent(host)
                self.assertFalse(ok, why)
                self.assertIn("noexec", why)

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
        host.links["/proc/99/ns/net"] = "net:[4026532999]"
        host.commands[("nsenter", "--net=/proc/99/ns/net", "ss", "-Hltnu")] = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        ok, why = os_probe.sshd_absent(host)
        self.assertFalse(ok, why)
        self.assertIn("network namespace", why)
        host.commands[("nsenter", "--net=/proc/99/ns/net", "ss", "-Hltnu")] = ""
        ok, why = os_probe.sshd_absent(host)
        self.assertTrue(ok, why)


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
