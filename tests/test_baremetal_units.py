"""deploy/baremetal/units (#80, step 3b): what each unit may do, pinned. The processes are node.py's; a run
of the units under a real systemd is the end-to-end step that follows."""
import ast
import configparser
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

from deploy.baremetal import node

UNITS = pathlib.Path(__file__).resolve().parents[1] / "deploy" / "baremetal" / "units"
SERVICES = ("regalia-authtime", "regalia-wg-apply", "regalia-boot-session", "regalia-admission", "regalia-sync")


def unit(name):
    parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    parser.optionxform = str
    parser.read(UNITS / name)
    return parser


class TrailsReachTheirShipper(unittest.TestCase):
    """#340: a node service's audit trail lives in that service's StateDirectory, and regalia-audit-ship@<trail> reads
    it as its own user with the trail's reader group and NO capability. It opens the file and LISTS the directory (for
    the trail's rotated archives), so the directory must be readable and searchable by others: with the admission
    service's at 0700, and then 0711 (searchable, not listable: the CI run of e2e/audit-ship-systemd.py showed
    "open .../regalia-admission: permission denied"), its trail never reached the collector."""

    def test_every_node_trail_s_directory_is_traversable_by_its_shipper(self):
        """sync's trail in its StateDirectory, listable by others; admission's in a directory of its own (#349),
        /var/log/regalia-admission, its writer's and its reader group's (tmpfiles), listable by that group only."""
        from deploy.baremetal import trails
        tmpfiles = (UNITS / "regalia.tmpfiles.conf").read_text()
        example = json.loads((UNITS.parent / "node.example.json").read_text())
        checked = []
        for name, entry in trails.TRAILS.items():
            base = entry[0].partition("/")[0]
            if base not in ("state_dir", "admission_log_dir"):                  # a service's (the others: root's tools)
                continue
            writer = re.search(r"regalia-[a-z-]+\.service", entry[1]).group(0)      # the registry names the unit that writes it
            if base == "state_dir":
                mode = int(unit(writer)["Service"]["StateDirectoryMode"], 8)
                reaches = mode & 0o005 == 0o005                                  # as other: its group is its writer's own
            else:
                line = re.search(r"^d %s (\d+) (\S+) (\S+) -$" % re.escape(example[base]), tmpfiles, re.M)
                self.assertIsNotNone(line, "no tmpfiles line makes %s" % example[base])
                mode = int(line.group(1), 8)
                reaches = line.group(3) == entry[3] and mode & 0o050 == 0o050    # through the trail's reader group
            with self.subTest(trail=name):
                self.assertTrue(reaches, "%s (%s): regalia-audit-ship@%s cannot list and reach it" % (entry[0], oct(mode), name))
            checked.append((name, base, oct(mode)))
        self.assertEqual(sorted(checked), [("admission", "admission_log_dir", "0o750"), ("sync", "state_dir", "0o755")])
        self.assertEqual(unit("regalia-audit-ship@.service")["Service"]["CapabilityBoundingSet"], "")    # the reason: no way around it

    def test_the_admission_state_directory_is_private(self):
        """#349: nothing in /var/lib/regalia-admission is any other user's to list (lease.json, its lock): its trail is not
        there. Fails if its StateDirectoryMode is ever looser than 0700."""
        mode = int(unit("regalia-admission.service")["Service"]["StateDirectoryMode"], 8)
        self.assertEqual(mode & 0o077, 0, "regalia-admission's StateDirectoryMode %s lets others in" % oct(mode))
        self.assertEqual(mode, 0o700)

    def test_traversal_exposes_no_file_the_admission_service_writes_there(self):
        """24 on #345: 0755 lets anyone pass and list, so nothing the service keeps there may be readable by others. The files it
        writes there (node.admission_service: lease.Holder's lease.json and its lock, the trail audit.jsonl), written
        as it writes them, under the most permissive umask."""
        from deploy.baremetal import lease, trails
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        old = os.umask(0)
        try:
            import tests.test_baremetal_lease as lt                   # lease v2: the stand-in state and session key
            holder = lease.Holder("a", "ab" * 32, lambda: (0, True), lambda: 0, os.path.join(d, "lease.json"), **lt.SOURCES)
            holder.request()                                      # the nonce, written to lease.json under its lock
            trails.append(os.path.join(d, "audit.jsonl"), {"event": "admission", "outcome": "ALLOW"})
        finally:
            os.umask(old)
        names = sorted(os.listdir(d))
        self.assertIn("lease.json", names)
        self.assertIn("audit.jsonl", names)
        for name in names:
            with self.subTest(file=name):
                self.assertEqual(os.stat(os.path.join(d, name)).st_mode & 0o007, 0, "%s is readable or writable by others" % name)


class ChronyDropIn(unittest.TestCase):
    """#303: chronyd from enrolment's configuration, the package's own file untouched."""

    def test_chronyd_runs_from_the_rendered_configuration_alone(self):
        from deploy.baremetal import enrol
        lines = (UNITS / "chrony.service.d" / "regalia.conf").read_text().splitlines()
        execs = [line for line in lines if line.startswith("ExecStart=")]
        # an empty ExecStart= first: a drop-in otherwise ADDS a second command instead of replacing the package's
        self.assertEqual(execs, ["ExecStart=", "ExecStart=!/usr/sbin/chronyd -f %s $DAEMON_OPTS" % enrol.CHRONY_CONF])
        self.assertTrue(enrol.CHRONY_CONF.startswith("/etc/chrony/") and enrol.CHRONY_CONF != "/etc/chrony/chrony.conf")
        self.assertIn("Conflicts=systemd-timesyncd.service", lines)
        self.assertIn("ConditionPathExists=%s" % enrol.CHRONY_CONF, lines)        # skipped, not latched, before enrolment
        # the latch (#303): any unclean stop recorded in root's directory, and no start while it is there
        from deploy.baremetal import authtime
        pre = [line for line in lines if line.startswith("ExecStartPre=")]
        post = [line for line in lines if line.startswith("ExecStopPost=")]
        self.assertEqual((len(pre), len(post)), (1, 1))
        self.assertTrue(pre[0].startswith("ExecStartPre=!/bin/sh -c ") and "[ -e %s ]" % authtime.LATCH in pre[0] and "exit 1" in pre[0])
        self.assertIn("[ ! -d %s ]" % authtime.LATCH_DIR, pre[0])                 # no directory: not started either
        self.assertTrue(post[0].startswith("ExecStopPost=!/bin/sh -c ") and '"$$SERVICE_RESULT" != success' in post[0])
        self.assertIn("set -C", post[0])                                         # the first record is kept
        self.assertIn("> %s;" % authtime.LATCH, post[0])
        self.assertIn("ReadWritePaths=%s" % authtime.LATCH_DIR, lines)
        tmpfiles = (UNITS / "regalia.tmpfiles.conf").read_text()
        self.assertIn("d %s 0700 root root -" % authtime.LATCH_DIR, tmpfiles)
        self.assertFalse([line for line in lines if line.startswith("Restart")])     # an exit on maxchange stays down
        # and nothing of ours starts it again: regalia-authtime orders itself after chrony, never Wants= or Requires= it
        authtime_unit = unit("regalia-authtime.service")["Unit"]
        self.assertIn("chrony.service", authtime_unit["After"])
        self.assertFalse({"Wants", "Requires", "BindsTo", "Requisite", "Upholds"} & set(authtime_unit))
        for name in UNITS.glob("*.service"):
            self.assertNotRegex(name.read_text(), r"(?m)^(Wants|Requires|BindsTo|Upholds|OnFailure)=.*chrony", name.name)


class Units(unittest.TestCase):
    def service(self, name):
        return unit(name + ".service")["Service"]

    def test_each_unit_runs_the_service_of_its_name_from_the_one_configuration(self):
        for name in SERVICES:
            with self.subTest(name):
                self.assertEqual(self.service(name)["ExecStart"],
                                 "/usr/bin/python3 -Es -m deploy.baremetal.node --config /etc/regalia/node.json %s" % name[len("regalia-"):])
        choices = re.search(r'choices=\(([^)]*)\)', pathlib.Path(node.__file__).read_text()).group(1)
        for name in SERVICES:
            self.assertIn('"%s"' % name[len("regalia-"):], choices)

    def test_each_unit_holds_at_most_the_one_capability_it_needs_and_the_two_that_talk_to_peers_are_not_root(self):
        expected = {"regalia-authtime": "CAP_DAC_OVERRIDE", "regalia-wg-apply": "CAP_NET_ADMIN", "regalia-boot-session": "",
                    "regalia-admission": "", "regalia-sync": ""}
        for name, capabilities in expected.items():
            with self.subTest(name):
                service = self.service(name)
                self.assertEqual(service["CapabilityBoundingSet"], capabilities)       # an empty assignment is the empty set
                self.assertEqual(service["AmbientCapabilities"], capabilities)
                self.assertEqual(service["NoNewPrivileges"], "yes")
                self.assertEqual(service["ProtectSystem"], "strict")
                self.assertEqual(service["LimitCORE"], "0")
                self.assertEqual(service["Environment"], "PATH=/usr/sbin:/usr/bin")
        # the two that parse what peers send (#191 for admission); its group is its own, the TPM through tss
        self.assertEqual(self.service("regalia-sync")["User"], "regalia-sync")
        self.assertEqual((self.service("regalia-admission")["User"], self.service("regalia-admission")["Group"]),
                         ("regalia-admission", "regalia-admission"))
        for name in ("regalia-authtime", "regalia-wg-apply", "regalia-boot-session"):
            self.assertEqual(self.service(name)["User"], "root")

    def test_what_each_unit_may_write_and_reach(self):
        self.assertEqual(self.service("regalia-authtime")["ReadWritePaths"],
                         "/run/regalia /run/chrony /var/log/regalia-time -/run/regalia-metrics/authtime")   # + the time trail (#303), its metrics (#305)
        self.assertEqual(self.service("regalia-authtime")["SupplementaryGroups"], "_chrony")
        authtime_unit = self.service("regalia-authtime")
        # the one capability it holds could read any file: it is shown almost none
        self.assertEqual((authtime_unit["TemporaryFileSystem"], authtime_unit["ProtectProc"]), ("/etc:ro /var:ro /run:ro", "invisible"))
        self.assertEqual(authtime_unit["BindPaths"], "/run/regalia /run/chrony /var/log/regalia-time -/run/regalia-metrics/authtime")
        self.assertEqual(authtime_unit["BindReadOnlyPaths"].split()[-1], "-/var/lib/regalia-time")      # the latch, read only (#305)
        self.assertEqual(authtime_unit["BindReadOnlyPaths"].split()[0], "/etc/regalia/node.json")
        self.assertNotIn("site.json", authtime_unit["BindReadOnlyPaths"])
        self.assertNotIn("wg-service", authtime_unit["BindReadOnlyPaths"])
        self.assertEqual(self.service("regalia-authtime")["PrivateNetwork"], "yes")
        self.assertEqual(self.service("regalia-authtime")["RestrictAddressFamilies"], "AF_UNIX")
        admission = self.service("regalia-admission")
        # its own directory only, inside root's /run/regalia; the boot session beside it is not its to write
        self.assertEqual((admission["ReadWritePaths"], admission["StateDirectory"], admission["StateDirectoryMode"]),
                         ("/run/regalia/admission /var/log/regalia-admission -/run/regalia-metrics/admission", "regalia-admission", "0700"))   # its trail elsewhere (#349)
        admission_unit = unit("regalia-admission.service")["Unit"]
        self.assertEqual(admission_unit["Requires"], "regalia-boot-session.service")
        self.assertIn("regalia-boot-session.service", admission_unit["After"].split())
        boot_session = self.service("regalia-boot-session")
        # root, to write root's /run/regalia, and nothing else: no capability, no network, no device, and an
        # empty /etc, /var and /run around it but for its configuration and that one directory
        self.assertEqual((boot_session["Type"], boot_session["RemainAfterExit"]), ("oneshot", "yes"))
        self.assertEqual((boot_session["ReadWritePaths"], boot_session["BindPaths"]), ("/run/regalia", "/run/regalia"))
        self.assertEqual(boot_session["TemporaryFileSystem"], "/etc:ro /var:ro /run:ro")
        self.assertEqual(boot_session["BindReadOnlyPaths"].split()[0], "/etc/regalia/node.json")
        self.assertEqual((boot_session["PrivateNetwork"], boot_session["PrivateDevices"], boot_session["RestrictAddressFamilies"]),
                         ("yes", "yes", "AF_UNIX"))
        self.assertIn("regalia-admission.service", unit("regalia-boot-session.service")["Unit"]["Before"].split())
        # never in an initrd, where the unlock client owns the pair, whatever an image builder copies
        self.assertEqual(unit("regalia-boot-session.service")["Unit"]["ConditionPathExists"], "!/etc/initrd-release")
        self.assertEqual((admission["IPAddressDeny"], admission["IPAddressAllow"]), ("any", "fd72:6567:6c61::/48"))
        wg_apply = self.service("regalia-wg-apply")
        self.assertNotIn("ReadWritePaths", wg_apply)                                 # it writes nothing but the kernel's state
        self.assertEqual((wg_apply["IPAddressDeny"], wg_apply["TimeoutStartSec"]), ("any", "60"))
        self.assertEqual((wg_apply["Restart"], wg_apply["RestartSec"]), ("on-failure", "15s"))   # a failed run is retried
        self.assertEqual(unit("regalia-wg-apply.service")["Unit"]["StartLimitIntervalSec"], "0")
        sync = self.service("regalia-sync")
        self.assertEqual((sync["StateDirectory"], sync["SupplementaryGroups"]), ("regalia-sync", "tss regalia-audit-sync"))
        self.assertEqual(sync["ReadWritePaths"], "-/run/regalia-metrics/sync -/run/regalia-metrics/restore")   # its metrics only (#305), plus the restore-pending boot guard's gauge written at boot (regalia-kms-dx7.9); the rest is StateDirectory
        for name in SERVICES:
            service = self.service(name)
            with self.subTest(name):
                # /run/regalia is shared with the unlock client and the daemon: never a unit's RuntimeDirectory,
                # which systemd removes (boot-session included) when that unit stops
                self.assertNotIn("RuntimeDirectory", service)
                if name not in ("regalia-authtime", "regalia-boot-session"):
                    # the device cgroup lets it through; the file's mode (tss, 0660) needs the group; and a
                    # trail's writer, the trail's reader group (#286)
                    trail_group = {"regalia-sync": " regalia-audit-sync", "regalia-admission": " regalia-audit-admission"}.get(name, "")
                    self.assertEqual((service.get("DevicePolicy"), service.get("DeviceAllow"), service.get("SupplementaryGroups")),
                                     ("closed", "/dev/tpmrm0 rw", "tss" + trail_group))

    def test_the_node_configuration_s_directories_are_the_units(self):
        """The example configuration names the directories the units give each service, and the published
        chain is where the path unit watches."""
        import json
        example = node.validate(json.loads((UNITS.parent / "node.example.json").read_text()))
        self.assertEqual(example["state_dir"], "/var/lib/" + self.service("regalia-sync")["StateDirectory"])
        self.assertEqual(example["admission_dir"], "/var/lib/" + self.service("regalia-admission")["StateDirectory"])
        self.assertEqual(example["admission_log_dir"], "/var/log/regalia-admission")                       # #349: its trail's, of its own
        self.assertIn(example["admission_log_dir"], self.service("regalia-admission")["ReadWritePaths"].split())
        self.assertEqual(os.path.dirname(node.admission_file(example["run_dir"])), self.service("regalia-admission")["ReadWritePaths"].split()[0])
        self.assertEqual(unit("regalia-wg-apply.path")["Path"]["PathChanged"], "/var/lib/regalia-sync/" + node.PUBLISHED)
        tmpfiles = (UNITS / "regalia.tmpfiles.conf").read_text()
        self.assertIn("d /run/regalia 0755 root root -", tmpfiles)
        # #191: the lease service's directory is its user's, inside root's, and no one else can write it
        self.assertIn("d /run/regalia/admission 0755 regalia-admission regalia-admission -", tmpfiles)
        self.assertIn("d /var/log/regalia-admission 0750 regalia-admission regalia-audit-admission -", tmpfiles)
        users = (UNITS / "regalia.sysusers.conf").read_text()
        self.assertIn("u regalia-sync - ", users)
        self.assertIn("u regalia-admission - ", users)

    def test_sync_starts_once_its_heartbeat_key_can_sign(self):
        """regalia-kms-5fr7: the TPM signing key's policy, and the counters' a signature is reserved on, open only while PCR 11
        holds the system phase the image was signed for (signkey.policy_session, uki.PHASE_PATHS), which
        systemd-pcrphase.service extends last ("ready"). A sync that proposes a heartbeat before that is refused
        and backs off (beat.Proposer), and a single node with no live heartbeat has no lease until the next try.

        After= alone: systemd's own sysinit.target.wants pulls that unit into every boot. A stronger tie would stop sync with
        it, or keep sync from starting on a host that has none."""
        text = (UNITS / "regalia-sync.service").read_text()
        # the [Unit]-section reader: systemd honours After= there alone, and an empty After= resets the list
        self.assertIn("systemd-pcrphase.service", SealedCredentialsOpenInTheirPhase.ordered_after(text),
                      "sync can propose a heartbeat before its key can sign")
        named = lambda key: [u for line in re.findall(r"(?m)^%s=(.*)$" % key, text) for u in line.split()]
        for tie in ("Wants", "Requires", "Requisite", "BindsTo", "PartOf", "Upholds"):
            self.assertNotIn("systemd-pcrphase.service", named(tie), tie)

    def test_the_esp_advance_writes_the_esp_and_the_anchor_only(self):
        """#66 B3: root with no capability, its own command; it writes the ESP and nothing else on disk, reaches no
        network, and runs on every new published chain."""
        service = self.service("regalia-esp-advance")
        self.assertEqual(service["ExecStart"],
                         "/usr/bin/python3 -Es -m deploy.baremetal.node --config /etc/regalia/node.json esp-advance --esp /efi")
        self.assertIn('"esp-advance"', re.search(r'choices=\(([^)]*)\)', pathlib.Path(node.__file__).read_text()).group(1))
        self.assertEqual((service["User"], service["CapabilityBoundingSet"], service["AmbientCapabilities"], service["NoNewPrivileges"]),
                         ("root", "", "", "yes"))
        self.assertEqual((service["ProtectSystem"], service["ReadWritePaths"], service["PrivateNetwork"], service["RestrictAddressFamilies"]),
                         ("strict", "/efi -/run/regalia-metrics/esp-advance /var/log/regalia-esp-advance", "yes", "AF_UNIX"))
        # the TPM through tss; its trail's reader group, so the file it writes takes it (#286)
        self.assertEqual((service["DevicePolicy"], service["DeviceAllow"], service["SupplementaryGroups"]),
                         ("closed", "/dev/tpmrm0 rw", "tss regalia-audit-esp-advances"))
        from deploy.baremetal import trails
        self.assertEqual(os.path.dirname(trails.where(node.ESP_TRAIL)), service["ReadWritePaths"].split()[-1])
        # the anchor's writer lock, its own (node.ESP_LOCK)
        self.assertEqual("/run/%s/highwater.lock" % service["RuntimeDirectory"], node.ESP_LOCK)
        self.assertEqual((service["Restart"], service["TimeoutStartSec"], service["LimitCORE"]), ("on-failure", "60", "0"))
        self.assertEqual(unit("regalia-esp-advance.service")["Unit"]["RequiresMountsFor"], "/efi")
        self.assertEqual(unit("regalia-esp-advance.service")["Unit"]["StartLimitIntervalSec"], "0")
        self.assertEqual(unit("regalia-esp-advance.path")["Path"],
                         {"PathChanged": "/var/lib/regalia-sync/" + node.PUBLISHED, "Unit": "regalia-esp-advance.service"})

    def test_no_unit_is_left_for_the_retired_authority_host(self):
        """#199 step 5c: the nodes sign heartbeats by quorum and revoke.py revokes; no unit, user or directory of the
        revocation authority's host remains."""
        self.assertEqual(sorted(p.name for p in UNITS.rglob("*") if "regalia-authority" in p.name), [])
        for p in UNITS.rglob("*"):
            if p.is_file():
                with self.subTest(p.name):
                    self.assertNotIn("regalia-authority", p.read_text(errors="replace"))

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze is not installed")
    def test_systemd_accepts_the_units_and_scores_them_well_exposed_at_most_a_little(self):
        paths = [str(UNITS / (name + ".service")) for name in SERVICES + ("regalia-esp-advance",)] + \
            [str(UNITS / "regalia-wg-apply.path"), str(UNITS / "regalia-esp-advance.path")]
        done = subprocess.run(["systemd-analyze", "verify", "--man=no", "--recursive-errors=no"] + paths, capture_output=True, text=True)
        problems = [line for line in done.stderr.splitlines() if "chrony.service" not in line and "network-online" not in line and line.strip()]
        self.assertEqual(problems, [])
        for name in SERVICES + ("regalia-esp-advance", "regalia-etcd"):
            with self.subTest(name):
                done = subprocess.run(["systemd-analyze", "security", "--offline=yes", "--no-pager", str(UNITS / (name + ".service"))],
                                      capture_output=True, text=True)
                if done.returncode != 0 and "Unknown option" in done.stderr:
                    self.skipTest("this systemd-analyze has no offline security scoring")
                score = float(re.search(r"Overall exposure level for \S+: ([0-9.]+)", done.stdout).group(1))
                self.assertLessEqual(score, 3.0)


if __name__ == "__main__":
    unittest.main()


class EtcdUnit(unittest.TestCase):
    """regalia-etcd.service (ADR-0002 D32): the operational-state store, not root, no capability, peers on the mesh only."""

    def test_it_runs_upstream_s_etcd_unprivileged_from_its_rendered_configuration(self):
        u = unit("regalia-etcd.service")
        service = u["Service"]
        self.assertEqual(service["ExecStart"], "/usr/bin/etcd --config-file /etc/regalia/etcd.conf.yml")
        self.assertEqual(u["Unit"]["ConditionPathExists"], "/etc/regalia/etcd.conf.yml")      # skipped before enrolment
        self.assertEqual(service["Type"], "notify")
        self.assertEqual((service["User"], service["Group"]), ("regalia-etcd", "regalia-etcd"))
        self.assertIn('u regalia-etcd - ', (UNITS / "regalia.sysusers.conf").read_text())
        self.assertEqual((service["CapabilityBoundingSet"], service["AmbientCapabilities"]), ("", ""))
        self.assertEqual((service["NoNewPrivileges"], service["ProtectSystem"], service["LimitCORE"]), ("yes", "strict", "0"))
        # its data (the WAL) under /var, its own; nothing else writable
        self.assertEqual((service["StateDirectory"], service["StateDirectoryMode"]), ("regalia-etcd", "0700"))
        # ... and its socket's directory, the only other writable path (regalia-kms-ed on #484): setgid to the client
        # group, so the socket (0770 under UMask=0007) admits that group alone; never a RuntimeDirectory=, which takes
        # the unit's group
        self.assertEqual((service["ReadWritePaths"], service["WorkingDirectory"], service["UMask"]),
                         ("/run/regalia-etcd", "/run/regalia-etcd", "0007"))
        self.assertNotIn("RuntimeDirectory", service)
        self.assertIn("d /run/regalia-etcd 2750 regalia-etcd regalia-etcd-client -", (UNITS / "regalia.tmpfiles.conf").read_text())
        self.assertIn("g regalia-etcd-client -", (UNITS / "regalia.sysusers.conf").read_text())
        # a denied call fails, it does not kill (Go may setrlimit); a lone survivor waits for a majority, not a restart loop
        self.assertEqual((service["SystemCallErrorNumber"], service["TimeoutStartSec"]), ("EPERM", "infinity"))
        # peers on the mesh only; no device, no TPM (the lease key is not etcd's)
        self.assertEqual((service["IPAddressDeny"], service["IPAddressAllow"]), ("any", "fd72:6567:6c61::/48"))
        self.assertEqual((service["PrivateDevices"], service["DevicePolicy"]), ("yes", "closed"))
        self.assertNotIn("SupplementaryGroups", service)
        # the TLS keys come sealed, as credentials, never as files in its configuration's directory
        # one: the peer key. Clients have no TLS (ignored on a unix socket, #491): the socket's group admits them
        with open(UNITS / "regalia-etcd.service") as f:
            self.assertEqual([line for line in f.read().splitlines() if line.startswith("LoadCredentialEncrypted=")],
                             ["LoadCredentialEncrypted=etcd-peer.key:/etc/credstore.encrypted/regalia-etcd-peer.key"])

    def test_it_starts_once_its_sealed_key_can_open(self):
        """regalia-kms-2kmi: the peer key's credential opens only under PCR 11 as signed for the system phase, which
        systemd-pcrphase.service extends at the end of the boot (the "ready" phase). A start before that fails on the
        credential (243/CREDENTIALS)."""
        self.assertIn("systemd-pcrphase.service", unit("regalia-etcd.service")["Unit"]["After"].split())

    def test_the_daemon_joins_the_socket_s_group_and_waits_for_nothing(self):
        """regalia-kms-2kmi: outside this group the daemon cannot connect to etcd's socket, so it never publishes an applied
        revision and the host never gets a lease. No After= and no Requires=: with etcd down the daemon runs and is refused
        its lease, by name, and it connects when etcd is back."""
        dropin = unit("regalia-kms.service.d/etcd.conf")
        self.assertEqual({section: dict(dropin[section]) for section in dropin.sections()},
                         {"Service": {"SupplementaryGroups": "regalia-etcd-client"}})
        self.assertNotIn("no member yet", (UNITS / "regalia.sysusers.conf").read_text())

    def test_the_image_builds_the_etcd_it_runs(self):
        packages = (UNITS.parent / "image" / "packages.txt").read_text()
        self.assertRegex(packages, r"(?m)^etcd \| /usr/bin/etcd ")


class SealedCredentialsOpenInTheirPhase(unittest.TestCase):
    """regalia-kms-03t4: a credential sealed to a signed PCR 11 policy opens only while PCR 11 holds the boot phase that was
    signed (uki.PHASE_PATHS). A unit that starts before that phase is extended fails on the credential (243/CREDENTIALS), so
    each one is ordered After= the unit that extends it: systemd-pcrphase-initrd.service ("enter-initrd") in the initrd,
    systemd-pcrphase.service ("ready", after remote-fs.target) on the booted host.

    After= alone, neither Wants= nor Requires=: systemd's own sysinit.target.wants pulls both booted-host phase units into
    every boot, so the job is in the transaction. Requires= would stop the daemon whenever that unit is stopped, and refuse to
    start it where the unit does not exist (a host that boots no UKI, whose PIN is not sealed to PCR 11)."""
    DEPLOY = UNITS.parents[1]
    KMS = "systemd/regalia-kms.service"
    # each file with a LoadCredentialEncrypted= line: the unit that loads it, and the unit that extends the phase it is sealed
    # to (None: not sealed to PCR 11)
    LOADERS = {
        "baremetal/generators/regalia-kms-credentials": (KMS, "systemd-pcrphase.service"),       # the image's PINs (seal-hsm-pin.sh)
        "systemd/regalia-kms-credentials.conf.example": (KMS, "systemd-pcrphase.service"),       # the same, on another host
        "baremetal/units/regalia-etcd.service": ("baremetal/units/regalia-etcd.service", "systemd-pcrphase.service"),   # the peer key
        "baremetal/initrd/regalia-unlock.service": ("baremetal/initrd/regalia-unlock.service", "systemd-pcrphase-initrd.service"),
        "baremetal/initrd/regalia-wg-boot.service": ("baremetal/initrd/regalia-wg-boot.service", "systemd-pcrphase-initrd.service"),
        # the SOPS sidecar: a workload host's, not on the image; nothing seals its key to a signed PCR 11
        "systemd/regalia-sops-kms.service": ("systemd/regalia-sops-kms.service", None),
    }

    @staticmethod
    def ordered_after(text):
        """Every unit named by the [Unit] section's After= lines: they accumulate, and an empty one resets the list."""
        named, section = [], None
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
            elif section == "Unit" and line.startswith("After="):
                value = line[len("After="):].split()
                named = named + value if value else []
        return named

    def test_every_file_that_loads_a_sealed_credential_is_listed(self):
        """A new unit, drop-in or generator with a LoadCredentialEncrypted= line fails here until it says its phase."""
        found = {str(p.relative_to(self.DEPLOY)) for p in self.DEPLOY.rglob("*")
                 if p.is_file() and re.search(rb"(?m)^LoadCredentialEncrypted=\S", p.read_bytes())}
        self.assertEqual(found, set(self.LOADERS))

    def test_each_unit_starts_after_the_phase_its_credential_is_sealed_to(self):
        for source, (name, phase) in self.LOADERS.items():
            if phase is None:
                continue
            with self.subTest(source, unit=name):
                self.assertIn(phase, self.ordered_after((self.DEPLOY / name).read_text()),
                              "%s can start before %s, and its credential would not open" % (name, phase))

    def test_the_reader_accumulates_and_resets(self):
        self.assertEqual(self.ordered_after("[Unit]\nAfter=a b\nAfter=c\n[Service]\nAfter=d\n"), ["a", "b", "c"])
        self.assertEqual(self.ordered_after("[Unit]\nAfter=a\nAfter=\nAfter=b\n"), ["b"])


class AuditShipUnit(unittest.TestCase):
    """regalia-audit-ship@.service, one instance a trail (#278)."""

    def test_a_tampered_trail_stays_stopped_and_it_holds_no_capability(self):
        service = unit("regalia-audit-ship@.service")["Service"]
        # the trail's path from the registry, the shipper exec'd with it (#580): no per-trail env file, which nothing writes
        self.assertTrue(service["ExecStart"].startswith("/usr/bin/python3 -Es /usr/lib/regalia-kms/deploy/baremetal/trails.py exec-ship %i -- "))
        self.assertNotIn("TRAIL_PATH", service["ExecStart"])
        self.assertEqual((service["Restart"], service["RestartPreventExitStatus"]), ("on-failure", "3"))   # cmd/regalia-audit-ship exitTampered
        self.assertEqual((service["User"], service["Group"], service["CapabilityBoundingSet"], service["AmbientCapabilities"], service["NoNewPrivileges"]),
                         ("regalia-audit-ship", "regalia-audit-ship", "", "", "yes"))
        self.assertNotIn("SupplementaryGroups", service)                           # each instance's, from its drop-in
        users = (UNITS / "regalia-audit-ship.sysusers.conf").read_text()
        self.assertIn("u regalia-audit-ship - ", users)
        self.assertIn("g regalia-audit -", users)
        self.assertEqual((service["ProtectSystem"], service["StateDirectory"]), ("strict", "regalia-audit-ship"))
        self.assertEqual(service["ReadWritePaths"], "-/run/regalia-metrics/audit-ship")      # its metrics only (#305)

    def test_each_service_trail_has_a_reader_group_its_writer_gives_it_and_nothing_else_has(self):
        """#286: a service trail's reader group is its own. The writer's unit belongs to it (so the writer can
        give the file that group) and the sysusers file of the writer's host creates it; the shipper's drop-in
        names it, and no other unit does, so the shipper reads the trail and nothing else of the writer's."""
        from deploy.baremetal import trails
        writers = {"sync": ("regalia-sync.service", "regalia.sysusers.conf"), "admission": ("regalia-admission.service", "regalia.sysusers.conf"),
                   "esp-advances": ("regalia-esp-advance.service", "regalia.sysusers.conf")}
        for name, (unit_file, sysusers) in writers.items():
            with self.subTest(name):
                group = trails.TRAILS[name][3]
                self.assertEqual(group, "regalia-audit-" + name)
                self.assertIn(group, unit(unit_file)["Service"]["SupplementaryGroups"].split())
                self.assertIn("g %s -" % group, (UNITS / sysusers).read_text())
                holders = [p.name for p in UNITS.rglob("*") if p.is_file() and re.search(r"^SupplementaryGroups=.*\b%s\b" % re.escape(group), p.read_text(errors="replace"), re.M)]
                self.assertEqual(sorted(holders), sorted([unit_file, "reader.conf"]))

    def test_each_trail_s_instance_reads_through_the_registry_s_group_and_only_that(self):
        """#283 (regalia-kms-24): one drop-in per trail in trails.py's registry, naming its group: the
        writer's own for a service's trail, regalia-audit for the operator tools'. No other drop-in."""
        from deploy.baremetal import trails
        # (the template's own drop-in directory, regalia-audit-ship@.service.d, is every instance's per-host gate: r1s.8)
        dropins = sorted(p.name for p in UNITS.glob("regalia-audit-ship@?*.service.d"))
        self.assertEqual(dropins, sorted("regalia-audit-ship@%s.service.d" % name for name in trails.TRAILS))
        for name, (_, _, _, group) in trails.TRAILS.items():
            with self.subTest(name):
                parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
                parser.optionxform = str
                parser.read(UNITS / ("regalia-audit-ship@%s.service.d" % name) / "reader.conf")
                self.assertEqual(dict(parser["Service"]), {"SupplementaryGroups": group})

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze is not installed")
    def test_systemd_accepts_an_instance_and_scores_it_well_exposed_at_most_a_little(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(UNITS / "regalia-audit-ship@.service", d)
            instance = os.path.join(d, "regalia-audit-ship@sync.service")
            done = subprocess.run(["systemd-analyze", "verify", "--man=no", "--recursive-errors=no", instance], capture_output=True, text=True)
            complaints = [line for line in done.stderr.splitlines() if "regalia-audit-ship" in line and "/usr/bin/regalia-audit-ship is not executable" not in line]
            self.assertEqual(complaints, [])
            done = subprocess.run(["systemd-analyze", "security", "--offline=yes", "--no-pager", instance], capture_output=True, text=True)
            if done.returncode != 0 and "offline" in done.stderr:
                self.skipTest("this systemd-analyze has no offline security scoring")
            score = float(re.search(r"exposure level for \S+: (\d+\.\d+)", done.stdout).group(1))
            self.assertLessEqual(score, 3.0)


class AuditTrailPaths(unittest.TestCase):
    """#580: a shipper and a pruner find their trail from the registry alone. The old per-trail
    /etc/regalia/audit-ship/<trail>.env was named by both units and written by nothing, so no node started any."""

    def test_no_unit_names_a_per_trail_environment_file(self):
        offenders = [p.name for p in UNITS.rglob("*") if p.is_file()
                     and re.search(r"/etc/regalia/audit-ship/[^ \n]*\.env|TRAIL_PATH", p.read_text(errors="replace"))]
        self.assertEqual(offenders, [])


class AuditPruneUnit(unittest.TestCase):
    """regalia-audit-prune@.service and .timer: archives removed only behind the collector (#278)."""

    def test_it_prunes_from_the_shipper_s_head_file_with_no_capability(self):
        service = unit("regalia-audit-prune@.service")["Service"]
        ship = unit("regalia-audit-ship@.service")["Service"]
        self.assertEqual(" ".join(service["ExecStart"].replace("\\\n", " ").split()),
                         "/usr/bin/python3 -Es /usr/lib/regalia-kms/deploy/baremetal/trails.py prune "
                         "/var/lib/regalia-audit-ship/%i.head.json --trail %i --site ${SITE} --client-cert "
                         "/etc/regalia/audit-ship/client.crt --receipt-keys /etc/regalia/audit-ship/collector-receipt.pub")
        self.assertIn("-head /var/lib/regalia-audit-ship/%i.head.json", ship["ExecStart"])   # the file the shipper writes
        self.assertNotIn("/etc/regalia/audit-ship/%i.env", open(UNITS / "regalia-audit-prune@.service").read())  # #580: the registry's
        self.assertIn("EnvironmentFile=/etc/regalia/audit-ship.env", open(UNITS / "regalia-audit-prune@.service").read())  # SITE
        self.assertEqual((service["CapabilityBoundingSet"], service["AmbientCapabilities"], service["NoNewPrivileges"]), ("", "", "yes"))
        self.assertNotIn("User", service)                                          # each instance's owner, from its drop-in
        self.assertEqual((service["ProtectSystem"], service["PrivateNetwork"]), ("strict", "yes"))
        from deploy.baremetal import trails
        writable = service["ReadWritePaths"].split()
        # every trail's directory as a node has it: the configuration-relative ones from the shipped example node.json,
        # which enrolment installs (#580: the old map skipped sync's and named /run/regalia/admission, which is the
        # admission FILE's directory, not its trail's, so the admission archives could never be pruned)
        example = json.loads((UNITS.parent / "node.example.json").read_text())
        for name, (where, _, _, _) in trails.TRAILS.items():
            base, _, rest = where.partition("/")
            directory = os.path.dirname(where) if where.startswith("/") else os.path.dirname(os.path.join(example[base], rest))
            self.assertIn("-" + directory, writable, name)
        self.assertEqual(unit("regalia-audit-prune@.timer")["Timer"]["OnCalendar"], "daily")

    def test_each_trail_s_prune_runs_as_its_directory_s_owner(self):
        """#288 (regalia-kms-24): no DAC override. A service's trail is pruned by its writer, which owns the
        directory; the operator tools' by root, which owns /var/log/regalia. One drop-in per trail."""
        from deploy.baremetal import trails
        dropins = sorted(p.name for p in UNITS.glob("regalia-audit-prune@*.service.d"))
        self.assertEqual(dropins, sorted("regalia-audit-prune@%s.service.d" % name for name in trails.TRAILS))
        for name, (where, _, _, group) in trails.TRAILS.items():
            with self.subTest(name):
                parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
                parser.optionxform = str
                parser.read(UNITS / ("regalia-audit-prune@%s.service.d" % name) / "owner.conf")
                owner = {"sync": "regalia-sync", "admission": "regalia-admission"}.get(name, "root")
                self.assertEqual(dict(parser["Service"]), {"User": owner})

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze is not installed")
    def test_systemd_accepts_it_and_scores_it_well_exposed_at_most_a_little(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("regalia-audit-prune@.service", "regalia-audit-prune@.timer"):
                shutil.copy(UNITS / name, d)
            instance = os.path.join(d, "regalia-audit-prune@sync.service")
            done = subprocess.run(["systemd-analyze", "verify", "--man=no", "--recursive-errors=no", instance, os.path.join(d, "regalia-audit-prune@sync.timer")],
                                  capture_output=True, text=True)
            self.assertEqual([line for line in done.stderr.splitlines() if "regalia-audit-prune" in line], [])
            done = subprocess.run(["systemd-analyze", "security", "--offline=yes", "--no-pager", instance], capture_output=True, text=True)
            if done.returncode != 0 and "offline" in done.stderr:
                self.skipTest("this systemd-analyze has no offline security scoring")
            self.assertLessEqual(float(re.search(r"exposure level for \S+: (\d+\.\d+)", done.stdout).group(1)), 3.0)


class AuditPruneReadsTheShipperFiles(unittest.TestCase):
    """regalia-kms-facm: the shipper's files are installed the way AUDIT-COLLECTOR.md section 3 documents them --
    the one place that defines them, read, not copied -- and each regalia-audit-prune@ instance's user (its
    owner.conf's User=) is then asked, for every file the unit's command line is given, whether it can read it.
    The question is answered by the permission model, not by setuid: the owner/group/other bits against the
    user's groups, with no capability -- the unit's CapabilityBoundingSet= is empty, so root as a file's owner
    counts and CAP_DAC_OVERRIDE does not. It runs rootless: the files are made in a temporary tree with their
    documented modes (chmod), and the model is asked about the documented owner and group (a chown needs root,
    and it is the documentation, not this box, that is under test)."""

    SHIPPER_DIR = "/etc/regalia/audit-ship"
    # /etc/regalia/audit-ship.env is systemd's EnvironmentFile=: read by systemd as root before the unit's
    # User= applies, so it is not in the model. /etc/regalia/node.json is read by trails.resolve as the
    # instance's user (trails.NODE_CONFIG: 0644 root's, enrol.py _install).
    NODE_JSON = (0o644, "root", "root")

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def documented_layout(self):
        """{path: (mode, owner, group) or None}: AUDIT-COLLECTOR.md section 3's table, one entry a row. The
        rows name the directory and the files of /etc/regalia/audit-ship; a row without a mode and owner is
        None."""
        text = (UNITS.parent / "AUDIT-COLLECTOR.md").read_text()
        layout = {}
        rows = text.splitlines()
        heads = [i for i, line in enumerate(rows) if [c.strip() for c in line.strip().strip("|").split("|")] == ["File", "Holds"]]
        if len(heads) != 1:
            raise AssertionError("AUDIT-COLLECTOR.md has %d '| File | Holds |' tables, not one" % len(heads))
        table = []
        for line in rows[heads[0] + 1:]:
            if not line.startswith("|"):
                break                                # the table ends at its first non-row line; the other tables are not the layout
            table.append(line)
        for line in table:
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if set(cells[0]) <= {"-"}:                    # the header's separator row
                continue
            names = re.findall(r"`([^`]+)`", cells[0])
            if len(cells) < 2 or not names:
                raise AssertionError("AUDIT-COLLECTOR.md's layout table has a row this test cannot read: %r" % line)
            mode = re.search(r"\b(0[0-7]{3}) ([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)", cells[1])
            for name in names:
                path = name if name.startswith("/") else self.SHIPPER_DIR + "/" + name
                if path in layout:
                    raise AssertionError("AUDIT-COLLECTOR.md's table names %s twice" % path)
                if mode is None and (path == self.SHIPPER_DIR or path.startswith(self.SHIPPER_DIR + "/")):
                    raise AssertionError("AUDIT-COLLECTOR.md's row for %s names no mode and owner:group" % path)
                layout[path] = (int(mode.group(1), 8), mode.group(2), mode.group(3)) if mode else None
        return layout

    @staticmethod
    def reaches(user, groups, owner, group, mode, kind):
        """Whether the user -- its groups `groups`, and no capability -- may read a file (kind "file": the r
        bit) or pass a directory (kind "directory": the x bit alone; r does not let a path through), as POSIX asks: the owner's bits if the user is
        the owner, the group's bits if the file's group is one of the user's, other's bits otherwise. An empty
        CapabilityBoundingSet leaves even root the owner's bits alone."""
        need = 0o4 if kind == "file" else 0o1     # a directory on the path is passed with x alone; r without x is no way through
        if user == owner:
            return mode & (need << 6) == need << 6
        if group in groups:
            return mode & (need << 3) == need << 3
        return mode & need == need

    def instance_users(self):
        """{trail: the user its prune instance runs as}: the drop-ins the units ship, one per trail of the
        registry, each a single User= line (no Group=, no SupplementaryGroups=), so the user's groups are its
        primary alone -- the sysusers line gives the user a group of its own name."""
        from deploy.baremetal import trails
        users = {}
        for name in trails.TRAILS:
            parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
            parser.optionxform = str
            parser.read(UNITS / ("regalia-audit-prune@%s.service.d" % name) / "owner.conf")
            self.assertEqual(sorted(parser["Service"]), ["User"],
                             "regalia-audit-prune@%s's drop-in is the one line User=, not %s" % (name, sorted(parser["Service"])))
            users[name] = parser["Service"]["User"]
        return users

    def trail_directory(self, name, tmpfiles, example):
        """(mode, owner, group, path) of the trail's directory, as the host makes it: the writer's
        StateDirectory, the tmpfiles line of a directory of its own, or the operator tools' root:regalia-audit
        2750, which trails.py itself enforces (_tool_dir)."""
        from deploy.baremetal import trails
        directory = os.path.dirname(trails.where(name, example))
        if trails.TRAILS[name][0].partition("/")[0] == "state_dir":
            writer = unit("regalia-sync.service")["Service"]
            return int(writer["StateDirectoryMode"], 8), writer["User"], writer["User"], directory
        line = re.search(r"^d %s (\d+) (\S+) (\S+) -$" % re.escape(directory), tmpfiles, re.M)
        if line is not None:
            return int(line.group(1), 8), line.group(2), line.group(3), directory
        if directory == trails.TOOL_DIR:
            return 0o2750, "root", trails.TOOL_GROUP, directory
        raise AssertionError("no shipped source makes %s" % directory)

    def test_the_documentation_names_a_mode_and_owner_for_every_file_prune_reads(self):
        """The table is the one place that defines the host's /etc/regalia/audit-ship, so it must name a mode
        and an owner:group for the directory and every file -- the values this test installs and checks
        against. client.key stays what it is (0640 root:regalia-audit-ship): the fix is client.crt's 0644, not
        a widening of the key."""
        layout = self.documented_layout()
        problems = []
        for path in (self.SHIPPER_DIR, self.SHIPPER_DIR + "/client.crt", self.SHIPPER_DIR + "/client.key",
                     self.SHIPPER_DIR + "/collector-ca.pem", self.SHIPPER_DIR + "/collector-receipt.pub"):
            if path not in layout:
                problems.append("AUDIT-COLLECTOR.md's table has no row for %s" % path)
            elif layout[path] is None:
                problems.append("AUDIT-COLLECTOR.md's row for %s names no mode and owner" % path)
        key = layout.get(self.SHIPPER_DIR + "/client.key")
        if key is not None and key != (0o640, "root", "regalia-audit-ship"):
            problems.append("client.key is documented %s %s:%s, not 0640 root:regalia-audit-ship" % (oct(key[0]), key[1], key[2]))
        self.assertEqual(problems, [])

    def test_every_prune_instance_reads_every_file_its_command_line_is_given(self):
        from deploy.baremetal import trails
        layout = self.documented_layout()
        # the shipper's files, installed as the documentation says: real files in a temporary tree, at their
        # documented modes; the documented owner and group are what the model is asked about
        tree = {}
        for path, entry in sorted(layout.items()):
            if entry is None or not path.startswith("/etc/"):
                continue
            real = pathlib.Path(self.d, *path.strip("/").split("/"))
            if path == self.SHIPPER_DIR:
                real.mkdir(parents=True)
            else:
                real.parent.mkdir(parents=True, exist_ok=True)
                real.write_bytes(b"")
            os.chmod(real, entry[0])
            if os.geteuid() == 0:
                try:
                    shutil.chown(real, entry[1], entry[2])
                except KeyError:
                    pass                                              # the documented account is not on this box
            self.assertEqual(real.lstat().st_mode & 0o777, entry[0], path)        # installed as documented
            tree[path] = entry
        prune = unit("regalia-audit-prune@.service")["Service"]
        ship = unit("regalia-audit-ship@.service")["Service"]
        self.assertEqual(prune["CapabilityBoundingSet"], "")                     # the model: nothing but the bits
        self.assertNotIn("Group", prune)
        self.assertNotIn("SupplementaryGroups", prune)
        tmpfiles = (UNITS / "regalia.tmpfiles.conf").read_text()
        example = json.loads((UNITS.parent / "node.example.json").read_text())
        etc_root = re.search(r"^d /var/lib/regalia-etc/regalia (\d+) (\S+) (\S+) -$",
                             (UNITS / "00-regalia-etc.tmpfiles.conf").read_text(), re.M)
        self.assertIsNotNone(etc_root)
        # the shipper's head file, as cmd/regalia-audit-ship's replaceFile writes it: 0644, its own (its Chmod)
        heads = ("/var/lib/" + ship["StateDirectory"], int(ship["StateDirectoryMode"], 8), ship["User"], ship["Group"])
        denied = []
        for name, user in self.instance_users().items():
            groups = {user}
            directory_mode, directory_owner, directory_group, trail_dir = self.trail_directory(name, tmpfiles, example)
            if user != directory_owner:
                denied.append("prune@%s (User=%s) is not the owner %s of its trail's directory %s" % (name, user, directory_owner, trail_dir))
            # the directory: as documented; until the table names it, the host's own mkdir (0755 under umask
            # 022, as both e2e fixtures make it) is what the model passes through, and the documentation test
            # names the gap
            shipper_dir = tree.get(self.SHIPPER_DIR, (0o755, "root", "root"))
            entries = [("/etc/regalia", etc_root.group(2), etc_root.group(3), int(etc_root.group(1), 8), "directory"),
                       (self.SHIPPER_DIR, shipper_dir[1], shipper_dir[2], shipper_dir[0], "directory")]
            for file in ("client.crt", "collector-receipt.pub", "collector-ca.pem"):      # prune's command line, plus the CA
                if self.SHIPPER_DIR + "/" + file in tree:
                    mode, owner, group = tree[self.SHIPPER_DIR + "/" + file]
                    entries.append((self.SHIPPER_DIR + "/" + file, owner, group, mode, "file"))
            entries += [(heads[0], heads[2], heads[3], heads[1], "directory"),
                        (heads[0] + "/%s.head.json" % name, ship["User"], ship["Group"], 0o644, "file"),
                        ("/etc/regalia/node.json", self.NODE_JSON[1], self.NODE_JSON[2], self.NODE_JSON[0], "file"),
                        (trail_dir, directory_owner, directory_group, directory_mode, "directory"),
                        (trails.where(name, example), directory_owner, trails.TRAILS[name][3], trails.MODE, "file")]
            for path, owner, group, mode, kind in entries:
                if not self.reaches(user, groups, owner, group, mode, kind):
                    denied.append("prune@%s (User=%s) cannot %s %s (%s %s:%s)"
                                  % (name, user, "read" if kind == "file" else "pass", path, oct(mode), owner, group))
        self.assertEqual(denied, [])


class AuditFixtureHoldsItsLayoutWhateverTheUmask(unittest.TestCase):
    """regalia-kms-facm: the e2e fixture's audit tree (e2e/lib/threenode.py _audit_start) lays out the
    host's /etc/regalia/audit-ship in miniature -- 0711 and 0755 directories the non-root shipper user
    and the non-root prune units pass by the other's bits. A mkdir's mode is masked by the process's
    umask, and no harness resets it before the fixture (under a 0027 one they come out 0710 and 0750,
    and the non-root users stop where the documentation says they walk). A mode the umask could change
    must therefore be set by an explicit chmod after the mkdir; a mode with the owner's bits alone
    (0700) no umask can change, and needs none. The test reads the fixture's source; it runs rootless."""

    FIXTURE = pathlib.Path(__file__).resolve().parents[1] / "e2e" / "lib" / "threenode.py"

    def test_a_mode_the_umask_could_change_is_set_by_an_explicit_chmod(self):
        text = self.FIXTURE.read_text()
        lines = text.splitlines()
        methods = [node for node in ast.walk(ast.parse(text))
                   if isinstance(node, ast.FunctionDef) and node.name == "_audit_start"]
        self.assertEqual(len(methods), 1, "one _audit_start in %s, found %d" % (self.FIXTURE, len(methods)))
        body = methods[0]
        block = lines[body.lineno - 1:body.body[-1].end_lineno]
        mkdirs = []
        for number, line in enumerate(block, body.lineno):
            for call in re.finditer(r"(\w+)\s*\.\s*mkdir\(\s*mode\s*=\s*(0o[0-7]+)", line):
                mkdirs.append((number, call.group(1), int(call.group(2), 8)))
        self.assertTrue(mkdirs, "no mkdir(mode=...) left in _audit_start: the test's search no longer finds the fixture")
        chmods = []
        for number, line in enumerate(block, body.lineno):
            for pattern in (r"os\s*\.\s*chmod\(\s*(\w+)\s*,\s*(0o[0-7]+)\s*\)",
                            r"(\w+)\s*\.\s*chmod\(\s*(0o[0-7]+)\s*\)"):
                for call in re.finditer(pattern, line):
                    chmods.append((number, call.group(1), int(call.group(2), 8)))
        problems = []
        for number, target, mode in mkdirs:
            if mode & 0o077 == 0:
                continue                            # the owner's bits alone: no umask can change them
            if not any(after > number and after_target == target and after_mode == mode
                       for after, after_target, after_mode in chmods):
                problems.append("%s.mkdir(mode=%04o), line %d: no os.chmod(%s, %04o) after it, so the mode is whatever the umask allows"
                                % (target, mode, number, target, mode))
        self.assertEqual(problems, [])


class NodeMetricsDirectories(unittest.TestCase):
    """#305: each writer's node_exporter textfile directory is its own (owner), group regalia-metrics, setgid 2750,
    made by tmpfiles; its unit may write there and nowhere new; node_exporter's user is the group's member."""
    OWNERS = {"authtime": ("regalia-authtime.service", "root"), "sync": ("regalia-sync.service", "regalia-sync"),
              "admission": ("regalia-admission.service", "regalia-admission"),
              "esp-advance": ("regalia-esp-advance.service", "root"),
              "site-check": ("regalia-site-check.service", "root"),
              # the restore-pending boot guard's (regalia-kms-dx7.9): written at boot by the node
              # (regalia-sync) and at mark/clear by restore.py (root, in its own mode)
              "restore": ("regalia-sync.service", "regalia-sync"),
              "audit-ship": ("regalia-audit-ship@.service", "regalia-audit-ship")}

    def test_each_writer_s_directory_is_its_own_and_its_unit_may_write_there(self):
        from deploy.baremetal import metrics
        self.assertEqual(set(self.OWNERS), set(metrics.WRITERS))
        tmpfiles = (UNITS / "regalia.tmpfiles.conf").read_text() + (UNITS / "regalia-audit-ship.tmpfiles.conf").read_text()
        for writer, (unit_name, owner) in self.OWNERS.items():
            with self.subTest(writer):
                directory = os.path.join(metrics.RUN_DIR, metrics.WRITERS[writer][0])
                self.assertIn("d %s 2750 %s %s -" % (directory, owner, metrics.GROUP), tmpfiles)
                self.assertIn("-" + directory, unit(unit_name)["Service"]["ReadWritePaths"].split())
        for name in ("regalia.sysusers.conf", "regalia-audit-ship.sysusers.conf"):
            text = (UNITS / name).read_text()
            self.assertIn("g %s -" % metrics.GROUP, text)
            self.assertNotIn("m prometheus", text)                 # the package owns its user (regalia-kms-24)
        dropin = unit("prometheus-node-exporter.service.d/regalia.conf")["Service"]
        self.assertEqual(dropin["SupplementaryGroups"], metrics.GROUP)
        names = [name for _, files in metrics.WRITERS.values() for name in (files or ())]
        from deploy.baremetal import trails
        self.assertFalse(set(names) & {name + ".prom" for name in trails.TRAILS})     # no basename shared with a shipper's file
        self.assertEqual(unit("regalia-audit-ship@.service")["Service"]["ExecStart"].count("-metrics /run/regalia-metrics/audit-ship/%i.prom"), 1)

    def test_staging_networkd_waits_for_tmpfiles(self):
        """regalia-kms-ib0: the staging .network link under /etc is made by systemd-tmpfiles (regalia-staging.tmpfiles.conf,
        After=local-fs.target since 9tv's efi.automount), which can start AFTER systemd-networkd has already read its
        configuration -- build 12 booted that way: networkd at 15.06s saw only lo, the link appeared at 15.54s, wait-online
        timed out at 135s and the staging sshd failed to bind its address 94 times. The drop-in (installed verbatim by
        build-rootfs.sh as systemd-networkd.service.d/regalia-staging.conf) must order networkd after the tmpfiles service
        so the link exists before the config is read. Removing the line makes this test fail by name."""
        dropin = unit("../image/staging/networkd.conf")
        self.assertIn("Unit", dropin, "no [Unit] section: the staging networkd has no ordering")
        self.assertIn("systemd-tmpfiles-setup.service", dropin["Unit"]["After"].split())
        # the staging-boot and per-host-file conditions must still guard the unit: the ordering is the fix, not a replacement
        self.assertEqual(dropin["Unit"]["ConditionKernelCommandLine"], "regalia.staging=1")
        self.assertEqual(dropin["Unit"]["ConditionPathExists"], "/var/lib/regalia-staging/network/10-regalia-staging.network")
        # and the tmpfiles rule the ordering points at still makes that link
        self.assertIn("L /etc/systemd/network/10-regalia-staging.network - - - - /var/lib/regalia-staging/network/10-regalia-staging.network",
                      (UNITS.parent / "image" / "staging" / "regalia-staging.tmpfiles.conf").read_text())

    def test_the_exporter_starts_only_on_this_hosts_own_arguments(self):
        """regalia-kms-r1s.17: the image replaces Debian's /etc/default/prometheus-node-exporter with the tmpfiles
        link to /var/lib/regalia-etc (00-regalia-etc.tmpfiles.conf), the operator's per-host ARGS (MONITORING.md).
        Without it, the enabled unit failed at every boot with "Failed to load environment files" and hit the start
        limit (staging DL360 build 8). The unit now skips until the per-host file is written: its gate is the
        PERSISTENT /var name, not /etc's link, so the package's own file (the factory copy's L+ source) can never
        satisfy it. Removing the line, or gating on /etc's link, makes this test fail by name."""
        dropin = unit("prometheus-node-exporter.service.d/regalia.conf")
        self.assertIn("Unit", dropin, "no [Unit] section: the exporter has no start guard")
        self.assertEqual(dropin["Unit"]["ConditionPathExists"], "/var/lib/regalia-etc/default/prometheus-node-exporter")
        # the /var name, not /etc's link: the link is always present (the factory copy), and its target may not be
        self.assertNotEqual(dropin["Unit"]["ConditionPathExists"], "/etc/default/prometheus-node-exporter")
        # and the image does keep that link to the same name: the gate and the link cannot drift apart
        self.assertIn("L+ /etc/default/prometheus-node-exporter - - - - /var/lib/regalia-etc/default/prometheus-node-exporter",
                      (UNITS / "00-regalia-etc.tmpfiles.conf").read_text())
        # the guard must not have dropped the group: the textfile directories stay readable (the test above)
        self.assertEqual(dropin["Service"]["SupplementaryGroups"], "regalia-metrics")


class RestorePendingGate(unittest.TestCase):
    """regalia-kms-dx7.26: on a single-node host with no live store (a replacement disk, or a lost-disk restore under way),
    etcd started on the empty data directory would form a new, empty one-member cluster at state epoch 0 and the daemon
    would serve on it. /etc/regalia/restore-pending (persistent: /etc/regalia links to /var) holds BOTH units skipped at
    every boot; restore.py's /run drop-in, 50-restore.conf, lifts it for etcd alone on its staging store. systemd reads the
    unit, then its drop-ins from every directory sorted by FILE NAME, and an empty Condition...= resets every condition read
    before it (systemd.unit(5)): so the marker's drop-in must sort BEFORE 50-restore.conf (check 25a6a1e8 on the plan)."""

    MARKER = "/etc/regalia/restore-pending"
    KMS = UNITS.parents[1] / "systemd" / "regalia-kms.service"

    @staticmethod
    def conditions(main, dropins):
        """The unit's effective Condition*= list, as systemd builds it: `main` first, then `dropins` ({file name: text},
        from any directory) in file-name order; an empty Condition...= drops every condition before it."""
        held = []
        for text in [main] + [dropins[name] for name in sorted(dropins)]:
            section = None
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1]
                elif section == "Unit" and line.startswith("Condition") and "=" in line:
                    key, value = line.split("=", 1)
                    held = [] if value == "" else held + [(key, value)]
        return held

    @staticmethod
    def holds(conditions, present):
        """Whether every condition holds with `present` the paths that exist (ConditionPathExists= and its ! form only)."""
        for key, value in conditions:
            assert key == "ConditionPathExists", key
            negated = value.startswith("!")
            if (value.lstrip("!") in present) == negated:
                return False
        return True

    def shipped(self, unit_dir):
        directory = UNITS / unit_dir
        return {p.name: p.read_text() for p in sorted(directory.iterdir()) if p.name.endswith(".conf")}

    def etcd(self, restoring=False):
        from deploy.baremetal import restore
        dropins = self.shipped("regalia-etcd.service.d")
        if restoring:
            dropins[os.path.basename(restore.DROPIN)] = restore.dropin()
        return self.conditions((UNITS / "regalia-etcd.service").read_text(), dropins)

    def kms(self):
        return self.conditions(self.KMS.read_text(), self.shipped("regalia-kms.service.d"))

    ENROLLED = {"/etc/regalia/etcd.conf.yml", "/etc/regalia/node.json"}

    def test_the_marker_holds_etcd_and_the_daemon_skipped(self):
        for name, conditions in (("regalia-etcd.service", self.etcd()), ("regalia-kms.service", self.kms())):
            with self.subTest(name):
                self.assertIn(("ConditionPathExists", "!" + self.MARKER), conditions)
                self.assertFalse(self.holds(conditions, self.ENROLLED | {self.MARKER}), "%s starts with the marker present" % name)
                self.assertTrue(self.holds(conditions, self.ENROLLED), "%s does not start without the marker" % name)

    def test_restore_s_drop_in_lifts_the_marker_for_etcd_alone(self):
        conditions = self.etcd(restoring=True)
        self.assertNotIn(("ConditionPathExists", "!" + self.MARKER), conditions)
        self.assertTrue(self.holds(conditions, self.ENROLLED | {self.MARKER}), "etcd does not start on staging with the marker present")
        # the reset drops the unit's own gates too: they hold again after it, so an unenrolled host still skips etcd
        self.assertFalse(self.holds(conditions, {"/etc/regalia/node.json", self.MARKER}))
        self.assertFalse(self.holds(conditions, {"/etc/regalia/etcd.conf.yml", self.MARKER}))
        self.assertFalse(self.holds(self.kms(), self.ENROLLED | {self.MARKER}), "the daemon has no restore drop-in: it stays skipped")

    def test_the_marker_s_drop_in_sorts_before_restore_s_reset(self):
        from deploy.baremetal import restore
        names = sorted(list(self.shipped("regalia-etcd.service.d")) + [os.path.basename(restore.DROPIN)])
        self.assertEqual(names, ["10-restore-pending.conf", "50-restore.conf", "per-host.conf"])
        self.assertIn("10-restore-pending.conf", self.shipped("regalia-kms.service.d"))
