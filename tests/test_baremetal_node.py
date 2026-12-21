"""deploy/baremetal/node.py (#80, step 3b): the node's four services assembled from one configuration.

The TPM, wg and ip are fakes here (hbt.FakeTpm and a recorder). The units that run these under a real
systemd, and the end-to-end run, are the next step."""
import contextlib
import errno
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import unittest.mock

from deploy.baremetal import membership as m
from deploy.baremetal import bootnet, node, sitecfg, wgsvc
import tests.test_baremetal_heartbeat as hbt
import tests.test_baremetal_replacement as rt
from tests.test_baremetal_membership_v4 import NODE_KEYS, ed25519, pub, typed

ROOT = hbt.pub(hbt.ROOT)
SITE = {"schema": sitecfg.SCHEMA, "site": "site-a", "host_ipv4": "192.0.2.10", "kms_port": 8443, "ssh_port": 22,
        "client_cidrs": ["198.51.100.0/24"], "monitoring_cidrs": ["203.0.113.128/32"], "admin_cidrs": ["203.0.113.0/28"],
        # the NTS servers are names: a resolver over udp and tcp port 53 (regalia-kms-r1s.14; enrol and site-check refuse without)
        "outbound": [{"name": "audit", "cidr": "203.0.113.192/32", "proto": "tcp", "port": 6514},
                     {"name": "dns", "cidr": "203.0.113.194/32", "proto": "udp", "port": 53},
                     {"name": "dns-tcp", "cidr": "203.0.113.194/32", "proto": "tcp", "port": 53}],
        "time": {"nts": [{"name": "nts.netnod.se", "cidrs": ["194.58.200.0/24"]}, {"name": "ptbtime1.ptb.de", "cidrs": ["192.53.103.0/24"]}]},
        "boot_mesh": {"node_id": "a", "interface": "wg-unlock", "listen_port": 51820, "address": "10.89.0.1", "unlock_port": 7443,
                      "nic_mac": "52:54:00:12:34:56", "prefix": 32, "gateway": None,
                      "peers": [{"node_id": "b", "underlay": "192.0.2.20", "address": "10.89.0.2"},
                                {"node_id": "c", "underlay": "192.0.2.30", "address": "10.89.0.3"}]},
        "service_mesh": {"interface": "wg-svc", "listen_port": 51821, "sync_port": 7444}}
PRIVATE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="


class Case(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for sub in ("state", "admission", "run", "etc", "log-admission"):
            os.mkdir(os.path.join(self.d, sub), 0o755)
        with open(os.path.join(self.d, "etc", "site.json"), "w") as f:
            json.dump(SITE, f)
        with open(os.path.join(self.d, "etc", "wg-service.key"), "w") as f:
            f.write(PRIVATE + "\n")
        self.cfg = {"schema": node.SCHEMA, "node_id": "a", "site": self.d + "/etc/site.json", "root_key": ROOT, "tcti": "device:/dev/tpmrm0",
                    "nv_epoch": "0x01500016", "nv_heartbeat": "0x01500018", "nv_signing": "0x0150001c", "state_dir": self.d + "/state", "admission_dir": self.d + "/admission", "run_dir": self.d + "/run",
                    "admission_log_dir": self.d + "/log-admission",
                    "wg_service_key": self.d + "/etc/wg-service.key", "measurements": self.d + "/etc/measurements.json",
                    "pcrs": [7, 11], "time_servers": ["nts.netnod.se", "ptbtime1.ptb.de", "time.cloudflare.com"], "pull_interval": 60, "beat_interval_s": 900}
        self.tpm = hbt.FakeTpm()
        self.m1 = hbt.manifest()
        self.e1 = rt.sign(self.m1)

    def node(self, run=None, **change):
        return node.Node(dict(self.cfg, **change), run=run or self.tpm)

    def refused(self, reason, fn, *args, **kw):
        with self.assertRaises(m.Refused) as caught:
            fn(*args, **kw)
        self.assertIn(reason, str(caught.exception))


class OwnerBundleKey(Case):
    """node.json's owner_bundle_key (regalia-kms-fvg): the one key that passes a membership bundle, pinned as the root is."""
    KEY = pub(ed25519(77))

    def test_a_node_starts_with_it_and_without_it(self):
        self.assertNotIn("owner_bundle_key", node.validate(dict(self.cfg)))
        self.assertEqual(node.validate(dict(self.cfg, owner_bundle_key=self.KEY))["owner_bundle_key"], self.KEY)
        self.assertEqual(self.node(owner_bundle_key=self.KEY).cfg["owner_bundle_key"], self.KEY)

    def test_anything_but_one_ed25519_key_in_lower_case_hex_is_refused(self):
        for label, value in (("null", None), ("empty", ""), ("capitals", self.KEY.upper()), ("a digit short", self.KEY[:-1]),
                             ("a digit more", self.KEY + "0"), ("a line end", self.KEY + "\n"), ("a typed entry", typed(ed25519(77))),
                             ("a list", [self.KEY]), ("a P-256 key", pub(NODE_KEYS["a"])), ("a number", 7)):
            with self.subTest(label):
                self.refused("owner_bundle_key must be 64 lowercase hex", node.validate, dict(self.cfg, owner_bundle_key=value))

    def test_it_is_not_the_root_key(self):
        other = pub(ed25519(78))
        for root in (self.KEY, [other, self.KEY], [self.KEY, typed(NODE_KEYS["a"])]):
            with self.subTest(root=root):
                self.refused("owner_bundle_key is the root key", node.validate, dict(self.cfg, root_key=root, owner_bundle_key=self.KEY))


class Configuration(Case):
    def test_the_configuration_is_exact(self):
        self.assertEqual(node.validate(dict(self.cfg)), self.cfg)
        for tcti in ("device:/dev/tpmrm0", "device:/dev/tpmrm3"):                          # any kernel resource manager
            self.assertEqual(node.validate(dict(self.cfg, tcti=tcti))["tcti"], tcti)
        path = os.path.join(self.d, "etc", "node.json")
        with open(path, "w") as f:
            json.dump(self.cfg, f)
        self.assertEqual(node.load(path)["node_id"], "a")
        for label, change, reason in (
                ("an unknown field", {"more": 1}, "node configuration fields mismatch"),
                ("another schema", {"schema": "regalia.node/v2"}, "schema must be regalia.node/v1"),
                ("a node ID in capitals", {"node_id": "A"}, "node_id is not a node ID"),
                ("a root key in capitals", {"root_key": ROOT.upper()}, "root_key"),
                ("a TCTI with a space", {"tcti": "swtpm:path=/x y"}, "tcti must be device:/dev/tpmrm0"),
                # regalia-afi (#592): only the kernel's resource manager, or a private simulator; never null (tpm2-tss's own
                # search order would decide, and could reach the raw /dev/tpm0 where /dev/tpmrm0 is missing), never a raw device
                ("a null TCTI", {"tcti": None}, "tcti must be device:/dev/tpmrm0"),
                ("the raw TPM device", {"tcti": "device:/dev/tpm0"}, "tcti must be device:/dev/tpmrm0"),
                ("a raw TPM device of another number", {"tcti": "device:/dev/tpm3"}, "tcti must be device:/dev/tpmrm0"),
                ("a resource manager by another path", {"tcti": "device:/tmp/tpmrm0"}, "tcti must be device:/dev/tpmrm0"),
                ("tabrmd, which the image does not ship", {"tcti": "tabrmd"}, "refused on a node"),
                ("tabrmd on the system bus", {"tcti": "tabrmd:bus_type=system"}, "refused on a node"),
                ("a device TCTI with no path", {"tcti": "device"}, "tcti must be device:/dev/tpmrm0"),
                ("an NV index of the wrong range", {"nv_epoch": "0x81000001"}, "nv_epoch must be an NV index"),
                ("an NV index in capitals", {"nv_heartbeat": "0x0150001A"}, "nv_heartbeat must be an NV index"),
                ("overlapping indices", {"nv_heartbeat": "0x01500017"}, "must not overlap"),
                ("a relative path", {"state_dir": "state"}, "state_dir must be an absolute, normalised path"),
                ("one directory for two writers", {"admission_dir": "/x", "state_dir": "/x"}, "must be four directories"),
                ("the admission trail in its state directory", {"admission_log_dir": "/x", "admission_dir": "/x"}, "must be four directories"),
                ("a relative admission log directory", {"admission_log_dir": "log"}, "admission_log_dir must be an absolute, normalised path"),
                ("a path with ..", {"site": "/etc/regalia/../shadow"}, "site must be an absolute, normalised path"),
                ("no PCRs", {"pcrs": []}, "pcrs must be"), ("PCRs out of order", {"pcrs": [11, 7]}, "pcrs must be"),
                ("a PCR as true", {"pcrs": [True]}, "pcrs must be"), ("PCR 24", {"pcrs": [24]}, "pcrs must be"),
                ("one time server", {"time_servers": ["nts.netnod.se"]}, "at least 2 NTS servers"),
                ("a pull every second", {"pull_interval": 1}, "pull_interval must be 10 to 3600"),
                ("a pull interval as text", {"pull_interval": "60"}, "pull_interval must be 10 to 3600")):
            with self.subTest(label):
                self.refused(reason, node.validate, dict(self.cfg, **change))

    def test_the_node_needs_both_meshes_and_its_own_site_configuration(self):
        self.assertEqual(self.node().site["service_mesh"]["sync_port"], 7444)
        for label, site, reason in (("no service mesh", dict(SITE, service_mesh=None), "no boot_mesh or no service_mesh"),
                                    ("another node's site", dict(SITE, boot_mesh=dict(SITE["boot_mesh"], node_id="z")), "the site configuration is z's")):
            with self.subTest(label):
                with open(self.cfg["site"], "w") as f:
                    json.dump(site, f)
                self.refused(reason, self.node)

    def test_the_sources_are_the_peers_at_their_tunnel_addresses(self):
        n = self.node()
        peers = n.peers(self.m1)
        self.assertEqual(peers, {"b": wgsvc.address(self.m1["nodes"][1]["wg_service_pub"]), "c": wgsvc.address(self.m1["nodes"][2]["wg_service_pub"])})
        self.assertEqual(sorted(n.sources(self.m1)), ["b", "c"])
        self.assertEqual(sorted(n.peers(hbt.manifest(c="REVOKED_STOLEN"))), ["b"])          # a terminal node is nobody's source
        self.refused("is not in the manifest", n.own_address, dict(self.m1, nodes=self.m1["nodes"][1:]))


class AdmissionTrail(Case):
    """#349: the admission trail lives in a directory of its own (admission_log_dir, /var/log/regalia-admission), so the
    admission service's state directory can be 0700. No node has run an image yet (#61): a trail with lines still at the
    old path (admission_dir/audit.jsonl, or its archives) is refused, never forked, since a fresh chain at the new path
    would begin at seq 1 under a collector stream already further on, and strand the old file's unshipped lines."""

    def test_the_trail_is_in_its_own_directory(self):
        self.assertEqual(self.node().admission_trail(), self.d + "/log-admission/audit.jsonl")

    def test_lines_at_the_old_path_are_refused_not_forked(self):
        old = self.d + "/admission/audit.jsonl"
        open(old, "w").close()                                                   # empty: nothing to strand
        self.assertEqual(self.node().admission_trail(), self.d + "/log-admission/audit.jsonl")
        with open(old, "w") as f:
            f.write('{"event": "admission-serving", "seq": 1, "prev": ""}\n')
        with self.assertRaisesRegex(node.Refused, "the admission trail still has lines at %s: move it, with its archives, to %s/log-admission" % (old, self.d)):
            self.node().admission_trail()
        os.unlink(old)
        open(old + ".1", "w").close()                                            # an archive alone is a trail that was rotated
        with self.assertRaisesRegex(node.Refused, "still has lines at"):
            self.node().admission_trail()


class SimulatorTcti(Case):
    """b9 on #596: a simulator TCTI is a SOCKET, which no unit's DevicePolicy constrains, so a node.json naming one binds
    the node to a software TPM with no hardware root. It is accepted only under a test-only switch that no unit, image or
    package sets (the e2e fixtures set it); without it, it is refused and the refusal says why."""

    def test_refused_without_the_switch_and_accepted_with_it(self):
        from unittest import mock
        for tcti in ("swtpm:path=/tmp/x/tpm.sock", "mssim:host=localhost,port=2321", "tabrmd:bus_type=system", "tabrmd"):
            with self.subTest(tcti), mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(node.SIMULATOR_SWITCH, None)
                with self.assertRaisesRegex(node.Refused, "a test fixture's TPM.*refused on a node.*%s=1" % node.SIMULATOR_SWITCH):
                    node.validate(dict(self.cfg, tcti=tcti))
                os.environ[node.SIMULATOR_SWITCH] = "1"
                self.assertEqual(node.validate(dict(self.cfg, tcti=tcti))["tcti"], tcti)
                os.environ[node.SIMULATOR_SWITCH] = "yes"                      # only exactly 1
                with self.assertRaisesRegex(node.Refused, "refused on a node"):
                    node.validate(dict(self.cfg, tcti=tcti))

    def test_nothing_shipped_sets_the_switch(self):
        """The units, the image, the packaging and the deploy tree never mention it: only tests and e2e may."""
        import pathlib as pl
        root = pl.Path(__file__).resolve().parents[1]
        found = [str(p.relative_to(root)) for p in sorted((root / "deploy").rglob("*")) if p.is_file() and p.suffix != ".pyc"
                 and node.SIMULATOR_SWITCH in p.read_text(errors="replace")]
        self.assertEqual(found, ["deploy/baremetal/membership.py"])                   # its constant, and nowhere else
        self.assertEqual((root / "deploy" / "baremetal" / "membership.py").read_text().count(node.SIMULATOR_SWITCH), 1)

    def test_a_step_handed_to_regalia_sync_carries_the_switch_only_when_it_is_set(self):
        """`runuser … env -i` drops everything: a fixture's handed-over step reloads its swtpm node.json, so the switch
        rides along, and only when the caller has it (never on a host, where nothing sets it)."""
        from unittest import mock
        from deploy.baremetal import membership as ms
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(node.SIMULATOR_SWITCH, None)
            self.assertEqual(ms.handover_env(), ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"])
            os.environ[node.SIMULATOR_SWITCH] = "yes"
            self.assertEqual(ms.handover_env(), ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"])
            os.environ[node.SIMULATOR_SWITCH] = "1"
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            self.assertEqual(ms.handover_env(), ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", node.SIMULATOR_SWITCH + "=1"])

    def test_a_tpm_that_does_not_answer_says_when_the_session_bus_is_missing(self):
        """TEAMLEAD-grafana on #605: a dropped address fails closed at the first TPM call, and that failure names it."""
        from unittest import mock
        from deploy.baremetal import membership as ms
        tcti = "tabrmd:bus_name=com.intel.tss2.Tabrmd.b,bus_type=session"
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            hint = ms.session_bus_hint(tcti)
            self.assertIn("no DBUS_SESSION_BUS_ADDRESS", hint)
            self.assertIn(tcti, hint)
            self.assertIn(node.SIMULATOR_SWITCH, hint)
            hw = ms.HighWater("0x1500016", run=lambda argv, **kw: subprocess.CompletedProcess(argv, 1, b"", b"no bus"), tcti=tcti)
            with self.assertRaisesRegex(ms.Refused, r"^the TPM does not answer \(tpm2_getcap handles-nv-index failed\): the high-water anchor is unavailable \(fail closed\) \| this process has no DBUS_SESSION_BUS_ADDRESS"):
                hw._defined()
            # not said when it is not the cause: a bus set, a system-bus or device tcti
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/x"
            self.assertEqual(ms.session_bus_hint(tcti), "")
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS")
            for other in ("tabrmd:bus_type=system", "device:/dev/tpmrm0", "swtpm:path=/x", None):
                with self.subTest(tcti=other):
                    self.assertEqual(ms.session_bus_hint(other), "")
            # the vector's refusal (no tcti: the Go reader's too) is byte-for-byte what it was
            hw = ms.HighWater("0x1500016", run=lambda argv, **kw: subprocess.CompletedProcess(argv, 1, b"", b"no bus"))
            with self.assertRaises(ms.Refused) as caught:
                hw._defined()
            self.assertEqual(str(caught.exception), "the TPM does not answer (tpm2_getcap handles-nv-index failed): the high-water anchor is "
                             "unavailable (fail closed)")

    def test_the_session_bus_rides_along_only_under_the_switch_and_only_as_a_socket_path(self):
        """regalia-afi (#605's run 40456967936): a fixture node's tabrmd tcti names no bus address, so a handed-over step
        (deliver, enrol, owner, recover, revoke) reached its tpm2-abrmd only if the address rode along. Only under the
        switch, which nothing on a host sets, and only a unix socket path: nothing else of root's environment."""
        from unittest import mock
        from deploy.baremetal import membership as ms
        base = ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"]
        bus = "unix:path=/tmp/three-node-x/b/dbus/bus"
        with mock.patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": bus}, clear=False):
            os.environ.pop(node.SIMULATOR_SWITCH, None)
            self.assertEqual(ms.handover_env(), base)                  # a host: never, whatever root's session has
            os.environ[node.SIMULATOR_SWITCH] = "1"
            self.assertEqual(ms.handover_env(), base + [node.SIMULATOR_SWITCH + "=1", "DBUS_SESSION_BUS_ADDRESS=" + bus])
            # env -i still strips everything else: of a caller's whole environment, the bus is the one extra variable
            os.environ.update({"TPM2TOOLS_TCTI": "swtpm:path=/x", "HOME": "/root", "LD_PRELOAD": "/x.so", "XDG_RUNTIME_DIR": "/run/user/0",
                               "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/x", "PYTHONPATH": "/x", "DBUS_SESSION_BUS_ADDRESS": bus})
            carried = ms.handover_env()
            self.assertEqual(carried, base + [node.SIMULATOR_SWITCH + "=1", "DBUS_SESSION_BUS_ADDRESS=" + bus])
            self.assertEqual([v.split("=", 1)[0] for v in carried], ["PATH", "LC_ALL", node.SIMULATOR_SWITCH, "DBUS_SESSION_BUS_ADDRESS"])
            for other in ("unix:abstract=/x", "tcp:host=127.0.0.1,port=1", "unix:path=relative/bus", "unix:path=/a,guid=1",
                          "unix:path=/a;unix:path=/b", "unix:path=/a b", ""):
                with self.subTest(address=other):
                    os.environ["DBUS_SESSION_BUS_ADDRESS"] = other
                    self.assertEqual(ms.handover_env(), base + [node.SIMULATOR_SWITCH + "=1"])
        import pathlib as pl
        root = pl.Path(__file__).resolve().parents[1]
        literal = [str(p.relative_to(root)) for p in sorted((root / "deploy" / "baremetal").glob("*.py"))
                   if '"env", "-i", "PATH=' in p.read_text()]
        self.assertEqual(literal, [], "every handover to regalia-sync builds its environment with membership.handover_env()")


class Indices(unittest.TestCase):
    """#182 (regalia-kms-51): the anchor occupies C, C+1, C+4, C+5 and the heartbeat counter H, H+1. The two
    sets must be disjoint, as the classes define them."""

    def test_overlapping_index_sets_are_refused(self):
        base = json.loads(open(os.path.join(os.path.dirname(node.__file__), "node.example.json")).read())
        epoch = int(base["nv_epoch"], 16)
        for label, beat in (("H = C+4, a record slot", epoch + 4), ("H+1 = C+4", epoch + 3), ("H = C+5", epoch + 5),
                            ("H = C+1, the base", epoch + 1), ("H+1 = C", epoch - 1)):
            with self.subTest(label):
                with self.assertRaises(m.Refused) as caught:
                    node.validate(dict(base, nv_heartbeat="0x%08x" % beat))
                self.assertIn("must not overlap", str(caught.exception))
        node.validate(dict(base, nv_heartbeat="0x%08x" % (epoch + 2)))          # C+2, C+3: free between base and record
        node.validate(dict(base, nv_heartbeat="0x%08x" % (epoch + 6), nv_signing="0x%08x" % (epoch + 2)))
        node.validate(base)

    def test_the_beat_interval_is_bounded(self):
        base = json.loads(open(os.path.join(os.path.dirname(node.__file__), "node.example.json")).read())
        self.assertEqual(base["beat_interval_s"], 900)
        # below MIN_INTERVAL_S (600) a node off for about a day would refuse every later heartbeat (1e's read): refused
        for bad in (60, 599, 3601, True, "900", None):
            with self.subTest(bad=bad), self.assertRaises(m.Refused) as caught:
                node.validate(dict(base, beat_interval_s=bad))
            self.assertIn("beat_interval_s must be 600 to 3600 seconds", str(caught.exception))
        node.validate(dict(base, beat_interval_s=600))

    def test_the_signing_counter_overlaps_neither(self):
        """#199: the signing counter (S, S+1) is a third set, disjoint from the anchor's and the heartbeat counter's."""
        base = json.loads(open(os.path.join(os.path.dirname(node.__file__), "node.example.json")).read())
        epoch, beat = int(base["nv_epoch"], 16), int(base["nv_heartbeat"], 16)
        for label, signing, which in (("S = H", beat, "nv_heartbeat and nv_signing"), ("S = H+1, its base", beat + 1, "nv_ and nv_signing"),
                                      ("S = C+4, a record slot", epoch + 4, "nv_epoch and nv_signing"), ("S = C", epoch, "nv_epoch and nv_signing")):
            with self.subTest(label):
                with self.assertRaises(m.Refused) as caught:
                    node.validate(dict(base, nv_signing="0x%08x" % signing))
                self.assertIn("nv_signing must not overlap", str(caught.exception))
                self.assertIn(which.split(" and ")[0], str(caught.exception))
        self.assertEqual(int(base["nv_signing"], 16), epoch + 6)


class Publishing(Case):
    """sync owns the store; the root services read a published copy and verify it themselves."""

    def store(self, n):
        anchor = n.anchor()
        anchor.define()
        return m.Store(n.path("membership.json"), ROOT, anchor)

    def test_the_published_chain_is_verified_by_its_reader(self):
        n = self.node()
        store = self.store(n)
        store.commit(self.e1)
        self.assertEqual(node.publish(store, n.path(node.PUBLISHED)), self.m1)
        self.assertEqual(stat.S_IMODE(os.stat(n.path(node.PUBLISHED)).st_mode), 0o644)
        self.assertEqual(n.manifest(), self.m1)
        e2 = rt.sign(hbt.manifest(2, m.digest(self.m1), a="REVOKED_STOLEN"))
        store.commit(e2)                                                           # the anchor moves to 2 before it is published:
        self.refused("ROLLBACK", n.manifest, patience=0)                           # a reader in between refuses, rather than read the old one
        import threading
        late = threading.Timer(0.3, node.publish, (store, n.path(node.PUBLISHED)))
        late.start()                                                               # published a moment later, as sync does
        self.assertEqual(n.manifest(patience=5, step=0.05)["epoch"], 2)            # and the reader waited for it
        late.join()

    def test_a_fork_the_tpm_never_recorded_is_refused_at_the_anchor_epoch(self):
        """#213's deferred finding (regalia-kms-1e), on #182's lock-free check: a chain at the anchor's epoch
        but not the manifest the TPM recorded (a root key that signed twice) used to pass the root services."""
        n = self.node()
        store = self.store(n)
        store.commit(self.e1)
        fork = dict(self.m1, issued_at="2026-09-30T00:00:00Z")                   # epoch 1, root-signed, never recorded
        with open(n.path(node.PUBLISHED), "wb") as f:
            f.write(m.canonical([rt.sign(fork)]))
        self.refused("CONFLICT", n.manifest, patience=0)
        node.publish(store, n.path(node.PUBLISHED))                               # the recorded chain is taken
        self.assertEqual(n.manifest(), self.m1)

    def test_a_sync_that_withholds_or_rolls_back_stops_the_node_rather_than_misleading_it(self):
        n = self.node()
        store = self.store(n)
        store.commit(self.e1)
        node.publish(store, n.path(node.PUBLISHED))
        old = open(n.path(node.PUBLISHED), "rb").read()
        store.commit(rt.sign(hbt.manifest(2, m.digest(self.m1), a="REVOKED_STOLEN")))   # the anchor moves to 2
        self.refused("ROLLBACK: the published chain ends at epoch 1, below the TPM anchor 2", n.manifest, patience=0.2, step=0.05)   # withheld
        node.publish(store, n.path(node.PUBLISHED))
        with open(n.path(node.PUBLISHED), "wb") as f:
            f.write(old)                                                           # rolled back
        self.refused("ROLLBACK", n.manifest, patience=0.2, step=0.05)

    def test_a_published_chain_that_is_not_the_root_s_is_refused(self):
        n = self.node()
        self.store(n)
        path = n.path(node.PUBLISHED)
        for label, raw, reason in (("absent", None, "cannot be read (FileNotFoundError)"), ("empty", b"[]", "is empty"),
                                   ("not a list", b"{}", "is empty"), ("not JSON", b"chain", "not valid JSON"),
                                   ("signed by a stranger", m.canonical([rt.sign(self.m1, hbt.OTHER)]), "signature"),
                                   ("a chain that starts at epoch 2", m.canonical([rt.sign(hbt.manifest(2, m.digest(self.m1)))]), "")):
            with self.subTest(label):
                if raw is None:
                    with __import__("contextlib").suppress(FileNotFoundError):
                        os.unlink(path)
                else:
                    with open(path, "wb") as f:
                        f.write(raw)
                with self.assertRaises(m.Refused) as caught:
                    n.manifest()
                self.assertIn(reason, str(caught.exception))

    def test_the_reader_follows_no_link_and_reads_nothing_but_a_regular_file(self):
        n = self.node()
        self.store(n)
        path = n.path(node.PUBLISHED)
        good = n.path("elsewhere.json")                                          # a valid chain, behind a link
        with open(good, "wb") as f:
            f.write(m.canonical([self.e1]))
        os.symlink(good, path)
        self.refused("cannot be read (OSError)", n.manifest, patience=0)          # ELOOP: the link is not followed
        os.unlink(path)
        os.mkfifo(path)                                                          # a FIFO would hang an open() for reading
        self.refused("is not a regular file", n.manifest, patience=0)
        os.unlink(path)
        with open(path, "wb") as f:
            f.write(b" " * (m.MAX_CHAIN_BYTES + 10))
        self.refused("at most", n.manifest, patience=0)                           # read up to the bound, and refused

    def test_a_deeply_nested_chain_is_a_refusal(self):
        n = self.node()
        self.store(n)
        with open(n.path(node.PUBLISHED), "wb") as f:
            f.write(b"[" * 200000 + b"]" * 200000)
        self.refused("nested too deeply", n.manifest, patience=0)

    def test_publishing_is_complete_or_not_at_all(self):
        n = self.node()
        store = self.store(n)
        store.commit(self.e1)
        node.publish(store, n.path(node.PUBLISHED))
        before = open(n.path(node.PUBLISHED), "rb").read()
        inode = os.stat(n.path(node.PUBLISHED)).st_ino
        node.publish(store, n.path(node.PUBLISHED))                       # the same chain: the file is left as it is
        self.assertEqual(os.stat(n.path(node.PUBLISHED)).st_ino, inode)
        os.chmod(n.path(node.PUBLISHED), 0o600)                           # not as it must be: it is written again
        with unittest.mock.patch.object(node.os, "replace", side_effect=OSError("no rename")):
            with self.assertRaises(OSError):
                node.publish(store, n.path(node.PUBLISHED))
        self.assertEqual((open(n.path(node.PUBLISHED), "rb").read(), [f for f in os.listdir(n.state) if f.startswith(".chain-")]), (before, []))


class BootSession(Case):
    def run_dir(self):
        return self.cfg["run_dir"]

    def test_the_unlock_client_s_session_is_used_as_it_left_it(self):
        with open(self.run_dir() + "/boot-session.pub", "w") as f:
            f.write("30" * 300 + "\n")
        with open(self.run_dir() + "/boot-session", "w") as f:
            f.write("ab" * 32 + "\n")
        self.assertEqual(node.boot_session(self.run_dir()), ("ab" * 32, bytes.fromhex("30" * 300)))

    def test_with_no_session_this_boot_one_is_made_and_written_as_the_unlock_client_would(self):
        session, public = node.boot_session(self.run_dir(), rand=lambda n: b"\x07" * n, make=True)
        self.assertEqual(session, "07" * 32)
        self.assertTrue(public.startswith(b"regalia-kms runtime session "))
        self.assertEqual(node.boot_session(self.run_dir()), (session, public))      # the next start finds it
        for name in ("boot-session", "boot-session.pub"):
            self.assertEqual(stat.S_IMODE(os.stat(self.run_dir() + "/" + name).st_mode), 0o644)
        # a lone key (the unlock client died between its two writes) means nothing was presented: a session is made
        os.unlink(self.run_dir() + "/boot-session")
        self.assertEqual(node.boot_session(self.run_dir(), rand=lambda n: b"\x09" * n, make=True)[0], "09" * 32)

    def test_only_the_root_oneshot_makes_a_session_the_lease_service_only_reads_one(self):
        # #191: the lease service is not root and cannot write /run/regalia; without `make` no session
        # is a refusal that names the unit that makes one, and nothing is written
        self.refused("regalia-boot-session.service makes one", node.boot_session, self.run_dir())
        self.assertEqual(sorted(os.listdir(self.run_dir())), [])
        # a lone key is no session either
        with open(self.run_dir() + "/boot-session.pub", "w") as f:
            f.write("30\n")
        self.refused("regalia-boot-session.service makes one", node.boot_session, self.run_dir())

    def test_the_boot_session_command_makes_the_pair_once_and_keeps_the_unlock_client_s(self):
        path = os.path.join(self.d, "node.json")
        with open(path, "w") as f:
            json.dump(self.cfg, f)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(node.main(["--config", path, "boot-session"]), 0)
            first = node.boot_session(self.run_dir())
            self.assertEqual(node.main(["--config", path, "boot-session"]), 0)
        self.assertEqual(node.boot_session(self.run_dir()), first)               # a second run keeps it
        self.assertIn("made now", out.getvalue().splitlines()[0])
        self.assertIn("the unlock client's", out.getvalue().splitlines()[1])

    def test_a_session_whose_key_is_missing_or_malformed_is_refused_not_guessed(self):
        node.boot_session(self.run_dir(), make=True)
        os.unlink(self.run_dir() + "/boot-session.pub")
        self.refused("whose key is missing", node.boot_session, self.run_dir())
        for marker, key, reason in (("AB" * 32 + "\n", "30\n", "boot-session is malformed"), ("ab" * 32, "30\n", "boot-session is malformed"),
                                    ("ab" * 31 + "\n", "30\n", "boot-session is malformed"), ("ab" * 32 + "\n", "\n", "boot-session.pub is malformed"),
                                    ("ab" * 32 + "\n", "3\n", "boot-session.pub is malformed"), ("ab" * 32 + "\n", "30" * 513 + "\n", "boot-session.pub is malformed")):
            with self.subTest(marker=marker[:6], key=key[:6]):
                with open(self.run_dir() + "/boot-session", "w") as f:
                    f.write(marker)
                with open(self.run_dir() + "/boot-session.pub", "w") as f:
                    f.write(key)
                self.refused(reason, node.boot_session, self.run_dir())


class Host:
    """ip, wg and the TPM as wg_apply uses them. `fail` names a command prefix that fails; `raises` one that
    raises; `stuck` makes taking an interface down (and deleting it) fail."""

    def __init__(self, tpm, site, fail=None, raises=None, stuck=False):
        self.tpm, self.site, self.fail, self.raises, self.stuck = tpm, site, fail, raises, stuck
        self.calls, self.inputs = [], []

    def __call__(self, argv, **kw):
        if argv[0].startswith("tpm2_"):
            return self.tpm(argv, **kw)
        self.calls.append(argv)
        self.inputs.append(kw.get("input"))
        if self.raises and argv[:len(self.raises)] == self.raises:
            raise KeyboardInterrupt()
        if self.fail and argv[:len(self.fail)] == self.fail:
            return subprocess.CompletedProcess(argv, 1, b"", b"")
        if self.stuck and argv[:3] in (["ip", "link", "set"], ["ip", "link", "del"]) and argv[-1] in ("down", "wg-svc", "wg-unlock"):
            if argv[-1] == "down" or argv[:3] == ["ip", "link", "del"]:
                return subprocess.CompletedProcess(argv, 1, b"", b"")
        if argv[:3] == ["wg", "show", "wg-svc"]:
            peers = [n["wg_service_pub"] for n in hbt.manifest()["nodes"] if n["node_id"] != "a"]
            return subprocess.CompletedProcess(argv, 0, "".join("%s\t%s/128\n" % (wgsvc.wg_key(k), wgsvc.address(k)) for k in peers).encode(), b"")
        if argv[:3] == ["wg", "show", "wg-unlock"]:
            wanted = wgsvc.expected(bootnet.peer_wg_conf(self.site, hbt.manifest()))
            return subprocess.CompletedProcess(argv, 0, "".join("%s\t%s\n" % (wgsvc.wg_key(keys[0]), net) for net, keys in wanted.items()).encode(), b"")
        if argv[:3] == ["ip", "link", "show"]:
            return subprocess.CompletedProcess(argv, 1, b"", b"")
        return subprocess.CompletedProcess(argv, 0, b"", b"")


class Applying(Case):
    def ready(self, **how):
        self.tpm = hbt.FakeTpm()                                                  # a fresh node each time: TPM and state
        for name in os.listdir(self.cfg["state_dir"]):
            os.unlink(os.path.join(self.cfg["state_dir"], name))
        host = Host(self.tpm, None, **how)
        n = self.node(run=host)
        host.site = n.site
        anchor = n.anchor()
        anchor.define()
        store = m.Store(n.path("membership.json"), ROOT, anchor)
        store.commit(self.e1)
        node.publish(store, n.path(node.PUBLISHED))
        return host, n

    def downs(self, host):
        return [c[4] for c in host.calls if c[:3] == ["ip", "link", "set"] and c[-1] == "down"]

    def test_both_tunnels_are_made_what_the_manifest_says_and_read_back(self):
        host, n = self.ready()
        self.assertEqual(node.wg_apply(n), 1)
        unlock_calls = [c for c in host.calls if "wg-unlock" in c]
        self.assertIn(["ip", "link", "add", "dev", "wg-unlock", "type", "wireguard"], unlock_calls)
        self.assertIn(["ip", "route", "replace", "10.89.0.2/32", "dev", "wg-unlock"], unlock_calls)
        syncconf = host.calls.index(["wg", "syncconf", "wg-unlock", "/dev/stdin"])
        self.assertTrue(host.inputs[syncconf].decode().startswith("[Interface]\nPrivateKey = %s\n" % PRIVATE))
        self.assertEqual(self.downs(host), [])
        # wg-unlock is read back after its peers are applied, and brought up only then
        order = [unlock_calls.index(c) for c in (["wg", "syncconf", "wg-unlock", "/dev/stdin"], ["wg", "show", "wg-unlock", "allowed-ips"],
                                                 ["ip", "link", "set", "dev", "wg-unlock", "up"])]
        self.assertEqual(order, sorted(order))

    def test_any_refusal_leaves_both_tunnels_down(self):
        """Found by an independent read: a chain that did not verify was refused before anything ran (the
        tunnels kept their old peers), there was no read-back of wg-unlock, and a failure on wg-unlock left
        wg-svc up."""
        host, n = self.ready()
        with open(n.path(node.PUBLISHED), "wb") as f:
            f.write(b"garbage")
        self.refused("not valid JSON", node.wg_apply, n)
        self.assertEqual(self.downs(host), ["wg-svc", "wg-unlock"])
        for label, fail, reason in (("a wg-unlock route", ["ip", "route", "replace", "10.89.0.3/32"], "failed"),
                                    ("the wg-unlock read-back", ["wg", "show", "wg-unlock"], "cannot be read back"),
                                    ("wg-svc's apply", ["wg", "syncconf", "wg-svc"], "could not be applied")):
            with self.subTest(label):
                host, n = self.ready(fail=fail)
                self.refused(reason, node.wg_apply, n)
                self.assertEqual(self.downs(host)[-2:], ["wg-svc", "wg-unlock"])

    def test_an_interrupt_stays_an_interrupt_and_a_stuck_interface_is_said(self):
        host, n = self.ready(raises=["wg", "syncconf", "wg-unlock"], stuck=True)
        with self.assertRaises(KeyboardInterrupt) as caught:
            node.wg_apply(n)
        self.assertIn("could not be taken down or deleted", " ".join(caught.exception.__notes__))
        host, n = self.ready(fail=["wg", "syncconf", "wg-unlock"], stuck=True)
        self.refused("could not be taken down or deleted", node.wg_apply, n)


class Binding(unittest.TestCase):
    def test_a_listener_waits_for_its_tunnel_address_instead_of_exiting(self):
        """Found by running the units under systemd: sync published the chain, could not bind the tunnel
        address wg-apply had not made yet, and restarted in a loop."""
        calls, naps = [], []

        def create(where, family):
            calls.append(where)
            if len(calls) < 3:
                raise OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")
            return "listener"
        self.assertEqual(node.bind_when_up(("fd72::1", 7444), lambda: False, create=create, sleep=naps.append), "listener")
        self.assertEqual((len(calls), naps), (3, [1, 1]))

    def test_any_other_failure_or_a_stop_is_not_waited_out(self):
        def busy(where, family):
            raise OSError(errno.EADDRINUSE, "in use")
        with self.assertRaises(OSError):
            node.bind_when_up(("fd72::1", 7444), lambda: False, create=busy, sleep=lambda s: None)

        def missing(where, family):
            raise OSError(errno.EADDRNOTAVAIL, "not yet")
        with self.assertRaises(OSError):
            node.bind_when_up(("fd72::1", 7444), lambda: True, create=missing, sleep=lambda s: None)


class Time(Case):
    def test_the_time_service_reads_the_configuration_and_nothing_else(self):
        os.unlink(self.cfg["site"])                                               # not even the site configuration
        service = node.authtime_service(dict(self.cfg))
        self.assertEqual((service.path, service.declared), (self.cfg["run_dir"] + "/authtime.json", tuple(self.cfg["time_servers"])))


class Trail(Case):
    def test_events_are_appended_one_a_line_and_the_file_is_the_owner_s(self):
        trail = node.Trail(self.cfg["state_dir"] + "/audit.jsonl")
        trail({"event": "sync-pull", "outcome": "ALLOW"})
        trail({"event": "sync-pull", "outcome": "DENY"})
        lines = [json.loads(line) for line in open(self.cfg["state_dir"] + "/audit.jsonl")]
        self.assertEqual([(e["event"], e["outcome"]) for e in lines], [("sync-pull", "ALLOW"), ("sync-pull", "DENY")])
        self.assertTrue(all(isinstance(e["at"], int) for e in lines))
        self.assertEqual(stat.S_IMODE(os.stat(self.cfg["state_dir"] + "/audit.jsonl").st_mode), 0o640)              # #283: its shipper reads it through the group
        with self.assertRaises(OSError):
            node.Trail(self.d + "/nowhere/audit.jsonl")({"event": "x"})              # a trail that cannot be written raises


if __name__ == "__main__":
    unittest.main()
