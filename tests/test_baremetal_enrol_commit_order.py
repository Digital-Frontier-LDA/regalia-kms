"""Where `enrol commit` leaves a host that is cut short (regalia-kms-u3zp): the commit is stopped after each change it makes
to the ESP or the TPM, and what is there then is judged by the rules the initrd uses to choose the next boot. Every stop
must leave a boot that asks for the recovery key: the pre-genesis boot, or the attach by the site document's UUID.

No root and no TPM: the TPM is the heartbeat tests' fake, systemd-creds the sealing tests', the ESP a directory. The
rules (next_boot) are held to tests/vectors/enrol-boot-v1.json, which cmd/regalia-unlock/enrolboot_test.go holds the
initrd's own code to."""
import base64
import contextlib
import copy
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

from deploy.baremetal import bootcreds, enrol, espcreds, measurements, node
from deploy.baremetal import membership as m
import tests.test_baremetal_bootcreds as bct
import tests.test_baremetal_enrol_seal as sealing
import tests.test_baremetal_heartbeat as hbt
import tests.test_baremetal_node as nt

VECTORS = pathlib.Path(__file__).resolve().parent / "vectors" / "enrol-boot-v1.json"
SITE, CHAIN = "loader/credentials/regalia.site.cred", "EFI/regalia/membership.json"
LOCAL, WG_BOOT = "loader/credentials/regalia.unlock-local.cred", "loader/credentials/regalia.wg-boot-key.cred"
ALL = {SITE, CHAIN, LOCAL, WG_BOOT}
COUNTER, SIGNING = 0x1500016, 0x150001c
ANCHOR = m.HighWater("0x01500016").indices()
DOCUMENT = {"schema": measurements.SCHEMA, "name": "commit-order",
            "nodes": {n: {"accepted": [{"label": "image-1", "tpm_firmware_version": "0" * 16, "pcrs": {"7": "00" * 32}}]} for n in "abc"}}


class Crash(BaseException):
    """The power cut: no `except Exception` sees it."""


def next_boot(names, indices):
    """(what the next boot does, why) with the files `names` on the ESP and the NV `indices` defined: the generator's choice
    (cmd/regalia-unlock/generator.go, generateCryptsetup), then the check that gates its label fallback (pregenesis.go,
    preGenesis)."""
    credentials = {os.path.basename(n) for n in names if os.path.dirname(n) == "loader/credentials"}
    stub = {n for n in credentials if espcreds.measured(n)}
    if "regalia.site.cred" in stub:
        return "recovery-key", "the disk the site document names, whatever else is there"
    if stub:
        return "refused-by-generator", "credentials without the site document: %s" % sorted(stub)
    if CHAIN in names:
        return "refused-before-prompt", "the chain is on the ESP without the site document"
    if credentials:
        return "refused-before-prompt", "loader/credentials is not empty: %s" % sorted(credentials)
    if ANCHOR & indices:
        return "refused-before-prompt", "the TPM holds the anchor (or part of it) and there is no site document"
    return "pre-genesis", "no trace of an enrolment"


class Rules(unittest.TestCase):
    def test_next_boot_is_the_initrds_choice(self):
        cases = json.loads(VECTORS.read_text())["cases"]
        self.assertEqual({c["boot"] for c in cases}, {"pre-genesis", "recovery-key", "refused-by-generator", "refused-before-prompt"})
        for case in cases:
            with self.subTest(case["name"]):
                names = {n for n in case["esp"] if not n.endswith("/")}
                self.assertEqual(next_boot(names, {int(i, 16) for i in case["nv"]})[0], case["boot"])


class Host:
    """A host `enrol init` has finished on, and its commit, which `stop(host)` can cut after any change."""

    def __init__(self, test):
        self.d = os.path.realpath(tempfile.mkdtemp())
        test.addCleanup(shutil.rmtree, self.d, True)
        test.addCleanup(shutil.rmtree, self.d + ".cut", True)
        os.chmod(self.d, 0o755)
        self.dir, self.esp, self.etc = self.d + "/enrol", self.d + "/esp", self.d + "/etc-regalia/"
        self.store = self.d + "/state/membership.json"
        enrol._safe_directory(self.dir)
        enrol._ensure_trusted_dir(self.esp)
        with open(self.dir + "/bundle.json", "w") as f:
            json.dump({"schema": enrol.SCHEMA_BUNDLE, "node_id": "a", "ek_name": "e", "ak_name": "k", "wg_service_pub": "s",
                       "wg_boot_pub": "b"}, f)
        journal = enrol.Journal(self.dir, "a")
        journal.done("identity")
        enrol._write_private(self.dir + "/wg-boot.key", base64.b64encode(bytes(range(32))) + b"\n")
        journal.done("wg_boot", public="(public)", path=self.dir + "/wg-boot.key")
        self.man = dict(hbt.manifest(), policy_version=measurements.version(DOCUMENT))
        self.chain = bct.chain(self.man)
        with open(os.path.join(enrol.PACKAGE_ROOT, "deploy", "baremetal", "node.example.json")) as f:
            self.example = dict(json.load(f), site=self.etc + "site.json", measurements=self.etc + "measurements.json",
                                state_dir=self.d + "/state")
        self.tpm, self.creds = hbt.FakeTpm(), sealing.FakeCreds()
        self.stop, self.changes, self.seen, self.nv_cut = (lambda host: False), 0, self.state(), None

    def names(self):
        return {os.path.relpath(os.path.join(top, name), self.esp) for top, _, files in os.walk(self.esp) for name in files}

    def indices(self):
        return {int(index, 16) for index in self.tpm.nv}

    def state(self):
        """What a power cut leaves: the files on the ESP, and each NV index with its attributes and its value."""
        return self.names(), {index: tuple(entry) for index, entry in self.tpm.nv.items()}

    def changed(self):
        if self.nv_cut is not None:                     # after the cut: cleanup a real power cut would not have run
            return
        now = self.state()
        if now != self.seen:
            self.seen, self.changes = now, self.changes + 1
            if self.stop(self):
                self.nv_cut = copy.deepcopy(self.tpm.nv)
                shutil.copytree(self.d, self.d + ".cut", symlinks=True)
                raise Crash()

    def power_up(self):
        """The disk and the TPM as they were at the cut, whatever the unwinding of the exception did since."""
        shutil.rmtree(self.d)
        os.rename(self.d + ".cut", self.d)
        self.tpm.nv, self.nv_cut = self.nv_cut, None
        self.seen = self.state()

    def watched(self, call):
        def then_look(*args, **kw):
            result = call(*args, **kw)
            self.changed()
            return result
        return then_look

    def run(self, argv, **kw):
        done = (self.creds if argv[0] == "systemd-creds" else self.tpm)(argv, **kw)
        self.changed()
        return done

    def commit(self, patches=None, **kw):
        """enrol.commit, its real steps on this host. What reads the ceremony's inputs is stood in for; `patches` replaces more
        of enrol, `kw` commit's own arguments."""
        stand_ins = {"CONFIG_DIR": self.etc, "NODE_JSON": self.etc + "node.json", "RESTORE_PENDING": self.etc + "restore-pending",
                     "CHRONY_CONF": self.d + "/etc-chrony/regalia.conf", "RESOLV_CONF": self.d + "/etc-resolv/resolv.conf",
                     "check_manifest": lambda *a, **k: self.man, "identity": lambda *a, **k: None,
                     "recheck_signing_key": lambda *a, **k: None, "signing_note": lambda *a, **k: None,
                     "approved_image": lambda *a, **k: sealing.PEM}
        args = dict(run=self.run, out=io.StringIO(), first_beat=lambda config, bootstrap=False: (None, None),
                    as_sync=lambda config, chain: enrol.anchor_and_store(config, chain, run=self.run))
        boot = {"image": "image.efi", "record": "record.json", "initrd_pub": "initrd.pub", "system_pub": "system.pub",
                "secure_boot_cert": "sb.crt", "esp": self.esp, "device": bct.DEVICE}
        with contextlib.ExitStack() as stack:
            for name, value in dict(stand_ins, **(patches or {})).items():
                stack.enter_context(mock.patch.object(enrol, name, value))
            for name in ("open", "write", "rename", "replace", "unlink"):
                stack.enter_context(mock.patch.object(os, name, self.watched(getattr(os, name))))
            return enrol.commit(self.dir, self.chain, hbt.pub(hbt.ROOT), "typed", DOCUMENT, nt.SITE, self.example, boot,
                                **dict(args, **kw))

    def boot(self):
        got, why = next_boot(self.names(), self.indices())
        if got == "recovery-key":                       # the generator refuses a site document it cannot read
            with open(os.path.join(self.esp, SITE), "rb") as f:
                assert bootcreds.read_site(f.read())[1] == bct.DEVICE
        return got, why


class Case(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))      # root's umask on a host

    def cut(self, stop):
        """A host whose first commit was cut after the first change for which `stop(host)` holds."""
        host = Host(self)
        host.stop = stop
        with self.assertRaises(Crash):
            host.commit()
        host.stop = lambda host: False
        host.power_up()
        return host

    def assertBoots(self, host, want):
        got, why = host.boot()
        self.assertEqual(got, want, "the next boot: %s" % why)


class CutShort(Case):
    """One test per step of the commit, in its order."""

    def test_while_the_site_document_is_being_written(self):
        host = self.cut(lambda h: any(n.endswith(".regalia.site.cred.enrol-new") for n in h.names()))
        self.assertBoots(host, "pre-genesis")

    def test_after_the_site_document_which_is_the_first_file_of_all(self):
        host = self.cut(lambda h: SITE in h.names())
        self.assertEqual((host.names(), host.indices()), ({SITE}, set()))
        self.assertBoots(host, "recovery-key")

    def test_after_the_chain(self):
        self.assertBoots(self.cut(lambda h: CHAIN in h.names()), "recovery-key")

    def test_after_the_first_sealed_credential(self):
        self.assertBoots(self.cut(lambda h: LOCAL in h.names()), "recovery-key")

    def test_after_the_second_sealed_credential(self):
        self.assertBoots(self.cut(lambda h: WG_BOOT in h.names()), "recovery-key")

    def test_with_the_anchor_half_defined(self):
        self.assertBoots(self.cut(lambda h: COUNTER in h.indices()), "recovery-key")

    def test_with_the_anchor_defined_and_no_chain_committed(self):
        host = self.cut(lambda h: ANCHOR <= h.indices() and all(entry[1] is not None for entry in h.tpm.nv.values()))
        self.assertFalse(os.path.exists(host.store))
        self.assertBoots(host, "recovery-key")

    def test_after_the_chain_is_committed_to_the_store(self):
        self.assertBoots(self.cut(lambda h: os.path.exists(h.store)), "recovery-key")

    def test_with_the_signing_counter_half_defined(self):
        self.assertBoots(self.cut(lambda h: SIGNING in h.indices()), "recovery-key")

    def test_when_no_source_gives_a_first_heartbeat(self):
        """No crash: a commit the network does not let finish yet, on a host that may be rebooted meanwhile."""
        def nobody(config, bootstrap=False):
            raise enrol.Refused("no peer gave a heartbeat")
        host = Host(self)
        with self.assertRaisesRegex(enrol.Refused, "no peer gave a heartbeat"):
            host.commit(first_beat=nobody)
        self.assertBoots(host, "recovery-key")

    def test_after_every_single_change_and_the_same_commit_again(self):
        whole = Host(self)
        whole.commit()
        self.assertEqual(whole.names(), ALL)
        self.assertGreater(whole.changes, 15, "the changes are no longer seen")
        for n in range(1, whole.changes + 1):
            with self.subTest(change=n):
                host = self.cut(lambda h: h.changes == n)
                self.assertIn(host.boot()[0], ("pre-genesis", "recovery-key"), host.boot()[1])
                if not host.indices():                  # stopped on the ESP: the same commit finishes
                    host.commit()
                    self.assertEqual(host.names(), ALL)
                else:                                   # an index cut mid-definition is refused, as before; the host still boots
                    with contextlib.suppress(enrol.Refused, m.Refused):
                        host.commit()
                self.assertBoots(host, "recovery-key")


class Order(Case):
    def test_under_v4_the_boot_files_come_before_roots_own_definitions(self):
        """The same order where root defines the anchor itself (enrol.define_anchors)."""
        host, seen = Host(self), []
        host.man = dict(host.man, schema=m.SCHEMA_V4)
        host.commit(patches={"commit_owner_auth": lambda *a, **k: None, "_no_sync_process": lambda run: None,
                             "define_anchors": lambda *a, **k: seen.append(host.names()) or [],
                             "define_first_counter": lambda *a, **k: 0},
                    as_sync=lambda config, chain: (1, m.digest(host.man)), probe=lambda config: ([], []))
        self.assertEqual(seen, [ALL])

    def test_with_an_anchor_in_the_tpm_the_esp_waits_for_the_anchor_step(self):
        """A node in service: commit run again is refused by the anchor step before it touches the ESP the node boots from."""
        host = Host(self)
        host.commit()

        def refused(config, chain):
            raise enrol.Refused("not this enrolment's anchor")
        with self.assertRaisesRegex(enrol.Refused, "not this enrolment's anchor"):
            host.commit(as_sync=refused, patches={"write_boot_files": lambda *a, **k: self.fail("the ESP was written")})

    def test_the_pcr12_journalled_covers_the_sealed_files_and_the_site_document(self):
        host = Host(self)
        host.commit()
        self.assertEqual({c["file"] for c in enrol.Journal(host.dir, "a").get("espcreds")["credentials"]},
                         {os.path.basename(n) for n in (SITE, LOCAL, WG_BOOT)})


class StoppedNote(Case):
    def test_it_says_how_the_host_boots_and_what_to_run(self):
        before = self.cut(lambda h: any(n.endswith(".enrol-new") for n in h.names()))
        self.assertIsNone(enrol.stopped_note(before.dir, before.esp), "the boot has not changed yet")
        host = self.cut(lambda h: CHAIN in h.names())
        self.assertRegex(enrol.stopped_note(host.dir, host.esp), "recovery key.*run the same `enrol commit` again")
        self.assertEqual(enrol.SITE_ON_ESP, node.SITE_ON_ESP)
        enrol.Journal(host.dir, "a").done("paths")
        self.assertIsNone(enrol.stopped_note(host.dir, host.esp), "an enrolled host unlocks by itself")


if __name__ == "__main__":
    unittest.main()
