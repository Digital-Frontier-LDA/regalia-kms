"""enrol.enrol_etcd (regalia-kms-2kmi): the four files a single-node host's etcd starts on, made by enrolment. No TPM here: the
signing key's signature and systemd-creds are stood in for, and the recipe systemd-creds is given is what is checked. The
step inside a real commit, on a software TPM: tests/test_baremetal_single_node_enrol.py; on running units: e2e/one-node.py."""
import base64
import contextlib
import datetime
import hashlib
import io
import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import types
import unittest
import warnings
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from deploy.baremetal import enrol, etcdconf, host_probe, membership, node, signkey
from tests.test_baremetal_membership_v4 import NODE_KEYS, manifest4, nodes4, p256_sig
from tests.test_baremetal_membership_v5 import single5

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNIT = ROOT / "deploy/baremetal/units/regalia-etcd.service"
SYSTEM_PUB = b"-----BEGIN PUBLIC KEY-----\nsystem-phase key\n-----END PUBLIC KEY-----\n"
TCTI = "device:/dev/tpmrm1"
CONFIG = etcdconf.CONFIG_PATH
PEER, BUNDLE = etcdconf.CERT_DIR + "/peer.crt", etcdconf.CERT_DIR + "/peers.pem"
CREDENTIAL = "/etc/credstore.encrypted/regalia-etcd-peer.key"
FILES = (CREDENTIAL, PEER, BUNDLE, CONFIG)


class Crash(BaseException):
    pass


class FakeCreds:
    """systemd-creds as on a host as root: `setup` makes the host key; `encrypt` gives a credential of type `kind` that opens
    only under the name it was sealed with; `decrypt` opens it. `argvs`: every command, in order."""

    def __init__(self, host_key, kind=host_probe.CRED_HOST_TPM2_PK, mode=0o400):
        self.host_key, self.kind, self.mode = host_key, kind, mode
        self.argvs, self.held, self.pem, self.opens = [], {}, None, True

    def __call__(self, argv, input=None, capture_output=False, **kw):
        assert argv[0] == "systemd-creds", argv
        self.argvs.append(argv)
        if argv[1] == "setup":
            if not os.path.lexists(self.host_key):
                with open(self.host_key, "wb") as f:
                    f.write(b"host key")
                os.chmod(self.host_key, self.mode)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        name = next(a.split("=", 1)[1] for a in argv if a.startswith("--name="))
        if argv[1] == "encrypt":
            with open(next(a.split("=", 1)[1] for a in argv if a.startswith("--tpm2-public-key=")), "rb") as f:
                self.pem = f.read()
            blob = base64.b64encode(bytes.fromhex(self.kind) + os.urandom(64)) + b"\n"
            self.held[blob] = (name, input)
            return subprocess.CompletedProcess(argv, 0, blob, b"")
        assert argv[1] == "decrypt", argv
        sealed_as, plaintext = self.held[input]
        if sealed_as != name or not self.opens:
            return subprocess.CompletedProcess(argv, 1, b"", b"Failed to decrypt")
        return subprocess.CompletedProcess(argv, 0, plaintext, b"")


class Case(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))           # root's umask on a host
        self.d = os.path.realpath(tempfile.mkdtemp())        # enrolment follows no link on the way down (macOS: /var)
        self.addCleanup(shutil.rmtree, self.d, True)
        os.chmod(self.d, 0o755)


class TheSeal(Case):
    """The default seal: what systemd-creds is asked for, and what is refused of what it gives."""

    def setUp(self):
        super().setUp()
        self.host_key = self.d + "/credential.secret"
        patch = mock.patch.object(host_probe, "HOST_KEY", self.host_key)
        patch.start()
        self.addCleanup(patch.stop)
        self.creds = FakeCreds(self.host_key)

    def seal(self):
        return enrol.seal_to_host(enrol.ETCD_PEER_NAME, b"the peer key", SYSTEM_PUB, self.creds)

    def test_it_is_sealed_to_the_host_key_and_the_tpm_under_the_system_phase_and_opened_once(self):
        blob = self.seal()
        self.assertEqual(self.creds.held[blob], ("etcd-peer.key", b"the peer key"))
        self.assertEqual([argv[1] for argv in self.creds.argvs], ["setup", "encrypt", "decrypt"])
        encrypt = self.creds.argvs[1]
        for option in ("--name=etcd-peer.key", "--with-key=host+tpm2-with-public-key", "--tpm2-pcrs=7", "--tpm2-public-key-pcrs=11"):
            self.assertIn(option, encrypt)
        self.assertEqual(self.creds.pem, SYSTEM_PUB)
        self.assertIn("--name=etcd-peer.key", self.creds.argvs[2])
        for argv in self.creds.argvs:
            self.assertNotIn("the peer key", " ".join(argv))

    def test_a_credential_of_another_type_is_refused(self):
        """systemd-creds that is not root, or has no TPM, seals to less and exits 0."""
        for kind in (host_probe.CRED_HOST_TPM2, "00" * 16):
            with self.subTest(kind):
                self.creds.kind = kind
                with self.assertRaisesRegex(enrol.Refused, "did not seal etcd-peer.key to the host key and the TPM"):
                    self.seal()

    def test_a_credential_that_does_not_open_on_this_boot_is_refused(self):
        self.creds.opens = False
        with self.assertRaisesRegex(enrol.Refused, "etcd-peer.key does not open on this boot"):
            self.seal()

    def test_a_host_key_that_is_not_root_s_alone_is_refused_before_anything_is_sealed(self):
        def link():
            os.symlink("elsewhere", self.host_key)

        def open_to_others():
            self.creds.mode = 0o444

        for label, wrong in (("a link", link), ("readable by others", open_to_others)):
            with self.subTest(label):
                self.creds.argvs.clear()
                wrong()
                with self.assertRaisesRegex(enrol.Refused, "the host key .* must be a regular file, root's, mode 0400"):
                    self.seal()
                self.assertEqual([argv[1] for argv in self.creds.argvs], ["setup"])
                os.unlink(self.host_key)

    def test_a_setup_that_fails_is_refused(self):
        with self.assertRaisesRegex(enrol.Refused, "systemd-creds failed"):
            enrol.seal_to_host(enrol.ETCD_PEER_NAME, b"x", SYSTEM_PUB, lambda argv, **kw: subprocess.CompletedProcess(argv, 1, b"", b"no"))

    def test_the_name_and_the_file_are_the_ones_the_shipped_unit_loads(self):
        """The name is sealed inside: under another one systemd refuses the credential and etcd never starts."""
        loads = re.findall(r"^LoadCredentialEncrypted=(.*)$", UNIT.read_text(), re.M)
        self.assertEqual(loads, ["%s:%s" % (enrol.ETCD_PEER_NAME, enrol.ETCD_PEER_CREDENTIAL)])
        self.assertEqual(enrol.ETCD_PEER_CREDENTIAL, CREDENTIAL)


class Step(Case):
    def setUp(self):
        super().setUp()
        self.prefix = self.d + "/root"
        os.mkdir(self.prefix, 0o755)
        self.dir = self.d + "/enrol"
        os.mkdir(self.dir, 0o700)
        self.journal = enrol.Journal(self.dir, "a")
        self.manifest = single5(1, "")
        self.genesis = membership.digest(self.manifest)
        self.sealed, self.signed = [], []
        patch = mock.patch.object(signkey, "sign", self.sign)
        patch.start()
        self.addCleanup(patch.stop)

    def sign(self, message, pem, tcti=None, run=subprocess.run, signatures=None):
        self.assertEqual((pem, tcti), (SYSTEM_PUB, TCTI))
        self.signed.append(message)
        return p256_sig(NODE_KEYS["a"], message)

    def seal(self, name, plaintext, system_pub, run):
        self.assertEqual((name, system_pub), ("etcd-peer.key", SYSTEM_PUB))
        self.sealed.append(plaintext)
        return b"sealed %d\n" % len(self.sealed)

    def step(self, manifest=None, **kw):
        out = io.StringIO()
        self.journal = enrol.Journal(self.dir, "a")          # as a new process reads it
        enrol.enrol_etcd(self.journal, manifest or self.manifest, self.genesis, TCTI, SYSTEM_PUB,
                         run=lambda argv, **k: self.fail("a command ran: %s" % argv), seal=self.seal, prefix=self.prefix, out=out, **kw)
        return out.getvalue()

    def at(self, path):
        return self.prefix + enrol.stored(path)

    def read(self, path):
        with open(self.at(path), "rb") as f:
            return f.read()

    def there(self):
        return [path for path in FILES if os.path.lexists(self.at(path))]

    def digests(self):
        return {path: hashlib.sha256(self.read(path)).hexdigest() for path in self.there()}

    @contextlib.contextmanager
    def replaces(self, before=None, after=None):
        """Every file published, by its /etc name, in order; `before` and `after` are called with the count so far."""
        real, names, done = os.replace, {self.at(p): p for p in FILES}, []

        def replace(src, dst, **kw):
            if dst not in names:
                return real(src, dst, **kw)
            if before:
                before(len(done))
            real(src, dst, **kw)
            done.append(names[dst])
            if after:
                after(len(done))
        with mock.patch.object(enrol.os, "replace", replace):
            yield done


class TheStep(Step):
    def test_the_four_files_the_configuration_last_and_the_journal_s_digests(self):
        with self.replaces() as order:
            said = self.step()
        self.assertEqual(order, list(FILES))
        modes = {path: os.stat(self.at(path)).st_mode & 0o7777 for path in FILES}
        self.assertEqual(modes, {CREDENTIAL: 0o600, PEER: 0o644, BUNDLE: 0o644, CONFIG: 0o644})
        self.assertEqual(os.stat(os.path.dirname(self.at(CREDENTIAL))).st_mode & 0o7777, 0o700)
        for path in (PEER, CONFIG, os.path.dirname(CREDENTIAL)):
            self.assertEqual(os.stat(os.path.dirname(self.at(path))).st_mode & 0o7777, 0o755)
        done = self.journal.get("etcd")
        self.assertEqual((done["state"], done["files"]), ("done", self.digests()))
        self.assertNotIn("previous", done)
        self.assertIn(CONFIG, said)

    def test_the_configuration_is_the_single_node_one_of_this_genesis(self):
        self.step()
        config = etcdconf.check(self.read(CONFIG).decode(), membership.SINGLE_NODE)
        self.assertEqual((config["name"], config["initial-cluster-token"]), ("a", "regalia-" + self.genesis[:32]))
        self.assertEqual(self.read(BUNDLE), self.read(PEER))

    def test_the_certificate_is_the_sealed_key_s_ten_years_and_bound_by_the_node(self):
        self.step()
        cert = x509.load_pem_x509_certificate(self.read(PEER))
        key = serialization.load_pem_private_key(self.sealed[0], None)
        self.assertEqual(cert.public_key().public_numbers(), key.public_key().public_numbers())
        cert.verify_directly_issued_by(cert)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")                 # naive UTC: the _utc names came with cryptography 42
            begins, ends = cert.not_valid_before, cert.not_valid_after
        self.assertEqual((ends - begins).days, 3650)
        self.assertLess(begins, datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))
        extension = lambda kind: cert.extensions.get_extension_for_class(kind).value          # noqa: E731
        self.assertEqual(extension(x509.SubjectAlternativeName).get_values_for_type(x509.IPAddress), [ipaddress.ip_address("127.0.0.1")])
        self.assertEqual(set(extension(x509.ExtendedKeyUsage)), {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH})
        self.assertFalse(extension(x509.BasicConstraints).ca)
        binding = self.journal.get("etcd")["binding"]
        self.assertEqual(etcdconf.verify(self.manifest, binding, self.read(PEER).decode())["node_id"], "a")

    def test_the_key_is_never_on_the_disk_in_the_clear(self):
        self.step()
        self.assertIn(b"PRIVATE KEY", self.sealed[0])
        for directory, _, names in os.walk(self.d):
            for name in names:
                with open(os.path.join(directory, name), "rb") as f:
                    self.assertNotIn(b"PRIVATE KEY", f.read(), name)

    def test_a_second_run_touches_nothing(self):
        self.step()
        before = self.digests()
        self.step()
        self.assertEqual(self.digests(), before)
        self.assertEqual((len(self.sealed), len(self.signed)), (1, 1))

    def test_a_multi_node_member_makes_its_half_of_the_files(self):
        """Multi-node (docs/design/multi-node-etcd-enrolment.md): the sealed key and the certificate, the binding in the
        journal; no bundle, no configuration (the whole of it: tests/test_baremetal_enrol_multinode_etcd.py)."""
        man = manifest4(1, "", nodes4())
        with self.replaces() as order:
            self.step(man)
        self.assertEqual(order, [CREDENTIAL, PEER])
        self.assertEqual(self.there(), [CREDENTIAL, PEER])
        done = self.journal.get("etcd")
        self.assertEqual((done["state"], done["files"]), ("done", self.digests()))
        self.assertEqual(set(done), {"state", "at", "files", "binding", "issued_at"}, "no bundle, no configuration, no render")
        self.assertEqual(etcdconf.verify(man, done["binding"], self.read(PEER).decode())["node_id"], "a")

    def test_a_key_that_cannot_be_sealed_or_bound_leaves_nothing(self):
        def refuse(*a, **k):
            raise enrol.Refused("no")

        for label, target, name in (("seal", self, "seal"), ("sign", signkey, "sign")):
            with self.subTest(label), mock.patch.object(target, name, refuse):
                with self.assertRaises(enrol.Refused):
                    self.step()
                self.assertEqual(self.there(), [])

    def test_a_file_enrolment_did_not_write_is_refused_and_left(self):
        for path in FILES:
            with self.subTest(path):
                os.makedirs(os.path.dirname(self.at(path)), exist_ok=True)
                with open(self.at(path), "wb") as f:
                    f.write(b"someone else's\n")
                for renew in (False, True):
                    with self.assertRaisesRegex(enrol.Refused, "%s is there and this enrolment did not write it" % re.escape(path)):
                        self.step(renew=renew)
                self.assertEqual((self.read(path), self.there()), (b"someone else's\n", [path]))
                os.unlink(self.at(path))
        self.assertEqual(self.sealed, [], "nothing is sealed for a name that is taken")

    def test_a_link_in_a_file_s_place_is_refused(self):
        os.makedirs(os.path.dirname(self.at(CONFIG)))
        os.symlink("elsewhere", self.at(CONFIG))
        with self.assertRaisesRegex(enrol.Refused, "is not a regular file"):
            self.step()


class Interrupted(Step):
    def test_cut_before_or_after_any_file_the_next_run_finishes_and_the_configuration_never_stands_alone(self):
        def crash_at(count):
            def crash(done):
                if done == count:
                    raise Crash()
            return crash

        for cut in [dict(before=crash_at(i)) for i in range(4)] + [dict(after=crash_at(i)) for i in range(1, 5)]:
            with self.subTest(str(sorted(cut)) + str(len(self.sealed))):
                shutil.rmtree(self.prefix)
                os.mkdir(self.prefix, 0o755)
                os.unlink(self.dir + "/journal.json")
                sealed = len(self.sealed)
                with self.replaces(**cut), self.assertRaises(Crash):
                    self.step()
                self.assertEqual(enrol.Journal(self.dir, "a").state("etcd"), "started")
                whole = self.there() == list(FILES)
                self.assertTrue(whole or CONFIG not in self.there())
                self.step()
                self.assertEqual(self.digests(), self.journal.get("etcd")["files"])
                self.assertEqual((self.journal.state("etcd"), self.there()), ("done", list(FILES)))
                self.assertEqual(len(self.sealed) - sealed, 1 if whole else 2, "a whole set is kept, a part of one is made again")
                left = [n for _, _, names in os.walk(self.prefix) for n in names]
                self.assertEqual(sorted(left), sorted(os.path.basename(p) for p in FILES))


class Renewed(Step):
    def test_renew_makes_a_new_key_and_the_old_configuration_goes_first(self):
        self.step()
        old, first = self.digests(), self.journal.get("etcd")
        there = []
        with self.replaces(before=lambda done: there.append(CONFIG in self.there())) as order:
            self.step(renew=True)
        self.assertEqual((order, there), (list(FILES), [False] * 4))
        self.assertEqual([p for p in FILES if self.digests()[p] == old[p]], [CONFIG], "the configuration names no key: only it is the same")
        self.assertNotEqual(self.sealed[0], self.sealed[1])
        done = self.journal.get("etcd")
        self.assertEqual((done["state"], done["files"]), ("done", self.digests()))
        self.assertNotEqual(done["binding"], first["binding"])
        etcdconf.verify(self.manifest, done["binding"], self.read(PEER).decode())

    def test_a_renewal_cut_anywhere_is_finished_by_the_next_run(self):
        for count in range(4):
            with self.subTest(count):
                self.step(renew=self.journal.state("etcd") is not None)

                def crash(done, count=count):
                    if done == count:
                        raise Crash()
                with self.replaces(before=crash), self.assertRaises(Crash):
                    self.step(renew=True)
                self.assertNotIn(CONFIG, self.there(), "etcd does not start on half a renewal")
                self.step()
                self.assertEqual((self.digests(), self.journal.state("etcd")), (self.journal.get("etcd")["files"], "done"))

    def test_a_file_lost_after_enrolment_is_refused_until_renewed(self):
        self.step()
        os.unlink(self.at(CREDENTIAL))
        with self.assertRaisesRegex(enrol.Refused, "%s is gone.*enrol etcd --renew" % re.escape(CREDENTIAL)):
            self.step()
        self.step(renew=True)
        self.assertEqual(self.there(), list(FILES))

    def test_a_clock_behind_the_last_binding_is_refused_and_the_files_stay(self):
        self.step()
        before, issued = self.digests(), self.journal.get("etcd")["issued_at"]
        then = datetime.datetime.strptime(issued, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
        with mock.patch.object(enrol.time, "time", lambda: then - 3600):
            with self.assertRaisesRegex(membership.Refused, "older than the one rendered before"):
                self.step(renew=True)
        self.assertEqual(self.digests(), before)
        self.assertEqual(len(self.sealed), 1, "the render is refused before anything is sealed (the old order)")


class TheCommand(Step):
    """`enrol etcd [--renew]`, for a host already enrolled."""

    def again(self, **kw):
        store = types.SimpleNamespace(load=lambda: self.manifest, envelopes=lambda after_epoch=0: [{"manifest": self.manifest}])
        here = types.SimpleNamespace(store=lambda: store, tcti=TCTI)
        public = self.d + "/system.pem"
        with open(public, "wb") as f:
            f.write(SYSTEM_PUB)
        with mock.patch.object(enrol, "_bundle", lambda directory: {"node_id": "a"}), \
                mock.patch.object(node, "load", lambda path: self.assertEqual(path, self.prefix + enrol.stored(enrol.NODE_JSON))), \
                mock.patch.object(node, "Node", lambda cfg, run: here), \
                mock.patch.object(signkey, "PCR_PUBLIC_KEY_PATH", public):
            enrol.etcd_again(self.dir, run=None, seal=self.seal, prefix=self.prefix, out=io.StringIO(), **kw)

    def test_it_makes_the_files_from_the_node_s_own_verified_chain_and_the_running_image_s_key(self):
        self.journal.done("heartbeat_first")
        self.again()
        self.assertEqual(self.there(), list(FILES))
        self.assertIn(self.genesis[:32], json.loads(self.read(CONFIG))["initial-cluster-token"])
        self.again(renew=True)
        self.assertEqual(len(self.sealed), 2)

    def test_a_host_whose_commit_has_not_finished_is_refused(self):
        with self.assertRaisesRegex(enrol.Refused, "run `enrol commit` first"):
            self.again()
        self.assertEqual(self.there(), [])

    def test_the_command_line(self):
        calls = []
        with mock.patch.object(enrol, "etcd_again", lambda directory, renew=False: calls.append((directory, renew))):
            with mock.patch.object(enrol.os, "geteuid", lambda: 1000), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(enrol.main(["etcd"]), 2)
            self.assertEqual(calls, [])
            with mock.patch.object(enrol.os, "geteuid", lambda: 0):
                self.assertEqual(enrol.main(["etcd"]), 0)
                self.assertEqual(enrol.main(["etcd", "--renew", "--enrol-dir", self.dir]), 0)
        self.assertEqual(calls, [(enrol.ENROL_DIR, False), (self.dir, True)])

    def test_no_command_line_option_chooses_the_seal(self):
        for command in ("commit", "etcd"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
                enrol.main([command, "--help"])
            self.assertNotIn("--seal", out.getvalue())


if __name__ == "__main__":
    unittest.main()
