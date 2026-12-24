"""deploy/baremetal/testgenesis.py (regalia-kms-223): every output of the staging TEST genesis tool verifies with the
EXISTING verifiers (manifest.card_record_keys, cardrecord.verify, manifest.offline_keys_record, ownerauth.verify and
check, sitecfg.load, measurements.load), every file is private, and the guard refuses every root that is not TEST.

Each test makes its own throwaway root and adds it to the allow-list through the tests' hook (generate's `allow`, or
TEST_ROOTS patched for the command line): the staging TEST root's private key is never read here."""
import base64
import glob
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from deploy.baremetal import (attest, bootcreds, cardrecord, enrol, espcreds, manifest, measurements, membership, ownerauth, ownerunlock,
                              sitecfg, testgenesis, uki, wgsvc)

from tests import test_baremetal_attest as attestation
from tests import test_baremetal_membership_v5 as single

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGING_ROOT = "6df81ed70ee55731c409a4c8c676203f69c55bb8c2d0b394f76919d77bb88c30"
USRHASH = hashlib.sha256(b"the TEST /usr image").hexdigest()
VAR_MOUNT = "systemd.mount-extra=/dev/mapper/root:/var:ext4:x-initrd.mount,x-systemd.device-timeout=0,nodev,nosuid,noexec"
CMDLINE = ("quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot "
           "rootflags=x-systemd.device-timeout=0 root=tmpfs usrhash=%s systemd.verity_usr_options=panic-on-corruption %s"
           % (USRHASH, VAR_MOUNT))
PCRS = {str(i): ("%02x" % (0x10 + i)) * 32 for i in range(8)}
NODE = "alder"
DEVICE = "/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcd"
TEST_UKI = b"TEST UKI bytes"
TEST_RECIPIENTS = ("A" * 40 + ":" + "B" * 40, "C" * 40 + ":" + "D" * 40)


def h(text):
    return hashlib.sha256(text.encode()).hexdigest()


def signed_record(root):
    """A signed build record of the form uki.load_record(signed=True) reads, its image pinning `root`."""
    return {"schema": uki.SCHEMA, "name": "image-7", "uname": "6.12.57-amd64",
            "inputs": {"linux": {"sha256": h("linux"), "size": 5}, "usr_record": {"sha256": h("usr"), "size": 3}},
            "sections": {".cmdline": hashlib.sha256(CMDLINE.encode()).hexdigest(), ".linux": h("linux")},
            "unsigned_sha256": h("unsigned"), "stub_sections": {".text": h("stub")}, "cmdline": CMDLINE, "usr_roothash": USRHASH,
            "phase_paths": dict(uki.PHASE_PATHS), "pcr11": {"initrd": h("pcr11 initrd"), "system": h("pcr11 system")},
            "pcrpkey_pkfp": h("pcrpkey"),
            "initrd_review": {"schema": uki.INITRD_REVIEW, "passed": True, "findings": [], "crypttab": None, "units": {}, "clients": {},
                              "root_key": hashlib.sha256(membership.canonical(root)).hexdigest(), "inventory_sha256": None},
            "tools": {"ukify": "ukify 257 (stand-in)"},
            "signed": {"image_sha256": uki.sha256(TEST_UKI), "secure_boot_cert_sha256": h("sb cert"),
                       "pcr_signatures": {"initrd": {"pkfp": h("initrd key"), "pol": h("initrd pol")},
                                          "system": {"pkfp": h("system key"), "pol": h("system pol")}}}}


def site():
    return {"schema": sitecfg.SCHEMA, "site": "staging", "host_ipv4": "192.0.2.10", "kms_port": 8443, "ssh_port": 22,
            "client_cidrs": ["198.51.100.0/24"], "monitoring_cidrs": ["203.0.113.128/32"], "admin_cidrs": ["203.0.113.0/28"],
            # the NTS servers are names: a resolver over udp and tcp port 53, as site.example.json (regalia-kms-r1s.14)
            "outbound": [{"name": "audit", "cidr": "203.0.113.192/32", "proto": "tcp", "port": 6514},
                         {"name": "dns", "cidr": "203.0.113.194/32", "proto": "udp", "port": 53},
                         {"name": "dns-tcp", "cidr": "203.0.113.194/32", "proto": "tcp", "port": 53}],
            "time": {"nts": [{"name": "nts.netnod.se", "cidrs": ["194.58.200.0/24"]}, {"name": "ptbtime1.ptb.de", "cidrs": ["192.53.103.0/24"]}]},
            "boot_mesh": {"node_id": NODE, "interface": "wg-unlock", "listen_port": 51820, "address": "10.89.0.1", "unlock_port": 7443,
                          "nic_mac": "52:54:00:12:34:56", "prefix": 24, "gateway": "192.0.2.1", "peers": [],
                          "owner": {"underlay": "203.0.113.50", "address": "10.89.0.9"}},
            "service_mesh": None}


class Case(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.d = tempfile.mkdtemp(prefix="testgenesis-")
        self.addCleanup(shutil.rmtree, self.d)
        key = Ed25519PrivateKey.generate()                      # a throwaway TEST root, this test's alone
        self.root = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.pk8 = os.path.join(self.d, "TEST-root.pk8.pem")
        fd = os.open(self.pk8, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.out = os.path.join(self.d, "out")

    def generate(self, out=None, allow=None, **kw):
        args = dict(root=self.root, root_pk8=self.pk8, out=out or self.out, node_id=NODE, site=site(), build_record=signed_record(self.root),
                    pcrs=dict(PCRS), tpm_firmware_version="2019102300163636", device=DEVICE, allow={self.root} if allow is None else allow,
                    recipients=TEST_RECIPIENTS, say=lambda *_: None)
        args.update(kw)
        return testgenesis.generate(**args)

    def load(self, name):
        with open(os.path.join(self.out, name), "rb") as f:
            return membership.load(f.read())

    def refused(self, pattern, fn, *args, **kw):
        with self.assertRaises(membership.Refused) as caught:
            fn(*args, **kw)
        self.assertRegex(str(caught.exception), pattern)


class Outputs(Case):
    """Every output, read back from disk, verified by the verifier that consumes it."""

    def setUp(self):
        super().setUp()
        self.summary = self.generate()

    def test_the_card_record_and_the_signing_state_verify_as_manifest_and_cardrecord_read_them(self):
        envelope = self.load("TEST-cards.record.json")
        state = os.path.join(self.out, "TEST-signing-state")
        got = manifest.card_record_keys(envelope, self.root, state)
        self.assertEqual((got["sequence"], got["of"], got["supersedes"]), (1, 1, ""))
        self.assertEqual(got["owners"], {v["serial"]: v["key"] for v in self.summary["owner_keys"].values()})
        self.assertEqual(got["roles"], {role: v["serial"] for role, v in self.summary["owner_keys"].items()})
        self.assertEqual(got["release_key"], self.summary["release_key"])
        self.assertEqual(got["digest"], self.summary["card_record"]["digest"])
        lines = cardrecord.read_signing_state(state, self.root)
        self.assertEqual(cardrecord.verify(envelope, self.root, lines)["digest"], got["digest"])
        self.assertEqual([line["kind"] for line in lines], ["card-record"])
        # signed under the card record's own domain and no other (regalia-avz)
        record, signature = envelope["record"], bytes.fromhex(envelope["signature"])
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.root)).verify(signature, cardrecord.RECORD_DOMAIN + membership.canonical(record))
        # under another root it is refused
        self.refused("another root than the pinned one", cardrecord.verify, envelope, "ab" * 32, lines)

    def test_the_offline_keys_record_gives_k_a_as_the_genesis_takes_it(self):
        typed, record = manifest.offline_keys_record(self.load("TEST-offline-keys.record.json"), self.root)
        self.assertEqual(typed, self.summary["anchor_policy_key"])
        self.assertEqual(record["operation_proof"]["anchor-policy"], "verified")
        from cryptography.hazmat.primitives import serialization
        with open(os.path.join(self.out, "TEST-anchor-policy.p256.pk8.pem"), "rb") as f:
            k_a = serialization.load_pem_private_key(f.read(), None)
        self.assertEqual(k_a.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex(), typed["key"])

    def test_the_ownerauth_record_and_the_value_verify_and_check(self):
        envelope = self.load("TEST-ownerauth.record.json")
        entry = ownerauth.verify(envelope, self.root, NODE)
        with open(os.path.join(self.out, "TEST-ownerauth-%s.value" % NODE), "rb") as f:
            raw = f.read()
        self.assertRegex(raw.decode(), r"\A[0-9a-f]{64}\n\Z")
        auth = ownerauth.read_value(io.BytesIO(raw))
        self.assertEqual(auth.check(NODE), entry["check"])
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(ownerauth.main(["check", "--node-id", NODE, "--root-key", self.root, "--record",
                                             os.path.join(self.out, "TEST-ownerauth.record.json")], stdin=io.BytesIO(raw)), 0)
        self.assertIn("the value is %s's" % NODE, out.getvalue())
        self.refused("has no entry for other", ownerauth.verify, envelope, self.root, "other")
        # the recipients are the card record's ownerauth_recipients, and owner.py contribute's --recipient values
        cards = self.load("TEST-cards.record.json")["record"]["ownerauth_recipients"]
        self.assertEqual(envelope["record"]["yk_recipients"], [{"primary": r["primary"], "subkey": r["subkey"]} for r in cards])
        with open(os.path.join(self.out, "TEST-owner-recipients.txt")) as f:
            self.assertEqual(f.read().split(), [r["subkey"] for r in cards])

    def test_the_owner_key_files_are_the_card_records_keys(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        record = self.load("TEST-cards.record.json")["record"]
        raw = lambda k: k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        for entry in record["owner_keys"]:
            with open(os.path.join(self.out, "TEST-%s.ed25519.pk8.pem" % entry["role"]), "rb") as f:
                key = serialization.load_pem_private_key(f.read(), None)
            self.assertIsInstance(key, Ed25519PrivateKey)
            self.assertEqual(raw(key), entry["key"])
        with open(os.path.join(self.out, "TEST-release.ed25519.pk8.pem"), "rb") as f:
            self.assertEqual(raw(serialization.load_pem_private_key(f.read(), None)), record["release_key"]["key"])
        for i, role in enumerate(cardrecord.ROLES):
            with open(os.path.join(self.out, "TEST-ssh-%s.key" % role), "rb") as f:
                key = serialization.load_ssh_private_key(f.read(), None)
            with open(os.path.join(self.out, "TEST-ssh-%s.pub" % role)) as f:
                self.assertEqual(f.read().strip(), record["ssh_signers"][i]["key"])
            self.assertEqual(key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode(),
                             record["ssh_signers"][i]["key"])

    def test_the_owner_wireguard_pair_is_one_pair_and_its_hex_is_what_the_genesis_pins(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        read = lambda n: pathlib.Path(self.out, n).read_text()
        private = base64.b64decode(read("TEST-owner-wg.key").strip(), validate=True)
        self.assertEqual(len(private), 32)
        self.assertEqual((private[0] & 7, private[31] & 0xC0), (0, 0x40))          # clamped, as `wg genkey` writes it
        public = X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(read("TEST-owner-wg.pub").strip(), base64.b64encode(public).decode())
        self.assertEqual(read("TEST-owner-wg.pub.hex").strip(), public.hex())
        self.assertEqual(wgsvc.hex_key(read("TEST-owner-wg.pub").strip()), self.summary["owner_wg_pub"])
        self.assertRegex(self.summary["owner_wg_pub"], r"\A[0-9a-f]{64}\Z")     # propose_genesis's --owner-wg-pub form

    def test_the_site_loads_with_sitecfg_as_a_single_node_host(self):
        cfg = sitecfg.load(os.path.join(self.out, "TEST-site.json"))
        self.assertEqual(sitecfg.profile(cfg), sitecfg.SINGLE_NODE)
        self.assertEqual(cfg["boot_mesh"]["owner"], {"underlay": "203.0.113.50", "address": "10.89.0.9"})
        self.assertEqual((cfg["boot_mesh"]["node_id"], cfg["boot_mesh"]["nic_mac"], cfg["boot_mesh"]["prefix"], cfg["boot_mesh"]["gateway"]),
                         (NODE, "52:54:00:12:34:56", 24, "192.0.2.1"))
        sitecfg.require_profile(cfg, membership.SINGLE_NODE)

    def test_the_measurements_load_and_hold_the_records_set_and_the_operators_pcrs(self):
        with open(os.path.join(self.out, "TEST-measurements.json"), "rb") as f:
            document = measurements.load(f.read())
        self.assertEqual(measurements.version(document), self.summary["measurements"]["policy_version"])
        record = signed_record(self.root)
        (entry,) = document["nodes"][NODE]["accepted"]
        with open(os.path.join(self.out, "TEST-regalia.site.cred"), "rb") as f:
            cred = f.read()
        host_pcrs = {str(pcr): PCRS[str(pcr)] for pcr in bootcreds.UNLOCK_PCRS if pcr not in (11, 12)}
        self.assertEqual(entry, uki.measurement_set(record, "image-7", "2019102300163636", host_pcrs, {"regalia.site.cred": cred}))
        self.assertEqual(entry["pcrs"], dict(host_pcrs, **{"12": espcreds.pcr12({"regalia.site.cred": cred})}))
        self.assertEqual(entry["phases"], {"initrd": {"11": record["pcr11"]["initrd"]}, "system": {"11": record["pcr11"]["system"]}})
        self.assertEqual(attest.selection(entry), list(bootcreds.UNLOCK_PCRS))
        self.assertTrue(document["name"].startswith("TEST-"))
        self.assertEqual(json.loads(cred)["device"], DEVICE)

    def test_the_lockout_value_is_what_tpm_lockout_takes(self):
        with open(os.path.join(self.out, "TEST-lockout.value"), "rb") as f:
            self.assertRegex(f.read(), rb"\A[!-~]{16,32}\n\Z")

    def test_every_output_is_marked_test_and_summed(self):
        names = sorted(os.path.relpath(p, self.out) for p in glob.glob(os.path.join(self.out, "**"), recursive=True) if os.path.isfile(p))
        for name in names:
            self.assertTrue(name.startswith("TEST-"), name)
        summary = self.load("TEST-genesis.json")
        self.assertIs(summary["TEST"], True)
        readme = pathlib.Path(self.out, "TEST-README.txt").read_text()
        self.assertIn("TEST ONLY", readme)
        self.assertRegex(summary["session"], r"^[0-9a-f]{32}$")
        self.assertIn('--offline-session ' + summary["session"] + ' --state-dir "$GENESIS/TEST-signing-state"', readme)
        self.assertIn("--key-fd 3", readme)
        self.assertLess(readme.index("sha256sum -c TEST-SHA256SUMS"), readme.index("manifest sign --genesis"))
        self.assertIn("manifest sign appends to TEST-signing-state/signing-record.jsonl", readme)
        for flag in ('--state-dir "$GENESIS/TEST-signing-state"', '--offline-keys-record "$GENESIS/TEST-offline-keys.record.json"',
                     '--system-pub "$TEST_SYSTEM_PUB"', '--node "$BUNDLE" "$KEEP" "$ACTIVATION"', '--out "$PROPOSAL"'):
            self.assertIn(flag, readme)
        self.assertIn("enrol ownerauth --check", readme)
        with open(os.path.join(self.out, "TEST-SHA256SUMS")) as f:
            sums = dict(reversed(line.rstrip("\n").split("  ", 1)) for line in f)
        self.assertEqual(sorted(sums), [n for n in names if n != "TEST-SHA256SUMS"])
        for name, digest in sums.items():
            with open(os.path.join(self.out, name), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest, name)
        self.assertNotIn("ownerauth recipients", " ".join(summary["stand_ins"]))

    def test_the_directory_is_0700_and_every_file_0600(self):
        for path in [self.out, os.path.join(self.out, "TEST-signing-state")]:
            self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o700, path)
        files = [p for p in glob.glob(os.path.join(self.out, "**"), recursive=True) if os.path.isfile(p)]
        self.assertGreaterEqual(len(files), 20)
        for path in files:
            self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o600, path)
        for secret in ("TEST-ownerauth-%s.value" % NODE, "TEST-lockout.value", "TEST-owner-wg.key", "TEST-owner-main.ed25519.pk8.pem",
                       "TEST-anchor-policy.p256.pk8.pem"):
            self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(self.out, secret)).st_mode), 0o600, secret)

    def test_verify_outputs_refuses_a_tampered_output(self):
        """The read-back is a check of its own: each tampering below is refused by verify_outputs (not only mocked away)."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        testgenesis.verify_outputs(self.out, self.root, NODE)
        pem = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

        def tampered(name, data, pattern):
            path = os.path.join(self.out, name)
            saved = pathlib.Path(path).read_bytes()
            pathlib.Path(path).write_bytes(data)
            try:
                self.refused(pattern, testgenesis.verify_outputs, self.out, self.root, NODE)
            finally:
                pathlib.Path(path).write_bytes(saved)
        cards = self.load("TEST-cards.record.json")
        cards["signature"] = ("00" if cards["signature"][:2] != "00" else "11") + cards["signature"][2:]
        tampered("TEST-cards.record.json", json.dumps(cards).encode(), "signature")
        tampered("TEST-owner-main.ed25519.pk8.pem", pem(Ed25519PrivateKey.generate()), "TEST-owner-main.ed25519.pk8.pem is not the key")
        tampered("TEST-release.ed25519.pk8.pem", pem(Ed25519PrivateKey.generate()), "not the release key")
        tampered("TEST-anchor-policy.p256.pk8.pem", pem(ec.generate_private_key(ec.SECP256R1())), "is not K_A")
        tampered("TEST-owner-wg.pub.hex", b"00" * 32 + b"\n", "is not TEST-owner-wg.key's public key")
        tampered("TEST-ssh-owner-backup.pub", b"ssh-ed25519 AAAA\n", "is not the SSH signer")
        tampered("TEST-owner-recipients.txt", b"A" * 40 + b"\n", "TEST-owner-recipients.txt is not them")
        tampered("TEST-ownerauth-%s.value" % NODE, b"00" * 32 + b"\n", "not alder's")
        tampered("TEST-lockout.value", b"short\n", "16-32 printable")
        # regalia-kms-r1s.14: a site enrol commit would refuse (NTS names, no resolver) is refused here too
        dns_less = dict(site(), outbound=[o for o in site()["outbound"] if o["name"] not in ("dns", "dns-tcp")])
        tampered("TEST-site.json", json.dumps(dns_less).encode(), r"TEST-site\.json: time\.nts names .* outbound has no 'dns' entry")
        testgenesis.verify_outputs(self.out, self.root, NODE)

    def test_the_root_private_key_is_nowhere_in_the_output(self):
        with open(self.pk8, "rb") as f:
            pem = f.read()
        from cryptography.hazmat.primitives import serialization
        raw = serialization.load_pem_private_key(pem, None).private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                                          serialization.NoEncryption())
        for path in glob.glob(os.path.join(self.out, "**"), recursive=True):
            if os.path.isfile(path):
                data = pathlib.Path(path).read_bytes()
                for needle in (pem, raw, raw.hex().encode(), base64.b64encode(raw)):
                    self.assertNotIn(needle, data, path)


def ceremony_roots(vectors):
    vectors = pathlib.Path(vectors)
    roots = set()

    def remember(value):
        if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
            roots.add(value)

    def visit(value):
        if isinstance(value, dict):
            remember(value.get("root"))
            entry = value.get("root_entry")
            if isinstance(entry, dict) and entry.get("alg") == "ed25519":
                remember(entry.get("key"))
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    paths = [*vectors.glob("card-ceremony-record/**/*"), *vectors.glob("offline-keys-record/*"),
             *vectors.glob("ownerauth-v1.json")]
    for path in paths:
        if path.suffix == ".hex":
            remember(path.read_text().strip())
        elif path.suffix == ".json":
            visit(json.loads(path.read_text()))
        elif path.suffix == ".jsonl":
            lines = path.read_text().splitlines()
            if path.relative_to(vectors).as_posix() == "card-ceremony-record/freshness/torn-line/signing-record.jsonl":
                lines = lines[:-1]  # The intentionally torn last line is a negative freshness vector.
            for line in lines:
                visit(json.loads(line))
    return roots


class Guard(Case):
    """The root guard: deny first, then allow; refused before the private key is read or a file is written."""

    def test_the_staging_test_root_is_on_the_allow_list(self):
        with open(os.path.join(ROOT_DIR, "deploy", "baremetal", "testgenesis.py")) as f:
            self.assertIn(STAGING_ROOT, f.read())
        self.assertIn(STAGING_ROOT, testgenesis.TEST_ROOTS)
        self.assertEqual(testgenesis.check_root(STAGING_ROOT), STAGING_ROOT)

    def test_every_real_root_is_refused_even_on_the_allow_list(self):
        self.assertTrue(testgenesis.REAL_ROOTS)
        for real in testgenesis.REAL_ROOTS:
            with self.subTest(root=real):
                self.refused("is a real or ceremony root", testgenesis.check_root, real)
                self.refused("is a real or ceremony root", testgenesis.check_root, real, allow={real})
                with mock.patch.object(testgenesis, "TEST_ROOTS", testgenesis.TEST_ROOTS | {real}):
                    self.refused("is a real or ceremony root", testgenesis.check_root, real)
                out = os.path.join(self.d, "real-" + real[:8])
                self.refused("is a real or ceremony root", self.generate, out=out, root=real, allow={real})
                self.assertFalse(os.path.lexists(out))

    def test_a_callers_deny_list_only_adds_to_the_real_roots(self):
        """#787 review: deny= never replaces REAL_ROOTS; an empty one leaves every real root refused."""
        for real in testgenesis.REAL_ROOTS:
            with self.subTest(root=real):
                self.refused("is a real or ceremony root", testgenesis.check_root, real, allow={real}, deny=set())
                self.refused("is a real or ceremony root", testgenesis.check_root, real, allow={real}, deny={"ab" * 32})
                out = os.path.join(self.d, "deny-" + real[:8])
                self.refused("is a real or ceremony root", self.generate, out=out, root=real, allow={real}, deny=set())
                self.assertFalse(os.path.lexists(out))
        self.refused("a caller's deny-list", testgenesis.check_root, self.root, allow={self.root}, deny={self.root})
        with self.assertRaises(TypeError):
            testgenesis.REAL_ROOTS["ab" * 32] = "x"                   # the deny-list cannot be edited at run time either

    def test_every_ceremony_root_in_the_vectors_is_on_the_deny_list(self):
        """regalia-ceremony's writers made the roots of these vectors: a new one added there is denied here too."""
        vectors = os.path.join(ROOT_DIR, "tests", "vectors")
        found = ceremony_roots(vectors)
        self.assertGreaterEqual(len(found), 7)
        self.assertEqual(sorted(found - set(testgenesis.REAL_ROOTS)), [])
        self.assertFalse(set(testgenesis.REAL_ROOTS) & testgenesis.TEST_ROOTS)

    def test_ceremony_root_discovery_reads_reordered_json_and_jsonl(self):
        vectors = pathlib.Path(self.d, "vectors")
        cards = vectors / "card-ceremony-record"
        cards.mkdir(parents=True)
        roots = ["ab" * 32, "cd" * 32, "ef" * 32]
        (cards / "future.json").write_text(json.dumps({"record": {"root_entry": {"key": roots[0], "alg": "ed25519"}}}))
        (cards / "future.jsonl").write_text(json.dumps({"root": roots[1]}) + "\n"
                                           + json.dumps({"root_entry": {"key": roots[2], "alg": "ed25519"}}) + "\n")
        self.assertEqual(ceremony_roots(vectors), set(roots))

    def test_an_unknown_root_is_refused(self):
        self.refused("is not on the TEST allow-list", testgenesis.check_root, self.root)
        self.refused("is not on the TEST allow-list", self.generate, allow=testgenesis.TEST_ROOTS)
        self.assertFalse(os.path.lexists(self.out))
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(testgenesis.main(self.argv()), 1)
        self.assertIn("is not on the TEST allow-list", err.getvalue())
        self.assertFalse(os.path.lexists(self.out))

    def test_digit_first_node_id_is_refused_before_reading_the_root_key(self):
        cfg = site()
        cfg["boot_mesh"]["node_id"] = "1alder"
        with mock.patch.object(testgenesis, "read_root_private", wraps=testgenesis.read_root_private) as read_key:
            self.refused("node ID", self.generate, node_id="1alder", site=cfg)
            read_key.assert_not_called()
        self.assertFalse(os.path.lexists(self.out))

    def test_reserved_owner_node_id_is_refused_before_reading_the_root_key(self):
        cfg = site()
        cfg["boot_mesh"]["node_id"] = membership.OWNER
        with mock.patch.object(testgenesis, "read_root_private", wraps=testgenesis.read_root_private) as read_key:
            self.refused("reserved.*owner", self.generate, node_id=membership.OWNER, site=cfg)
            read_key.assert_not_called()
        self.assertFalse(os.path.lexists(self.out))
        self.assertEqual(self.generate()["node_id"], NODE)

    def test_a_site_whose_nts_names_cannot_be_resolved_is_refused_before_reading_the_root_key(self):
        """regalia-kms-r1s.14: enrol commit refuses such a site on the staging host (sitecfg.resolver), so testgenesis refuses
        it first, by name, before any key is read or any file written."""
        dns_less = [o for o in site()["outbound"] if o["name"] != "dns"]
        tcp_less = [o for o in site()["outbound"] if o["name"] != "dns-tcp"]
        for label, outbound, why in (("no dns entry", dns_less, r"time\.nts names .* by host name and outbound has no 'dns' entry"),
                                     ("no tcp/53", tcp_less, r"no tcp port 53 entry to the 'dns' server 203\.0\.113\.194/32")):
            with self.subTest(label):
                cfg = dict(site(), outbound=outbound)
                with mock.patch.object(testgenesis, "read_root_private", wraps=testgenesis.read_root_private) as read_key:
                    self.refused(why, self.generate, site=cfg)
                    read_key.assert_not_called()
                self.assertFalse(os.path.lexists(self.out))

    def test_generate_refuses_the_device_alias_too(self):
        with mock.patch.object(testgenesis, "read_root_private", wraps=testgenesis.read_root_private) as read_key:
            self.refused("--device", self.generate, device="/dev/mapper/root")
            read_key.assert_not_called()
        self.assertFalse(os.path.lexists(self.out))

    def test_the_private_key_must_be_the_named_roots_and_private(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        other = os.path.join(self.d, "other.pk8.pem")
        fd = os.open(other, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                               serialization.NoEncryption()))
        self.refused("is not the private key of --root-key", self.generate, root_pk8=other)
        os.chmod(self.pk8, 0o644)
        self.refused("mode 0600", self.generate)
        os.chmod(self.pk8, 0o600)
        link = os.path.join(self.d, "link.pem")
        os.symlink(self.pk8, link)
        self.refused("never read through a link", self.generate, root_pk8=link)
        self.assertFalse(os.path.lexists(self.out))

    def test_an_image_that_pins_another_root_is_refused(self):
        record = signed_record(self.root)
        record["initrd_review"]["root_key"] = hashlib.sha256(membership.canonical("ab" * 32)).hexdigest()
        self.refused("pins another membership root", self.generate, build_record=record)
        self.assertFalse(os.path.lexists(self.out))

    def test_an_image_whose_initrd_review_did_not_pass_is_refused(self):
        record = signed_record(self.root)
        record["initrd_review"].update(passed=False, findings=["usr/bin/sh is not in the inventory"])
        self.refused("initrd review did not pass \\(usr/bin/sh is not in the inventory\\)", self.generate, build_record=record)
        self.assertFalse(os.path.lexists(self.out))

    def test_the_pin_is_the_sha256_of_the_canonical_root_key_json_in_either_form(self):
        """uki.py hashes the --root-key file's bytes, canonical JSON membership.root_entries accepts: "<hex>" or ["<hex>"]."""
        for form in (self.root, [self.root]):
            with self.subTest(form=form):
                raw = membership.canonical(form)
                self.assertEqual(membership.root_entries(membership.load(raw)), [("ed25519", self.root)])
                record = signed_record(self.root)
                record["initrd_review"]["root_key"] = hashlib.sha256(raw).hexdigest()
                out = os.path.join(self.d, "form-%d" % isinstance(form, list))
                self.generate(out=out, build_record=record)
        self.assertIn(hashlib.sha256(b'"%s"' % self.root.encode()).hexdigest(), testgenesis.root_key_pins(self.root))
        for other in ([self.root, "ab" * 32], self.root + "\n", ["ab" * 32]):
            with self.subTest(other=other):
                record = signed_record(self.root)
                raw = other.encode() if isinstance(other, str) else membership.canonical(other)
                record["initrd_review"]["root_key"] = hashlib.sha256(raw).hexdigest()
                self.refused("pins another membership root", self.generate, out=os.path.join(self.d, "x"), build_record=record)

    def test_an_image_that_pins_no_root_is_refused(self):
        record = signed_record(self.root)
        record["initrd_review"]["root_key"] = None
        self.refused("pins no membership root", self.generate, build_record=record)
        self.assertFalse(os.path.lexists(self.out))


class Directory(Case):
    def test_output_validates_the_open_directory_before_changing_it(self):
        old_umask = os.umask(0o077)
        try:
            os.mkdir(self.out, 0o755)
        finally:
            os.umask(old_umask)
        os.chmod(self.out, 0o755)
        held = os.stat(self.out)
        real_fstat = os.fstat

        def foreign(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (held.st_dev, held.st_ino):
                return mock.Mock(st_mode=info.st_mode, st_uid=os.geteuid() + 1)
            return info

        with mock.patch.object(testgenesis.os, "fstat", side_effect=foreign):
            self.refused("not a directory of this user's", self.generate)
        self.assertEqual(os.listdir(self.out), [])
        self.assertEqual(stat.S_IMODE(os.stat(self.out).st_mode), 0o755)

    def test_discard_leaves_a_replacement_directory_alone(self):
        output = testgenesis.Output(self.out)
        self.addCleanup(output.close)
        output.write("TEST-probe", b"TEST")
        moved = self.out + "-moved"
        os.rename(self.out, moved)
        os.mkdir(self.out)
        self.assertEqual(output.discard(), ["."])
        self.assertEqual(os.listdir(self.out), [])
        self.assertEqual(os.listdir(moved), [])

    def test_readback_uses_the_open_output_after_a_path_swap(self):
        self.generate()
        fd = os.open(self.out, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        os.rename(self.out, self.out + "-moved")
        os.mkdir(self.out)
        testgenesis.verify_outputs(fd, self.root, NODE)
        self.assertEqual(os.listdir(self.out), [])

    def test_an_existing_directory_must_be_empty_and_is_made_private(self):
        os.mkdir(self.out, 0o755)
        os.chmod(self.out, 0o755)
        with open(os.path.join(self.out, "x"), "w") as f:
            f.write("x")
        self.refused("is not empty", self.generate)
        self.assertEqual(os.listdir(self.out), ["x"])
        os.unlink(os.path.join(self.out, "x"))
        self.generate()
        self.assertEqual(stat.S_IMODE(os.lstat(self.out).st_mode), 0o700)

    def test_a_link_is_refused(self):
        target = os.path.join(self.d, "elsewhere")
        os.mkdir(target)
        os.symlink(target, self.out)
        self.refused("not a directory of this user's", self.generate)
        self.assertEqual(os.listdir(target), [])

    def test_a_failure_after_writing_removes_what_the_run_wrote(self):
        def failing(*_):
            raise membership.Refused("a verifier refused")
        with mock.patch.object(testgenesis, "verify_outputs", failing):
            self.refused(r"a verifier refused; everything this run wrote under .* was removed", self.generate)
        self.assertFalse(os.path.lexists(self.out))                   # the run made it: gone with its TEST secrets
        os.mkdir(self.out, 0o755)                                      # the caller's own empty directory stays, empty
        with mock.patch.object(testgenesis, "verify_outputs", failing):
            self.refused("was removed", self.generate)
        self.assertEqual(os.listdir(self.out), [])
        os.rmdir(self.out)

    def test_an_interrupt_after_writing_removes_what_the_run_wrote_too(self):
        def interrupted(*_):
            raise KeyboardInterrupt
        with mock.patch.object(testgenesis, "verify_outputs", interrupted), self.assertRaises(KeyboardInterrupt):
            self.generate()
        self.assertFalse(os.path.lexists(self.out))

    def test_interrupted_cleanup_reports_leftovers_and_preserves_the_interrupt(self):
        real_unlink = os.unlink
        err = io.StringIO()
        interrupted = KeyboardInterrupt()

        def stuck(name, *args, **kwargs):
            if name == "TEST-lockout.value":
                raise PermissionError(13, "TEST cleanup denied")
            return real_unlink(name, *args, **kwargs)

        with mock.patch.object(testgenesis, "verify_outputs", side_effect=interrupted), \
                mock.patch.object(testgenesis.os, "unlink", side_effect=stuck), \
                redirect_stderr(err), self.assertRaises(KeyboardInterrupt) as caught:
            self.generate()
        self.assertIs(caught.exception, interrupted)
        self.assertIn("INCOMPLETE", err.getvalue())
        self.assertIn(self.out, err.getvalue())
        self.assertIn("TEST-lockout.value", err.getvalue())
        self.assertEqual(os.listdir(self.out), ["TEST-lockout.value"])

    def test_what_cannot_be_removed_is_named(self):
        def failing(*_):
            raise membership.Refused("a verifier refused")
        real_unlink = os.unlink

        def stuck(name, *a, **kw):
            if name == "TEST-lockout.value":
                raise PermissionError(1, "Operation not permitted")
            return real_unlink(name, *a, **kw)
        with mock.patch.object(testgenesis, "verify_outputs", failing), mock.patch.object(testgenesis.os, "unlink", stuck):
            self.refused(r"is INCOMPLETE and still holds TEST material this run could not remove \(TEST-lockout.value\)", self.generate)
        self.assertEqual(os.listdir(self.out), ["TEST-lockout.value"])

    def test_an_out_inside_a_git_checkout_is_refused(self):
        checkout = os.path.join(self.d, "checkout")
        os.makedirs(os.path.join(checkout, ".git"))
        os.makedirs(os.path.join(checkout, "sub"))
        for out in (os.path.join(checkout, "out"), os.path.join(checkout, "sub", "out")):
            with self.subTest(out=out):
                self.refused("is inside the git checkout", self.generate, out=out)
                self.assertFalse(os.path.lexists(out))
        worktree = os.path.join(self.d, "worktree")                    # a linked worktree's .git is a file
        os.makedirs(worktree)
        with open(os.path.join(worktree, ".git"), "w") as f:
            f.write("gitdir: /elsewhere\n")
        self.refused("is inside the git checkout", self.generate, out=os.path.join(worktree, "out"))
        if os.path.lexists(os.path.join(ROOT_DIR, ".git")):            # this repository itself, where it is a checkout
            self.refused("is inside the git checkout", self.generate, out=os.path.join(ROOT_DIR, "TEST-out"))
            self.assertFalse(os.path.lexists(os.path.join(ROOT_DIR, "TEST-out")))

    def test_names_never_leave_the_directory(self):
        os.mkdir(self.out)
        output = testgenesis.Output(self.out)
        self.addCleanup(output.close)
        for name in ("../TEST-x", "/tmp/TEST-x", "TEST-a/../../x", "TEST-a/b/c", "x", ".", ".."):
            with self.subTest(name=name):
                self.refused("is not a plain name|is not marked TEST", output.write, name, b"x")
        self.assertEqual(os.listdir(self.out), [])


class CommandLine(Case):
    def test_device_alias_is_refused_before_the_key_is_read(self):
        argv = self.argv()
        argv[argv.index("--device") + 1] = "/dev/mapper/root"
        err = io.StringIO()
        with mock.patch.object(testgenesis, "read_root_private") as read_key, redirect_stderr(err):
            rc = testgenesis.main(argv)
        self.assertEqual(rc, 1)
        self.assertIn("/dev/disk/by-uuid/", err.getvalue())
        read_key.assert_not_called()
        self.assertFalse(os.path.exists(self.out))

    def argv(self, out=None):
        record = pathlib.Path(self.d, "record.json")
        record_bytes = membership.canonical(signed_record(self.root))
        record.write_bytes(record_bytes)
        image = pathlib.Path(self.d, "image.efi")
        image.write_bytes(TEST_UKI)
        pcrs = os.path.join(self.d, "pcrs.json")
        with open(pcrs, "w") as f:
            json.dump(PCRS, f)
        return ["--root-key", self.root, "--root-pk8", self.pk8, "--out", out or self.out, "--node-id", NODE, "--site", "staging",
                "--host-ipv4", "192.0.2.10", "--prefix", "24", "--gateway", "192.0.2.1", "--nic-mac", "52:54:00:12:34:56",
                "--boot-address", "10.89.0.1", "--owner-underlay", "203.0.113.50", "--owner-address", "10.89.0.9",
                "--client-cidr", "198.51.100.0/24", "--monitoring-cidr", "203.0.113.128/32", "--admin-cidr", "203.0.113.0/28",
                "--audit", "203.0.113.192/32:tcp:6514", "--outbound", "dns=203.0.113.194/32:udp:53",
                "--outbound", "dns-tcp=203.0.113.194/32:tcp:53", "--nts", "nts.netnod.se=194.58.200.0/24", "--nts", "ptbtime1.ptb.de=192.53.103.0/24",
                "--uki", str(image), "--build-record", str(record), "--verified-record-sha256", uki.sha256(record_bytes),
                "--pcrs", pcrs, "--tpm-firmware-version", "2019102300163636", "--device", DEVICE,
                "--owner-recipient", TEST_RECIPIENTS[0], "--owner-recipient", TEST_RECIPIENTS[1]]

    def test_the_command_writes_what_generate_writes(self):
        out = io.StringIO()
        with mock.patch.object(testgenesis, "TEST_ROOTS", frozenset({self.root})), redirect_stdout(out):
            self.assertEqual(testgenesis.main(self.argv()), 0)
        self.assertIn("verified by the existing verifiers", out.getvalue())
        self.assertEqual(sitecfg.load(os.path.join(self.out, "TEST-site.json")), sitecfg.validate(site()))
        testgenesis.verify_outputs(self.out, self.root, NODE)

    def test_it_runs_by_path_under_python_I_from_another_directory(self):
        """python3 -I /abs/.../testgenesis.py: the checkout comes from the file, never the working directory, where a planted
        secrets.py and deploy/ package would otherwise be imported first."""
        elsewhere = os.path.join(self.d, "elsewhere")
        os.makedirs(os.path.join(elsewhere, "deploy", "baremetal"))
        for name in ("secrets.py", "deploy/__init__.py", "deploy/baremetal/__init__.py", "deploy/baremetal/membership.py"):
            with open(os.path.join(elsewhere, name), "w") as f:
                f.write("raise SystemExit('PLANTED %s WAS IMPORTED')\n" % name)
        script = os.path.join(ROOT_DIR, "deploy", "baremetal", "testgenesis.py")
        run = lambda argv: subprocess.run([sys.executable, "-I", script] + argv, cwd=elsewhere, capture_output=True, text=True,
                                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": elsewhere}, timeout=120)
        done = run(["--help"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("python3 -I %s" % os.path.realpath(script), done.stdout)
        done = run(self.argv(out=os.path.join(self.d, "by-path")))
        self.assertEqual(done.returncode, 1)
        self.assertIn("is not on the TEST allow-list", done.stderr)               # the guard ran: every import resolved
        self.assertNotIn("PLANTED", done.stdout + done.stderr)
        self.assertFalse(os.path.lexists(os.path.join(self.d, "by-path")))
        argv = self.argv(out=os.path.join(self.d, "by-path"))
        argv[argv.index("--root-key") + 1] = next(iter(testgenesis.REAL_ROOTS))
        done = run(argv)
        self.assertEqual(done.returncode, 1)
        self.assertIn("is a real or ceremony root", done.stderr)

    def test_the_pcrs_are_exactly_0_to_7(self):
        argv = self.argv()
        pcrs = argv[argv.index("--pcrs") + 1]
        for bad in (dict(PCRS, **{"11": "00" * 32}), {k: v for k, v in PCRS.items() if k != "7"}, dict(PCRS, **{"0": "XY" * 32})):
            with open(pcrs, "w") as f:
                json.dump(bad, f)
            err = io.StringIO()
            with mock.patch.object(testgenesis, "TEST_ROOTS", frozenset({self.root})), redirect_stderr(err):
                self.assertEqual(testgenesis.main(argv), 1)
            self.assertRegex(err.getvalue(), "PCRs 0-7|64 lowercase hex")
            self.assertFalse(os.path.lexists(self.out))

    def test_both_recipient_pairs_are_written_into_the_records(self):
        with mock.patch.object(testgenesis, "TEST_ROOTS", frozenset({self.root})), redirect_stdout(io.StringIO()):
            self.assertEqual(testgenesis.main(self.argv()), 0)
        record = self.load("TEST-ownerauth.record.json")["record"]
        self.assertEqual(record["yk_recipients"], [{"primary": "A" * 40, "subkey": "B" * 40}, {"primary": "C" * 40, "subkey": "D" * 40}])
        self.assertEqual(pathlib.Path(self.out, "TEST-owner-recipients.txt").read_text().splitlines(), ["B" * 40, "D" * 40])

    def test_missing_or_duplicate_recipient_pairs_are_refused(self):
        argv = self.argv()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            testgenesis.main(argv[:-4])
        self.assertEqual(caught.exception.code, 2)
        for args, reason in ((argv[:-2], "give --owner-recipient twice"),
                             (argv[:-1] + [TEST_RECIPIENTS[0]], "fingerprints must be distinct")):
            with self.subTest(reason=reason):
                self.assert_cli_refuses_before_key_read(args, reason)

    def test_record_edited_after_uki_verification_is_refused(self):
        argv = self.argv()
        record_path = pathlib.Path(argv[argv.index("--build-record") + 1])
        edited = signed_record(self.root)
        edited["pcr11"]["system"] = h("PCR 11 from a different image")
        # The edited record still names the same UKI digest and passes the record schema.
        record_path.write_bytes(membership.canonical(edited))
        self.assertEqual(uki.load_record(record_path.read_bytes(), signed=True), edited)
        self.assert_cli_refuses_before_key_read(argv, "differs from the verified UKI build record")

    def test_a_different_uki_is_refused_even_with_the_verified_record(self):
        argv = self.argv()
        pathlib.Path(argv[argv.index("--uki") + 1]).write_bytes(b"other image")
        self.assert_cli_refuses_before_key_read(argv, "differs from the image named by the verified build record")

    def assert_cli_refuses_before_key_read(self, argv, message):
        err = io.StringIO()
        with mock.patch.object(testgenesis, "TEST_ROOTS", frozenset({self.root})), \
                mock.patch.object(testgenesis, "read_root_private") as read_key, redirect_stderr(err):
            self.assertEqual(testgenesis.main(argv), 1)
        self.assertIn(message, err.getvalue())
        read_key.assert_not_called()
        self.assertFalse(os.path.lexists(self.out))


class StagingRunbook(unittest.TestCase):
    def test_node_identity_and_pcr_survey_precede_genesis(self):
        readme = pathlib.Path(ROOT_DIR, "deploy", "baremetal", "README.md").read_text(encoding="utf-8")
        identity = readme.split("### Node identity", 1)[1].split("### Generate the TEST bundle", 1)[0]
        commands = ("enrol init", "enrol challenge", "enrol activate", "enrol entry")
        self.assertEqual(list(map(identity.index, commands)), sorted(map(identity.index, commands)))
        self.assertIn("/sys/class/tpm/tpm0/pcr-sha256/", identity)
        self.assertIn(".tpm_firmware_version", identity)
        self.assertIn("--node \"$BUNDLE\" \"$KEEP\" \"$ACTIVATION\"", readme.split("### Sign genesis", 1)[1])

    def test_owner_contribution_and_boot_mesh_commands_are_ordered(self):
        readme = pathlib.Path(ROOT_DIR, "deploy", "baremetal", "README.md").read_text(encoding="utf-8")
        staging = readme.split("### Approve the enrolled ESP measurements", 1)[1]
        commands = ("deploy.baremetal.enrol paths", "deploy.baremetal.owner contribute", "bootnet.owner_wg_conf",
                    "wg setconf", "deploy.baremetal.owner unlock")
        self.assertEqual(list(map(staging.index, commands)), sorted(map(staging.index, commands)))
        for flag in ("--envelope-out", "--wrapped-out", "--contribution-fd 3", "--listen", "--module", "--serial", "--key-id"):
            self.assertIn(flag, staging)
        self.assertIn('gpg --homedir "$TEST_DECRYPT_HOME" --decrypt', staging)

    def test_finalize_uses_a_trusted_console_checkout_and_root_scratch(self):
        readme = pathlib.Path(ROOT_DIR, "deploy", "baremetal", "README.md").read_text(encoding="utf-8")
        console = readme.split("From the trusted enrollment console", 1)[1].split("Transfer the resulting document", 1)[0]
        setup, commands = console.split("```bash", 1)
        for variable in ("REGALIA_CHECKOUT", "CHAIN", "ROOT", "BOOTSTRAP_INPUTS", "ENROLMENT_RECORD", "LIVE_ESP"):
            self.assertIn("`" + variable + "`", setup)
        self.assertIn('CHECK=$(sudo mktemp -d', commands)
        self.assertIn('sudo python3 -I "$REGALIA_CHECKOUT/deploy/baremetal/testgenesis.py" finalize', commands)
        self.assertIn('sudo sha256sum "$new"', commands)

    def test_signing_recovery_covers_an_already_saved_envelope(self):
        readme = pathlib.Path(ROOT_DIR, "deploy", "baremetal", "README.md").read_text(encoding="utf-8")
        signing = readme.split("If `manifest sign` reports a recorded signature", 1)[1].split("\n### ", 1)[0]
        recovery = next((p for p in signing.split("\n\n") if "`--chain-out`" in p), "")
        self.assertIn("`$SIGNED`", recovery)
        self.assertIn("audit", recovery)
        self.assertIn("`manifest verify`", recovery)
        self.assertIn("Do not sign", recovery)

    def test_staging_uki_verification_uses_the_default_initrd_inventory(self):
        readme = pathlib.Path(ROOT_DIR, "deploy", "baremetal", "README.md").read_text(encoding="utf-8")
        verify = readme.split("### Verify the staging UKI before generation", 1)[1].split("\n### ", 1)[0]
        self.assertIn("default initrd inventory", verify)
        self.assertNotIn("--initrd-inventory", verify.split("```bash", 1)[1].split("```", 1)[0])

    def test_first_staging_enrolment_uses_bootstrap_and_recovers_an_old_marker(self):
        readme = pathlib.Path(ROOT_DIR, "deploy", "baremetal", "README.md").read_text(encoding="utf-8")
        staging = readme.split("### Approve the enrolled ESP measurements", 1)[1]
        self.assertIn("enrol commit --bootstrap", staging)
        self.assertIn("restore-pending", staging)
        prepare, commit = staging.split("deploy.baremetal.enrol commit --bootstrap", 1)
        self.assertRegex(prepare, r'tpm-lockout\.sh --set < "[^"]*/TEST-lockout\.value"')
        self.assertRegex(prepare, r'(?s)deploy\.baremetal\.enrol ownerauth\b.*--record "[^"]*/TEST-ownerauth\.record\.json"\s*< "[^"]*/TEST-ownerauth-[^"]+\.value"')
        self.assertRegex(commit.split("```", 1)[0],
                         r'--ownerauth "[^"]*/TEST-ownerauth\.record\.json"\s*< "[^"]*/TEST-ownerauth-[^"]+\.value"')
        blocks = re.findall(r"```bash\n(.*?)```", staging, re.S)
        setup, = [b for b in blocks if "deploy.baremetal.enrol ownerauth --node-id" in b]
        retry, = [b for b in blocks if "deploy.baremetal.enrol commit --bootstrap" in b]
        self.assertIn("set -eu", setup)
        self.assertIn("set -eu", retry)
        self.assertNotIn("enrol ownerauth --node-id", retry)
        self.assertIn("retry only the commit block", staging)

    def test_testgenesis_command_uses_the_enrolment_device(self):
        readme = pathlib.Path(ROOT_DIR, "deploy", "baremetal", "README.md").read_text(encoding="utf-8")
        example = readme.split("### Generate the TEST bundle\n\n", 1)[1].split("Then run `testgenesis.py`:\n\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(re.findall(r"\s--device\s+(\S+)", example), ['"/dev/disk/by-uuid/$LUKS_UUID"'])


class EnrolledMeasurements(Case):
    def setUp(self):
        super().setUp()
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        self.generate()
        self.bootstrap = self.load("TEST-measurements.json")
        self.site_cred = pathlib.Path(self.out, "TEST-regalia.site.cred").read_bytes()
        self.ak = ec.generate_private_key(ec.SECP256R1())
        point = self.ak.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.ak_public = attestation.ak_public(point[1:33], point[33:])
        self.ak_name = attest.ak_identity(self.ak_public)[0]
        self.signer = attest.qualified_name(bytes.fromhex(attestation.EK_NAME), self.ak_name)
        self.node = dict(single.one(), node_id=NODE, ek_name=attestation.EK_NAME, ak_name=self.ak_name.hex())
        self.tip = single.single5(1, "", nodes=[self.node], nid=NODE, policy_version=measurements.version(self.bootstrap))
        self.root_key = serialization.load_pem_private_key(pathlib.Path(self.pk8).read_bytes(), password=None)
        self.chain = [self.sign_manifest(self.tip)]
        self.esp = pathlib.Path(self.d, "esp")
        self.credential_dir = self.esp / espcreds.DIRECTORY
        self.credential_dir.mkdir(parents=True)
        (self.credential_dir / "regalia.unlock-local.cred").write_bytes(b"TEST sealed local contribution")
        (self.credential_dir / "regalia.wg-boot-key.cred").write_bytes(b"TEST sealed boot key")
        anchor = mock.Mock(MAX_JUMP=1)
        anchor.value.return_value = anchor.verify.return_value = 1
        enrol.render_credentials(mock.Mock(), self.esp, sitecfg.validate(site()), self.chain, self.root, anchor, device=DEVICE)
        esp_record = enrol.record_credentials(mock.Mock(), self.esp)
        self.credentials = uki.credential_files(self.esp)
        self.assertEqual(self.credentials["regalia.site.cred"], self.site_cred)
        self.entry = dict(
            schema=enrol.RECORD_SCHEMA, node_id=NODE, epoch=1, manifest_digest=membership.digest(self.tip),
            root_fingerprint=enrol.fingerprint(self.root), ek_name=self.node["ek_name"], ak_name=self.node["ak_name"],
            ak_public=self.ak_public.hex(), wg_service_pub=self.public_b64("wg_service_pub"),
            wg_boot_pub=self.public_b64("wg_boot_pub"), nv={}, espcreds=esp_record,
            peers=[], paths=[{"peer": membership.OWNER, "path_epoch": 1, "keyslot": 1}],
            tool="TEST", at="2026-01-01T00:00:00Z",
        )

    def sign_manifest(self, tip):
        signature = self.root_key.sign(membership.DOMAIN + membership.canonical(tip))
        return {"manifest": tip, "signature": {"signer": "root", "key": self.root, "sig": signature.hex()}}

    def public_b64(self, name):
        return base64.b64encode(bytes.fromhex(self.node[name])).decode()

    def sign_quote(self, qualifying_data, values):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        data = attestation.quote(qualifying_data, self.signer, pcrs=sorted(map(int, values)),
                                 digest=attest.expected_pcr_digest(values))
        return data, self.ak.sign(data, ec.ECDSA(hashes.SHA256()))

    def signed_record(self, entry=None):
        entry = self.entry if entry is None else entry
        qualifying = attest.record_qualifying(membership.canonical(entry))
        data, signature = self.sign_quote(qualifying, attest.values(self.bootstrap["nodes"][NODE]["accepted"][0], "system"))
        return {"record": entry, "quote": data.hex(), "signature": signature.hex()}

    def finalize(self, record):
        return testgenesis.enrolled_measurements(self.root, self.bootstrap, self.site_cred, self.chain, record,
                                                 live_esp=self.esp, allow={self.root})

    def finalize_args(self, record):
        pathlib.Path(self.d, "chain.json").write_bytes(membership.canonical(self.chain))
        pathlib.Path(self.d, "enrolment.json").write_bytes(membership.canonical(record))
        out = pathlib.Path(self.d, "TEST-enrolled-measurements.json")
        argv = ["finalize", "--root-key", self.root, "--bundle", self.out,
                "--chain", os.path.join(self.d, "chain.json"), "--enrolment-record", os.path.join(self.d, "enrolment.json"),
                "--out", str(out), "--esp", str(self.esp)]
        return argv, out

    def test_post_enrolment_set_measures_all_three_credentials(self):
        argv, out = self.finalize_args(self.signed_record())
        with mock.patch.object(testgenesis, "TEST_ROOTS", frozenset({self.root})), redirect_stdout(io.StringIO()):
            self.assertEqual(testgenesis.main(argv), 0)
        updated = measurements.load(out.read_bytes())
        current = self.bootstrap["nodes"][NODE]["accepted"][0]
        enrolled, = updated["nodes"][NODE]["accepted"]
        self.assertEqual(enrolled["pcrs"]["12"], espcreds.pcr12(self.credentials))
        self.assertEqual(enrolled["pcrs"], dict(current["pcrs"], **{"12": espcreds.pcr12(self.credentials)}))
        self.assertEqual(attest.selection(enrolled), list(bootcreds.UNLOCK_PCRS))
        self.assertEqual(measurements.transition(self.bootstrap, updated, emergency=True), "replace-without-overlap")
        self.assertEqual(self.load("TEST-measurements.json"), self.bootstrap)

    def test_a_v6_tip_is_not_finalized_until_its_root_volume_is_compared(self):
        """regalia-kms-8uuc: finalization does not look at the live disk's header, so it says so and stops, rather than pass a
        root_volume nobody compared. The same tip under v5 is the control."""
        from tests.test_baremetal_membership_v6 import SCHEMA_V6, volume

        self.finalize(self.signed_record())
        self.tip = dict(self.tip, schema=SCHEMA_V6, nodes=[dict(self.node, root_volume=volume(0))])
        self.chain = [self.sign_manifest(self.tip)]
        record = self.signed_record(dict(self.entry, manifest_digest=membership.digest(self.tip)))
        with self.assertRaisesRegex(testgenesis.Refused, "names a root_volume for %s, and its comparison with this host's disk is "
                                    "not built yet" % NODE):
            self.finalize(record)

    def verify_boot_quote(self, verifier, epoch, entry):
        nonce = verifier.nonce(NODE)
        expected = attest.values(entry, "initrd")
        values = {str(pcr): expected[str(pcr)] for pcr in bootcreds.UNLOCK_PCRS}
        session, key = b"S" * 32, b"TEST ephemeral key"
        data, signature = self.sign_quote(attest.qualifying_data(NODE, epoch, session, key, nonce), values)
        verifier.verify(NODE, epoch, session, key, nonce, data, signature, phase="initrd", pcr_values=values)

    def test_site_only_set_refuses_the_enrolled_nodes_quote(self):
        updated = self.finalize(self.signed_record())
        verifier = ownerunlock.verifier(self.tip, self.bootstrap, os.path.join(self.d, "attest.json"))
        verifier.adopt(NODE, self.ak_public, self.node["ak_name"])
        with self.assertRaisesRegex(attest.Refused, "quoted PCR digest is not the expected PCR values.*PCR 12"):
            self.verify_boot_quote(verifier, 1, measurements.target(updated, NODE))

    def test_epoch_two_owner_verifier_refuses_bootstrap_quote(self):
        updated = self.finalize(self.signed_record())
        state_path = pathlib.Path(self.d, "attest.json")
        ownerunlock.verifier(self.tip, self.bootstrap, str(state_path)).adopt(NODE, self.ak_public, self.node["ak_name"])
        candidate = dict(self.tip, epoch=2, prev_digest=membership.digest(self.tip), policy_version=measurements.version(updated))
        step = {"old": self.bootstrap, "new": updated, "states": {membership.OWNER: membership.load(state_path.read_bytes())},
                "emergency": True, "locked_out": [NODE]}
        self.assertEqual(manifest.measurement_step(self.tip, candidate, step),
                         {"transition": "replace-without-overlap", "locked_out": [NODE]})
        tip = manifest.verify_chain(self.chain + [self.sign_manifest(candidate)], self.root)
        verifier = ownerunlock.verifier(tip, updated, str(state_path))
        with self.assertRaisesRegex(attest.Refused, "quoted PCR digest is not the expected PCR values.*PCR 12"):
            self.verify_boot_quote(verifier, 2, measurements.target(self.bootstrap, NODE))
        self.verify_boot_quote(verifier, 2, measurements.target(updated, NODE))

    def test_owner_verifier_refuses_a_set_with_a_pcr_the_initrd_does_not_quote(self):
        document = self.finalize(self.signed_record())
        entry = measurements.target(document, NODE)
        entry["pcrs"]["0"] = PCRS["0"]
        tip = dict(self.tip, policy_version=measurements.version(document))
        verifier = ownerunlock.verifier(tip, document, os.path.join(self.d, "attest.json"))
        verifier.adopt(NODE, self.ak_public, self.node["ak_name"])
        with self.assertRaisesRegex(attest.Refused, "the quote covers PCRs"):
            self.verify_boot_quote(verifier, 1, entry)

    def test_resigned_record_with_extra_credential_is_refused(self):
        (self.credential_dir / "extra.cred").write_bytes(b"extra TEST credential")
        record = dict(self.entry, espcreds=espcreds.record(uki.credential_files(self.esp)))
        self.refused("exactly the three enrolled ESP credentials", self.finalize, self.signed_record(record))

    def test_resigned_record_missing_one_credential_is_refused(self):
        (self.credential_dir / "regalia.wg-boot-key.cred").unlink()
        record = dict(self.entry, espcreds=espcreds.record(uki.credential_files(self.esp)))
        self.refused("exactly the three enrolled ESP credentials", self.finalize, self.signed_record(record))

    def test_finalize_refuses_a_live_esp_changed_since_enrolment(self):
        argv, out = self.finalize_args(self.signed_record())
        path = self.credential_dir / "regalia.wg-boot-key.cred"
        path.write_bytes(b"x" * len(path.read_bytes()))  # same names and sizes, different measured bytes
        err = io.StringIO()
        with mock.patch.object(testgenesis, "TEST_ROOTS", frozenset({self.root})), redirect_stderr(err):
            self.assertEqual(testgenesis.main(argv), 1)
        self.assertIn("live ESP credentials differ from the signed enrolment record", err.getvalue())
        self.assertFalse(out.exists())

    def test_finalize_requires_a_live_esp_path(self):
        argv, out = self.finalize_args(self.signed_record())
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            testgenesis.main(argv[:-2])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("required: --esp", err.getvalue())
        self.assertFalse(out.exists())

    def test_a_site_only_or_changed_enrolment_record_is_refused(self):
        site_only = dict(self.entry, espcreds=espcreds.record({"regalia.site.cred": self.site_cred}))
        self.refused("exactly the three enrolled ESP credentials", self.finalize, self.signed_record(site_only))
        changed = self.signed_record()
        changed["record"] = dict(self.entry, espcreds=dict(self.entry["espcreds"], pcr12="42" * 32))
        with self.assertRaisesRegex(attest.Refused, "does not sign this document"):
            self.finalize(changed)


Guard.argv = CommandLine.argv


if __name__ == "__main__":
    unittest.main()
