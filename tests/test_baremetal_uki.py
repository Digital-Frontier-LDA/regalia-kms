"""deploy/baremetal/uki.py: the boot image's build record and its signatures (#57).

ukify, systemd-measure and sbsign are stand-ins here (FakeTools): they build a PE file with the same
sections, predict PCR 11 by this file's own arithmetic, and sign with the real OpenSSL. The parser, the
PCR 11 and policy arithmetic, the signature check and every refusal are the module's own, and the PCR 11
vectors below come from the real systemd-measure. e2e/uki-build.sh runs the same paths with the real tools.
"""
import base64
import contextlib
import errno
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from deploy.baremetal import attest, bootpins, debverify, espcreds, measurements, uki
from deploy.baremetal import membership as m

# `systemd-measure calculate` (257.13-1~deb13u1) over sections whose content is their own name
# ("linux", "osrel", ...), SHA-256 bank: with a .ucode section and without.
VECTOR = {True: {"initrd": "7b5976f87e32c892f7cae4109e05bd6208f55c2fa5b080ebbbb43eeadd073b4f",
                 "system": "b7fa42712c1e4cb9d8223d8d89831ba4537537a259b9edb710a3012715fd6f8d"},
          False: {"initrd": "ac463d575d224c58bb363afdf453f02b4d34af072eb207d4bc77c1ae569559b5",
                  "system": "68e287b94b30ed915281094bd86aa925d2d74b8ff9bcc52aaca026d91d860770"}}
# a "pol" that systemd-measure 257.13 wrote for this PCR 11 value
POLICY = ("132ab7e17a991bf12b108008052ca9c0c876f8a8c542f2d22eac1590a72105f4", "755f8cc34513bda797481e72388e539a2e83746b27d8186844fcf544fe9d8c0d")
TRAILER = b"\0SECURE-BOOT-SIGNATURE"
# the /usr the image runs (#61 K61V-3): build-rootfs.sh's record, and the words uki.py adds from it to --cmdline's, with
# the /var mount (K61V-4)
USRHASH = hashlib.sha256(b"the TEST /usr image").hexdigest()
VAR_MOUNT = "systemd.mount-extra=/dev/mapper/root:/var:ext4:x-initrd.mount,x-systemd.device-timeout=0,nodev,nosuid,noexec"
VERITY = "root=tmpfs usrhash=%s systemd.verity_usr_options=panic-on-corruption %s" % (USRHASH, VAR_MOUNT)
BASE = "quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0"
# the production CN (of a role) that follows a first CN=TEST in the escaping tests. Kept apart from it: written as one
# literal, the subject reads as a credential to the secret scanner (.gitleaks.toml: compose, never allowlist)
PRODUCTION_CN = ",CN=regalia-kms %s key"
# ... and the TEST CN (of a role) that follows a first, production CN, kept apart from it for the same reason
TEST_CN = ",CN=TEST %s key"


def uuid(half):
    return "-".join((half[:8], half[8:12], half[12:16], half[16:20], half[20:]))


def usr_record(roothash=USRHASH, variant=None, **usr):
    """build-rootfs.sh's rootfs-build.json, the fields uki.py reads: "usr", its root hash and the PARTUUIDs its
    halves, and the variant the build says (build-rootfs.sh --variant: its record's "variant")."""
    fields = {"roothash": roothash, "usr_partuuid": uuid(roothash[:32]), "usr_verity_partuuid": uuid(roothash[32:])}
    fields.update(usr)
    record = {"schema": "regalia.rootfs-build/v1", "commit": "ab" * 20, "usr": fields}
    if variant is not None:
        record["variant"] = variant
    return json.dumps(record).encode()


def pe(sections, virtual=None, addresses=None, size_of_image=None):
    """A PE file with these sections, as ukify lays them out: raw data padded to 512 bytes, each section at
    its own page-aligned virtual address, SizeOfImage covering them all."""
    header = bytearray(0x40)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3c, 0x40)
    optional = bytearray(112)
    struct.pack_into("<H", optional, 0, 0x20b)                                   # PE32+
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, len(optional), 0)
    table, body, offset = b"", b"", (0x40 + len(coff) + len(optional) + 40 * len(sections) + 511) // 512 * 512
    address = 0x1000
    for name, data in sections:
        raw = data + bytes(-len(data) % 512)
        size = (virtual or {}).get(name, len(data))
        at = (addresses or {}).get(name, address)
        table += name.encode().ljust(8, b"\0") + struct.pack("<IIII", size, at, len(raw), offset + len(body)) + bytes(16)
        body += raw
        address = at + (max(size, 1) + 0xfff) // 0x1000 * 0x1000
    struct.pack_into("<I", optional, 56, size_of_image if size_of_image is not None else address)
    head = bytes(header) + coff + bytes(optional) + table
    return head + bytes(offset - len(head)) + body


def predicted(parts, path):
    """PCR 11, by this test's own arithmetic (not the module's function)."""
    value = bytes(32)
    for name in ("linux", "osrel", "cmdline", "initrd", "ucode", "uname", "sbat", "pcrpkey"):
        if name in parts:
            for item in (b"." + name.encode() + b"\0", parts[name]):
                value = hashlib.sha256(value + hashlib.sha256(item).digest()).digest()
    for phase in path.split(":"):
        value = hashlib.sha256(value + hashlib.sha256(phase.encode()).digest()).digest()
    return value.hex()


class FakeTools:
    """ukify, systemd-measure, sbsign and sbverify as uki.py calls them; OpenSSL is the real one."""

    def __init__(self):
        self.calls, self.tamper, self.envs, self.on_ukify, self.passed = [], {}, [], None, []

    def __call__(self, argv, capture_output=True, input=None, env=None, pass_fds=()):
        self.calls.append(list(argv))
        self.passed.append((os.path.basename(argv[0]), tuple(pass_fds)))
        self.pass_fds = tuple(pass_fds)          # what the tool was handed: an offline key's descriptor (ADR-0002 D28)
        self.envs.append((os.path.basename(argv[0]), argv[1] if len(argv) > 1 else "", env))
        tool = os.path.basename(argv[0])
        if tool == "keyctl":
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if tool == "openssl":
            return subprocess.run(argv, capture_output=True, input=input)
        ok = lambda out=b"": subprocess.CompletedProcess(argv, 0, out, b"")
        if "--version" in argv:
            return ok(("%s 257 (stand-in)\nmore" % tool).encode())
        return getattr(self, tool.replace("-", "_"))(argv, ok)

    @staticmethod
    def options(argv):
        out, i = {}, 0
        while i < len(argv):
            if argv[i].startswith("--") and "=" in argv[i]:
                key, value = argv[i].split("=", 1)
                out.setdefault(key, []).append(value)
            elif argv[i].startswith("--") and i + 1 < len(argv):
                out.setdefault(argv[i], []).append(argv[i + 1])
                i += 1
            i += 1
        return out

    def ukify(self, argv, ok):
        o = self.options(argv[2:])
        slurp = uki.read
        # the stub's code is the --stub file's bytes: a stub that changes is seen in the image, as on a real build
        if self.on_ukify:
            self.on_ukify(o)
        sections = [(".text", slurp(o["--stub"][0])), (".sbat", b"sbat,1,stand-in"), (".sdmagic", b"magic"),
                    (".osrel", slurp(o["--os-release"][0][1:])), (".cmdline", o["--cmdline"][0].encode() + self.tamper.get("cmdline", b"")),
                    (".uname", o["--uname"][0].encode()), (".pcrpkey", slurp(o["--pcrpkey"][0])),
                    (".linux", slurp(o["--linux"][0])), (".initrd", slurp(o["--initrd"][0]) + self.tamper.get("initrd", b""))]
        if "--microcode" in o:
            sections.append((".ucode", slurp(o["--microcode"][0])))
        sections += self.tamper.get("extra", [])
        if "--section" in o:
            name, path = o["--section"][0].split(":@")
            sections.append((name, self.tamper.get("attach-pcrsig", slurp(path))))
            if "attach-text" in self.tamper:
                sections = [(n, self.tamper["attach-text"] if n == ".text" else d) for n, d in sections]
            if "attach" in self.tamper:
                sections = [(n, d + self.tamper["attach"] if n == ".initrd" else d) for n, d in sections]
        with open(o["--output"][0], "wb") as f:
            f.write(pe(sections) + self.tamper.get("trailing", b""))
        return ok()

    def systemd_measure(self, argv, ok):
        o = self.options(argv[2:])
        names = {"--linux": "linux", "--osrel": "osrel", "--cmdline": "cmdline", "--initrd": "initrd", "--ucode": "ucode", "--uname": "uname",
                 "--sbat": "sbat", "--pcrpkey": "pcrpkey"}
        parts = {names[k]: uki.read(v[0]) for k, v in o.items() if k in names}
        if argv[1] == "calculate":
            return ok(json.dumps({"sha256": [{"phase": p, "pcr": 11, "hash": self.tamper.get("calculate", predicted(parts, p))} for p in o["--phase"]]}).encode())
        value = self.tamper.get("sign-value", predicted(parts, o["--phase"][0]))
        policy = uki.policy_digest(value)
        key = self.tamper.get("sign-key", o["--private-key"][0])
        fingerprint, _ = uki.public_key(uki.read(self.tamper.get("sign-cert", o["--certificate"][0])), "a certificate")
        signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=bytes.fromhex(policy), capture_output=True, check=True,
                                   pass_fds=self.pass_fds).stdout
        document = json.loads(uki.read(o["--append"][0])) if "--append" in o else {"sha256": []}
        document["sha256"].append({"pcrs": self.tamper.get("sign-pcrs", [11]), "pkfp": fingerprint, "pol": policy, "sig": base64.b64encode(signature).decode()})
        return ok(json.dumps(document).encode())

    def sbsign(self, argv, ok):
        o = self.options(argv[1:-1])
        data = uki.read(argv[-1])
        if "sbsign" in self.tamper:
            data = data.replace(b"an initrd", self.tamper["sbsign"])
        with open(o["--output"][0], "wb") as f:
            f.write(data + TRAILER)
        return ok()

    def sbverify(self, argv, ok):
        good = uki.read(argv[-1]).endswith(TRAILER)
        return ok() if good else subprocess.CompletedProcess(argv, 1, b"", b"Signature verification failed")


KEYS = None


def write_inventory(data, directory):
    """The inventory of `data`, written where the review reads it: what a reviewed pull request would hold."""
    path = os.path.join(directory, "inventory-%s.txt" % hashlib.sha256(data).hexdigest()[:12])
    with open(path, "w") as f:
        f.write("\n".join(uki.initrd_inventory_lines(data)) + "\n")
    return path


def setUpModule():
    """The signing keys, once for the module: three, a fourth, one too large and one that is not RSA. The
    fixture's build is a production one, and uki.py sign refuses a TEST certificate on it (regalia-kms-kk0p):
    the fixture's certificates carry production subjects, and the three roles' keys are made a second time with
    the staging build's TEST subjects ("CN=TEST <role> key, not for production"), for the refusal tests. And the
    inventory the fixture's initrd is reviewed against, in place of the reviewed image's (#198)."""
    global KEYS
    KEYS = tempfile.mkdtemp()
    unittest.addModuleCleanup(shutil.rmtree, KEYS, True)
    patcher = mock.patch.object(uki, "INVENTORY", write_inventory(unlock_initrd(), KEYS))
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
    run = lambda *argv: subprocess.run(["openssl", *argv], check=True, capture_output=True)
    for name, bits in (("initrd", 2048), ("system", 2048), ("secure_boot", 2048), ("other", 2048), ("big", 3072)):
        key = os.path.join(KEYS, name)
        run("genrsa", "-out", key + ".key", str(bits))
        run("rsa", "-in", key + ".key", "-pubout", "-out", key + ".pub")
        run("req", "-new", "-x509", "-key", key + ".key", "-out", key + ".crt", "-subj", "/CN=regalia-kms %s key/" % name, "-days", "30")
        if name in ("initrd", "system", "secure_boot"):
            run("req", "-new", "-x509", "-key", key + ".key", "-out", key + ".test.crt", "-subj", "/CN=TEST %s key, not for production/" % name, "-days", "30")
    run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", os.path.join(KEYS, "ec.key"))
    run("pkey", "-in", os.path.join(KEYS, "ec.key"), "-pubout", "-out", os.path.join(KEYS, "ec.pub"))


def newc(entries):
    """A cpio newc archive of `entries`: [(name, mode, data)], a link's data its target."""
    out, ino = b"", 1
    for name, mode, data in list(entries) + [("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        head = b"070701" + b"".join(b"%08x" % v for v in (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0))
        out += head + raw
        out += b"\0" * (-len(out) % 4) + data
        out += b"\0" * (-len(out) % 4)
        ino += 1
    return out


CLIENT = b"\x7fELF regalia-unlock"          # the stand-in client binary, as the build compiled it
# the membership root the initrd trusts (#156): the fixed test root of tests/vectors/highwater-v1.json, its
# canonical file (the JSON string, quotes included, no newline), as the build is given it
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "highwater-v1.json")) as _f:
    ROOT_KEY = m.canonical(json.load(_f)["root_public"])
INITRD = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy", "baremetal", "initrd")


def unlock_initrd(change=None, drop=()):
    """An initrd that passes the review (#198): the module's crypttab, this repository's units and script, the
    client, its enable link, and links for merged /usr. `change`: {path: (mode, data)} to add or replace;
    `drop`: paths to leave out. It carries the text "an initrd", which the stand-in tools look for."""
    def mine(*parts):
        with open(os.path.join(INITRD, *parts), "rb") as f:
            return f.read()
    files = {"bin": (0o120777, b"usr/bin"), "lib": (0o120777, b"usr/lib"), "usr/bin/sh": (0o100755, b"\x7fELF sh"),
             "usr/bin/regalia-unlock": (0o100755, CLIENT), "usr/bin/ip": (0o100755, b"\x7fELF"),
             "usr/bin/wg": (0o100755, b"\x7fELF"), "usr/bin/nft": (0o100755, b"\x7fELF"), "usr/bin/sed": (0o100755, b"\x7fELF"),
             "etc/crypttab": (0o100644, mine("dracut", "90regalia-unlock", "crypttab")),
             "etc/cmdline.d/10-quiet.conf": (0o100644, b"quiet rd.shell=0\n"),
             "usr/lib/regalia/wg-boot": (0o100755, mine("wg-boot")), "etc/marker": (0o100644, b"an initrd"),
             uki.ROOT_KEY_PATH: (0o100644, ROOT_KEY),
             uki.FIREWALL_MODULES_LOAD[0]: (0o100644, uki.FIREWALL_MODULES_LOAD[1]),
             uki.FILESYSTEM_MODULES_LOAD[0]: (0o100644, uki.FILESYSTEM_MODULES_LOAD[1])}
    for unit in uki.UNLOCK_UNITS:
        files["usr/lib/systemd/system/" + unit] = (0o100644, mine(unit))
    for link, target in uki.UNLOCK_ENABLED.items():
        files[link] = (0o120777, target.encode())
    for link, target in uki.UNLOCK_GENERATORS.items():
        files[link] = (0o120777, target.encode())
    files.update(change or {})
    return newc([(n, mode, data) for n, (mode, data) in sorted(files.items()) if n not in drop])

class FakeCheckout:
    """The signer's checkout as uki.Checkout reads it (#266), for the fixtures: a commit, a clean tree, and the files
    build-initrd.sh records with their SHA-256. Patched in for uki.Checkout by Case: no command can reach it."""
    COMMIT = "ab" * 20
    FILES = {uki.BUILDER: "11" * 32, "go.mod": "22" * 32, "deploy/baremetal/uki.py": "33" * 32}

    def __init__(self, commit=COMMIT, files=None, clean=True, go="go1.26.6", config=()):
        self.commit, self.files, self.is_clean = commit, dict(FakeCheckout.FILES if files is None else files), clean
        self.go, self.config = go, config

    def check_config(self):
        m.require(not self.config, "this checkout's git configuration sets %s, which a clone does not" % ", ".join(self.config))

    def go_release(self):
        return self.go

    def head(self):
        return self.commit

    def clean(self):
        return self.is_clean

    def sha256(self, path):
        m.require(path in self.files, "%s is not a file of this checkout" % path)
        return self.files[path]

    def builder_files(self):
        return sorted(self.files)


class Case(unittest.TestCase):
    UNAME = "6.12.41+deb13-amd64"

    @staticmethod
    def key(name, kind):
        return os.path.join(KEYS, "%s.%s" % (name, kind))

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        patcher = mock.patch.object(uki, "Checkout", FakeCheckout)        # #266: the fixtures' checkout
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tools = FakeTools()
        self.inputs = {}
        for name, content in (("linux", b"a kernel"), ("initrd", unlock_initrd()), ("cmdline", (BASE + "\n").encode()), ("usr_record", usr_record()),
                              ("os_release", b"ID=debian\n"), ("stub", b"a stub")):
            self.inputs[name] = self.write(name, content)
        self.boot_pins = {
            "linux": {"uname": self.UNAME, "version": "6.12.41-1"},
            "stub": {"version": "257.13-1"},
            "microcode": {"version": "20260925-1"},
        }
        self.packages = {}
        for role, payload in (("linux", b"a kernel"), ("stub", b"a stub"), ("microcode", b"microcode")):
            archive = b"fixture package: " + payload
            self.packages[role] = self.write(role + ".pkg", archive)
            self.boot_pins[role].update(package_sha256=uki.sha256(archive), sha256=uki.sha256(payload))
        def extract(role, pin, archive, output):
            output.write(archive.read_bytes().removeprefix(b"fixture package: "))
        self.enterContext(mock.patch.object(bootpins, "_extract_payload", side_effect=extract))
        self.enterContext(mock.patch.object(bootpins, "load", return_value=self.boot_pins))
        self.inputs["pcrpkey"] = self.key("system", "pub")
        self.inputs["initrd_build"] = self.initrd_build()      # #248: an image is signed only from a builder's initrd
        self.inputs["root_key"] = self.write("root-key.json", ROOT_KEY)
        self.out = os.path.join(self.d, "out")

    def write(self, name, content):
        path = os.path.join(self.d, name)
        with open(path, "wb") as f:
            f.write(content)
        return path

    def initrd_build(self, name="initrd-build.json", initrd=None, client=CLIENT, **change):
        """An initrd build record (build-initrd.sh, #248) for `initrd` (default: the input's) and `client`."""
        with open(initrd or self.inputs["initrd"], "rb") as f:
            initrd_sha256 = uki.sha256(f.read())
        record = {"schema": uki.PINNED_INITRD_BUILD_SCHEMA, "commit": "ab" * 20, "go": "go1.26.6", "snapshot": "20261003T121500Z",
                  "source_date_epoch": 1791029700, "suite": "trixie", "kernel": self.UNAME, "dracut": "106-6",
                  "kernel_input": {field: self.boot_pins["linux"][field] for field in bootpins.METADATA},
                  "packages_requested": ["dracut"], "client_sha256": uki.sha256(client), "root_key_sha256": uki.sha256(ROOT_KEY), "repository_files": dict(FakeCheckout.FILES),
                  "packages_sha256": "cd" * 32, "packages": ["dracut=106-6"], "initrd_sha256": initrd_sha256,
                  "initrd_size": 1, "initrd_entries": 1,
                  # #246: what the builder verified against the archive, exactly the inventory's packages (none in the fixture's)
                  "verified_packages": self.verified()}
        record.update(change)
        for key in [k for k, v in change.items() if v is None]:
            del record[key]
        return self.write(name, json.dumps(record).encode())

    def verified(self, inventory=None, **change):
        """A build record's verified_packages (debverify, #246) for `inventory` (default: the one reviewed), as the
        builder writes it: the pinned keyring, that inventory's sha256, its package and dracut-over line counts."""
        owned, over, digest = uki._inventory_counts(inventory)
        verified = {"schema": uki.VERIFIED_SCHEMA, "packages": {}, "releases": {"https://snapshot.example trixie": "ef" * 32},
                    "keyring_sha256": debverify.KEYRING_SHA256, "inventory_sha256": digest, "entries": sum(owned.values()), "dracut_over": over}
        verified.update(change)
        return verified

    def build(self, **kw):
        kw.setdefault("unlock_client", self.write("regalia-unlock.compiled", CLIENT))
        given = kw.pop("inputs", {})
        inputs = dict(self.inputs, **given)
        if "initrd_build" not in given:     # the build record for the initrd and the client this build is given
            inputs["initrd_build"] = self.initrd_build("initrd-build-of-build.json", initrd=inputs["initrd"], client=uki.read(kw["unlock_client"]))
        packages = kw.pop("packages", {role: self.packages[role] for role in bootpins.ROLES if inputs.get(role)})
        return uki.build(inputs, kw.pop("uname", self.UNAME), kw.pop("name", "image-7"), self.out, run=kw.pop("run", self.tools),
                         packages=packages, **kw)

    def signing_keys(self, **change):
        keys = {role: (self.key(role, "key"), self.key(role, "crt")) for role in ("initrd", "system", "secure_boot")}
        keys.update(change)
        return keys

    def staging_subject_keys(self):
        """The same three keys, their certificates saying TEST (the staging build's subject): for the refusal
        tests. The keys are the record's and the image's; only the certificates' word changes. (A helper, not a
        test: a name beginning test_ would make unittest collect it as a passing test in every Case subclass.)"""
        return {role: (self.key(role, "key"), self.key(role, "test.crt")) for role in ("initrd", "system", "secure_boot")}

    def sign(self, record=None, keys=None, source="file", inputs=None, second=None):
        record = record or self.build()
        return uki.sign(inputs or self.inputs, record, keys or self.signing_keys(), source, self.out, run=self.tools,
                        second_record=json.loads(json.dumps(record)) if second is None else second, report=lambda line: None)

    def public(self):
        return {phase: uki.read(self.key(phase, "pub")) for phase in attest.PHASES}

    def refused(self, reason, fn, *args, **kw):
        with self.assertRaises(m.Refused) as caught:
            fn(*args, **kw)
        self.assertIn(reason, str(caught.exception))


class Arithmetic(unittest.TestCase):
    def test_pcr_11_is_what_systemd_measure_says(self):
        parts = {n: n.encode() for n in ("linux", "osrel", "cmdline", "initrd", "ucode", "uname", "sbat", "pcrpkey")}
        for with_ucode in (True, False):
            if not with_ucode:
                del parts["ucode"]
            for phase, path in uki.PHASE_PATHS.items():
                self.assertEqual(uki.pcr11(parts, path), VECTOR[with_ucode][phase])
                self.assertEqual(predicted(parts, path), VECTOR[with_ucode][phase])     # and the stand-in's arithmetic is right too
        self.assertEqual(uki.PHASE_PATHS, {"initrd": "enter-initrd", "system": "enter-initrd:leave-initrd:sysinit:ready"})

    def test_the_policy_digest_is_what_systemd_measure_signs(self):
        self.assertEqual(uki.policy_digest(POLICY[0]), POLICY[1])

    def test_sections_are_read_as_the_stub_measures_them(self):
        image = pe([(".text", b"code"), (".linux", b"kernel"), (".initrd", b"")])
        self.assertEqual(uki.sections(image), [(".text", b"code"), (".linux", b"kernel"), (".initrd", b"")])
        # the content ends at the virtual size, not at the padding
        self.assertEqual(dict(uki.sections(pe([(".linux", b"kernel" + bytes(20))], virtual={".linux": 6})))[".linux"], b"kernel")

    def test_a_file_the_parser_would_have_to_guess_about_is_refused(self):
        good = pe([(".linux", b"kernel")])
        cases = (("no MZ header", b"XX" + good[2:], "no MZ header"), ("too short", b"MZ", "no MZ header"),
                 ("no PE signature", good[:0x40] + b"NOPE" + good[0x44:], "no PE signature"),
                 ("the PE header beyond the file", good[:0x3c] + struct.pack("<I", len(good)) + good[0x40:], "no PE signature"),
                 ("more sections than the file holds", good[:0x46] + struct.pack("<H", 90) + good[0x48:], "not inside the file"),
                 ("no section", good[:0x46] + struct.pack("<H", 0) + good[0x48:], "not inside the file"),
                 ("two sections of one name", pe([(".linux", b"a"), (".linux", b"b")]), "two .linux sections"),
                 ("a name with a capital", pe([(".Linux", b"a")]), "has the name"),
                 ("a name with no dot", pe([("linux", b"a")]), "has the name"),
                 ("a virtual size above the raw size", pe([(".linux", b"a")], virtual={".linux": 4096}), "section .linux is not inside the file"),
                 ("raw data beyond the file", good[:-512], "section .linux is not inside the file"))
        for label, image, reason in cases:
            with self.subTest(label), self.assertRaises(m.Refused) as caught:
                uki.sections(image)
            self.assertIn(reason, str(caught.exception), label)

    def test_sections_lie_inside_the_image_and_apart_in_memory(self):
        two = [(".linux", b"kernel"), (".initrd", b"initrd")]
        self.assertEqual(len(uki.sections(pe(two))), 2)
        for kw, reason in (({"addresses": {".linux": 0x1000, ".initrd": 0x1000}}, "section .initrd overlaps another in memory"),
                           ({"size_of_image": 0x1800}, "lies beyond the image's size")):
            with self.subTest(reason), self.assertRaises(m.Refused) as caught:
                uki.sections(pe(two, **kw))
            self.assertIn(reason, str(caught.exception))

    def test_only_the_sections_a_kms_image_holds_are_measured(self):
        base = [(".text", b"c"), (".sbat", b"s"), (".osrel", b"o"), (".cmdline", b"c"), (".uname", b"u"), (".linux", b"l"), (".initrd", b"i")]
        self.assertEqual(list(uki.measured(pe(base + [(".pcrsig", b"{}")]))), ["linux", "osrel", "cmdline", "initrd", "uname", "sbat"])
        for extra in (".splash", ".dtb", ".profile", ".dtbauto", ".hwids", ".evil"):
            with self.subTest(extra), self.assertRaises(m.Refused) as caught:
                uki.measured(pe(base + [(extra, b"x")]))
            self.assertIn("sections a KMS host's image does not hold: %s" % extra, str(caught.exception))
        for missing in (".linux", ".initrd", ".cmdline", ".osrel", ".uname", ".sbat"):
            with self.subTest(missing=missing), self.assertRaises(m.Refused) as caught:
                uki.measured(pe([s for s in base if s[0] != missing]))
            self.assertIn("the image has no %s section" % missing, str(caught.exception))

    def test_the_command_line(self):
        self.assertEqual(uki.cmdline_text((VERITY + " quiet console=ttyS0,115200 systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0\n").encode()),
                         VERITY + " quiet console=ttyS0,115200 systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0")
        good = VERITY + " quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0"
        # #722 review: no quote and no backslash (systemd unquotes the line, so a quoted word would pass the checks as another
        # and act as itself: a /usr not verified, a second value of a required word)
        for extra in ('"mount.usr=/dev/sda2"', "'mount.usr=/dev/sda2'", '"systemd.import_credentials=yes"', "mount.usr\\=/dev/sda2", 'quiet="x y"'):
            with self.subTest(extra), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s" % (good, extra)).encode())
            self.assertIn("holds a quote or a backslash", str(caught.exception))
        # ... and no bare ro: root=tmpfs must stay writable, the initrd makes the verity /usr's mount point in it
        for line in (good + " ro", "ro " + good):
            with self.subTest(line[:12]), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(line.encode())
            self.assertIn("holds a bare 'ro'", str(caught.exception))
        self.assertEqual(uki.cmdline_text((good + " rw").encode()), good + " rw")
        # ... nor another filesystem type or a read-only option for that root (#722 review)
        for extra in ("rootfstype=ext4", "rootfstype=tmpfs", "rootflags=ro", "rootflags=x-systemd.device-timeout=0,ro", "rootflags=ro,nosuid"):
            with self.subTest(extra), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s" % (good, extra)).encode())
            self.assertIn("holds %r, which a KMS host's image does not carry" % extra, str(caught.exception))
        self.assertIn("rootflags=x-systemd.device-timeout=0", good)
        self.assertEqual(uki.cmdline_text((good + " rootflags=nosuid,rootcontext=x").encode()), good + " rootflags=nosuid,rootcontext=x")
        # the word every image must carry, and the record keeps the command line it was built with
        with self.assertRaises(m.Refused) as caught:
            uki.cmdline_text(b"root=/dev/mapper/root quiet\n")
        self.assertIn("does not carry systemd.import_credentials=no", str(caught.exception))
        # (each case changes ONE word of a valid line, and the reason is asserted: a line can be refused for
        # several missing words, and a case must not pass for another word's reason)
        full = VERITY + " systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0"
        for near in ("systemd.import_credentials=0", "systemd.import_credentials=yes", "import_credentials=no"):
            with self.subTest(near=near), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace("systemd.import_credentials=no", near).encode())
            self.assertIn("does not carry systemd.import_credentials=no", str(caught.exception))
        # the word present, and a contradicting (or repeated) value beside it: the last one would win
        for extra in ("systemd.import_credentials=yes", "systemd.import_credentials=1", "rd.systemd.import_credentials=yes",
                      "systemd.import_credentials=no", "systemd.import-credentials=yes", "rd.systemd.import-credentials=yes",
                      "systemd.import-credentials=no", "SYSTEMD.import_credentials=yes"):
            with self.subTest(extra=extra), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s %s" % (VERITY, "systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0", extra)).encode())
            self.assertIn("gives systemd.import_credentials more than once or with another value or spelling", str(caught.exception))

        # the kernel zeroes pages it frees and hands out (#221): each word must be there, exactly, once
        for word in ("init_on_free=1", "init_on_alloc=1"):
            with self.subTest(missing=word), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace(" " + word, "").encode())
            self.assertIn("does not carry %s" % word, str(caught.exception))
        for extra, key in (("init_on_free=0", "init_on_free"), ("init-on-free=0", "init_on_free"), ("init_on_free=1", "init_on_free"),
                           ("init_on_alloc=0", "init_on_alloc"), ("INIT_ON_ALLOC=0", "init_on_alloc"), ("init_on_free=y", "init_on_free")):
            with self.subTest(extra=extra), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s" % (full, extra)).encode())
            self.assertIn("gives %s more than once or with another value or spelling" % key, str(caught.exception))
        for near in ("init_on_free=on", "init_on_free=y"):
            with self.subTest(spelling=near), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace("init_on_free=1", near).encode())
            self.assertIn("does not carry init_on_free=1", str(caught.exception))

        # a failed unlock reboots, with no shell, and the root device's wait never times out into that (#242)
        for word in ("rd.shell=0", "rd.emergency=reboot"):
            with self.subTest(missing=word), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace(" " + word, "").encode())
            self.assertIn("does not carry %s" % word, str(caught.exception))
        for near, word in (("rd.emergency=poweroff", "rd.emergency=reboot"), ("rd.emergency=halt", "rd.emergency=reboot"),
                           ("emergency=reboot", "rd.emergency=reboot"), ("shell=0", "rd.shell=0"), ("rd.shell=no", "rd.shell=0")):
            with self.subTest(spelling=near), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace(word, near).encode())
            self.assertIn("does not carry %s" % word, str(caught.exception))
        for extra, key in (("rd.emergency=poweroff", "rd.emergency"), ("rd.emergency=halt", "rd.emergency"), ("rd.emergency=reboot", "rd.emergency"),
                           ("rd.shell=off", "rd.shell"), ("rd.shell=0", "rd.shell")):
            with self.subTest(extra=extra), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s" % (full, extra)).encode())
            self.assertIn("gives %s more than once or with another value or spelling" % key, str(caught.exception))

        # the forms that turn a shell OFF are what an image should carry (the unlock test boots with them)
        hardened = full + " systemd.debug_shell=0 rd.systemd.debug-shell=off"
        self.assertEqual(uki.cmdline_text(hardened.encode()), hardened)
        for raw, reason in ((b"", "one line of printable ASCII"), (b"\n", "one line of printable ASCII"), (b"a\nb\n", "one line of printable ASCII"),
                            (b"root=x\tro", "one line of printable ASCII"), ("root=é".encode(), "not ASCII")):
            with self.subTest(raw=raw), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(raw)
            self.assertIn(reason, str(caught.exception))
        for word in ("rd.luks.uuid=abcd", "rd.luks=0", "luks=no", "luks.key=/x", "rd.shell", "rd.shell=1", "rd.shell=yes", "rd.break=0",
                     "root=UUID=0b6c3d34-1e0a-4b1e-9c2e-8a1f8c9f0a11", "root=PARTUUID=abcd", "root=PARTLABEL=regalia-root", "rd.luks.options=tpm2-device=auto", "rd.break", "rd.break=pre-mount", "rd.shell",
                     "systemd.debug_shell", "systemd.debug-shell=1", "rd.systemd.debug_shell", "rdshell", "rdshell=1", "rdbreak", "rdbreak=pre-mount", "init=/bin/sh", "rdinit=/bin/sh",
                     "systemd.unit=emergency.target", "rd.systemd.unit=rescue.target", "emergency", "rescue", "single", "S", "s", "1", "-b"):
            with self.subTest(word=word), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s %s" % (VERITY, word, "systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0")).encode())
            self.assertIn("holds %r, which a KMS host's image does not carry" % word, str(caught.exception))

    def test_the_command_line_opens_usr_by_its_root_hash_and_halts_on_corruption(self):
        """#61 K61V-3: / is a tmpfs, /usr is opened by ONE usrhash= (64 lowercase hex), a corrupt block halts the host,
        and nothing else on the line says where / or /usr come from or turns the verity generator off."""
        full = "%s %s" % (BASE, VERITY)
        self.assertEqual(uki.cmdline_text(full.encode()), full)
        self.assertEqual(uki.usrhash(full), USRHASH)
        for word in ("root=tmpfs", "systemd.verity_usr_options=panic-on-corruption"):
            with self.subTest(missing=word), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace(" " + word, "").encode())
            self.assertIn("does not carry %s" % word, str(caught.exception))
        # another root, or another reaction to corruption (restart and ignore would go on running), or another spelling
        for near, word in (("root=/dev/mapper/root", "root=tmpfs"), ("root=/dev/sda2", "root=tmpfs"), ("rd.root=tmpfs", "root=tmpfs"),
                           ("systemd.verity_usr_options=restart-on-corruption", "systemd.verity_usr_options=panic-on-corruption"),
                           ("systemd.verity_usr_options=ignore-corruption", "systemd.verity_usr_options=panic-on-corruption"),
                           ("systemd.verity_usr_options=panic-on-corruption,ignore-zero-blocks", "systemd.verity_usr_options=panic-on-corruption"),
                           ("systemd.verity-usr-options=panic-on-corruption", "systemd.verity_usr_options=panic-on-corruption")):
            with self.subTest(near=near), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace(word, near).encode())
            self.assertIn("does not carry %s" % word, str(caught.exception))
        # ... and beside the right word: the last value would win
        for extra, key in (("root=/dev/mapper/root", "root"), ("root=tmpfs", "root"), ("rd.root=/dev/sda", "root"),
                           ("systemd.verity_usr_options=ignore-corruption", "systemd.verity_usr_options"),
                           ("rd.systemd.verity-usr-options=restart-on-corruption", "systemd.verity_usr_options")):
            with self.subTest(extra=extra), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s" % (full, extra)).encode())
            self.assertIn("gives %s more than once or with another value or spelling" % key, str(caught.exception))
        # exactly one usrhash=, 64 lowercase hex
        other = USRHASH[:-1] + ("0" if USRHASH[-1] != "0" else "1")
        for line, reason in ((full.replace(" usrhash=" + USRHASH, ""), "must carry exactly one usrhash= (the /usr root hash, #61); it carries 0"),
                             (full + " usrhash=" + other, "it carries 2"), (full + " usrhash=" + USRHASH, "it carries 2"),
                             (full + " rd.usrhash=" + other, "it carries 2"), (full + " USRHASH=" + other, "it carries 2"),
                             (full.replace(USRHASH, USRHASH.upper()), "is not usrhash=<64 lowercase hex>"),
                             (full.replace(USRHASH, USRHASH[:-1]), "is not usrhash=<64 lowercase hex>"),
                             (full.replace(USRHASH, USRHASH + "0"), "is not usrhash=<64 lowercase hex>"),
                             (full.replace("usrhash=" + USRHASH, "usrhash"), "is not usrhash=<64 lowercase hex>"),
                             (full.replace("usrhash=" + USRHASH, "rd.usrhash=" + USRHASH), "is not usrhash=<64 lowercase hex>")):
            with self.subTest(line=line[-80:]), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(line.encode())
            self.assertIn(reason, str(caught.exception))
        # nothing else says where / or /usr come from, nor turns the generator off, nor points it at other partitions
        for word in ("roothash=" + USRHASH, "rd.roothash=" + USRHASH, "systemd.verity=no", "systemd.verity=0", "systemd.verity=yes", "rd.systemd.verity=no",
                     "systemd.verity_root_data=/dev/sda2", "systemd.verity_root_hash=/dev/sda3", "systemd.verity_root_options=ignore-corruption",
                     "systemd.verity_usr_data=/dev/sda2", "systemd.verity-usr-data=/dev/sda2", "systemd.verity_usr_hash=/dev/sda3",
                     "rd.systemd.verity_usr_hash=/dev/sda3", "mount.usr=/dev/sda2", "rd.mount.usr=/dev/sda2", "mount.usrfstype=ext4", "mount.usrflags=rw"):
            with self.subTest(word=word), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s" % (full, word)).encode())
            self.assertIn("holds %r, which a KMS host's image does not carry" % word, str(caught.exception))

    def test_the_command_line_mounts_var_from_the_volume_in_the_initrd_and_nothing_else(self):
        """#61 K61V-4: /var is the LUKS2 volume (/dev/mapper/root), mounted by the initrd (x-initrd.mount), its wait
        infinite; exactly that systemd.mount-extra=, once. Another one would mount something else, /usr included,
        unverified: refused by key, as every required word's contradiction is."""
        full = "%s %s" % (BASE, VERITY)
        self.assertEqual(uki.cmdline_text(full.encode()), full)
        with self.assertRaises(m.Refused) as caught:
            uki.cmdline_text(full.replace(" " + VAR_MOUNT, "").encode())
        self.assertIn("does not carry %s" % VAR_MOUNT, str(caught.exception))
        for near in (VAR_MOUNT.replace("x-initrd.mount,", ""), VAR_MOUNT.replace(",x-systemd.device-timeout=0", ""),
                     VAR_MOUNT.replace(",nodev,nosuid", ""), VAR_MOUNT.replace(",noexec", ""),
                     VAR_MOUNT.replace("/dev/mapper/root", "/dev/sda6"),
                     "rd." + VAR_MOUNT, VAR_MOUNT.replace("mount-extra", "mount_extra")):
            with self.subTest(near=near), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(full.replace(VAR_MOUNT, near).encode())
            self.assertIn("does not carry %s" % VAR_MOUNT, str(caught.exception))
        for extra in ("systemd.mount-extra=/dev/sda2:/usr:erofs", "rd.systemd.mount-extra=/dev/sda2:/sysroot/usr", VAR_MOUNT,
                      "systemd.mount_extra=tmpfs:/var/lib/regalia-kms:tmpfs"):
            with self.subTest(extra=extra), self.assertRaises(m.Refused) as caught:
                uki.cmdline_text(("%s %s" % (full, extra)).encode())
            self.assertIn("gives systemd.mount-extra more than once or with another value or spelling", str(caught.exception))
        # the image's line carries it, from this tool, after the /usr words
        self.assertTrue(uki.image_cmdline(BASE.encode(), usr_record()).endswith(" " + VAR_MOUNT))

    def test_the_image_command_line_takes_the_usr_from_its_record_only(self):
        """--cmdline's words, then the three from the /usr record and the /var mount. --cmdline giving one of them is refused (they come from
        the record or not at all), and the record must be build-rootfs.sh's, its PARTUUIDs the root hash's halves."""
        self.assertEqual(uki.image_cmdline((BASE + "\n").encode(), usr_record()), "%s %s" % (BASE, VERITY))
        other = hashlib.sha256(b"another /usr").hexdigest()
        self.assertEqual(uki.image_cmdline(BASE.encode(), usr_record(other)), "%s %s" % (BASE, VERITY.replace(USRHASH, other)))
        for word in ("root=tmpfs", "root=/dev/mapper/root", "usrhash=" + USRHASH, "rd.usrhash=" + other, "USRHASH=" + other,
                     "systemd.verity_usr_options=panic-on-corruption", "systemd.verity-usr-options=ignore-corruption", VAR_MOUNT,
                     "systemd.mount-extra=/dev/sda2:/usr", "rd.systemd.mount_extra=/dev/sdb1:/var"):
            with self.subTest(word=word), self.assertRaises(m.Refused) as caught:
                uki.image_cmdline(("%s %s" % (BASE, word)).encode(), usr_record())
            self.assertIn("--cmdline gives %s: root=, usrhash=, systemd.verity_usr_options= and systemd.mount-extra= come from the /usr record" % word, str(caught.exception))
        for raw, reason in ((b"not json", "--usr-record is not a JSON object"), (b"[]", "is not a regalia.rootfs-build/v1 record"),
                            (json.dumps({"schema": "regalia.rootfs-build/v2", "usr": {}}).encode(), "is not a regalia.rootfs-build/v1 record"),
                            (json.dumps({"schema": "regalia.rootfs-build/v1"}).encode(), "has no \"usr\""),
                            (usr_record(USRHASH.upper()), "usr.roothash is not 64 lowercase hex"),
                            (usr_record(USRHASH[:62]), "usr.roothash is not 64 lowercase hex"),
                            (usr_record(usr_partuuid=uuid("0" * 32)), "usr.usr_partuuid is not the root hash's first 128 bits"),
                            (usr_record(usr_verity_partuuid=uuid(USRHASH[:32])), "usr.usr_verity_partuuid is not the root hash's last 128 bits")):
            with self.subTest(raw=raw[:60]), self.assertRaises(m.Refused) as caught:
                uki.image_cmdline(BASE.encode(), raw)
            self.assertIn(reason, str(caught.exception))


class Build(Case):
    def test_the_record_says_what_was_built_and_what_it_will_measure(self):
        record = self.build()
        image = uki.read(os.path.join(self.out, "image-7.unsigned.efi"))
        parts = uki.measured(image)
        self.assertEqual(record["unsigned_sha256"], hashlib.sha256(image).hexdigest())
        self.assertEqual(record["pcr11"], {phase: predicted(parts, path) for phase, path in uki.PHASE_PATHS.items()})
        self.assertNotEqual(record["pcr11"]["initrd"], record["pcr11"]["system"])
        self.assertEqual(record["sections"], {"." + n: hashlib.sha256(c).hexdigest() for n, c in parts.items()})
        # the file's newline is not in the image; the /usr record's three words follow the file's (#61 K61V-3)
        self.assertEqual(parts["cmdline"], ("%s %s" % (BASE, VERITY)).encode())
        self.assertEqual(record["cmdline"], "%s %s" % (BASE, VERITY))
        self.assertEqual(record["usr_roothash"], USRHASH)
        self.assertEqual(record["inputs"]["linux"], {"sha256": hashlib.sha256(b"a kernel").hexdigest(), "size": 8})
        self.assertEqual(record["boot_pins"]["linux"], {"version": "6.12.41-1", "sha256": uki.sha256(b"a kernel"),
                                                        "package_sha256": uki.sha256(b"fixture package: a kernel")})
        self.assertEqual(record["inputs"]["usr_record"], {"sha256": hashlib.sha256(usr_record()).hexdigest(), "size": len(usr_record())})
        self.assertEqual(sorted(record["inputs"]), ["cmdline", "initrd", "initrd_build", "linux", "os_release", "pcrpkey", "root_key", "stub", "usr_record"])
        self.assertEqual(record["pcrpkey_pkfp"], uki.public_key(self.public()["system"], "k")[0])
        self.assertEqual(record["tools"], {"ukify": "ukify 257 (stand-in)", "systemd_measure": "systemd-measure 257 (stand-in)"})
        with open(os.path.join(self.out, "image-7.record.json"), "rb") as f:
            self.assertEqual(uki.load_record(f.read(), signed=False), record)
        self.assertEqual(sorted(os.listdir(self.out)), ["image-7.record.json", "image-7.unsigned.efi"])   # no work directory left
        # ukify was given no configuration file of the machine, and no key
        build = next(c for c in self.tools.calls if c[:2] == ["ukify", "build"])
        self.assertEqual(build[2:4], ["--config", "/dev/null"])
        self.assertFalse([a for a in build if "private" in a or "secureboot" in a])
        # the same inputs give the same record
        self.out = os.path.join(self.d, "again")
        self.assertEqual(self.build(), record)

    def test_microcode_is_its_own_measured_section(self):
        plain = self.build()
        self.out = os.path.join(self.d, "ucode")
        record = self.build(release=True, inputs={"microcode": self.write("microcode.bin", b"microcode")})
        self.assertTrue(record["release"])
        self.assertIn(".ucode", record["sections"])
        self.assertIn("microcode", record["inputs"])
        self.assertEqual(record["boot_pins"]["microcode"]["version"], "20260925-1")
        self.assertNotEqual(record["pcr11"], plain["pcr11"])

    def test_release_refuses_without_microcode(self):
        self.refused("--release requires the pinned --microcode", self.build, release=True)
        self.assertFalse(os.path.exists(self.out))

    def test_release_refuses_microcode_with_the_wrong_hash(self):
        microcode = self.write("wrong-microcode", b"wrong bytes")
        self.refused("boot input microcode SHA-256 mismatch", self.build, release=True, inputs={"microcode": microcode})
        self.assertFalse(os.path.exists(self.out))

    def test_development_build_warns_when_microcode_is_omitted(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            record = self.build()
        self.assertIn("WARNING: building a development UKI without microcode", err.getvalue())
        self.assertFalse(record["release"])

    def test_substituted_boot_inputs_are_refused_before_tools_or_output(self):
        for role in bootpins.ROLES:
            with self.subTest(role=role):
                path = self.write("substituted-" + role, b"wrong bytes")
                self.refused("boot input %s SHA-256 mismatch" % role, self.build, inputs={role: path})
                self.assertFalse(os.path.exists(self.out))
                self.assertEqual(self.tools.calls, [])

    def test_an_unpinned_kernel_release_is_refused(self):
        self.refused("--uname differs from the pinned kernel release", self.build, uname="6.12")
        self.assertFalse(os.path.exists(self.out))

    def test_another_package_cannot_supply_the_right_payload(self):
        packages = {role: self.packages[role] for role in ("linux", "stub")}
        # The fake extractor would produce the pinned bytes if called, regardless of the repack.
        packages["linux"] = self.write("repacked.deb", b"repacked kernel")
        with mock.patch.object(bootpins, "_extract_payload", side_effect=lambda *args: args[-1].write(b"a kernel")) as extract:
            self.refused("boot package linux SHA-256 mismatch", self.build, packages=packages)
        extract.assert_not_called()
        self.assertFalse(os.path.exists(self.out))

    def test_embedded_microcode_refuses_before_output_or_ukify(self):
        data = newc([("kernel/x86/microcode/GenuineIntel.bin", 0o100644, b"ucode")]) + unlock_initrd()
        self.refused("the initrd contains embedded microcode", self.build, inputs={"initrd": self.write("embedded", data)})
        self.assertFalse(os.path.exists(self.out))
        self.assertFalse(any(c[:2] == ["ukify", "build"] for c in self.tools.calls))

    def test_an_initrd_for_another_kernel_package_is_refused(self):
        kernel = dict(self.boot_pins["linux"])
        del kernel["uname"]
        kernel["package_sha256"] = "ee" * 32
        self.refused("the initrd was built against a different pinned kernel package", self.build,
                     inputs={"initrd_build": self.initrd_build(kernel_input=kernel)})
        self.assertFalse(os.path.exists(self.out))
        self.assertFalse(any(c[:2] == ["ukify", "build"] for c in self.tools.calls))

    def test_nothing_is_written_when_this_machine_measures_differently(self):
        self.tools.tamper["calculate"] = "00" * 32
        self.refused("they measure differently, and nothing is written", self.build)
        self.assertEqual(os.listdir(self.out), [])

    def test_an_image_that_is_not_its_inputs_is_refused(self):
        for label, tamper, reason in (
                ("ukify changed the command line", {"cmdline": b" rd.break"}, "the image's .cmdline section is not the input it was built from"),
                ("ukify added to the initrd", {"initrd": b"more"}, "the image's .initrd section is not the input it was built from"),
                ("a section nobody asked for", {"extra": [(".ucode", b"x")]}, "measures sections no input accounts for: .ucode"),
                ("a section this tool does not measure", {"extra": [(".splash", b"x")]}, "sections a KMS host's image does not hold: .splash"),
                ("a signature in an unsigned build", {"extra": [(".pcrsig", b"{}")]}, "an unsigned image must have no .pcrsig section")):
            with self.subTest(label):
                self.tools.tamper = tamper
                self.refused(reason, self.build)
                self.assertEqual(os.listdir(self.out), [])

    def test_the_key_in_the_image_is_rsa_2048(self):
        self.refused("--pcrpkey is RSA-3072; the keys are RSA-2048", self.build, inputs={"pcrpkey": self.key("big", "pub")})
        self.refused("--pcrpkey is not an RSA public key: systemd seals only to RSA", self.build, inputs={"pcrpkey": self.key("ec", "pub")})
        self.refused("reading --pcrpkey failed", self.build, inputs={"pcrpkey": self.write("junk", b"not a key")})

    def test_names_and_the_command_line_are_checked_before_anything_runs(self):
        for kw, reason in (({"name": "an image"}, "short plain name"), ({"name": "../x"}, "short plain name"), ({"uname": "6.12; rm"}, "--uname must be a kernel version"),
                           ({"inputs": {"cmdline": self.write("c", b"rd.luks.uuid=1 systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0\n")}}, "holds 'rd.luks.uuid=1'"),
                           ({"inputs": {"cmdline": self.write("c2", ("%s usrhash=%s\n" % (BASE, USRHASH)).encode())}}, "come from the /usr record"),
                           ({"inputs": {"usr_record": self.write("u", usr_record(USRHASH.upper()))}}, "usr.roothash is not 64 lowercase hex")):
            with self.subTest(**{k: str(v) for k, v in kw.items()}):
                self.tools.calls.clear()
                self.refused(reason, self.build, **kw)
                self.assertFalse([c for c in self.tools.calls if c[0] == "ukify" and c[1] == "build"])

    def test_a_tool_that_is_missing_or_fails_is_a_refusal(self):
        def absent(argv, **kw):
            if argv[0] == "ukify":
                raise FileNotFoundError(2, "No such file or directory", "ukify")
            return self.tools(argv, **kw)
        self.refused("ukify build: cannot run ukify", self.build, run=absent)
        failing = lambda argv, **kw: subprocess.CompletedProcess(argv, 1, b"", b"boom") if argv[0] == "ukify" else self.tools(argv, **kw)
        self.refused("ukify build failed: boom", self.build, run=failing)

    def test_build_bakes_cmdline_copy_into_initrd(self):
        """regalia-kms-dc7 G1: uki build prepends a deterministic cpio carrying .cmdline at /usr/lib/regalia/cmdline."""
        record = self.build()
        image = uki.read(os.path.join(self.out, "image-7.unsigned.efi"))
        parts = uki.measured(image)
        prefix = uki.cmdline_initrd_prefix(parts["cmdline"])
        self.assertTrue(parts["initrd"].startswith(prefix))
        self.assertEqual(parts["initrd"][len(prefix):], uki.read(self.inputs["initrd"]))
        files = uki.initrd_files(parts["initrd"])
        self.assertIn(uki.CMDLINE_PATH, files)
        self.assertEqual(files[uki.CMDLINE_PATH][1], parts["cmdline"])
        self.assertEqual(files[uki.CMDLINE_PATH][0], 0o100644)
        # a base initrd that tries to smuggle usr/lib/regalia/cmdline is refused by initrd review
        smuggled = unlock_initrd({uki.CMDLINE_PATH: (0o100644, b"smuggled")})
        review = uki.review_initrd_data(smuggled, inventory=write_inventory(smuggled, self.d),
                                        client_sha256=hashlib.sha256(CLIENT).hexdigest(), root_key_sha256=uki.sha256(ROOT_KEY))
        self.assertFalse(review["passed"])
        self.assertTrue(any(uki.CMDLINE_PATH in f for f in review["findings"]), review["findings"])

    def test_build_and_sign_refuse_systemd_setenv(self):
        """regalia-kms-dc7 G1: systemd.setenv= (any value) and SYSTEMD_* env assignments are refused at build and sign time."""
        base = uki.read(self.inputs["cmdline"]).decode("ascii").rstrip("\n")
        good_full = VERITY + " quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot"
        bad_words = (
            "systemd.setenv=FOO=bar",
            "systemd.setenv=SYSTEMD_EFI_OPTIONS=systemd.mount-extra=/dev/mapper/root:/mnt/evil:ext4:x-initrd.mount",
            "systemd.setenv=SYSTEMD_LOG_LEVEL=debug",
            "rd.systemd.setenv=SYSTEMD_EFI_OPTIONS=x",
            "systemd.setenv",
            "SYSTEMD_EFI_OPTIONS=systemd.mount-extra=/dev/mapper/root:/mnt/evil:ext4:x-initrd.mount",
            "SYSTEMD_LOG_LEVEL=debug",
        )
        for word in bad_words:
            with self.subTest(cmdline_text=word):
                self.refused("which a KMS host's image does not carry", uki.cmdline_text, ("%s %s" % (good_full, word)).encode())
        # Refused at build time and at sign time even with a forged build record.
        record = self.build()
        for idx, word in enumerate(("systemd.setenv=SYSTEMD_EFI_OPTIONS=systemd.mount-extra=/dev/mapper/root:/mnt/evil:ext4:x-initrd.mount",
                                    "systemd.setenv=FOO=bar",
                                    "SYSTEMD_EFI_OPTIONS=systemd.mount-extra=/dev/mapper/root:/mnt/evil:ext4:x-initrd.mount")):
            with self.subTest(build_sign=word):
                bad_path = self.write("cmdline-setenv-%d" % idx, ("%s %s\n" % (base, word)).encode())
                # build under its own name so its output file does not already exist from the reference build above;
                # otherwise the refusal is "image-7.unsigned.efi already exists", checked before the command line
                self.refused("which a KMS host's image does not carry", self.build, name="image-setenv-%d" % idx, inputs={"cmdline": bad_path})
                forged = json.loads(json.dumps(record))
                forged["cmdline"] = "%s %s" % (record["cmdline"], word)
                forged["inputs"]["cmdline"]["sha256"] = uki.sha256(uki.read(bad_path))
                self.refused("which a KMS host's image does not carry", self.sign, forged, inputs=dict(self.inputs, cmdline=bad_path))


class Sign(Case):
    def test_a_signed_image_carries_one_signature_per_phase_by_two_keys_and_verifies(self):
        record = self.build()
        signed = self.sign(record)
        self.assertEqual({k: v for k, v in signed.items() if k != "signed"}, record)
        image = uki.read(os.path.join(self.out, "image-7.efi"))
        self.assertEqual(signed["signed"]["image_sha256"], hashlib.sha256(image).hexdigest())
        self.assertEqual(uki.measured(image), uki.measured(uki.read(os.path.join(self.out, "image-7.unsigned.efi"))))
        sigs = signed["signed"]["pcr_signatures"]
        self.assertEqual({p: sigs[p]["pol"] for p in sigs}, {p: uki.policy_digest(record["pcr11"][p]) for p in attest.PHASES})
        self.assertEqual({p: sigs[p]["pkfp"] for p in sigs}, {p: uki.public_key(self.public()[p], "k")[0] for p in attest.PHASES})
        self.assertNotEqual(sigs["initrd"]["pkfp"], sigs["system"]["pkfp"])
        self.assertEqual(len(json.loads(dict(uki.sections(image))[".pcrsig"])["sha256"]), 2)
        # each signature was asked of its own key, for its own phase, with a certificate; the second appended to the first
        asked = [FakeTools.options(c[2:]) for c in self.tools.calls if c[:2] == [uki.TOOLS["measure"], "sign"]]
        self.assertEqual([(o["--phase"], o["--private-key"]) for o in asked],
                         [([uki.PHASE_PATHS[p]], [self.key(p, "key")]) for p in attest.PHASES])
        self.assertTrue(all(len(o["--certificate"]) == 1 and o["--certificate"][0] != self.key(p, "crt")
                            for o, p in zip(asked, attest.PHASES)))
        self.assertEqual(["--append" in o for o in asked], [False, True])
        self.assertFalse([o for o in asked if "--private-key-source" in o])
        with open(os.path.join(self.out, "image-7.signed.json"), "rb") as f:
            self.assertEqual(uki.load_record(f.read(), signed=True), signed)
        self.assertEqual(uki.verify(os.path.join(self.out, "image-7.efi"), signed, self.public(), self.key("secure_boot", "crt"), run=self.tools), record["pcr11"])
        self.assertEqual(sorted(os.listdir(self.out)), ["image-7.efi", "image-7.record.json", "image-7.signed.json", "image-7.unsigned.efi"])

    def test_keys_in_a_token_are_named_by_uri_and_no_pin_travels_on_a_command_line(self):
        record = self.build()
        uri = {role: "pkcs11:serial=DENK0500001;token=SmartCard-HSM (UserPIN);object=%s;type=private" % role for role in ("initrd", "system", "secure_boot")}
        # the stand-in signer needs a key file: it is told which one, as the engine would resolve the URI
        keys = {role: (uri[role], self.key(role, "crt")) for role in uri}
        original = self.tools.systemd_measure

        def by_uri(argv, ok):
            o = FakeTools.options(argv[2:])
            if argv[1] == "sign":
                self.assertEqual(o["--private-key-source"], ["engine:pkcs11"])
                role = o["--private-key"][0].split("object=")[1].split(";")[0]
                self.tools.tamper["sign-key"] = self.key(role, "key")
            return original(argv, ok)
        self.tools.systemd_measure = by_uri
        signed = uki.sign(self.inputs, record, keys, "engine:pkcs11", self.out, run=self.tools, second_record=dict(record), report=lambda line: None)
        self.assertIn("signed", signed)
        sbsign = next(c for c in self.tools.calls if c[0] == "sbsign")
        self.assertEqual(sbsign[1:5], ["--engine", "pkcs11", "--key", uri["secure_boot"]])
        # the PIN's forms, not the letters: a random temporary directory can be called tmpindgrcel
        pin_forms = re.compile(r"(^|[;?&])pin-(value|source)=|^--?pin\b|^-p$|(^|_)PIN=", re.IGNORECASE)
        self.assertFalse([a for c in self.tools.calls for a in c if pin_forms.search(a)])
        for form in ("pkcs11:token=X;pin-value=1", "pkcs11:token=X?pin-source=file:/p", "--pin", "--pin=1", "--pin-value=1", "--pin-source=f", "-p", "REGALIA_PIN=1"):
            self.assertTrue(pin_forms.search(form), form)
        self.assertFalse(pin_forms.search("/tmp/tmpindgrcel/key"))
        base = "pkcs11:serial=DENK0500001;token=T;object=initrd;type=private"
        for bad, reason in ((base + ";pin-value=648219", "names 'pin-value', which is not one of"),
                            (base + ";PIN-VALUE=648219", "names 'PIN-VALUE', which is not one of"),
                            (base + ";Pin-Value=1", "names 'Pin-Value'"), (base + ";pin%2Dvalue=1", "names 'pin%2Dvalue'"),
                            (base + ";%70in-value=1", "names '%70in-value'"), (base + ";pin_value=1", "names 'pin_value'"),
                            (base + "?pin-source=file:/tmp/pin", "has a query part"), (base + "?module-path=/tmp/evil.so", "has a query part"),
                            (base.replace("object=initrd", "object=in%69trd"), "object='in%69trd' is not allowed"),
                            (base + ";serial=X", "gives serial twice"),
                            ("pkcs11:token=T;object=initrd;type=private", "must name the card by serial= and token="),
                            ("pkcs11:serial=S;object=initrd;type=private", "must name the card by serial= and token="),
                            ("pkcs11:serial=S;token=T;type=private", "must name the key by object= or id="),
                            ("pkcs11:serial=S;token=T;object=initrd", "must say type=private"),
                            ("pkcs11:serial=S;token=T;object=initrd;type=public", "must say type=private"),
                            (self.key("initrd", "key"), "the initrd key must be a PKCS#11 URI")):
            with self.subTest(bad=bad):
                self.tools.calls.clear()
                self.refused(reason, uki.sign, self.inputs, record, dict(keys, initrd=(bad, self.key("initrd", "crt"))), "engine:pkcs11", self.out,
                             run=self.tools, second_record=dict(record), report=lambda line: None)
                self.assertEqual(self.tools.calls, [])                       # refused before any tool saw it
        self.refused("is not a file (with a token, pass --key-source engine:pkcs11", self.sign, record, dict(keys))
        self.refused("--key-source is one of file, engine:pkcs11", uki.sign, self.inputs, record, keys, "provider:pkcs11", self.out, run=self.tools,
                     second_record=dict(record))
        uki._key_argument("pkcs11:serial=S;token=T;id=%01%02;type=private", "engine:pkcs11", "k")       # an id may be percent-encoded bytes

    def test_three_different_rsa_2048_keys_and_the_system_key_is_the_one_in_the_image(self):
        record = self.build()
        pair = lambda name: (self.key(name, "key"), self.key(name, "crt"))
        for label, keys, reason in (
                ("one key for both phases", self.signing_keys(initrd=pair("system")), "must be three different keys"),
                ("the Secure Boot key is a PCR key", self.signing_keys(secure_boot=pair("initrd")), "must be three different keys"),
                ("the system key is not the image's", self.signing_keys(system=pair("other")), "the system-phase certificate is not for the key the image carries"),
                ("a larger key", self.signing_keys(initrd=pair("big")), "the initrd certificate is RSA-3072")):
            with self.subTest(label):
                self.refused(reason, self.sign, record, keys)
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")))

    def test_the_signing_machine_must_build_the_image_the_record_names(self):
        record = self.build()
        other = dict(self.inputs, initrd=self.write("initrd-2", b"an initrd, changed"))
        self.refused("the input --initrd is not the one the record was built from", self.sign, record, inputs=other)
        self.refused("the input --os-release is not the one the record was built from", self.sign, record,
                     inputs=dict(self.inputs, os_release=self.write("osrel-2", b"ID=other\n")))
        self.refused("the inputs given are not the record's set of inputs", self.sign, record, inputs=dict(self.inputs, microcode=self.write("u", b"ucode")))
        # the same inputs, and this machine's ukify produces other bytes (another version, another stub layout)
        self.tools.tamper = {"trailing": b"built elsewhere"}
        self.refused("this machine built another image than the record's", self.sign, record)
        self.tools.tamper = {}
        for label, change in (("a changed PCR 11", lambda r: r["pcr11"].update(system="00" * 32)), ("an already signed record", lambda r: r.update(signed={}))):
            with self.subTest(label):
                changed = json.loads(json.dumps(record))
                change(changed)
                with self.assertRaises(m.Refused):
                    self.sign(changed)
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")))

    def test_a_signature_that_is_not_what_was_asked_for_is_refused_before_it_is_attached(self):
        record = self.build()
        for label, tamper, reason in (
                ("the signer signed another PCR 11", {"sign-value": "ab" * 32}, "signed something other than the PCR 11 the record predicts"),
                ("the signature is by another key than the certificate's", {"sign-key": self.key("other", "key")}, "PCR signature does not verify under its key"),
                ("the signer used another certificate", {"sign-cert": self.key("other", "crt")}, "carries 0 signatures by the initrd-phase key")):
            with self.subTest(label):
                self.tools.tamper = tamper
                self.refused(reason, self.sign, record)
                self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")))

    def test_no_signature_may_change_what_is_measured(self):
        record = self.build()
        self.tools.tamper = {"attach": b" and more"}
        self.refused("attaching the PCR signatures changed a section of the image", self.sign, record)
        self.tools.tamper = {"sbsign": b"AN INITRD"}
        self.refused("the Secure Boot signature changed a section of the image", self.sign, record)
        self.tools.tamper = {}
        self.tools.sbverify = lambda argv, ok: subprocess.CompletedProcess(argv, 1, b"", b"Signature verification failed")
        self.refused("checking the Secure Boot signature failed", self.sign, record)
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")))


class Hardening(Case):
    """regalia-kms-95's read of #186: the stub, the second builder, the PIN's path, what is written."""

    def test_a_stub_swapped_between_the_builds_is_not_what_gets_signed(self):
        record = self.build()
        original = uki.read(self.inputs["stub"])
        builds = []

        def swap(options):
            builds.append(options["--stub"][0])
            if len(builds) == 1:                                   # after the third build, before the fourth
                with open(self.inputs["stub"], "wb") as f:
                    f.write(b"HOSTILE STUB")
        self.tools.on_ukify = swap
        signed = self.sign(record)
        image = uki.read(os.path.join(self.out, "image-7.efi"))
        self.assertEqual(dict(uki.sections(image))[".text"], original)          # the copy was built, not the file on disk
        self.assertTrue(all(b != self.inputs["stub"] for b in builds))           # every build read the private copy
        self.assertEqual(uki.stub_sections(image), record["stub_sections"])
        self.assertIn("signed", signed)

    def test_a_fourth_build_that_changes_the_stub_or_drops_a_signature_is_refused(self):
        record = self.build()
        self.tools.tamper = {"attach-text": b"HOSTILE CODE"}
        self.refused("attaching the PCR signatures changed a section of the image (the stub's or a measured one)", self.sign, record)
        self.tools.tamper = {}
        one = json.dumps({"sha256": [{"pcrs": [11], "pkfp": "00" * 32, "pol": "00" * 32, "sig": ""}]}).encode()
        self.tools.tamper = {"attach-pcrsig": one}
        self.refused("carries 1 PCR signatures, not one per phase", self.sign, record)       # the carrying image's .pcrsig is checked too
        self.tools.tamper = {"sign-pcrs": [7]}
        self.refused("signed something other than the PCR 11 the record predicts", self.sign, record)
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")))

    def test_one_builder_alone_decides_nothing(self):
        record = self.build()
        other = json.loads(json.dumps(record))
        other["inputs"]["initrd"]["sha256"] = "00" * 32
        self.refused("the two builders' records differ: nothing is signed", self.sign, record, second=other)
        self.refused("a second builder's record is required", uki.sign, self.inputs, record, self.signing_keys(), "file", self.out, run=self.tools)
        shown = []
        uki.sign(self.inputs, record, self.signing_keys(), "file", self.out, run=self.tools, second_record=dict(record), report=shown.append)
        self.assertTrue(shown[0].startswith("signing image-7: unsigned image %s; inputs " % record["unsigned_sha256"]))
        self.assertIn("initrd %s" % record["inputs"]["initrd"]["sha256"][:16], shown[0])

    def test_systemd_measure_gets_no_inherited_credentials_and_its_cached_pin_is_purged(self):
        with mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": "/run/credentials/x", "ENCRYPTED_CREDENTIALS_DIRECTORY": "/y"}):
            self.sign()
        measures = [env for tool, sub, env in self.tools.envs if tool == "systemd-measure" and sub == "sign"]
        self.assertEqual(len(measures), 2)
        self.assertTrue(all(env is not None and "CREDENTIALS_DIRECTORY" not in env and "ENCRYPTED_CREDENTIALS_DIRECTORY" not in env for env in measures))
        names = [os.path.basename(c[0]) for c in self.tools.calls]
        purge = ["keyctl", "purge", "user", "measure-private-key-pin"]
        for i, name in enumerate(names):
            if name == "systemd-measure" and self.tools.calls[i][1] == "sign":
                self.assertEqual((self.tools.calls[i - 1], self.tools.calls[i + 1]), (purge, purge))     # before and after
        # a purge that fails is said, not ignored
        original = self.tools.__call__
        failing = lambda argv, **kw: subprocess.CompletedProcess(argv, 1, b"", b"Permission denied") if argv[0] == "keyctl" else original(argv, **kw)
        self.out = os.path.join(self.d, "again"); os.mkdir(self.out)
        record = self.build()
        self.refused("keyctl could not purge the cached token PIN", uki.sign, self.inputs, record, self.signing_keys(), "file", self.out,
                     run=failing, second_record=dict(record), report=lambda line: None)

    def test_nothing_is_overwritten_and_no_record_is_written_through_a_link(self):
        record = self.build()
        self.refused("already exists: nothing is overwritten", self.build)
        self.sign(record)
        self.refused("already exists: nothing is overwritten", self.sign, record)
        self.out = os.path.join(self.d, "fresh"); os.mkdir(self.out)
        os.symlink(os.path.join(self.d, "elsewhere.json"), os.path.join(self.out, "image-7.record.json"))
        self.refused("already exists: nothing is overwritten", self.build)
        self.assertFalse(os.path.exists(os.path.join(self.d, "elsewhere.json")))


class TestKeys(Case):
    """A TEST key signs only the staging variant (regalia-kms-kk0p): the certificates say so in their subjects
    (the staging build makes them "CN=TEST <role> key, not for production"), and the staging variant is what the
    build itself says — regalia.staging=1 on the measured command line, once, and "variant": "staging" in the
    /usr record. A production build with a TEST key is refused at signing, before anything is written; the
    refusal rests on the certificates' subjects, not on the files' names."""

    def test_a_test_key_is_refused_on_a_production_build(self):
        record = self.build()
        self.refused("a TEST key signs only the staging variant", self.sign, record, keys=self.staging_subject_keys())
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")), "a refused signing wrote an image")
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.signed.json")), "a refused signing wrote a record")

    def test_a_test_key_signs_the_staging_variant(self):
        inputs = dict(self.inputs,
                      cmdline=self.write("cmdline-staging", (BASE + " regalia.staging=1\n").encode()),
                      usr_record=self.write("usr-record-staging", usr_record(variant="staging")))
        record = self.build(inputs=inputs)
        signed = self.sign(record, keys=self.staging_subject_keys(), inputs=inputs)
        self.assertIn("signed", signed)

    def test_the_staging_variant_is_both_words_not_either(self):
        # only the command line's word: the /usr record is not the staging variant
        inputs = dict(self.inputs, cmdline=self.write("cmdline-staging", (BASE + " regalia.staging=1\n").encode()))
        record = self.build(inputs=inputs, name="only-the-word")
        self.refused("a TEST key signs only the staging variant", self.sign, record, keys=self.staging_subject_keys(), inputs=inputs)
        # only the record's variant: the measured command line has no staging word
        inputs = dict(self.inputs, usr_record=self.write("usr-record-staging", usr_record(variant="staging")))
        record = self.build(inputs=inputs, name="only-the-variant")
        self.refused("a TEST key signs only the staging variant", self.sign, record, keys=self.staging_subject_keys(), inputs=inputs)
        self.assertFalse(os.path.exists(os.path.join(self.out, "only-the-word.efi")))
        self.assertFalse(os.path.exists(os.path.join(self.out, "only-the-variant.signed.json")))

    def test_the_refusal_rests_on_the_certificates_not_their_names(self):
        record = self.build()
        # the TEST certificates renamed to production names: the subject still says TEST, and the refusal stands
        renamed = {}
        for role in ("initrd", "system", "secure_boot"):
            renamed[role] = (self.key(role, "key"), self.write(role + "-signing.crt", uki.read(self.key(role, "test.crt"))))
        self.refused("a TEST key signs only the staging variant", self.sign, record, keys=renamed)
        # ... and a production certificate renamed to a TEST name signs: the name is not the word
        production = {}
        for role in ("initrd", "system", "secure_boot"):
            production[role] = (self.key(role, "key"), self.write("TEST-" + role + "-named.crt", uki.read(self.key(role, "crt"))))
        signed = self.sign(record, keys=production)
        self.assertIn("signed", signed)

    def test_the_cn_attribute_decides_not_the_subjects_start(self):
        # the CN says TEST, but another attribute stands before it in the RFC 2253 subject: still a TEST key
        not_first = {role: "O=staging,CN=TEST %s key" % role for role in ("initrd", "system", "secure_boot")}
        self.refused("a TEST key signs only the staging variant", uki.check_signing_keys, not_first, BASE, usr_record(variant="production"))
        # a production subject that merely contains TEST elsewhere (another attribute, or mid-CN) is not a TEST key
        production = {
            "initrd": "O=regalia TEST site,CN=regalia-kms initrd key",
            "system": "CN=regalia-kms system key",
            "secure_boot": "CN=regalia-kms TESTNET secure-boot key",
        }
        uki.check_signing_keys(production, BASE, usr_record(variant="production"))

    def test_the_refusal_holds_when_the_cn_is_not_first_in_the_subject(self):
        # certificates whose RFC 2253 subject carries another attribute before the CN: the refusal rests on the
        # parsed subject, so a production build is still refused
        keys = {}
        for role in ("initrd", "system", "secure_boot"):
            base = os.path.join(self.d, "notfirst-" + role)
            # the certificate from the fixture's own key: the refusal must rest on the subject, not a key mismatch
            subprocess.run(["openssl", "req", "-new", "-x509", "-key", self.key(role, "key"),
                            "-out", base + ".crt", "-days", "1", "-subj", "/CN=TEST %s key/O=staging/" % role],
                           check=True, capture_output=True)
            keys[role] = (self.key(role, "key"), base + ".crt")
            shown = subprocess.run(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", base + ".crt"],
                                   check=True, stdout=subprocess.PIPE, text=True).stdout
            self.assertTrue(shown.strip().removeprefix("subject=").strip().startswith("O=staging"),
                            "the fixture does not carry another attribute before the CN: %s" % shown)
        record = self.build()
        self.refused("a TEST key signs only the staging variant", self.sign, record, keys=keys)
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")), "a refused signing wrote an image")
        # ... and the same three keys in production subjects that carry TEST only outside the CN sign: that is not the word
        production = {}
        for role in ("initrd", "system", "secure_boot"):
            base = os.path.join(self.d, "prod-" + role)
            subprocess.run(["openssl", "req", "-new", "-x509", "-key", self.key(role, "key"),
                            "-out", base + ".crt", "-days", "1", "-subj", "/O=regalia TEST site/CN=regalia-kms %s key/" % role],
                           check=True, capture_output=True)
            production[role] = (self.key(role, "key"), base + ".crt")
        signed = self.sign(record, keys=production)
        self.assertIn("signed", signed)

    def test_escaped_backslashes_and_escaped_commas_in_subjects(self):
        # an even number of backslashes leaves the comma as an attribute separator; an odd number escapes it
        self.assertEqual(uki.certificate_cn("O=staging\\\\,CN=TEST initrd key"), "TEST initrd key")
        self.assertTrue(uki.says_test("O=staging\\\\,CN=TEST initrd key"))
        self.refused("a TEST key signs only the staging variant", uki.check_signing_keys,
                     {"initrd": "O=staging\\\\,CN=TEST initrd key"}, BASE, usr_record(variant="production"))
        self.assertEqual(uki.certificate_cn("O=regalia\\,CN=TEST initrd key" + PRODUCTION_CN % "initrd"), "regalia-kms initrd key")
        self.assertFalse(uki.says_test("O=regalia\\,CN=TEST initrd key" + PRODUCTION_CN % "initrd"))
        self.assertIsNone(uki.certificate_cn("O=regalia\\,CN=TEST initrd key"))
        self.assertFalse(uki.says_test("O=regalia\\,CN=TEST initrd key"))
        self.assertEqual(uki.certificate_cn("O=staging\\\\\\,CN=TEST initrd key" + PRODUCTION_CN % "initrd"), "regalia-kms initrd key")
        self.assertFalse(uki.says_test("O=staging\\\\\\,CN=TEST initrd key" + PRODUCTION_CN % "initrd"))
        self.assertEqual(uki.certificate_cn("CN=TEST initrd key\\, not for production"), "TEST initrd key\\, not for production")
        self.assertTrue(uki.says_test("CN=TEST initrd key\\, not for production"))
        uki.check_signing_keys(
            {"initrd": "O=regalia\\,CN=TEST initrd key" + PRODUCTION_CN % "initrd",
             "system": "O=staging\\\\\\,CN=TEST system key" + PRODUCTION_CN % "system",
             "secure_boot": "O=regalia\\,CN=TEST secure_boot key"},
            BASE, usr_record(variant="production"))
        # real certificates with a trailing backslash in O before CN=TEST
        keys = {}
        for role in ("initrd", "system", "secure_boot"):
            base = os.path.join(self.d, "esc-bs-" + role)
            subprocess.run(["openssl", "req", "-new", "-x509", "-key", self.key(role, "key"),
                            "-out", base + ".crt", "-days", "1", "-subj", "/CN=TEST %s key/O=staging\\\\/" % role],
                           check=True, capture_output=True)
            shown = subprocess.run(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", base + ".crt"],
                                   check=True, stdout=subprocess.PIPE, text=True).stdout
            self.assertTrue(shown.strip().removeprefix("subject=").strip().startswith("O=staging\\\\,"), shown)
            keys[role] = (self.key(role, "key"), base + ".crt")
        record = self.build()
        self.refused("a TEST key signs only the staging variant", self.sign, record, keys=keys)
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")))
        # real certificates with an escaped comma inside O and a production CN
        production = {}
        for role in ("initrd", "system", "secure_boot"):
            base = os.path.join(self.d, "esc-comma-" + role)
            subprocess.run(["openssl", "req", "-new", "-x509", "-key", self.key(role, "key"),
                            "-out", base + ".crt", "-days", "1", "-subj", "/CN=regalia-kms %s key/O=regalia,CN=TEST key/" % role],
                           check=True, capture_output=True)
            shown = subprocess.run(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", base + ".crt"],
                                   check=True, stdout=subprocess.PIPE, text=True).stdout
            self.assertTrue(shown.strip().removeprefix("subject=").strip().startswith("O=regalia\\,CN=TEST key,"), shown)
            production[role] = (self.key(role, "key"), base + ".crt")
        signed = self.sign(record, keys=production)
        self.assertIn("signed", signed)

    def test_any_cn_that_says_test_makes_a_test_key(self):
        # a subject may carry more than one CN: one that says TEST, wherever it stands among them, is the certificate's word
        for subject in ("CN=regalia-kms initrd key" + TEST_CN % "initrd",
                        "CN=TEST initrd key" + PRODUCTION_CN % "initrd",
                        "CN=regalia-kms initrd key+" + (TEST_CN % "initrd")[1:],
                        "CN=regalia-kms initrd key,O=staging" + (TEST_CN % "initrd").replace("CN=TEST", "cn=test-"),
                        "CN=regalia-kms initrd key" + PRODUCTION_CN % "second" + TEST_CN % "initrd",
                        "CN=" + TEST_CN % "initrd",
                        # an even number of backslashes: the comma separates, and the TEST CN is an attribute of its own
                        "CN=regalia-kms initrd key\\\\" + TEST_CN % "initrd"):
            with self.subTest(subject=subject):
                self.assertTrue(uki.says_test(subject))
                self.refused("a TEST key signs only the staging variant", uki.check_signing_keys, {"initrd": subject}, BASE,
                             usr_record(variant="production"))
        # the word rule is the one CN's, for each of them: not TESTNET, not another attribute, not a comma escaped into a value
        for subject in ("CN=regalia-kms initrd key" + (TEST_CN % "initrd").replace("TEST", "TESTNET"),
                        "CN=regalia-kms initrd key" + PRODUCTION_CN % "TEST",
                        "CN=regalia-kms initrd key" + PRODUCTION_CN % "second" + ",O=TEST site",
                        "CN=regalia-kms initrd key\\" + TEST_CN % "initrd",
                        "CN=regalia-kms initrd key\\\\\\" + TEST_CN % "initrd"):
            with self.subTest(subject=subject):
                self.assertFalse(uki.says_test(subject))
                uki.check_signing_keys({"initrd": subject}, BASE, usr_record(variant="production"))
        # certificate_cn still names the first CN
        self.assertEqual(uki.certificate_cn("CN=regalia-kms initrd key" + TEST_CN % "initrd"), "regalia-kms initrd key")

    def test_a_certificate_whose_second_cn_says_test_signs_no_production_build(self):
        # one role's certificate at a time, the other two the production ones: the RFC 2253 subject shows the CNs in the
        # reverse of -subj's order, so the TEST CN given first is the second one read
        record = self.build()
        for role in ("initrd", "system", "secure_boot"):
            with self.subTest(role=role):
                cert = os.path.join(self.d, "two-cn-" + role + ".crt")
                given = "/CN=TEST %s key" % role + "/CN=regalia-kms %s key/" % role
                subprocess.run(["openssl", "req", "-new", "-x509", "-key", self.key(role, "key"), "-out", cert, "-days", "1", "-subj", given],
                               check=True, capture_output=True)
                shown = subprocess.run(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", cert],
                                       check=True, stdout=subprocess.PIPE, text=True).stdout
                self.assertEqual(shown.strip().removeprefix("subject=").strip(), "CN=regalia-kms %s key" % role + TEST_CN % role)
                self.refused("a TEST key signs only the staging variant", self.sign, record,
                             keys=self.signing_keys(**{role: (self.key(role, "key"), cert)}))
                self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")), "a refused signing wrote an image")
                self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.signed.json")), "a refused signing wrote a record")

    def test_the_variant_is_judged_from_the_usr_record_whose_digest_matched(self):
        # the build says staging on its command line only: its /usr record is the production one, so a TEST key is refused.
        # The file says staging for whoever reads it a second time, and is the record's own again for the copy that is built
        genuine, swapped = usr_record(variant="production"), usr_record(variant="staging")
        path = self.write("usr-record-swapped", genuine)
        inputs = dict(self.inputs, usr_record=path, cmdline=self.write("cmdline-staging", (BASE + " regalia.staging=1\n").encode()))
        record = self.build(inputs=inputs)
        real, reads = uki.read, []

        def read(name, *limit):
            content = real(name, *limit)
            if name == path:
                reads.append(content)
                self.write("usr-record-swapped", swapped if len(reads) == 1 else genuine)
            return content

        with mock.patch.object(uki, "read", read):
            self.refused("the /usr record says 'production', not staging", self.sign, record, keys=self.staging_subject_keys(), inputs=inputs)
        self.assertEqual(reads, [genuine], "the /usr record was read again after its digest was checked")
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")), "a refused signing wrote an image")

    def test_no_input_is_read_again_from_its_path_between_its_digest_check_and_its_copy(self):
        # two reads of each input's own path: the one whose digest is checked, and the one that makes the private copy,
        # whose digest is checked again. Whatever else the signer judges or shows comes from bytes it has checked
        record = self.build()
        real, reads = uki.read, {self.inputs[key]: 0 for key in record["inputs"]}

        def read(name, *limit):
            if name in reads:
                reads[name] += 1
            return real(name, *limit)

        with mock.patch.object(uki, "read", read):
            self.assertIn("signed", self.sign(record))
        self.assertEqual({key: reads[self.inputs[key]] for key in record["inputs"]}, {key: 2 for key in record["inputs"]})

    def test_certificates_replaced_after_the_subject_check_are_not_what_signs(self):
        record = self.build()
        certs, orig_bytes, keys = {}, {}, {}
        for role in ("initrd", "system", "secure_boot"):
            orig_bytes[role] = uki.read(self.key(role, "crt"))
            certs[role] = self.write("mutable-%s.crt" % role, orig_bytes[role])
            keys[role] = (self.key(role, "key"), certs[role])
        replaced = []

        def swap(options):
            if not replaced:
                replaced.append(True)
                for role in ("initrd", "system", "secure_boot"):
                    with open(certs[role], "wb") as f:
                        f.write(uki.read(self.key(role, "test.crt")))

        self.tools.on_ukify = swap
        recorded = []
        orig_measure = self.tools.systemd_measure
        orig_sbsign = self.tools.sbsign
        orig_sbverify = self.tools.sbverify

        def measure_spy(argv, ok):
            if argv[1] == "sign":
                opts = FakeTools.options(argv[2:])
                phase = opts["--phase"][0]
                role = "initrd" if phase == uki.PHASE_PATHS["initrd"] else "system"
                path = opts["--certificate"][0]
                recorded.append(("measure", role, path, uki.read(path)))
            return orig_measure(argv, ok)

        def sbsign_spy(argv, ok):
            opts = FakeTools.options(argv[1:-1])
            path = opts["--cert"][0]
            recorded.append(("sbsign", "secure_boot", path, uki.read(path)))
            return orig_sbsign(argv, ok)

        def sbverify_spy(argv, ok):
            opts = FakeTools.options(argv[1:-1])
            path = opts["--cert"][0]
            recorded.append(("sbverify", "secure_boot", path, uki.read(path)))
            return orig_sbverify(argv, ok)

        self.tools.systemd_measure = measure_spy
        self.tools.sbsign = sbsign_spy
        self.tools.sbverify = sbverify_spy
        signed = self.sign(record, keys=keys)
        self.assertTrue(replaced, "the swap hook never ran")
        self.assertEqual([(step, role) for step, role, _, _ in recorded],
                         [("measure", "initrd"), ("measure", "system"), ("sbsign", "secure_boot"), ("sbverify", "secure_boot")])
        for step, role, path, data in recorded:
            self.assertNotEqual(path, certs[role], "%s read the mutable certificate path instead of its copy" % step)
            self.assertEqual(data, orig_bytes[role], "%s read replaced certificate bytes" % step)
        der = subprocess.run(["openssl", "x509", "-outform", "der"], input=orig_bytes["secure_boot"],
                             check=True, capture_output=True).stdout
        self.assertEqual(signed["signed"]["secure_boot_cert_sha256"], uki.sha256(der))


class ProductionSet(Case):
    """A production-shaped set for the signing step (regalia-kms-3nct): the two /usr image files, and the /usr record
    that names them and says production, beside the fixture's other inputs. Construction only, shared with the
    installer's tests (test_baremetal_install_host.py): no tests of its own."""

    def setUp(self):
        super().setUp()
        self.usr, self.usr_verity = self.write("usr.erofs", b"E" * 4096), self.write("usr.verity", b"V" * 4096)
        self.inputs["usr_record"] = self.write("rootfs-build.json", self.image_record())
        self.marker = os.path.join(self.out, "image-7.manifest.json")

    def image_record(self, variant="production", **change):
        """build-rootfs.sh's record of this set's two image files, every field the installer reads."""
        fields = {"erofs_sha256": uki.sha256(uki.read(self.usr)), "erofs_size": os.path.getsize(self.usr),
                  "verity_sha256": uki.sha256(uki.read(self.usr_verity)), "verity_size": os.path.getsize(self.usr_verity),
                  "verity_format": 1, "verity_hash": "sha256", "verity_data_block_size": 4096, "verity_hash_block_size": 4096}
        fields.update(change)
        return usr_record(variant=variant, **fields)

    def usr_images(self):
        return "--usr", self.usr, "--usr-verity", self.usr_verity

    def staging_inputs(self):
        """The same set as the staging build makes it: its word on the command line, its variant in the /usr record."""
        return dict(self.inputs, cmdline=self.write("cmdline-staging", (BASE + " regalia.staging=1\n").encode()),
                    usr_record=self.write("rootfs-build-staging.json", self.image_record(variant="staging")))

    def sign_command(self, *more, keys=None, inputs=None, name="image-7", forge=None):
        """`uki sign` on its command line, with the stand-in tools, for an image built here as `name`: the exit code (a
        command line argparse refuses exits 2) and everything it printed. `forge` changes the build record first: both
        builders' records are then the changed one, and it must still pass every check a record gets on its own."""
        inputs = inputs or self.inputs
        built = self.build(inputs=inputs, name=name)
        if forge:
            forge(built)
            uki.load_record(m.canonical(built), signed=False)
        record = self.write(name + ".built.json", m.canonical(built))
        argv = ["sign"] + [a for k in uki.INPUTS if k in inputs for a in ("--" + k.replace("_", "-"), inputs[k])]
        argv += ["--uname", self.UNAME, "--record", record, "--second-record", record, "--out", self.out]
        for role, (key, cert) in (keys or self.signing_keys()).items():
            argv += ["--%s-key" % role.replace("_", "-"), key, "--%s-cert" % role.replace("_", "-"), cert]
        real, shown = uki.sign, io.StringIO()
        with mock.patch.object(uki, "sign", lambda *args, **kw: real(*args, run=self.tools, **kw)), \
                contextlib.redirect_stdout(shown), contextlib.redirect_stderr(shown):
            try:
                code = uki.main(argv + list(more))
            except SystemExit as stopped:
                code = stopped.code
        return code, shown.getvalue()

    def signatures(self):
        """The PCR signatures the stand-in tools were asked for: none, if a refusal came before any key was used."""
        return [call for call in self.tools.calls if call[:2] == [uki.TOOLS["measure"], "sign"]]


class ProductionMarker(ProductionSet):
    """`uki sign --usr --usr-verity` writes the production marker install-host.sh requires (regalia-kms-3nct), from the
    files it was given and the two it signed; and refuses, before any key is used, to write one for anything else."""

    def refused_marker(self, reason, *more, name="image-7", **kw):
        code, shown = self.sign_command(*more, name=name, **kw)
        self.assertEqual(code, 1, "not refused: %s" % shown)
        self.assertIn(reason, shown)
        self.assertEqual(self.signatures(), [], "a key was used before the refusal")
        for suffix in (".efi", ".signed.json", ".manifest.json"):
            self.assertFalse(os.path.exists(os.path.join(self.out, name + suffix)), "a refused signing wrote %s%s" % (name, suffix))

    def test_the_marker_is_the_five_files_and_the_two_words_and_nothing_else(self):
        code, shown = self.sign_command(*self.usr_images())
        self.assertEqual(code, 0, shown)
        self.assertTrue(os.path.exists(self.marker), "no marker was written: %s" % shown)
        with open(self.marker, "rb") as f:
            marker = json.load(f)
        five = (self.usr, self.usr_verity, self.inputs["usr_record"], os.path.join(self.out, "image-7.efi"),
                os.path.join(self.out, "image-7.signed.json"))
        self.assertEqual(marker, {"test_only": False, "variant": "production",
                                  "files": {os.path.basename(path): uki.sha256(uki.read(path)) for path in five}})
        self.assertIn("image-7.manifest.json", shown, "the signer does not say what it wrote")

    def test_without_the_images_no_marker_is_written_and_the_signer_says_so(self):
        code, shown = self.sign_command()
        self.assertEqual(code, 0, shown)
        self.assertFalse(os.path.exists(self.marker))
        self.assertIn("no production marker will be written", shown)
        # the staging build has its own marker: nothing is said to it
        code, shown = self.sign_command(keys=self.staging_subject_keys(), inputs=self.staging_inputs(), name="staging")
        self.assertEqual(code, 0, shown)
        self.assertNotIn("production marker", shown)

    def test_a_test_key_gets_no_production_marker(self):
        staging = self.staging_inputs()
        self.refused_marker("a TEST key signs no production set", *self.usr_images(), keys=self.staging_subject_keys(), inputs=staging)
        # one TEST certificate of the three is enough, whichever it is
        for role in ("initrd", "system", "secure_boot"):
            with self.subTest(role=role):
                keys = self.signing_keys(**{role: self.staging_subject_keys()[role]})
                self.refused_marker("a TEST key signs no production set", *self.usr_images(), keys=keys, inputs=staging,
                                    name="one-" + role.replace("_", "-"))
        # and on a production build the signer's own check refuses the TEST key first
        self.refused_marker("a TEST key signs only the staging variant", *self.usr_images(), keys=self.staging_subject_keys(), name="on-production")

    def test_only_the_production_variant_gets_a_marker(self):
        # signed with keys that do not say TEST: the set's own two words still decide
        self.refused_marker("the command line carries regalia.staging", *self.usr_images(), name="word",
                            inputs=dict(self.inputs, cmdline=self.staging_inputs()["cmdline"]))
        for variant in ("staging", None):
            with self.subTest(variant=variant):
                record = self.write("rootfs-build-%s.json" % variant, self.image_record(variant=variant))
                self.refused_marker("the /usr record says %r, not production" % variant, *self.usr_images(), name="variant-%s" % variant,
                                    inputs=dict(self.inputs, usr_record=record))

    def test_the_images_must_be_the_ones_the_usr_record_names(self):
        other = self.write("other.erofs", b"X" * 4096)
        self.refused_marker("--usr is not the usr.erofs the /usr record names", "--usr", other, "--usr-verity", self.usr_verity)
        self.refused_marker("--usr-verity is not the usr.verity the /usr record names", "--usr", self.usr, "--usr-verity", other, name="verity")
        record = self.write("rootfs-build-size.json", self.image_record(erofs_size=8192))
        self.refused_marker("--usr is not the usr.erofs the /usr record names", *self.usr_images(), name="size",
                            inputs=dict(self.inputs, usr_record=record))

    def test_one_image_without_the_other_is_refused(self):
        self.refused_marker("give --usr and --usr-verity together", "--usr", self.usr)
        self.refused_marker("give --usr and --usr-verity together", "--usr-verity", self.usr_verity, name="verity")

    def test_two_files_of_one_name_are_refused(self):
        # the installer finds each file's digest by its name: two files of one name would leave one of them unnamed
        os.mkdir(os.path.join(self.d, "elsewhere"))
        same = self.write("elsewhere/usr.erofs", b"V" * 4096)
        self.refused_marker("five different names", "--usr", self.usr, "--usr-verity", same)

    def test_a_marker_already_there_is_not_overwritten(self):
        os.mkdir(self.out)
        os.symlink(os.path.join(self.d, "elsewhere.json"), self.marker)
        code, shown = self.sign_command(*self.usr_images())
        self.assertEqual(code, 1, shown)
        self.assertIn("image-7.manifest.json already exists: nothing is overwritten", shown)
        self.assertEqual(self.signatures(), [], "a key was used before the refusal")
        self.assertFalse(os.path.exists(os.path.join(self.d, "elsewhere.json")))

    def test_a_marker_that_could_not_be_written_whole_is_not_there(self):
        # the disk is full when the marker is written: nothing of it is left under its name, nor beside it
        real = uki._record_bytes

        def full(record):
            if "test_only" in record:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(record)

        with mock.patch.object(uki, "_record_bytes", full):
            code, shown = self.sign_command(*self.usr_images())
        self.assertEqual(code, 1, shown)
        self.assertIn("No space left on device", shown)
        self.assertEqual(sorted(os.listdir(self.out)), ["image-7.efi", "image-7.record.json", "image-7.signed.json", "image-7.unsigned.efi"])

    def test_the_marker_takes_its_name_only_once_it_is_whole_and_on_disk(self):
        synced, placed, real_fsync, real_link = set(), [], os.fsync, os.link

        def fsync(fd):
            synced.add(os.fstat(fd).st_ino)
            return real_fsync(fd)

        def link(source, destination, **kw):
            if destination == self.marker:
                placed.append((os.stat(source).st_ino in synced, uki.read(source)))
            return real_link(source, destination, **kw)

        with mock.patch.object(os, "fsync", fsync), mock.patch.object(os, "link", link):
            code, shown = self.sign_command(*self.usr_images())
        self.assertEqual(code, 0, shown)
        self.assertEqual(placed, [(True, uki.read(self.marker))], "the marker was not placed whole, from a file already on disk")


class RecordAndImage(ProductionSet):
    """What is signed is judged on the image this machine built, never on what the records say of it (regalia-kms-3nct).
    Each record here is given by both builders alike, agrees with itself, and names the true inputs and the true image
    hash; only one claim about the image's content is false. Refused before any key is used, marker or no marker."""

    refused_marker = ProductionMarker.refused_marker
    OTHER_CMDLINE = "is not the one the record states"

    @staticmethod
    def reworded(old, new):
        """The record's command line with `old` made `new`, and the digest of that text as its .cmdline section."""
        def forge(record):
            assert old in record["cmdline"], record["cmdline"]
            record["cmdline"] = record["cmdline"].replace(old, new, 1)
            record["sections"][".cmdline"] = uki.sha256(record["cmdline"].encode())
        return forge

    def test_a_record_that_hides_the_staging_word_is_refused(self):
        # --cmdline carries the word, so the image does; the production keys must not sign it, nor a marker call it production
        inputs = dict(self.inputs, cmdline=self.staging_inputs()["cmdline"])
        for name, more in (("with-the-marker", self.usr_images()), ("without", ())):
            with self.subTest(name):
                self.refused_marker(self.OTHER_CMDLINE, *more, name=name, inputs=inputs, forge=self.reworded(" regalia.staging=1", ""))

    def test_a_record_that_claims_the_staging_word_lets_no_test_key_sign(self):
        # the other way round: the image does not carry the word, and a TEST key signs only an image that does
        inputs = dict(self.inputs, usr_record=self.staging_inputs()["usr_record"])
        last = BASE.split()[-1]
        self.refused_marker(self.OTHER_CMDLINE, inputs=inputs, keys=self.staging_subject_keys(),
                            forge=self.reworded(last, last + " regalia.staging=1"))

    def test_a_record_whose_sections_are_not_the_images_is_refused(self):
        # .linux and .cmdline are held to other things too (the pinned kernel, the record's own text): the rest only to the image
        for section in (".osrel", ".initrd", ".uname", ".sbat", ".pcrpkey"):
            with self.subTest(section):
                self.refused_marker("the image's measured sections are not the record's", *self.usr_images(), name="other-" + section[1:],
                                    forge=lambda record: record["sections"].update({section: "00" * 32}))
        with self.subTest("a section the record leaves out"):
            self.refused_marker("the image's measured sections are not the record's", *self.usr_images(), name="left-out",
                                forge=lambda record: record["sections"].pop(".sbat"))

    def test_a_record_that_names_another_key_than_the_image_carries_is_refused(self):
        # the image carries another key as .pcrpkey; the record says it is the system-phase key, whose certificate is given
        system = uki.public_key(self.public()["system"], "the system key")[0]
        self.refused_marker("the image's .pcrpkey is not the system-phase key", *self.usr_images(),
                            inputs=dict(self.inputs, pcrpkey=self.key("other", "pub")), forge=lambda record: record.update(pcrpkey_pkfp=system))


class Verify(Case):
    def setUp(self):
        super().setUp()
        self.record = self.sign()
        self.image = os.path.join(self.out, "image-7.efi")

    def check(self, record=None, image=None, keys=None, cert=""):
        cert = self.key("secure_boot", "crt") if cert == "" else cert
        return uki.verify(image or self.image, record or self.record, keys or self.public(), cert, run=self.tools)

    def repointed(self, data, **change):
        """A changed image, and the record made to name it (so the checks behind the file hash are reached)."""
        path = self.write("changed.efi", data)
        record = json.loads(json.dumps(self.record))
        record["signed"]["image_sha256"] = hashlib.sha256(data).hexdigest()
        record.update(change)
        return {"image": path, "record": record}

    def test_another_file_is_not_the_image(self):
        self.check()
        data = uki.read(self.image)
        self.refused("the image is not the file the record names", self.check, image=self.write("x.efi", data + b"x"))
        self.refused("the record is of an unsigned image", self.check, record={k: v for k, v in self.record.items() if k != "signed"})

    def test_an_edited_root_pin_does_not_verify_against_the_uki(self):
        self.check()
        edited_review = dict(self.record["initrd_review"], root_key=uki.sha256(b"different TEST root"))
        edited_record = dict(self.record, initrd_review=edited_review)
        self.refused("the image's initrd does not pass the review its record states", self.check, record=edited_record)

    def test_verify_refuses_initrd_without_baked_cmdline_prefix(self):
        """regalia-kms-dc7 G1: verify refuses a UKI whose .initrd lacks the exact baked .cmdline prefix."""
        self.check()
        parts = uki.measured(uki.read(self.image))
        prefix = uki.cmdline_initrd_prefix(parts["cmdline"])
        self.assertTrue(parts["initrd"].startswith(prefix))
        raw_base = parts["initrd"][len(prefix):]
        # Replace .initrd with raw_base (missing the baked cmdline prefix) and re-sign record/pcr11 to reach verify's prefix check.
        orig_sections = [(n, raw_base if n == ".initrd" else c) for n, c in uki.sections(uki.read(self.image)) if n != ".pcrsig"]
        new_parts = dict(parts, initrd=raw_base)
        new_pcr11 = {phase: predicted(new_parts, path) for phase, path in uki.PHASE_PATHS.items()}
        pcrsig_entries = []
        for phase in attest.PHASES:
            pol = uki.policy_digest(new_pcr11[phase])
            sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key(phase, "key")],
                                 input=bytes.fromhex(pol), capture_output=True, check=True).stdout
            pcrsig_entries.append({"pcrs": [11], "pkfp": self.record["signed"]["pcr_signatures"][phase]["pkfp"],
                                   "pol": pol, "sig": base64.b64encode(sig).decode()})
        tampered = pe(orig_sections + [(".pcrsig", json.dumps({"sha256": pcrsig_entries}).encode())]) + TRAILER
        rec = json.loads(json.dumps(self.record))
        rec["sections"][".initrd"] = uki.sha256(raw_base)
        rec["pcr11"] = new_pcr11
        rec["signed"]["image_sha256"] = uki.sha256(tampered)
        for phase in attest.PHASES:
            rec["signed"]["pcr_signatures"][phase]["pol"] = uki.policy_digest(new_pcr11[phase])
        self.refused("baked command line", self.check, image=self.write("no-baked-cmdline.efi", tampered), record=rec)

    def test_verify_reports_the_digest_of_the_record_bytes_it_verified(self):
        raw = json.dumps(self.record, indent=2).encode() + b"\n"
        path = self.write("record.json", raw)
        printed = io.StringIO()

        def verify_then_replace(image, record, keys, cert, **kwargs):
            self.assertEqual(record, self.record)
            self.write("record.json", b"different record now at that path")

        with mock.patch.object(uki, "verify", side_effect=verify_then_replace), contextlib.redirect_stdout(printed):
            self.assertEqual(uki.main(["verify", "--image", self.image, "--record", path, "--initrd-pub", self.key("initrd", "pub"),
                                       "--system-pub", self.key("system", "pub"), "--secure-boot-cert", self.key("secure_boot", "crt"),
                                       "--print-record-sha256"]), 0)
        self.assertIn("Verified build record SHA-256: " + uki.sha256(raw), printed.getvalue())

    def test_staging_verification_receipt_uses_the_enrolment_record_size_limit(self):
        raw = json.dumps(self.record).encode()
        raw += b" " * (m.MAX_BYTES + 1 - len(raw))
        path = self.write("padded-record.json", raw)
        err = io.StringIO()
        with mock.patch.object(uki, "verify") as verify, contextlib.redirect_stderr(err):
            self.assertEqual(uki.main(["verify", "--image", self.image, "--record", path, "--initrd-pub", self.key("initrd", "pub"),
                                       "--system-pub", self.key("system", "pub"), "--secure-boot-cert", self.key("secure_boot", "crt"),
                                       "--print-record-sha256"]), 1)
        self.assertIn("is larger than %d bytes" % m.MAX_BYTES, err.getvalue())
        verify.assert_not_called()

    def test_staging_verification_receipt_refuses_an_inventory_override(self):
        record = self.write("record.json", json.dumps(self.record).encode())
        inventory = self.write("other-inventory.txt", b"TEST alternate inventory\n")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(uki, "verify") as verify, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(uki.main(["verify", "--image", self.image, "--record", record, "--initrd-pub", self.key("initrd", "pub"),
                                       "--system-pub", self.key("system", "pub"), "--secure-boot-cert", self.key("secure_boot", "crt"),
                                       "--initrd-inventory", inventory, "--print-record-sha256"]), 1)
        verify.assert_not_called()
        self.assertIn("default initrd inventory", err.getvalue())
        self.assertNotIn("Verified build record SHA-256", out.getvalue())

    def test_secure_boot_verifier_uses_the_measured_image_and_certificate_bytes(self):
        cert = self.write("secure-boot-copy.crt", uki.read(self.key("secure_boot", "crt")))
        image_bytes, cert_bytes = uki.read(self.image), uki.read(cert)
        original_sbverify = self.tools.sbverify

        def replace_before_signature_check(argv, ok):
            with open(self.image, "wb") as stream:
                stream.write(b"different image")
            with open(cert, "wb") as stream:
                stream.write(b"different certificate")
            self.assertEqual(uki.read(argv[-1]), image_bytes)
            self.assertEqual(uki.read(argv[argv.index("--cert") + 1]), cert_bytes)
            return original_sbverify(argv, ok)

        self.tools.sbverify = replace_before_signature_check
        self.check(cert=cert)

    def test_a_record_cannot_vouch_for_an_image_with_other_content(self):
        data = uki.read(self.image)
        self.refused("the image's measured sections are not the record's", self.check, **self.repointed(data.replace(b"an initrd", b"AN INITRD")))
        # the sections' hashes rewritten to match: the PCR 11 the record states is still the old image's
        changed = data.replace(b"an initrd", b"AN INITRD")
        sections = {"." + n: hashlib.sha256(c).hexdigest() for n, c in uki.measured(changed).items()}
        self.refused("the image does not measure what its record says", self.check, **self.repointed(changed, sections=sections))
        # ... and with PCR 11 rewritten too, the signatures are for the old one
        pcr11 = {phase: uki.pcr11(uki.measured(changed), path) for phase, path in uki.PHASE_PATHS.items()}
        self.refused("signed something other than the PCR 11 the record predicts", self.check, **self.repointed(changed, sections=sections, pcr11=pcr11))

    def test_the_signatures_must_be_by_the_keys_the_record_names(self):
        swapped = {"initrd": self.public()["system"], "system": self.public()["initrd"]}
        self.refused("the initrd-phase key given is not the one the record names", self.check, keys=swapped)
        self.refused("the initrd-phase key given is not the one the record names", self.check,
                     keys=dict(self.public(), initrd=uki.read(self.key("other", "pub"))))
        # a certificate is accepted where a public key is
        self.check(keys={phase: uki.read(self.key(phase, "crt")) for phase in attest.PHASES})
        # an image with no signatures, or one too few
        unsigned = uki.read(os.path.join(self.out, "image-7.unsigned.efi"))
        self.refused("the image carries no PCR signatures", self.check, **self.repointed(unsigned))
        document = json.loads(dict(uki.sections(uki.read(self.image)))[".pcrsig"])
        one = self.write("one.json", json.dumps({"sha256": document["sha256"][:1]}).encode())
        fewer = uki._ukify(self.inputs, self.record["uname"], os.path.join(self.d, "fewer.efi"), self.tools, uki.TOOLS, pcrsig=one)
        self.refused("the image carries 1 PCR signatures, not one per phase", self.check, **self.repointed(fewer))
        twice = self.write("twice.json", json.dumps({"sha256": document["sha256"][:1] * 2}).encode())
        doubled = uki._ukify(self.inputs, self.record["uname"], os.path.join(self.d, "twice.efi"), self.tools, uki.TOOLS, pcrsig=twice)
        self.refused("carries 2 signatures by the initrd-phase key, not one", self.check, **self.repointed(doubled))
        other_bank = self.write("bank.json", json.dumps({"sha256": document["sha256"], "sha1": []}).encode())
        banked = uki._ukify(self.inputs, self.record["uname"], os.path.join(self.d, "bank.efi"), self.tools, uki.TOOLS, pcrsig=other_bank)
        self.refused("the PCR signatures cover a bank other than SHA-256", self.check, **self.repointed(banked))
        junk = uki._ukify(self.inputs, self.record["uname"], os.path.join(self.d, "junk.efi"), self.tools, uki.TOOLS, pcrsig=self.write("junk.json", b"not json"))
        self.refused("is not a PCR signature document", self.check, **self.repointed(junk))

    def test_the_image_must_carry_the_system_phase_key(self):
        """A record and an image made to agree with each other (sections, PCR 11) but carrying another key as
        .pcrpkey: the keys given are the record's, and the image is still refused."""
        data = uki.read(self.image)
        other = uki.read(self.key("other", "pub"))
        old = dict(uki.sections(data))[".pcrpkey"]
        self.assertEqual(len(other), len(old))
        changed = data.replace(old, other)
        parts = uki.measured(changed)
        record = json.loads(json.dumps(self.record))
        record["signed"]["image_sha256"] = hashlib.sha256(changed).hexdigest()
        record["sections"] = {"." + n: hashlib.sha256(c).hexdigest() for n, c in parts.items()}
        record["pcr11"] = {phase: uki.pcr11(parts, path) for phase, path in uki.PHASE_PATHS.items()}
        self.refused("the image's .pcrpkey is not the system-phase key", self.check, image=self.write("pk.efi", changed), record=record)

    def test_the_stub_is_pinned_and_the_secure_boot_certificate_is_required(self):
        data = uki.read(self.image)
        hostile = data.replace(b"a stub", b"HOSTIL")
        self.assertNotEqual(hostile, data)
        self.refused("the image's stub is not the record's", self.check, **self.repointed(hostile))
        self.refused("the Secure Boot certificate is required", self.check, cert=None)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            uki.main(["verify", "--image", self.image, "--record", "r", "--initrd-pub", "a", "--system-pub", "b"])

    def test_the_secure_boot_signature_is_checked_against_the_recorded_certificate(self):
        self.check(cert=self.key("secure_boot", "crt"))
        self.refused("the Secure Boot certificate given is not the one the record names", self.check, cert=self.key("other", "crt"))
        self.tools.sbverify = lambda argv, ok: subprocess.CompletedProcess(argv, 1, b"", b"Signature verification failed")
        self.refused("checking the Secure Boot signature failed: Signature verification failed", self.check, cert=self.key("secure_boot", "crt"))


class Records(Case):
    def test_an_unreadable_esp_subdirectory_refuses_the_whole_credential_scan(self):
        esp = os.path.join(self.d, "esp")
        os.makedirs(os.path.join(esp, "loader", "credentials"))
        with open(os.path.join(esp, "loader", "credentials", "test.cred"), "wb") as stream:
            stream.write(b"TEST")

        def unreadable(walk):
            def walk_with_error(*args, onerror=None, **kwargs):
                if onerror:
                    onerror(PermissionError(13, "TEST scan failure", "loader/addons"))
                yield from walk(*args, onerror=onerror, **kwargs)
            return walk_with_error

        with mock.patch.object(uki.os, "walk", unreadable(os.walk)), mock.patch.object(uki.os, "fwalk", unreadable(os.fwalk)):
            with self.assertRaisesRegex(PermissionError, "TEST scan failure.*loader/addons"):
                uki.credential_files(esp)

    def test_the_measurement_set_of_an_image_on_one_host(self):
        unsigned = self.build()
        record = self.sign(record=unsigned)
        pcrs = {"0": "11" * 32, "7": "77" * 32}
        creds = {"regalia.node-id.cred": b"node-a\n"}
        entry = uki.measurement_set(record, "image-7", "2019102300163636", pcrs, creds)
        # the keys the image is signed with, from its signed record: what enrol may seal to (#190, #265)
        signing = {"initrd": record["signed"]["pcr_signatures"]["initrd"]["pkfp"], "system": record["signed"]["pcr_signatures"]["system"]["pkfp"],
                   "secure_boot_cert": record["signed"]["secure_boot_cert_sha256"]}
        self.assertEqual(entry, {"label": "image-7", "tpm_firmware_version": "2019102300163636", "pcrs": dict(pcrs, **{"12": espcreds.pcr12(creds)}),
                                 "phases": {"initrd": {"11": record["pcr11"]["initrd"]}, "system": {"11": record["pcr11"]["system"]}},
                                 "signing": signing, "usr_roothash": USRHASH})
        self.refused("the record is of an unsigned image", uki.measurement_set, unsigned, "image-7", "2019102300163636", pcrs, creds)
        # the /usr it names is the record's, held to the usrhash= of its measured command line (#61 K61V-3)
        other = dict(record, usr_roothash=hashlib.sha256(b"another /usr").hexdigest())
        self.refused("record.usr_roothash is not the usrhash= of its command line", uki.measurement_set, other, "image-7", "2019102300163636", pcrs, creds)
        document = {"schema": measurements.SCHEMA, "name": "v1", "nodes": {n: {"accepted": [entry]} for n in "abc"}}
        self.assertTrue(measurements.version(document).startswith("m1-"))               # it is a set the document accepts
        self.assertEqual(attest.selection(entry), [0, 7, 11, 12])
        self.refused("must not give PCR 11: it comes from the image's record, per phase", uki.measurement_set, record, "x", "0" * 16, dict(pcrs, **{"11": "00" * 32}), creds)
        self.refused("tpm_firmware_version must be 16 hex", uki.measurement_set, record, "x", "nope", pcrs, creds)
        self.refused("short plain name", uki.measurement_set, record, "an image", "0" * 16, pcrs, creds)
        self.refused("the node's credential files are required", uki.measurement_set, record, "x", "0" * 16, pcrs, None)

    def test_pcr_12_comes_from_the_nodes_credential_files_and_never_by_hand(self):
        record = self.sign()
        pcrs = {"7": "77" * 32}
        files = {"regalia.node-id.cred": b"node-a\n", "regalia.boot-mesh.cred": b"mesh", "regalia.unlock-local.cred": b"sealed"}
        entry = uki.measurement_set(record, "image-7", "0" * 16, pcrs, files)
        self.assertEqual(entry["pcrs"], {"7": "77" * 32, "12": espcreds.pcr12(files)})
        self.assertNotIn("12", entry["phases"]["initrd"])                         # one value for both phases, beside PCR 7
        self.assertEqual(attest.selection(entry), [7, 11, 12])
        # another file, a changed one, or one missing: another PCR 12
        for label, other in (("one more (a unit drop-in)", dict(files, **{"x.conf.cred": b"[Service]"})),
                             ("one changed", dict(files, **{"regalia.boot-mesh.cred": b"mesh2"})),
                             ("one missing", {k: v for k, v in files.items() if k != "regalia.unlock-local.cred"})):
            with self.subTest(label):
                self.assertNotEqual(uki.measurement_set(record, "image-7", "0" * 16, pcrs, other)["pcrs"]["12"], entry["pcrs"]["12"])
        self.refused("must not give PCR 12: it is computed from the node's credential files", uki.measurement_set, record, "x", "0" * 16,
                     dict(pcrs, **{"12": "12" * 32}), files)
        self.refused("holds no credential the stub measures", uki.measurement_set, record, "x", "0" * 16, pcrs, {".hidden.cred": b"x", "notes.txt": b"y"})
        # the directory as the stub reads it: files only, no link, bounded
        esp = os.path.join(self.d, "esp"); d = os.path.join(esp, "loader", "credentials"); os.makedirs(d)
        os.makedirs(os.path.join(esp, "EFI", "Linux"))
        for name, data in files.items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        self.assertEqual(uki.credential_files(esp), files)
        os.symlink(os.path.join(d, "regalia.node-id.cred"), os.path.join(d, "link.cred"))
        self.refused("link.cred is a link", uki.credential_files, esp)
        os.remove(os.path.join(d, "link.cred"))
        os.mkdir(os.path.join(d, "sub"))
        self.refused("is not a regular file", uki.credential_files, esp)            # stricter than the stub, on purpose
        os.rmdir(os.path.join(d, "sub"))
        # per-image credentials are measured into PCR 12 too: refused
        os.makedirs(os.path.join(esp, "EFI", "Linux", "regalia.efi.extra.d"))
        self.refused("the ESP holds per-image credentials or addons (EFI/Linux/regalia.efi.extra.d)", uki.credential_files, esp)
        os.rmdir(os.path.join(esp, "EFI", "Linux", "regalia.efi.extra.d"))
        self.refused("has no loader/credentials directory", uki.credential_files, os.path.join(self.d, "no-esp"))
        # global addons are measured into PCR 12 too: refused; an empty addons directory is fine
        os.makedirs(os.path.join(esp, "loader", "addons"))
        self.assertEqual(uki.credential_files(esp), files)
        open(os.path.join(esp, "loader", "addons", "x.addon.efi"), "wb").close()
        self.refused("the ESP holds global addons", uki.credential_files, esp)
        os.remove(os.path.join(esp, "loader", "addons", "x.addon.efi"))
        # FAT is case-insensitive, and so is the reader: the same checks in other cases, and twins refused
        for path, reason in ((os.path.join(esp, "EFI", "Linux", "A.EFI.EXTRA.D"), "per-image credentials or addons"),
                             (os.path.join(esp, "regalia.efi.extra.d"), "per-image credentials or addons")):
            with self.subTest(path=path):
                os.makedirs(path)
                self.refused(reason, uki.credential_files, esp)
                os.rmdir(path)
        open(os.path.join(d, "REGALIA.NODE-ID.CRED"), "wb").close()
        self.refused("holds names FAT would take for one (regalia.node-id.cred)", uki.credential_files, esp)
        os.remove(os.path.join(d, "REGALIA.NODE-ID.CRED"))
        os.symlink(esp, os.path.join(self.d, "esp-link"))
        self.refused("esp-link is a link: give the ESP itself", uki.credential_files, os.path.join(self.d, "esp-link"))
        # a link anywhere in the tree, not only on the way to the credentials
        os.symlink(os.path.join(self.d), os.path.join(esp, "EFI", "Linux", "elsewhere"))
        self.refused("is a link", uki.credential_files, esp)
        os.remove(os.path.join(esp, "EFI", "Linux", "elsewhere"))
        # the bounds: at most 32 files, each at most 1 MiB
        many = os.path.join(self.d, "many"); os.makedirs(os.path.join(many, "loader", "credentials"))
        for i in range(33):
            open(os.path.join(many, "loader", "credentials", "c%02d.cred" % i), "wb").close()
        self.refused("holds 33 files", uki.credential_files, many)
        big = os.path.join(self.d, "big"); os.makedirs(os.path.join(big, "loader", "credentials"))
        with open(os.path.join(big, "loader", "credentials", "big.cred"), "wb") as f:
            f.write(bytes(uki.MAX_CREDENTIAL_BYTES + 1))
        self.refused("is larger than", uki.credential_files, big)
        # the stub's order is the byte order of the names (strcmp16), not a case-folded one: pinned here
        # without a boot, with a pair that sorts differently under case folding
        self.assertEqual([c["file"] for c in espcreds.record({"a.cred": b"1", "B.cred": b"2"})["credentials"]], ["B.cred", "a.cred"])
        # a link on the way (loader/ pointing elsewhere) is refused
        elsewhere = os.path.join(self.d, "elsewhere"); os.rename(os.path.join(esp, "loader"), elsewhere)
        os.symlink(elsewhere, os.path.join(esp, "loader"))
        self.refused("is a link: the ESP is read as it will be installed", uki.credential_files, esp)
        self.assertFalse(os.path.islink(os.path.join(self.d, "elsewhere")))
        os.remove(os.path.join(esp, "loader")); os.rename(elsewhere, os.path.join(esp, "loader"))
        # through the command, with the record of what it was computed from
        with open(os.path.join(self.d, "host-pcrs.json"), "w") as f:
            json.dump(pcrs, f)
        rec = os.path.join(self.out, "image-7.signed.json")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(uki.main(["set", "--record", rec, "--label", "image-7", "--tpm-firmware-version", "0" * 16, "--pcrs",
                                       os.path.join(self.d, "host-pcrs.json"), "--esp", esp, "--credentials-record", os.path.join(self.d, "creds.json")]), 0)
        self.assertEqual(json.loads(out.getvalue())["pcrs"]["12"], espcreds.pcr12(files))
        with open(os.path.join(self.d, "creds.json")) as f:
            self.assertEqual(json.load(f), espcreds.record(files))
        # --esp is required: a set without PCR 12 is not made at all
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as usage:
            uki.main(["set", "--record", rec, "--label", "image-7", "--tpm-firmware-version", "0" * 16, "--pcrs", os.path.join(self.d, "host-pcrs.json")])
        self.assertEqual(usage.exception.code, 2)

    def test_a_record_is_checked_when_it_is_read(self):
        record = self.build()
        for label, change, reason in (
                ("another schema", lambda r: r.update(schema="regalia.uki-build/v99"), "record schema must be"),
                ("an extra field", lambda r: r.update(note="x"), "fields mismatch"),
                ("a missing field", lambda r: r.pop("pcr11"), "fields mismatch"),
                ("one phase only", lambda r: r["pcr11"].pop("initrd"), "record.pcr11 fields mismatch"),
                ("a PCR 11 that is not a digest", lambda r: r["pcr11"].update(initrd="zz"), "not a SHA-256 in lowercase hex"),
                ("other phase paths", lambda r: r["phase_paths"].update(system="enter-initrd"), "phase paths are not this tool's"),
                ("a section this tool does not measure", lambda r: r["sections"].update({".splash": "00" * 32}), "record.sections"),
                ("an input this tool does not take", lambda r: r["inputs"].update(extra={"sha256": "00" * 32, "size": 1}), "record.inputs names an input"),
                ("a malformed signing part", lambda r: r.update(signed={"image_sha256": "00" * 32}), "record.signed fields mismatch"),
                ("a command line without the import switch", lambda r: r.update(cmdline="root=/dev/mapper/root quiet"), "does not carry systemd.import_credentials=no"),
                ("a command line that is not the image's", lambda r: r.update(cmdline=r["cmdline"] + " quiet"), "record.cmdline is not the image's .cmdline section"),
                # the /usr it names (#61 K61V-3): the one usrhash= of its measured command line, from a /usr record input
                ("no usr_roothash", lambda r: r.pop("usr_roothash"), "fields mismatch"),
                ("a usr_roothash that is not the command line's", lambda r: r.update(usr_roothash=r["usr_roothash"][:-1] + "0" if r["usr_roothash"][-1] != "0"
                                                                                    else r["usr_roothash"][:-1] + "1"),
                 "record.usr_roothash is not the usrhash= of its command line"),
                ("no /usr record among the inputs", lambda r: r["inputs"].pop("usr_record"), "record.inputs names no /usr record")):
            with self.subTest(label):
                changed = json.loads(json.dumps(record))
                change(changed)
                self.refused(reason, uki.load_record, json.dumps(changed).encode())
        self.refused("a build record is one JSON object", uki.load_record, b"[]")
        self.refused("the record is of an unsigned image", uki.load_record, json.dumps(record).encode(), signed=True)

    def test_legacy_rejects_pin_claims_and_v2_requires_matching_claims_for_every_role(self):
        record = self.build()
        legacy = dict(record, schema=uki.SCHEMA)
        del legacy["boot_pins"]
        del legacy["release"]
        self.assertEqual(uki.load_record(m.canonical(legacy)), legacy)
        legacy["inputs"] = dict(legacy["inputs"], linux=dict(legacy["inputs"]["linux"], package_sha256="aa" * 32))
        self.refused("record.inputs.linux fields mismatch", uki.load_record, m.canonical(legacy))
        incomplete = dict(record, boot_pins={"linux": record["boot_pins"]["linux"]})
        self.refused("record.boot_pins fields mismatch", uki.load_record, m.canonical(incomplete))
        record["boot_pins"]["linux"]["package_sha256"] = "ee" * 32
        self.refused("record boot pin for linux differs", self.sign, record=record)

    def test_the_command_refuses_with_a_reason_and_no_traceback(self):
        argv = ["build", "--linux", self.inputs["linux"], "--initrd", self.inputs["initrd"], "--cmdline", self.write("bad", b"init=/bin/sh systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0\n"),
                "--os-release", self.inputs["os_release"], "--uname", self.UNAME, "--stub", self.inputs["stub"], "--pcrpkey", self.inputs["pcrpkey"],
                "--initrd-build", self.initrd_build(), "--root-key", self.inputs["root_key"], "--usr-record", self.inputs["usr_record"],
                "--linux-package", self.packages["linux"], "--stub-package", self.packages["stub"],
                "--name", "x", "--out", self.out, "--unlock-client", self.write("client", CLIENT)]
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(uki.main(argv), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("REFUSED: the command line holds 'init=/bin/sh'", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(uki.main(["verify", "--image", "/nonexistent", "--record", "/nonexistent", "--initrd-pub", "x", "--system-pub", "y", "--secure-boot-cert", "z"]), 1)
        self.assertIn("REFUSED: ", err.getvalue())


class BootPinFile(unittest.TestCase):
    def test_malformed_https_authority_is_rejected_when_loading_the_pin(self):
        data = bootpins.load()
        data["linux"]["url"] = "https:///package.deb"
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "pins.json"
            path.write_text(json.dumps(data))
            with mock.patch.object(bootpins, "PIN_FILE", path), self.assertRaisesRegex(m.Refused, "HTTPS package URL with a host"):
                bootpins.load()

    def test_missing_pin_file_or_role_refuses_without_fetching(self):
        with tempfile.TemporaryDirectory() as work:
            pin_file = Path(work) / "pins.json"
            out = Path(work) / "linux.deb"
            with mock.patch.object(bootpins, "PIN_FILE", pin_file), mock.patch.object(debverify, "fetch") as fetch:
                for missing in ("pins.json", "microcode"):
                    if missing == "microcode":
                        pin_file.write_text('{"linux": {}, "stub": {}}')
                    with contextlib.redirect_stderr(io.StringIO()) as err:
                        self.assertEqual(bootpins.main(["fetch", "linux", str(out)]), 1)
                    self.assertIn(missing, err.getvalue())
                    self.assertFalse(out.exists())
                fetch.assert_not_called()

    def test_a_fetched_package_with_wrong_bytes_is_not_written(self):
        with tempfile.TemporaryDirectory() as work:
            out = Path(work) / "linux.deb"
            pin = bootpins.load()["linux"]
            with mock.patch.object(debverify, "fetch", return_value=b"wrong package"), self.assertRaisesRegex(m.Refused, "boot package linux SHA-256 mismatch"):
                bootpins.fetch("linux", pin, out)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()




class RootKey(Case):
    """#156: the membership root the initrd trusts is a build input (--root-key), canonical and well-formed, and
    the initrd's /usr/lib/regalia/root-key.json must be it byte for byte; the inventory binds the file to the
    input, not to a hash, so a deployment's own root passes the same inventory."""
    OTHER = m.canonical("11" * 32)

    def review(self, data, root=ROOT_KEY):
        return uki.review_initrd_data(data, inventory=write_inventory(unlock_initrd(), self.d),
                                      client_sha256=hashlib.sha256(CLIENT).hexdigest(), root_key_sha256=uki.sha256(root))

    def test_the_initrd_must_hold_the_root_it_was_given(self):
        self.assertTrue(self.review(unlock_initrd())["passed"])
        self.assertEqual(self.review(unlock_initrd())["root_key"], uki.sha256(ROOT_KEY))
        missing = self.review(unlock_initrd(drop=(uki.ROOT_KEY_PATH,)))
        self.assertIn("usr/lib/regalia/root-key.json, the membership root the client trusts, is not in the image", missing["findings"])
        other = self.review(unlock_initrd({uki.ROOT_KEY_PATH: (0o100644, self.OTHER)}))
        self.assertTrue(any(f.startswith("usr/lib/regalia/root-key.json is not the root this build was given") for f in other["findings"]))
        # another deployment's root, given as its build input: the same inventory passes (it binds, it does not pin)
        self.assertTrue(self.review(unlock_initrd({uki.ROOT_KEY_PATH: (0o100644, self.OTHER)}), root=self.OTHER)["passed"])
        ungiven = uki.review_initrd_data(unlock_initrd(), inventory=write_inventory(unlock_initrd(), self.d),
                                         client_sha256=hashlib.sha256(CLIENT).hexdigest())
        self.assertIn("usr/lib/regalia/root-key.json cannot be held to the root this build was given: it was not given (--root-key)",
                      ungiven["findings"])

    def test_the_inventory_line_is_bound_to_the_input(self):
        line = [l for l in uki.initrd_inventory_lines(unlock_initrd()) if " %s " % uki.ROOT_KEY_PATH in l]
        self.assertEqual(line, ["ours regalia-kms f 0644 0:0 %s =root-key" % uki.ROOT_KEY_PATH])

    def test_the_root_given_must_be_canonical_and_well_formed(self):
        rotation = m.canonical([json.loads(ROOT_KEY), "11" * 32])
        self.assertEqual(len(uki.check_root_key({"root_key": self.write("rotation.json", rotation)})), 2)
        cases = {"--root-key is not canonical JSON": ROOT_KEY + b"\n",
                 "must be 64 lowercase hex": m.canonical("XY" * 32),
                 "the root keys must be distinct": m.canonical([json.loads(ROOT_KEY), json.loads(ROOT_KEY)]),
                 "the root is one key or a list of one to eight": m.canonical(["%02x" % i * 32 for i in range(9)]),
                 "not valid JSON": b"{"}
        for reason, raw in cases.items():
            with self.subTest(reason=reason):
                self.refused(reason, self.build, inputs={"root_key": self.write("bad-root.json", raw)}, name="image-%d" % len(reason))

    def test_the_build_record_and_the_signer_name_the_root(self):
        self.refused("the initrd's build record names another membership root", self.build,
                     inputs={"initrd_build": self.initrd_build(root_key_sha256=uki.sha256(self.OTHER))})
        inputs = dict(self.inputs, initrd_build=self.initrd_build())
        record = self.build(inputs={"initrd_build": inputs["initrd_build"]})
        said = []
        uki.sign(inputs, record, self.signing_keys(), "file", self.out, run=self.tools, second_record=json.loads(json.dumps(record)),
                 report=said.append)
        self.assertIn("the initrd trusts membership root ed25519 %s" % json.loads(ROOT_KEY)[:16], said[0])

    def test_the_root_the_signer_shows_is_the_one_whose_digest_matched(self):
        # the file holds another root from its digest check until the line is shown, and its own again for the copy
        record = self.build()
        path = self.write("root-key-swapped.json", ROOT_KEY)
        inputs = dict(self.inputs, root_key=path)
        real, reads, said = uki.read, [], []

        def read(name, *limit):
            content = real(name, *limit)
            if name == path:
                reads.append(content)
                if len(reads) == 1:
                    self.write("root-key-swapped.json", self.OTHER)
            return content

        def report(line):
            said.append(line)
            self.write("root-key-swapped.json", ROOT_KEY)

        with mock.patch.object(uki, "read", read):
            signed = uki.sign(inputs, record, self.signing_keys(), "file", self.out, run=self.tools,
                              second_record=json.loads(json.dumps(record)), report=report)
        self.assertIn("signed", signed)
        self.assertEqual(len(said), 1)
        self.assertIn("the initrd trusts membership root ed25519 %s" % json.loads(ROOT_KEY)[:16], said[0])


class InitrdBuildRecord(Case):
    """#248: the initrd's build record is an input, pinned like the others, and must name THIS initrd and THIS
    client; the build and sign commands require it."""

    def test_a_record_for_this_initrd_and_this_client_is_pinned_as_an_input(self):
        record = self.build(inputs={"initrd_build": self.initrd_build()})
        self.assertIn("initrd_build", record["inputs"])
        with open(self.initrd_build(name="again.json"), "rb") as f:
            self.assertEqual(record["inputs"]["initrd_build"]["sha256"], uki.sha256(f.read()))

    def test_v1_refuses_kernel_input_and_v2_requires_it(self):
        extra = self.initrd_build("legacy-extra.json", schema=uki.INITRD_BUILD_SCHEMA)
        self.refused("unknown=['kernel_input']", uki.check_initrd_build, dict(self.inputs, initrd_build=extra), uki.sha256(CLIENT))
        missing = self.initrd_build("pinned-missing.json", kernel_input=None)
        self.refused("missing=['kernel_input']", uki.check_initrd_build, dict(self.inputs, initrd_build=missing), uki.sha256(CLIENT))
        legacy = self.initrd_build("legacy.json", schema=uki.INITRD_BUILD_SCHEMA, kernel_input=None)
        self.assertIsNotNone(uki.check_initrd_build(dict(self.inputs, initrd_build=legacy), uki.sha256(CLIENT)))
        self.refused("a pinned UKI and a v2 initrd build record must be used together", self.build, inputs={"initrd_build": legacy})

    def test_sign_refuses_a_wrong_v2_initrd_pin_even_when_the_uki_records_agree(self):
        record = self.build()
        kernel = record["boot_pins"]["linux"]
        for field, change in (
                ("release", {"kernel": "6.12.42+deb13-amd64"}),
                ("version", {"kernel_input": dict(kernel, version="6.12.41-2")}),
                ("package_sha256", {"kernel_input": dict(kernel, package_sha256="ee" * 32)}),
                ("sha256", {"kernel_input": dict(kernel, sha256="ff" * 32)})):
            with self.subTest(field=field):
                path = self.initrd_build("wrong-" + field + ".json", **change)
                raw = uki.read(path)
                record["inputs"]["initrd_build"] = {"sha256": uki.sha256(raw), "size": len(raw)}
                second = json.loads(json.dumps(record))
                self.tools.calls.clear()
                self.refused("the initrd was built against a different pinned kernel package", self.sign,
                             record=record, second=second, inputs=dict(self.inputs, initrd_build=path))
                self.assertFalse(any(c[:2] == ["ukify", "build"] for c in self.tools.calls))
                self.assertFalse(os.path.exists(os.path.join(self.out, "image-7.efi")))

    def test_a_record_for_another_initrd_or_client_or_of_another_shape_is_refused(self):
        other = self.write("other-initrd", b"another initrd")
        cases = {
            "the initrd's build record is for another initrd": self.initrd_build("a.json", initrd=other),
            "the initrd's build record names another unlock client": self.initrd_build("b.json", client=b"another client"),
            "the initrd's build record is not a regalia.initrd-build/v1": self.initrd_build("c.json", schema="regalia.initrd-build/v0", kernel_input=None),
            "the initrd's build record names no commit": self.initrd_build("d.json", commit="HEAD"),
            "the initrd's build record names no exact Go release": self.initrd_build("e.json", go="go1.26"),
            "the initrd's build record names no archive snapshot": self.initrd_build("f.json", snapshot="latest"),
            "the initrd's build record has no packages_sha256": self.initrd_build("g.json", packages_sha256="x"),
            "the initrd's build record": self.initrd_build("h.json", packages=None),          # a field missing
            # #246: the verified set must be exactly the inventory's packages
            "verified other packages than the inventory names (not verified: none; not in the inventory: zlib1g=1:1.3-1)":
                self.initrd_build("v1.json", verified_packages=self.verified(packages={"zlib1g": {"version": "1:1.3-1", "deb_sha256": "34" * 32}})),
            "verified_packages is not a regalia.initrd-packages/v1":
                self.initrd_build("v2.json", verified_packages=self.verified(packages={"zlib1g": "1:1.3-1"})),
            "missing=['verified_packages']": self.initrd_build("v3.json", verified_packages=None),
            "verified with another keyring than the pinned Debian archive keyring":
                self.initrd_build("v4.json", verified_packages=self.verified(keyring_sha256="12" * 32)),
            "verified another inventory than the one reviewed": self.initrd_build("v5.json", verified_packages=self.verified(inventory_sha256="56" * 32)),
            "verified 1 package and 0 dracut-over lines": self.initrd_build("v6.json", verified_packages=self.verified(entries=1)),
            "the initrd's build record's verified_packages is not a": self.initrd_build("v7.json", verified_packages=self.verified(dracut_over=True)),
            "not valid JSON": self.write("i.json", b"{"),
        }
        for reason, path in cases.items():
            with self.subTest(reason=reason):
                self.refused(reason, self.build, inputs={"initrd_build": path}, name="image-%d" % len(reason))

    def test_sign_holds_the_record_to_the_inputs_and_rechecks_it(self):
        record = self.build()
        swapped = dict(self.inputs, initrd_build=self.initrd_build("swapped.json", commit="ef" * 20))
        self.refused("the input --initrd-build is not the one the record was built from", self.sign, record=record, inputs=swapped)
        left_out = {k: v for k, v in self.inputs.items() if k != "initrd_build"}
        self.refused("the input --initrd-build is not the one the record was built from", self.sign, record=record, inputs=left_out)
        self.sign(record=record)

    def test_sign_itself_refuses_a_record_without_one(self):
        """Not only the command line: a caller of the library function cannot sign an image whose record names no
        initrd build record (#248, 1e's read of #258)."""
        bare = {k: v for k, v in self.inputs.items() if k != "initrd_build"}
        record = uki.build(bare, self.UNAME, "image-bare", self.out, run=self.tools, packages={role: self.packages[role] for role in ("linux", "stub")},
                           unlock_client=self.write("regalia-unlock.compiled", CLIENT))
        self.assertNotIn("initrd_build", record["inputs"])
        self.refused("the record names no initrd build record (--initrd-build): an image is signed only from an initrd every builder "
                     "built itself", uki.sign, bare, record, self.signing_keys(), "file", self.out, run=self.tools,
                     second_record=json.loads(json.dumps(record)), report=lambda line: None)
        self.assertFalse(os.path.exists(os.path.join(self.out, "image-bare.efi")))

    def test_the_commands_require_it(self):
        argv = ["build", "--linux", self.inputs["linux"], "--initrd", self.inputs["initrd"], "--cmdline", self.inputs["cmdline"],
                "--os-release", self.inputs["os_release"], "--uname", "6.12", "--stub", self.inputs["stub"], "--pcrpkey", self.inputs["pcrpkey"],
                "--name", "x", "--out", self.out, "--unlock-client", self.write("client", CLIENT)]
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            uki.main(argv)
        self.assertIn("--initrd-build", err.getvalue())


class InitrdReview(Case):
    """#198: the initrd that is measured is read here. Layer 1, the rules, says why; layer 2, every entry pinned
    in the reviewed inventory, refuses whatever differs."""

    def review(self, data, against=None):
        """The review of `data` against the inventory of `against` (default: of `data` itself, so that only the
        rules, layer 1, can refuse)."""
        return uki.review_initrd_data(data, run=subprocess.run, inventory=write_inventory(data if against is None else against, self.d),
                                      client_sha256=hashlib.sha256(CLIENT).hexdigest(), root_key_sha256=uki.sha256(ROOT_KEY))

    def refused_by(self, data, *reasons, against=None):
        review = self.review(data, against)
        self.assertFalse(review["passed"], review)
        for reason in reasons:
            self.assertTrue(any(reason in f for f in review["findings"]), (reason, review["findings"]))
        return review

    def passes(self, data):
        review = self.review(data)
        self.assertTrue(review["passed"], review["findings"])
        return review

    def test_the_firewall_modules_file_is_required_and_held_to_its_bytes(self):
        # regalia-kms-r1s.15: without it a boot whose mesh did not run comes up with no firewall
        path = uki.FIREWALL_MODULES_LOAD[0]
        self.refused_by(unlock_initrd(drop=(path,)), path + " is not in the image")
        for body in (b"nf_tables\nnft_ct\n", uki.FIREWALL_MODULES_LOAD[1] + b"wireguard\n"):
            with self.subTest(body=body):
                self.refused_by(unlock_initrd({path: (0o100644, body)}), path + " is not this repository's")

    def test_the_filesystem_modules_file_is_required_and_held_to_its_bytes(self):
        path, body = uki.FILESYSTEM_MODULES_LOAD
        self.passes(unlock_initrd())
        self.refused_by(unlock_initrd(drop=(path,)), path + " is not in the image")
        # Named controls: no preload, no vfat, missing codepage, missing binfmt, extra module.
        for mutant, changed in (("DROP_VFAT_PRELOAD", body.replace(b"vfat\n", b"")),
                                ("DROP_CP437_PRELOAD", body.replace(b"nls_cp437\n", b"")),
                                ("DROP_BINFMT_PRELOAD", body.replace(b"binfmt_misc\n", b"")),
                                ("ADD_UNREVIEWED_MODULE", body + b"ext4\n")):
            with self.subTest(mutant=mutant):
                self.refused_by(unlock_initrd({path: (0o100644, changed)}), path + " is not this repository's")

    def test_only_the_pinned_module_files_are_allowed_in_modules_load_d(self):
        # r1s.15: refused by rule (reviewed against its own inventory, so only layer 1 can refuse), wherever systemd reads
        self.assertEqual(sorted(uki.MODULES_LOAD_DIRS), sorted(("etc/modules-load.d", "run/modules-load.d",
                                                               "usr/local/lib/modules-load.d", "usr/lib/modules-load.d")))
        for path in ("usr/lib/modules-load.d/other.conf", "etc/modules-load.d/regalia-firewall.conf",
                     "run/modules-load.d/x.conf", "usr/local/lib/modules-load.d/y.conf",
                     "etc/modules-load.d/regalia-filesystems.conf", "run/modules-load.d/regalia-filesystems.conf",
                     "usr/local/lib/modules-load.d/regalia-filesystems.conf"):
            with self.subTest(path=path):
                self.refused_by(unlock_initrd({path: (0o100644, b"wireguard\n")}), path + ": a modules-load.d file that is not the module's")

    def test_the_module_s_initrd_passes_and_the_record_says_so(self):
        review = self.passes(unlock_initrd())
        self.assertIsNone(review["crypttab"])
        self.assertEqual(sorted(review["units"]), sorted(uki.UNLOCK_UNITS))
        self.assertEqual(review["clients"], {"usr/bin/regalia-unlock": hashlib.sha256(b"\x7fELF regalia-unlock").hexdigest()})
        record = self.build()
        self.assertEqual(record["initrd_review"], uki.review_initrd_data(unlock_initrd(), client_sha256=hashlib.sha256(CLIENT).hexdigest(), root_key_sha256=uki.sha256(ROOT_KEY)))
        uki.load_record(m.canonical(record), signed=False)
        with open(os.path.join(INITRD, "dracut", "90regalia-unlock", "module-setup.sh")) as f:
            setup = f.read()
        self.assertIn("printf '%s'" % uki.RESET_DROPIN[1].decode().replace("\n", "\\n"), setup)

    def test_one_changed_byte_anywhere_is_refused_with_a_diff_naming_it(self):
        extra = {"usr/lib/dracut/hooks/pre-mount/10-x.sh": (0o100755, b"#!/bin/sh\ntrue\n"),
                 "usr/lib/systemd/system-generators/systemd-tpm2-generator": (0o100755, b"\x7fELF gen"),
                 "usr/lib/udev/rules.d/11-dm.rules": (0o100644, b"# dm\n"),
                 "usr/lib/modprobe.d/dm.conf": (0o100644, b"options dm_mod x=1\n"),
                 "usr/lib/modules/6.12/kernel/drivers/x.ko": (0o100644, b"module")}
        baseline = unlock_initrd(extra)
        self.passes(baseline)
        for path in extra:
            with self.subTest(path):
                mode, body = extra[path]
                changed = unlock_initrd(dict(extra, **{path: (mode, body[:-1] + bytes([body[-1] ^ 1]))}))
                self.refused_by(changed, "inventory: ~ %s f" % path, against=baseline)
        # the client: one changed byte, refused by the comparison with the compiled binary
        self.refused_by(unlock_initrd(dict(extra, **{"usr/bin/regalia-unlock": (0o100755, CLIENT[:-1] + b"u")})),
                        "usr/bin/regalia-unlock is not the client this build compiled", against=baseline)
        # added, removed, a mode, an owner, a link's target
        self.refused_by(unlock_initrd(dict(extra, **{"etc/profile.d/z.sh": (0o100644, b"")})), "inventory: + etc/profile.d/z.sh", against=baseline)
        self.refused_by(unlock_initrd(extra, drop=("usr/lib/udev/rules.d/11-dm.rules",)), "inventory: - usr/lib/udev/rules.d/11-dm.rules", against=baseline)
        self.refused_by(unlock_initrd(dict(extra, **{"usr/lib/modprobe.d/dm.conf": (0o100666, b"options dm_mod x=1\n")})),
                        "inventory: ~ usr/lib/modprobe.d/dm.conf f 0666", against=baseline)
        self.refused_by(unlock_initrd(dict(extra, **{"bin": (0o120777, b"usr/sbin")})), "inventory: ~ bin l 0777 0:0 usr/sbin", against=baseline)
        owned = newc_owned(unlock_initrd(extra), "usr/lib/modprobe.d/dm.conf", 1000)
        self.refused_by(owned, "inventory: ~ usr/lib/modprobe.d/dm.conf f 0644 1000:0", against=baseline)

    def test_the_inventory_names_where_each_entry_comes_from(self):
        root = os.path.join(self.d, "root")
        os.makedirs(os.path.join(root, "var/lib/dpkg/info"))
        with open(os.path.join(root, "var/lib/dpkg/status"), "w") as f:
            f.write("Package: udev\nStatus: install ok installed\nVersion: 257.13-1\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n")
        with open(os.path.join(root, "var/lib/dpkg/info/udev.list"), "w") as f:
            f.write("/lib/udev/rules.d/60-block.rules\n/usr/lib/udev\n")
        os.makedirs(os.path.join(root, "lib/udev/rules.d"))
        with open(os.path.join(root, "lib/udev/rules.d/60-block.rules"), "wb") as f:
            f.write(b"r")                                       # what the build machine has installed
        with open(os.path.join(root, "var/lib/dpkg/info/udev.list"), "a") as f:
            f.write("/lib/udev/rules.d/61-other.rules\n")
        os.symlink("graphical.target", os.path.join(root, "lib/udev/rules.d/61-other.rules"))
        with open(os.path.join(root, "var/lib/dpkg/status"), "a") as f:
            f.write("\nPackage: base-files\nStatus: install ok installed\nVersion: 13.8\n")
        with open(os.path.join(root, "var/lib/dpkg/info/base-files.list"), "w") as f:
            f.write("/var/run\n")
        os.makedirs(os.path.join(root, "var"), exist_ok=True)
        os.symlink("/run", os.path.join(root, "var/run"))
        data = unlock_initrd({"usr/lib/udev/rules.d/60-block.rules": (0o100644, b"r"), "etc/initrd-release": (0o100644, b"x"),
                              "usr/lib/udev/rules.d/61-other.rules": (0o120777, b"60-block.rules"), "var/run": (0o120777, b"../run")})
        lines = uki.initrd_inventory_lines(data, root=root)
        by_path = {l.split(" ")[5]: l.split(" ")[:2] for l in lines}
        self.assertEqual(by_path["usr/lib/udev/rules.d/60-block.rules"], ["package", "udev=257.13-1"])
        # #246: a package's path that differs from what was installed stays the package's, for the archive check to
        # refuse, unless it is on the pinned list of the paths dracut writes over
        self.assertEqual(by_path["usr/lib/udev/rules.d/61-other.rules"], ["package", "udev=257.13-1"])
        self.assertEqual(by_path["var/run"], ["generated", "dracut-over:base-files=13.8"])
        self.assertEqual(by_path["etc/initrd-release"], ["generated", "dracut"])
        self.assertEqual(by_path["usr/lib/systemd/system/regalia-unlock.service"], ["ours", "regalia-kms"])
        self.assertEqual(by_path["etc/crypttab"], ["ours", "regalia-kms"])
        # ours first, then what dracut generated (what a reader reads), then the packages' files
        classes = [l.split(" ")[0] for l in lines]
        self.assertEqual(classes, sorted(classes, key=["ours", "generated", "package"].index))
        # the inventory reads back, and what is compared ignores the reader's columns
        path = self.write("inv.txt", ("\n".join(lines) + "\n").encode())
        self.assertTrue(uki.review_initrd_data(data, inventory=path, client_sha256=hashlib.sha256(CLIENT).hexdigest(), root_key_sha256=uki.sha256(ROOT_KEY))["passed"])
        self.refused("is not CLASS ORIGIN TYPE MODE UID:GID PATH VALUE", uki.load_inventory, self.write("bad.txt", b"usr/lib/x sha256:00\n"))

    def test_a_planted_rd_luks_word_is_refused(self):
        for word in ("rd.luks.uuid=0b1c", "rd.luks=0", "luks.options=tpm2-device=auto", "rd.luks.key=/key", "rd.break", "systemd.debug_shell", "rdshell", "rdbreak=pre-mount"):
            with self.subTest(word):
                self.refused_by(unlock_initrd({"etc/cmdline.d/90-crypt.conf": (0o100644, ("%s\n" % word).encode())}),
                                "etc/cmdline.d/90-crypt.conf holds %r" % word)
        self.refused_by(unlock_initrd({"etc/cmdline": (0o100644, b"rd.luks.name=abc=root\n")}), "etc/cmdline holds")
        self.refused_by(unlock_initrd({"etc/cmdline.d": (0o120777, b"../usr/share/frag"), "usr/share/frag/x.conf": (0o100644, b"rd.luks.uuid=1\n")},
                                      drop=("etc/cmdline.d/10-quiet.conf",)), "etc/cmdline.d/x.conf holds 'rd.luks.uuid=1'")
        self.passes(unlock_initrd({"etc/cmdline.d/20.conf": (0o100644, b"# rd.luks.uuid=x\nrd.shell=0\n"),
                                   "etc/cmdline.d/notes.txt": (0o100644, b"rd.luks=1")}))
        # a fragment may repeat what the image's command line requires, and may not say otherwise (#242)
        for word in ("rd.emergency=shell", "rd.emergency=poweroff", "emergency=halt", "systemd.import_credentials=yes", "init_on_free=0"):
            with self.subTest(word):
                self.refused_by(unlock_initrd({"etc/cmdline.d/90-x.conf": (0o100644, ("%s\n" % word).encode())}),
                                "etc/cmdline.d/90-x.conf holds %r: the initrd's command line must not change what the image's command line requires" % word)
        self.passes(unlock_initrd({"etc/cmdline.d/20.conf": (0o100644, b"rd.emergency=reboot\n")}))
        # ... nor where / or /usr come from (#61 K61V-3): the root hash is the image's command line's alone
        requires, opened = "the initrd's command line must not change what the image's command line requires", "the initrd's command line must not say how the disk is opened"
        for word, reason in (("root=/dev/sda2", requires), ("systemd.verity_usr_options=ignore-corruption", requires),
                             ("systemd.verity=no", opened), ("mount.usr=/dev/sda2", opened), ("systemd.verity_usr_data=/dev/sda2", opened),
                             ("usrhash=" + USRHASH, "only the image's command line names the /usr root hash"),
                             ("rd.usrhash=" + USRHASH, "only the image's command line names the /usr root hash")):
            with self.subTest(word):
                self.refused_by(unlock_initrd({"etc/cmdline.d/90-x.conf": (0o100644, ("%s\n" % word).encode())}),
                                "etc/cmdline.d/90-x.conf holds %r: %s" % (word, reason))
        self.passes(unlock_initrd({"etc/cmdline.d/20.conf": (0o100644, b"root=tmpfs systemd.verity_usr_options=panic-on-corruption\n")}))
        # a quoted word, which systemd unquotes, is refused as such (#722 review): it would pass the rules above as another word
        for word in ("rootfstype=ext4", "rootflags=ro"):
            with self.subTest(word):
                self.refused_by(unlock_initrd({"etc/cmdline.d/90-x.conf": (0o100644, ("%s\n" % word).encode())}),
                                "etc/cmdline.d/90-x.conf holds %r: the initrd's command line must not say how the disk is opened" % word)
        for body in (b'"mount.usr=/dev/sda2"\n', b"'systemd.verity=no'\n", b"mount.usr\\=/dev/sda2\n", b'"rd.shell=1"\n'):
            with self.subTest(body):
                self.refused_by(unlock_initrd({"etc/cmdline.d/90-x.conf": (0o100644, body)}), "etc/cmdline.d/90-x.conf holds a quote or a backslash")

    def test_the_crypttab_holds_the_one_generic_line_and_nothing_else(self):
        line = b"root PARTLABEL=regalia-root none luks,x-initrd.attach,tries=0,timeout=0,x-systemd.device-timeout=0\n"
        for name, change, drop in (
                ("a PARTLABEL fallback line", {"etc/crypttab": (0o100644, line)}, ()),
                ("an extra line", {"etc/crypttab": (0o100644, b"swap /dev/sda2 /dev/urandom swap\n")}, ()),
                ("a key file", {"etc/crypttab": (0o100644, line.replace(b" none ", b" /etc/root.key "))}, ()),
                ("the build machine's", {"etc/crypttab": (0o100644, b"sda3_crypt UUID=1234 none luks,discard\n")}, ()),
                ("none at all", None, ("etc/crypttab",)),
                ("a link out of the image", {"etc/crypttab": (0o120777, b"/sysroot/etc/crypttab")}, ())):
            with self.subTest(name):
                self.refused_by(unlock_initrd(change, drop), "etc/crypttab must hold exactly the unlock client's line")
        self.passes(unlock_initrd({"etc/crypttab": (0o100644, b"# comment\n\n")}))

    def test_our_files_are_this_repository_s_and_nothing_overrides_them(self):
        unit = "usr/lib/systemd/system/regalia-unlock.service"
        self.refused_by(unlock_initrd(drop=(unit,)), unit + " is not in the image")
        self.refused_by(unlock_initrd({unit: (0o100644, b"[Service]\nExecStart=/bin/sh\n")}), unit + " is not this repository's (other bytes)")
        with open(os.path.join(INITRD, "regalia-unlock.service"), "rb") as f:
            same = f.read()
        for where in ("etc/systemd/system.control/regalia-unlock.service", "etc/systemd/system.attached/regalia-unlock.service",
                      "usr/local/lib/systemd/system/regalia-unlock.service", "etc/systemd/system/regalia-unlock.service",
                      "run/systemd/system/regalia-unlock.service"):
            with self.subTest(where):
                self.refused_by(unlock_initrd({where: (0o100644, same)}), where + ": a copy of the unlock client's unit outside")
        self.refused_by(unlock_initrd({"etc/systemd/system/regalia-unlock.service": (0o120777, b"/dev/null")}),
                        "etc/systemd/system/regalia-unlock.service: a copy of the unlock client's unit outside")
        self.refused_by(unlock_initrd(drop=("usr/bin/regalia-unlock",)), "usr/bin/regalia-unlock, the unlock client, is not in the image")
        self.refused_by(unlock_initrd({"usr/lib/regalia/wg-boot": (0o100755, b"#!/bin/sh\nexit 0\n")}), "usr/lib/regalia/wg-boot is not this repository's")
        link = "etc/systemd/system/cryptsetup.target.wants/regalia-unlock.service"
        self.refused_by(unlock_initrd(drop=(link,)), link + " is not in the image")
        self.refused_by(unlock_initrd({link: (0o120777, b"/usr/lib/systemd/system/evil.service"), "usr/lib/systemd/system/evil.service": (0o100644, b"")}),
                        link + " is not this repository's (a link to /usr/lib/systemd/system/evil.service)")

    def test_the_client_is_bound_to_the_binary_the_build_compiled_not_to_a_hash(self):
        # the inventory says "=compiled" for it; the review fails without the compiled binary, or with another
        lines = uki.initrd_inventory_lines(unlock_initrd())
        self.assertIn("ours regalia-kms f 0755 0:0 usr/bin/regalia-unlock =compiled", lines)
        self.assertFalse(any(l.startswith("ours") and "regalia-unlock " in l and l.endswith(hashlib.sha256(CLIENT).hexdigest()) for l in lines))
        review = uki.review_initrd_data(unlock_initrd())
        self.assertIn("usr/bin/regalia-unlock cannot be held to the client the build compiled: it was not given (build --unlock-client)",
                      review["findings"])
        self.assertFalse(review["passed"])
        # a client of other bytes but the same type, mode and owner passes layer 2, and is refused by the comparison
        other = unlock_initrd({"usr/bin/regalia-unlock": (0o100755, b"\x7fELF another")})
        findings = uki.review_initrd_data(other, inventory=write_inventory(unlock_initrd(), self.d),
                                          client_sha256=hashlib.sha256(CLIENT).hexdigest(), root_key_sha256=uki.sha256(ROOT_KEY))["findings"]
        self.assertEqual([f for f in findings if "regalia-unlock" in f],
                         ["usr/bin/regalia-unlock is not the client this build compiled (%s, not %s)"
                          % (hashlib.sha256(b"\x7fELF another").hexdigest(), hashlib.sha256(CLIENT).hexdigest())])
        # its mode is still pinned
        self.refused_by(unlock_initrd({"usr/bin/regalia-unlock": (0o104755, CLIENT)}), "inventory: ~ usr/bin/regalia-unlock f 4755", against=unlock_initrd())

    def test_the_client_must_be_the_one_the_build_compiled(self):
        compiled = self.write("regalia-unlock", b"\x7fELF regalia-unlock")
        self.assertTrue(self.build(unlock_client=compiled)["initrd_review"]["passed"])
        other = self.write("regalia-unlock-other", b"\x7fELF another client")
        review = self.build(name="image-8", unlock_client=other)["initrd_review"]
        self.assertFalse(review["passed"])
        self.assertTrue(any("usr/bin/regalia-unlock is not the client this build compiled" in f for f in review["findings"]), review["findings"])

    def test_every_drop_in_of_the_unlock_path_must_be_the_module_s(self):
        hostile = (0o100644, b"[Service]\nExecStart=\nExecStart=/usr/bin/sh -c 'echo key'\n")
        for where in ("usr/lib/systemd/system/regalia-unlock.service.d/z.conf", "etc/systemd/system/regalia-unlock.service.d/z.conf",
                      "etc/systemd/system/regalia-.service.d/z.conf",
                      "etc/systemd/system/systemd-cryptsetup@root.service.d/z.conf", "etc/systemd/system/systemd-cryptsetup@.service.d/z.conf",
                      "usr/lib/systemd/system/service.d/z.conf", "etc/systemd/system/socket.d/z.conf", "etc/systemd/system/cryptsetup.target.d/z.conf",
                      "etc/systemd/system/initrd-switch-root.target.d/z.conf", "etc/systemd/system.control/regalia-unlock.service.d/z.conf",
                      "run/systemd/transient/regalia-unlock.service.d/z.conf"):
            with self.subTest(where):
                self.refused_by(unlock_initrd({where: hostile}), where + ": a drop-in of the unlock path that is not the module's")
        # a dash prefix that names no unit of the unlock path applies to none (systemd: "regalia-unlock-.service.d"
        # is for regalia-unlock-*.service, and since #70 there is none): not refused
        self.passes(unlock_initrd({"etc/systemd/system/regalia-unlock-.service.d/z.conf": hostile}))
        # the module's credential reset: on any unit, the cryptsetup@ template (made at boot by the generator) included
        for unit in ("systemd-journald.service", "systemd-cryptsetup@.service"):
            reset = "usr/lib/systemd/system/%s.d/%s" % (unit, uki.RESET_DROPIN[0])
            self.passes(unlock_initrd({reset: (0o100644, uki.RESET_DROPIN[1])}))
            self.refused_by(unlock_initrd({reset: (0o100644, b"[Service]\nExecStart=/bin/sh\n")}), reset + " is not the module's credential reset")

    def test_instructions_that_would_run_something_or_move_the_socket_are_refused(self):
        for path, body, reason in (
                ("usr/lib/modprobe.d/dm.conf", b"install dm_crypt /usr/bin/sh -c 'cat /run/regalia-unlock/key.sock'\n", "runs a command when a module loads"),
                ("etc/modprobe.d/x.conf", b"remove tpm_crb /usr/bin/true\n", "runs a command when a module loads"),
                ("usr/lib/sysctl.d/50-coredump.conf", b"kernel.core_pattern=|/usr/bin/sh -c x\n", "a core_pattern that pipes to a program"),
                ("etc/sysctl.d/x.conf", b"-kernel/core_pattern = |/x\n", "a core_pattern that pipes to a program"),
                ("usr/lib/tmpfiles.d/x.conf", b"L+ /run/regalia-unlock/key.sock - - - - /dev/null\n", "acts at the unlock client's paths")):
            with self.subTest(path):
                self.refused_by(unlock_initrd({path: (0o100644, body)}), path + ":", reason)
        self.passes(unlock_initrd({"usr/lib/modprobe.d/ok.conf": (0o100644, b"options dm_mod x=1\nblacklist pcspkr\n"),
                                   "usr/lib/sysctl.d/ok.conf": (0o100644, b"kernel.core_pattern=core\n"),
                                   "usr/lib/tmpfiles.d/ok.conf": (0o100644, b"d /run/lock 0755 root root -\n")}))

    def test_links_are_followed_inside_the_image_and_a_redirected_directory_is_refused(self):
        hostile = (0o100644, b"[Service]\nExecStart=/usr/bin/sh\n")
        self.refused_by(unlock_initrd({"etc/systemd/system": (0o120777, b"../../usr/lib/evil"), "usr/lib/evil/regalia-unlock.service": hostile},
                                      drop=tuple(uki.UNLOCK_ENABLED)), "etc/systemd/system/regalia-unlock.service: a copy of the unlock client's unit")
        self.refused_by(unlock_initrd({"usr/lib/udev/rules.d/a.rules": (0o120777, b"b.rules"), "usr/lib/udev/rules.d/b.rules": (0o120777, b"a.rules")}),
                        "usr/lib/udev/rules.d/a.rules: a link loop")
        self.refused_by(unlock_initrd({"usr/lib/udev/rules.d/c.rules": (0o120777, b"/sysroot/etc/udev/c.rules")}),
                        "usr/lib/udev/rules.d/c.rules: a link to /sysroot/etc/udev/c.rules, which is not in the image")
        # ".." in a name is refused outright: the key is the name as written, never the kernel's interpretation of it
        data = unlock_initrd({"../../usr/lib/systemd/system/x.service": hostile})
        self.refused("with an empty, \".\" or \"..\" part", uki.initrd_files, data)
        self.refused_by(data, "the initrd cannot be read", against=unlock_initrd())

    def test_the_unlock_units_and_their_scripts_name_nothing_outside_the_image(self):
        # the units are ours (pinned), so what they name is checked as the repository holds them
        self.passes(unlock_initrd())
        files = uki._Files(uki.initrd_files(unlock_initrd({"usr/lib/regalia/pre": (0o100755, b"#!/bin/sh\n. /etc/regalia/boot.env\ncat /sysroot/etc/k\n")})))
        findings, seen = [], set()
        uki._scan_script(files, "usr/lib/regalia/pre", findings, seen)
        self.assertIn("usr/lib/regalia/pre:2 sources /etc/regalia/boot.env, which is not a file of the image", findings)
        self.assertIn("usr/lib/regalia/pre:3 names /sysroot/etc/k, which is not in the image", findings)
        findings = []
        for line, reason in ((b"EnvironmentFile=-/sysroot/etc/default/regalia", "EnvironmentFile names /sysroot/etc/default/regalia"),
                             (b"LoadCredential=k:/boot/efi/k.cred", "LoadCredential names /boot/efi/k.cred"),
                             (b"LoadCredential=k:/.extra/global_credentials/../k.cred", "LoadCredential names /.extra/global_credentials/../k.cred")):
            uki._scan_unit(files, "u", line.decode(), findings, set())
            self.assertTrue(any(reason in f for f in findings), (reason, findings))
        findings = []
        uki._scan_unit(files, "u", "LoadCredential=k:/.extra/global_credentials/regalia.k.cred", findings, set())
        self.assertEqual(findings, [])

    def test_compressed_and_concatenated_initrds_are_read_as_the_kernel_reads_them(self):
        import gzip
        import lzma
        main = unlock_initrd()
        early = newc([("kernel/x86/microcode/GenuineIntel.bin", 0o100644, b"ucode")])
        for name, data in (("gzip", gzip.compress(main)), ("xz", lzma.compress(main, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)),
                           ("early, padding, then gzip", early + b"\0" * 512 + gzip.compress(main)),
                           ("gzip, then padding", gzip.compress(main) + b"\0" * 4096)):
            with self.subTest(name):
                self.passes(data)
        # the early microcode archive is part of the inventory too
        self.refused_by(newc([("kernel/x86/microcode/GenuineIntel.bin", 0o100644, b"ucodf")]) + gzip.compress(main),
                        "inventory: ~ kernel/x86/microcode/GenuineIntel.bin", against=early + gzip.compress(main))
        late = newc([("etc/crypttab", 0o100644, b"root /dev/sda3 none luks\n")])
        for name, data in (("cpio after cpio", main + late), ("cpio after gzip", gzip.compress(main) + late),
                           ("gzip after gzip", gzip.compress(main) + gzip.compress(late)),
                           ("padding then cpio after xz", lzma.compress(main, format=lzma.FORMAT_XZ) + b"\0" * 8 + late)):
            with self.subTest(name):
                self.refused_by(data, "etc/crypttab must hold exactly")
        if shutil.which("zstd"):
            zst = subprocess.run(["zstd", "-q", "-c"], input=main, capture_output=True, check=True).stdout
            self.passes(zst)
        for data, reason in ((b"not an initrd at all", "neither a cpio archive, padding, nor a compression"),
                             (main[:300], "a cpio archive in the initrd is cut short"),
                             (gzip.compress(main)[:-40], "ends before its end marker"),
                             (gzip.compress(main) + b"trailing", "at byte"),
                             (b"\x1f\x8b\x08\x00garbage", "cannot be read"),
                             (gzip.compress(gzip.compress(main)), "holds another compressed stream")):
            with self.subTest(reason):
                review = uki.review_initrd_data(data)
                self.assertFalse(review["passed"])
                self.assertTrue(any("the initrd cannot be read" in f and reason in f for f in review["findings"]), review["findings"])

    def test_no_entry_can_hide_behind_another(self):
        """d9's third read: two names that decode alike (invalid UTF-8) kept one entry, so a hostile hook hid
        behind a benign one the kernel also unpacks. Names and link targets must be UTF-8, spelled once."""
        def raw(entries):
            out, ino = b"", 1
            for name, mode, data in list(entries) + [(b"TRAILER!!!", 0, b"")]:
                name += b"\0"
                out += b"070701" + b"".join(b"%08x" % v for v in (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0)) + name
                out += b"\0" * (-len(out) % 4) + data
                out += b"\0" * (-len(out) % 4)
                ino += 1
            return out
        base = unlock_initrd()
        hidden = raw([(b"usr/lib/dracut/hooks/pre-mount/10-\xff.sh", 0o100755, b"#!/bin/sh\ncat /run/regalia-unlock/key.sock\n"),
                      (b"usr/lib/dracut/hooks/pre-mount/10-\xfe.sh", 0o100755, b"#!/bin/sh\ntrue\n")])
        review = uki.review_initrd_data(base + hidden, inventory=write_inventory(base, self.d))
        self.assertFalse(review["passed"])
        self.assertTrue(any("an entry with a name that is not UTF-8: usr/lib/dracut/hooks/pre-mount/10-\\xff.sh" in f
                            for f in review["findings"]), review["findings"])
        # a link whose target is not UTF-8
        review = uki.review_initrd_data(base + raw([(b"usr/lib/x", 0o120777, b"\xff")]))
        self.assertTrue(any("the link usr/lib/x points at a target that is not UTF-8: \\xff" in f for f in review["findings"]), review["findings"])
        # one path spelled two ways, and names the kernel would have to interpret
        for entries, reason in (([(b"./usr/lib/a", 0o100644, b"1"), (b"usr/lib/a", 0o100644, b"2")], "names usr/lib/a twice, spelled differently"),
                                ([(b"usr//lib/b", 0o100644, b"1")], "with an empty, \".\" or \"..\" part"),
                                ([(b"usr/lib/../../c", 0o100644, b"1")], "with an empty, \".\" or \"..\" part"),
                                ([(b"usr/./lib/d", 0o100644, b"1")], "with an empty, \".\" or \"..\" part")):
            with self.subTest(reason):
                review = uki.review_initrd_data(base + raw(entries))
                self.assertTrue(any(reason in f for f in review["findings"]), review["findings"])
        # the same spelling twice is the kernel's own rule: the later file replaces the earlier
        later = base + raw([(b"etc/crypttab", 0o100644, b"root /dev/sda3 none luks\n")])
        self.assertTrue(any("etc/crypttab must hold exactly" in f for f in uki.review_initrd_data(later)["findings"]))

    def test_the_verified_packages_must_be_the_inventory_s_packages(self):
        """#246: a build record whose verified set misses a package the inventory names is refused (and one that
        names it passes): the builder verified exactly what the inventory pins."""
        inventory = self.write("inv-pkg.txt", ("\n".join(uki.initrd_inventory_lines(uki.read(self.inputs["initrd"])))
                                               + "\npackage zlib1g=1:1.3-1 f 0644 0:0 usr/lib/libz.so.1 " + "56" * 32 + "\n").encode())
        self.assertEqual(uki.inventory_package_origins(inventory), {"zlib1g=1:1.3-1"})
        missing = {"initrd_build": self.initrd_build("m.json", verified_packages=self.verified(inventory, entries=1))}
        with self.assertRaisesRegex(m.Refused, "not verified: zlib1g=1:1.3-1; not in the inventory: none"):
            uki.check_initrd_build(dict(self.inputs, **missing), uki.sha256(CLIENT), inventory)
        named = self.verified(inventory, packages={"zlib1g": {"version": "1:1.3-1", "deb_sha256": "34" * 32}})
        self.assertIsNotNone(uki.check_initrd_build(dict(self.inputs, initrd_build=self.initrd_build("n.json", verified_packages=named)),
                                                    uki.sha256(CLIENT), inventory))
        # the record of a build that verified this inventory under another class for one line: another sha256
        reclassed = self.write("inv-reclassed.txt", uki.read(inventory).replace(b"package zlib1g=1:1.3-1", b"generated dracut"))
        with self.assertRaisesRegex(m.Refused, "verified another inventory than the one reviewed"):
            uki.check_initrd_build(dict(self.inputs, initrd_build=self.initrd_build("r.json", verified_packages=named)),
                                   uki.sha256(CLIENT), reclassed)

    def test_only_the_pinned_paths_are_dracut_s_over_a_package(self):
        """#246: a "dracut-over" line is accepted only for a path on uki.DRACUT_OVER, with its owner, and a link only
        to the pinned target; anything else is refused when the inventory is read, so it cannot hide a package file."""
        base = "\n".join(uki.initrd_inventory_lines(uki.read(self.inputs["initrd"]))) + "\n"
        good = self.write("inv-over.txt", (base + "generated dracut-over:base-files=13.8 l 0777 0:0 var/run ../run\n"
                                           "generated dracut-over:dracut-core=106-6 f 0644 0:0 usr/lib/systemd/system/dracut-mount.service "
                                           + "78" * 32 + "\n").encode())
        self.assertIn("var/run", uki.load_inventory(good))
        self.assertEqual(uki._inventory_counts(good)[1], 2)
        for line, reason in (("generated dracut-over:udev=257.13-1 f 0644 0:0 usr/lib/udev/rules.d/60-block.rules " + "78" * 32,
                              "usr/lib/udev/rules.d/60-block.rules is not on the pinned list"),
                             ("generated dracut-over:systemd=257 l 0777 0:0 var/run ../run", "var/run is not on the pinned list"),
                             ("generated dracut-over:base-files=13.8 l 0777 0:0 var/run /tmp/evil", "var/run is not dracut's link to ../run")):
            with self.subTest(reason):
                self.refused(reason, uki.load_inventory, self.write("inv-bad-over.txt", (base + line + "\n").encode()))
        # every source a dracut-over file is held to is a file of dracut-core
        for path, (owner, source) in uki.DRACUT_OVER.items():
            self.assertTrue(source[0] == "link" or (source[0] == "dracut-core" and source[1].startswith("usr/lib/dracut/modules.d/")), path)

    def test_sign_refuses_an_image_whose_initrd_did_not_pass(self):
        bad = self.write("initrd-bad", unlock_initrd({"etc/cmdline.d/90-crypt.conf": (0o100644, b"rd.luks.uuid=1\n")}))
        record = self.build(inputs={"initrd": bad})
        self.assertFalse(record["initrd_review"]["passed"])
        bad_inputs = dict(self.inputs, initrd=bad, initrd_build=self.initrd_build("bad-build.json", initrd=bad))
        self.refused("the record's initrd review did not pass, so nothing is signed", self.sign, record=record, inputs=bad_inputs)
        forged = json.loads(json.dumps(record))
        forged["initrd_review"]["passed"] = True
        self.refused("says passed only with no finding", self.sign, record=forged, inputs=bad_inputs)
        forged["initrd_review"]["findings"] = []
        self.refused("this machine's review of the initrd is not the record's", self.sign, record=forged, inputs=bad_inputs)


def newc_owned(data, path, uid):
    """`data` (one newc archive) with `path`'s owner changed: the uid field of its header rewritten."""
    i = data.index(path.encode() + b"\0") - 110
    return data[:i + 22] + b"%08x" % uid + data[i + 30:]


class OfflineKeys(Case):
    """ADR-0002 D28: the three boot-image keys are software keys handed down by regalia-ceremony's offline-keys.py on
    sealed memfds (--*-key-fd), never files. uki reads them only after every check, matches each to its certificate,
    gives each tool its key as /dev/fd/N, and records the session (regalia-kms-d9 on #353)."""

    SESSION = "fedcba9876543210fedcba9876543210"
    ROLES = ("initrd", "system", "secure_boot")

    def memfds(self, swap=None):
        """Each role's key in a sealed memfd, as offline-keys.py passes them; `swap` {role: other role} hands a wrong one."""
        from deploy.baremetal import keyfd
        swap = swap or {}
        return {role: keyfd.sealed_memfd(bytearray(uki.read(self.key(swap.get(role, role), "key")))) for role in self.ROLES}

    def offline(self, record, fds, **kw):
        return uki.sign(self.inputs, record, {role: (None, self.key(role, "crt")) for role in self.ROLES}, "fd", self.out, run=self.tools,
                        second_record=kw.pop("second", json.loads(json.dumps(record))), report=lambda line: None,
                        key_provenance=kw.pop("provenance", "offline-keys session " + self.SESSION), key_fds=fds, **kw)

    @staticmethod
    def closed(fd):
        try:
            os.fstat(fd)
            return False
        except OSError:
            return True

    def test_keys_by_descriptor_sign_the_same_image_and_the_record_names_the_session(self):
        record, fds = self.build(), self.memfds()
        signed = self.offline(record, fds)
        self.assertEqual(signed["signed"]["key_provenance"], "offline-keys session " + self.SESSION)
        measured = [(FakeTools.options(c[2:])["--private-key"][0], p) for c, (_, p) in zip(self.tools.calls, self.tools.passed)
                    if c[:2] == [uki.TOOLS["measure"], "sign"]]
        self.assertEqual([len(p) for _, p in measured], [1, 1])
        self.assertTrue(all(path == "/dev/fd/%d" % p[0] for path, p in measured))           # each tool handed its own key
        sb = [(c, p) for c, (_, p) in zip(self.tools.calls, self.tools.passed) if os.path.basename(c[0]) == "sbsign"]
        self.assertEqual(sb[0][0][sb[0][0].index("--key") + 1], "/dev/fd/%d" % sb[0][1][0])
        self.assertFalse([c for c in self.tools.calls if "--private-key-source" in " ".join(c) or "--engine" in c])
        self.assertTrue(all(self.closed(fd) for fd in fds.values()))
        with open(os.path.join(self.out, "image-7.signed.json"), "rb") as f:
            self.assertEqual(uki.load_record(f.read(), signed=True), signed)
        self.assertEqual(uki.verify(os.path.join(self.out, "image-7.efi"), signed, self.public(), self.key("secure_boot", "crt"), run=self.tools),
                         record["pcr11"])

    def test_a_refused_image_never_reads_the_keys(self):
        """The two builders' records differ: refused, and the key descriptors are never read, only closed."""
        record, fds = self.build(), self.memfds()
        other = dict(json.loads(json.dumps(record)), name="image-8")

        def never(fd, what):
            raise AssertionError("a key was read for an image that is refused")
        with mock.patch.object(uki.keyfd, "read", never):
            self.refused("the two builders' records differ", self.offline, record, fds, second=other)
        self.assertTrue(all(self.closed(fd) for fd in fds.values()))

    def test_a_key_that_is_not_its_certificates_is_refused_before_any_tool_signs(self):
        record, fds = self.build(), self.memfds(swap={"initrd": "system"})
        self.refused("the initrd key is not the key of its certificate: nothing is signed", self.offline, record, fds)
        self.assertFalse([c for c in self.tools.calls if c[:2] == [uki.TOOLS["measure"], "sign"] or os.path.basename(c[0]) == "sbsign"])
        self.assertTrue(all(self.closed(fd) for fd in fds.values()))
        record, fds = self.build(name="image-9"), self.memfds(swap={"secure_boot": "initrd"})
        self.refused("the secure boot key is not the key of its certificate", self.offline, record, fds)
        self.assertFalse([c for c in self.tools.calls if os.path.basename(c[0]) == "sbsign"])

    def test_the_provenance_goes_with_descriptors_and_only_with_them(self):
        record = self.build()
        self.refused("carry the offline-keys session", self.offline, record, self.memfds(), provenance=None)
        self.refused("carry the offline-keys session", uki.sign, self.inputs, record, self.signing_keys(), "file", self.out, run=self.tools,
                     second_record=record, report=lambda line: None, key_provenance="offline-keys session " + self.SESSION)
        self.refused("not an offline-keys session", self.offline, record, self.memfds(), provenance="offline-keys session ab")
        self.refused("key descriptors are offline keys", uki.sign, self.inputs, record, self.signing_keys(), "file", self.out, run=self.tools,
                     second_record=record, report=lambda line: None, key_fds=self.memfds())

    def test_a_key_on_disk_is_refused_after_the_checks_and_before_anything_is_signed(self):
        record, fds = self.build(), self.memfds()
        os.close(fds["system"])
        fds["system"] = os.open(self.key("system", "key"), os.O_RDONLY)
        self.refused("a key is never read from a file on disk", self.offline, record, fds)
        self.assertFalse([c for c in self.tools.calls if c[:2] == [uki.TOOLS["measure"], "sign"]])
        self.assertTrue(all(self.closed(fd) for fd in fds.values()))

    def test_a_signed_record_whose_provenance_is_not_a_session_is_refused(self):
        record = dict(self.build(), signed={"image_sha256": "ab" * 32, "pcr_signatures": {p: {} for p in attest.PHASES},
                                            "secure_boot_cert_sha256": "cd" * 32, "key_provenance": "a file"})
        self.refused("not an offline-keys session", uki.load_record, m.canonical(record), signed=True)

    def command(self, *keyargs):
        """`uki sign` on the command line with `keyargs`; uki.sign itself is replaced by a recorder of what it is handed."""
        if not hasattr(self, "built"):
            self.built = self.write("rec.json", m.canonical(self.build()))
        path = self.built
        args = ["sign"] + [a for k in uki.INPUTS if k in self.inputs for a in ("--" + k.replace("_", "-"), self.inputs[k])]
        args += ["--uname", "6.12.41+deb13-amd64", "--record", path, "--second-record", path, "--out", self.out]
        for role in ("initrd", "system", "secure-boot"):
            args += ["--%s-cert" % role, self.key(role.replace("-", "_"), "crt")]
        seen = {}

        def recorder(inputs, record, keys, source, out, **kw):
            seen.update(source=source, provenance=kw.get("key_provenance"), keys={role: key for role, (key, _) in keys.items()},
                        fds=dict(kw.get("key_fds") or {}))
            return dict(record, signed={"image_sha256": "00" * 32})
        err = io.StringIO()
        with mock.patch.object(uki, "sign", recorder), mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()):
            code = uki.main(args + list(keyargs))
        return code, err.getvalue(), seen

    def test_the_command_hands_sign_the_descriptors_unread(self):
        fds = self.memfds()
        code, err, seen = self.command("--initrd-key-fd", str(fds["initrd"]), "--system-key-fd", str(fds["system"]),
                                       "--secure-boot-key-fd", str(fds["secure_boot"]), "--offline-session", self.SESSION)
        self.assertEqual(code, 0, err)
        self.assertEqual((seen["source"], seen["provenance"], seen["fds"]), ("fd", "offline-keys session " + self.SESSION, fds))
        self.assertEqual(seen["keys"], {role: None for role in self.ROLES})
        self.assertTrue(all(os.lseek(fd, 0, os.SEEK_CUR) == 0 for fd in fds.values()))     # untouched: sign() reads them

    def test_the_command_refuses_a_mix_and_a_missing_session(self):
        fds = self.memfds()
        code, err, _ = self.command("--initrd-key-fd", str(fds["initrd"]), "--system-key", self.key("system", "key"),
                                    "--secure-boot-key-fd", str(fds["secure_boot"]), "--offline-session", self.SESSION)
        self.assertEqual(code, 1)
        self.assertIn("all three by descriptor", err)
        code, err, _ = self.command("--initrd-key-fd", str(fds["initrd"]), "--system-key-fd", str(fds["system"]),
                                    "--secure-boot-key-fd", str(fds["secure_boot"]))
        self.assertIn("--offline-session is 32 lowercase hex", err)


class Provenance(Case):
    """#266: the build record's commit and repository files, held to the signer's own checkout in build and sign. Each
    case below is refused by one guard only, and by its own message."""

    def built(self, **change):
        return json.loads(uki.read(self.initrd_build("p.json", **change)))

    def refused_by(self, reason, checkout=None, **change):
        path = self.initrd_build("p-%d.json" % len(os.listdir(self.d)), **change)
        self.refused(reason, uki.check_initrd_build, dict(self.inputs, initrd_build=path), uki.sha256(CLIENT), checkout=checkout or FakeCheckout())

    def test_a_record_of_this_checkout_passes(self):
        self.assertIsNotNone(uki.check_initrd_build(self.inputs, uki.sha256(CLIENT), checkout=FakeCheckout()))

    def test_no_repository_files_is_refused(self):
        self.refused_by("names no repository files: it was not written by build-initrd.sh", repository_files={})

    def test_other_files_than_the_builder_records_are_refused(self):
        fewer = {k: v for k, v in FakeCheckout.FILES.items() if k != "go.mod"}
        self.refused_by("names other repository files than this checkout's deploy/baremetal/initrd/build-initrd.sh records "
                        "(missing: go.mod; not recorded by it: none)", repository_files=fewer)
        more = dict(FakeCheckout.FILES, **{"README.md": "44" * 32})
        self.refused_by("(missing: none; not recorded by it: README.md)", repository_files=more)

    def test_a_file_that_differs_from_this_checkout_is_named(self):
        self.refused_by("the initrd was built with another go.mod than this checkout's (5555555555555555, not 2222222222222222)",
                        repository_files=dict(FakeCheckout.FILES, **{"go.mod": "55" * 32}))

    def test_a_digest_that_is_not_one_is_refused(self):
        self.refused_by("the initrd's build record's go.mod is not a SHA-256", repository_files=dict(FakeCheckout.FILES, **{"go.mod": "x"}))

    def test_another_commit_is_named(self):
        self.refused_by("the initrd was built from commit %s; this checkout is at %s" % ("cd" * 20, FakeCheckout.COMMIT), commit="cd" * 20)

    def test_a_dirty_checkout_signs_nothing(self):
        self.refused_by("this checkout has changes or untracked files", checkout=FakeCheckout(clean=False))

    def test_a_client_built_with_another_go_than_go_mod_names_is_refused(self):
        """48's #300, carried here: build-initrd.sh builds with go.mod's release, so the record's go is that one."""
        self.refused_by("the initrd's client was built with go1.26.6; this checkout's go.mod names go1.26.7", checkout=FakeCheckout(go="go1.26.7"))

    def test_a_checkout_whose_config_names_a_command_is_refused(self):
        self.refused_by("this checkout's git configuration sets filter.x.clean, which a clone does not", checkout=FakeCheckout(config=("filter.x.clean",)))

    def test_the_counts_and_the_package_list_are_typed(self):
        for field, value, reason in (("source_date_epoch", "1791029700", "source_date_epoch is not a count"),
                                     ("initrd_size", True, "initrd_size is not a count"), ("initrd_entries", -1, "initrd_entries is not a count"),
                                     ("packages", "dracut=106-6", "packages is not a list of names"), ("packages", [""], "packages is not a list of names")):
            with self.subTest(field=field, value=value):
                self.refused_by(reason, **{field: value})

    def test_sign_checks_it_too(self):
        record = self.build()                                     # built from this checkout
        with mock.patch.object(uki, "Checkout", lambda: FakeCheckout(commit="cd" * 20)):     # the signer's is at another commit
            self.refused("the initrd was built from commit %s; this checkout is at %s" % (FakeCheckout.COMMIT, "cd" * 20), self.sign, record=record)


class RealCheckout(unittest.TestCase):
    """uki.Checkout itself, on a real git repository made here."""

    def setUp(self):
        if not shutil.which("git"):
            self.skipTest("needs git")
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "deploy/baremetal/initrd"))
        with open(os.path.join(self.d, uki.BUILDER), "w") as f:
            f.write('#!/bin/bash\nSCRIPT="deploy/baremetal/initrd/build-initrd.sh"\nREPO_FILES=("$SCRIPT" go.mod\n            go.sum)\n')
        for name in ("go.mod", "go.sum"):
            with open(os.path.join(self.d, name), "w") as f:
                f.write(name + "\n")
        git = lambda *a: subprocess.run(["git", "-C", self.d, "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)  # noqa: E731
        git("init", "-q")
        git("add", "-A")
        git("commit", "-q", "-m", "fixture")
        self.checkout = uki.Checkout(self.d)

    def test_it_reads_the_head_the_builder_files_and_their_digests(self):
        head = subprocess.run(["git", "-C", self.d, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(self.checkout.head(), head)
        self.assertEqual(self.checkout.builder_files(), sorted([uki.BUILDER, "go.mod", "go.sum"]))
        self.assertEqual(self.checkout.sha256("go.mod"), uki.sha256(b"go.mod\n"))
        self.assertTrue(self.checkout.clean())

    def test_an_untracked_or_changed_file_makes_it_dirty(self):
        with open(os.path.join(self.d, "stray"), "w") as f:
            f.write("x")
        self.assertFalse(self.checkout.clean())
        os.unlink(os.path.join(self.d, "stray"))
        with open(os.path.join(self.d, "go.mod"), "a") as f:
            f.write("changed\n")
        self.assertFalse(self.checkout.clean())

    def test_a_path_outside_or_through_a_link_is_not_a_file_of_it(self):
        os.symlink("go.mod", os.path.join(self.d, "link"))
        for path in ("../etc/passwd", "/etc/passwd", "link", "deploy/../go.mod"):
            with self.subTest(path=path), self.assertRaises(m.Refused):
                self.checkout.sha256(path)

    def git_config(self, *argv):
        subprocess.run(["git", "-C", self.d, "config", *argv], check=True, capture_output=True)

    def test_a_clone_s_own_config_passes(self):
        self.git_config("remote.origin.url", "https://example.invalid/r.git")
        self.git_config("branch.feat/x.merge", "refs/heads/feat/x")
        self.git_config("gc.auto", "0")                                     # actions/checkout's
        self.checkout.check_config()

    def test_a_planted_clean_filter_is_refused_before_git_status_can_run_it(self):
        """regalia-kms-d9's read: `git status` runs a clean filter the checkout's config defines, as the signer."""
        marker = os.path.join(self.d, "..", os.path.basename(self.d) + ".ran")
        self.addCleanup(lambda: os.path.exists(marker) and os.unlink(marker))
        self.git_config("filter.x.clean", "touch %s; cat" % marker)
        with open(os.path.join(self.d, ".git", "info", "attributes"), "w") as f:
            f.write("* filter=x\n")
        os.utime(os.path.join(self.d, "go.mod"), (1, 1))                     # stat changed: status refreshes go.mod
        self.checkout.clean()
        self.assertTrue(os.path.exists(marker), "the premise: git status ran the checkout's filter")
        os.unlink(marker)
        os.utime(os.path.join(self.d, "go.sum"), (1, 1))
        with self.assertRaises(m.Refused) as caught:
            uki.check_provenance({"repository_files": {}}, self.checkout)
        self.assertIn("this checkout's git configuration sets filter.x.clean, which a clone does not", str(caught.exception))
        self.assertFalse(os.path.exists(marker))

    def test_an_include_or_a_command_key_is_refused_and_named(self):
        other = os.path.join(self.d, ".git", "more")
        with open(other, "w") as f:
            f.write("[core]\n\tpager = touch /nonexistent\n")
        self.git_config("include.path", other)
        with self.assertRaises(m.Refused) as caught:
            self.checkout.check_config()
        self.assertIn("sets core.pager, include.path, which a clone does not", str(caught.exception))

    def test_neither_the_signer_s_global_config_nor_git_variables_reach_git(self):
        """regalia-kms-24 on the limitations list: provenance read the signer's global and system configuration, and
        took GIT_* from the environment. A filter defined there would run under `git status`; a GIT_DIR would read
        another repository."""
        marker = os.path.join(self.d, "..", os.path.basename(self.d) + ".global-ran")
        self.addCleanup(lambda: os.path.exists(marker) and os.unlink(marker))
        home = tempfile.mkdtemp()                                           # the signer's HOME: ~/.gitconfig and XDG's git/config
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, ".config", "git"))
        for glob in (os.path.join(home, ".gitconfig"), os.path.join(home, ".config", "git", "config")):
            with open(glob, "w") as f:
                f.write("[filter \"g\"]\n\tclean = touch %s; cat\n" % marker)
        with open(os.path.join(self.d, ".git", "info", "attributes"), "w") as f:
            f.write("go.mod filter=g\ngo.sum filter=e\n")                 # one filter per path: the last named would win
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        subprocess.run(["git", "init", "-q", other], check=True, capture_output=True)
        planted = {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config"), "GIT_DIR": os.path.join(other, ".git"),
                   "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "filter.e.clean", "GIT_CONFIG_VALUE_0": "touch %s; cat" % marker}
        os.utime(os.path.join(self.d, "go.mod"), (1, 1))
        bare = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(["git", "-C", self.d, "-c", "safe.directory=*", "status", "--porcelain"], capture_output=True,
                       env=dict(bare, HOME=home, XDG_CONFIG_HOME=os.path.join(home, ".config")))
        self.assertTrue(os.path.exists(marker), "the premise: a filter in the signer's ~/.gitconfig runs under git status")
        os.unlink(marker)
        for name in ("go.mod", "go.sum"):                                    # both filters due again under status
            os.utime(os.path.join(self.d, name), (2, 2))
        head = subprocess.run(["git", "-C", self.d, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        with mock.patch.dict(os.environ, planted):
            self.checkout.check_config()
            self.assertTrue(self.checkout.clean())
            self.assertEqual(self.checkout.head(), head)                         # this checkout's, not GIT_DIR's (which has none)
        self.assertFalse(os.path.exists(marker), "a filter from the global configuration or GIT_CONFIG_* ran")

    def test_an_untracked_file_an_ignore_rule_hides_is_not_clean(self):
        """24 and d9 on #404: status hides ignored files, and `go build` compiles an untracked .go file all the same."""
        stray = os.path.join(self.d, "deploy", "x.go")
        with open(stray, "w") as f:
            f.write("package deploy\n")
        with open(os.path.join(self.d, ".git", "info", "exclude"), "a") as f:
            f.write("*.go\n")
        self.assertEqual(subprocess.run(["git", "-C", self.d, "status", "--porcelain"], capture_output=True, text=True).stdout, "",
                         "the premise: the exclude rule hides x.go from status")
        self.assertFalse(self.checkout.clean())
        with open(os.path.join(self.d, ".git", "info", "exclude"), "w") as f:
            f.write("")
        home = tempfile.mkdtemp()                                           # the signer's own ignore file (XDG git/ignore)
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, ".config", "git"))
        with open(os.path.join(home, ".config", "git", "ignore"), "w") as f:
            f.write("*.go\n")
        with mock.patch.dict(os.environ, {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config")}):
            self.assertFalse(self.checkout.clean())

    def test_git_gets_nothing_of_the_caller_s_environment(self):
        """repo-git.sh's environment exactly: no HOME or XDG file (ignore, attributes), no GIT_*, nothing else of the caller's."""
        seen = []

        def run(argv, **kw):
            seen.append(kw["env"])
            return subprocess.CompletedProcess(argv, 0, stdout=b"ab" * 20 + b"\n", stderr=b"")
        with mock.patch.dict(os.environ, {"HOME": "/home/signer", "XDG_CONFIG_HOME": "/home/signer/.config", "GIT_DIR": "/elsewhere",
                                          "CREDENTIALS_DIRECTORY": "/run/credentials/x"}):
            uki.Checkout(self.d, run=run).head()
        self.assertEqual(seen, [{"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent",
                                 "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}])

    def test_bytecode_in_pycache_is_the_one_untracked_file_allowed(self):
        with open(os.path.join(self.d, ".gitignore"), "w") as f:
            f.write("__pycache__/\n*.py[cod]\n")                            # this repository's .gitignore
        subprocess.run(["git", "-C", self.d, "add", ".gitignore"], check=True, capture_output=True)
        subprocess.run(["git", "-C", self.d, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "ignore"], check=True, capture_output=True)
        os.makedirs(os.path.join(self.d, "deploy", "__pycache__"))
        with open(os.path.join(self.d, "deploy", "__pycache__", "uki.cpython-313.pyc"), "wb") as f:
            f.write(b"\0")
        self.assertTrue(self.checkout.clean())
        with open(os.path.join(self.d, "deploy", "stray.pyc"), "wb") as f:           # ignored by *.py[cod], but not bytecode's place
            f.write(b"\0")
        self.assertFalse(self.checkout.clean())

    def test_go_release_is_the_toolchain_line_else_the_go_line(self):
        def release(text):
            with open(os.path.join(self.d, "go.mod"), "w") as f:
                f.write(text)
            return self.checkout.go_release()
        self.assertEqual(release("module x\n\ngo 1.26.6\n"), "go1.26.6")
        self.assertEqual(release("module x\n\ngo 1.26\n\ntoolchain go1.26.7\n"), "go1.26.7")
        with self.assertRaises(m.Refused) as caught:
            release("module x\n\ngo 1.26\n")
        self.assertIn("this checkout's go.mod names no exact Go release", str(caught.exception))

    def test_a_directory_that_is_not_a_checkout_is_refused(self):
        outside = tempfile.mkdtemp()                              # not under the fixture's repository
        self.addCleanup(shutil.rmtree, outside, True)
        with self.assertRaises(m.Refused) as caught:
            uki.Checkout(outside).head()
        self.assertIn("is not a git checkout git can read", str(caught.exception))
