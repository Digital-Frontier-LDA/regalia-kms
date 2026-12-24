"""testgenesis: ALL the staging TEST genesis material of a single-node genesis, from a named TEST membership root
(regalia-kms-223; the GA's ruling of 2026-11-25 for regalia-kms-dx7.14's staging run). TEST ONLY.

    python3 -I /abs/path/to/checkout/deploy/baremetal/testgenesis.py --root-key HEX --root-pk8 TEST-root.pk8.pem --out DIR \\
        --node-id NODE --host-ipv4 A.B.C.D --prefix N --gateway A.B.C.D --nic-mac aa:bb:cc:dd:ee:ff \\
        --boot-address 10.89.0.1 --owner-underlay A.B.C.D --owner-address 10.89.0.9 \\
        --client-cidr CIDR --monitoring-cidr CIDR --admin-cidr CIDR --audit CIDR:tcp:PORT [--outbound NAME=CIDR:PROTO:PORT]... \\
        --nts NAME=CIDR[,CIDR...] --nts ... --site SITE \\
        --uki IMAGE.efi --build-record SIGNED-RECORD.json --verified-record-sha256 HEX \\
        --pcrs PCRS.json --tpm-firmware-version HEX16 --device /dev/... \\
        --owner-recipient PRIMARY:SUBKEY --owner-recipient PRIMARY:SUBKEY

Run it by its absolute path under `python3 -I` (no working directory, no PYTHON* variable and no user site on the
module path: a secrets.py beside the operator cannot replace the module every TEST key is drawn from). The module
then puts the checkout it lives in on the path, found from its own resolved file and checked to hold deploy/baremetal,
never from the working directory. `python3 -I -m` cannot work (-I drops the directory -m would find `deploy` in);
`python3 -Es -m deploy.baremetal.testgenesis` from the checkout's root still does, with the working directory first.

deploy.baremetal only VERIFIES the genesis records (manifest.card_record_keys, manifest.offline_keys_record,
ownerauth.verify, cardrecord.verify); their writers are regalia-ceremony's offline-keys.py, which signs with the
sealed offline root. A staging box under a TEST root needs the same records signed by THAT root, and this is the
one reviewed writer of them. Every record is in the exact form its verifier reads, and every output is verified
by the existing verifier, from disk, before the tool says it is done; every TEST key file is read back too and its
public key held to what the signed records name (verify_outputs).

WHAT IT WRITES, into DIR (created 0700, or an existing EMPTY directory of this user's, made 0700; a non-empty one, a
link, another user's, or one inside a git checkout, where a TEST private key could be committed, is refused). If the
run fails once DIR exists, every file and directory the run made is removed (and DIR too if the run made it): no TEST
secret is left behind by a refusal. Every file is 0600 and every name says TEST (the signing state's two files keep
the names manifest.py and cardrecord.py read; their directory says TEST):
  TM-3  TEST-cards.record.json            the card ceremony record (regalia.card-ceremony-record/v1), signed by the root:
                                          the two owner "cards'" Ed25519 keys, the release card's, ownerauth_recipients,
                                          ssh_signers; sequence 1, supersedes ""
        TEST-signing-state/               the laptop state directory (0700) manifest sign --state-dir and
                                          manifest.card_record_keys read: regalia-signing-state.json (the marker naming
                                          the root) and signing-record.jsonl (the card-record line 1, its digest)
  TM-4  TEST-offline-keys.record.json     the offline-keys generation record (regalia.offline-keys-record/v1, event
                                          generate), signed by the root, naming K_A; TEST-anchor-policy.p256.pk8.pem (K_A)
  TM-5  TEST-ownerauth.record.json        the owner-authorization record (regalia.ownerauth-record/v1), and
        TEST-ownerauth-NODE.value         the node's value: 64 lowercase hex and a newline (ownerauth.read_value's form)
  TM-6  TEST-owner-main.ed25519.pk8.pem, TEST-owner-backup.ed25519.pk8.pem    the owner "cards'" keys as plain files
        TEST-release.ed25519.pk8.pem, TEST-ssh-owner-{main,backup}.key/.pub   the release and SSH signer keys
        TEST-owner-recipients.txt         the two --recipient values owner.py contribute takes (the decryption subkeys)
  TM-7  TEST-owner-wg.key, .pub, .pub.hex the owner's WireGuard pair (X25519, `wg genkey` form, base64), the public key
                                          also as 64 hex: propose --genesis --owner-wg-pub
  TM-8  TEST-site.json                    regalia.baremetal-site/v1 of a single-node host (boot_mesh.owner), loaded back
                                          by sitecfg.load; NTS servers named by host name need a resolver, as enrol
                                          commit requires (sitecfg.resolver): --outbound dns=ADDR/32:udp:53 and
                                          --outbound dns-tcp=ADDR/32:tcp:53
        TEST-regalia.site.cred            the site credential used by enrollment (bootcreds.site_document)
  TM-9  TEST-measurements.json            epoch-1 bootstrap set: host PCR 7, build-record PCR 11, and site-only PCR 12.
                                          After enrol paths, finalize checks the signed enrolment record against the live
                                          ESP. The TEST root replaces the bootstrap set before owner-assisted boot.
  TM-10 TEST-lockout.value                a TPM lockout authorization: 32 printable characters and a newline
                                          (tpm-lockout.sh --set reads one line on stdin)
        TEST-genesis.json                 what was made (public values only), "TEST": true
        TEST-README.txt                   how each output is used, the stand-ins, how the owner keys are loaded
        TEST-SHA256SUMS                   SHA-256 of every other file (sha256sum -c form)

THE ROOT. --root-key names it (64 hex, the raw Ed25519 public key: root-key.json's value); --root-pk8 is its private
key (unencrypted PKCS#8 PEM, a regular file of this user's, mode 0600, never a link), whose public key must be the
named one. It is read into a bytearray, loaded and zeroed, and never printed or written.

THE GUARD. Refused, before the private key is read, unless the named root is TEST:
  (a) DENY: a real or ceremony root (REAL_ROOTS, with where each id comes from) is refused FIRST, whatever the allow-list
      says: putting one on TEST_ROOTS changes nothing. A caller's `deny` only ADDS to REAL_ROOTS, never replaces it;
  (b) ALLOW: only a root on the explicit allow-list TEST_ROOTS is accepted (the staging TEST root of dx7.14). Anything
      else, an unknown root included, is refused. `generate(..., allow=...)` is the tests' hook for a throwaway root;
      the command line has no way to extend the list.
  (c) the image: run uki verify with the trusted TEST image signing keys before generation (see README.md). The CLI
      checks that the build record bytes match the SHA-256 captured at verification and that the UKI matches the
      record's signed image digest. The initrd review must have PASSED, and the root its image pins
      (initrd_review.root_key: the SHA-256 of the root-key.json bytes build-initrd.sh was given, which uki.check_root_key
      and build-initrd.sh require to be canonical JSON) must be THIS root alone, in one of the two forms
      membership.root_entries takes for one Ed25519 root: "<hex>" or ["<hex>"]. TEST material for an image that trusts
      another root, also trusts another (a longer list), or pins none, is refused.
No production root exists yet (no ceremony has run, manifest.py's limitations): when one does, its id goes on
REAL_ROOTS in the same change that records it.

Before generation, verify that both supplied TEST OpenPGP key pairs can encrypt and decrypt (see README.md).
The tool makes no SoftHSM, HSM, TPM, gpg or network calls. It reads PCR values from the operator's file.
The release key's OpenPGP fingerprint and the ownerauth envelope digests remain stand-ins. TEST-README.txt
describes the output and points to the TEST token signing check.
"""
import os
import sys

if __package__ in (None, ""):
    # run by path (python3 -I /abs/.../deploy/baremetal/testgenesis.py): the checkout this file is in goes on the module
    # path, from the file's own resolved location, never the working directory
    _HERE = os.path.dirname(os.path.realpath(__file__))
    _CHECKOUT = os.path.dirname(os.path.dirname(_HERE))
    if not (os.path.basename(_HERE) == "baremetal" and os.path.basename(os.path.dirname(_HERE)) == "deploy"
            and os.path.isfile(os.path.join(_HERE, "membership.py")) and os.path.isfile(os.path.join(_HERE, "__init__.py"))):
        raise SystemExit("REFUSED: %s is not deploy/baremetal/testgenesis.py inside a regalia-kms checkout" % os.path.realpath(__file__))
    sys.path.insert(0, _CHECKOUT)

import argparse
import base64
import contextlib
import datetime
import errno
import hashlib
import hmac
import json
import re
import secrets
import stat
import types

from deploy.baremetal import (attest, bootcreds, cardrecord, enrol, espcreds, manifest, measurements, membership,
                              ownerauth, sitecfg, uki, unlock)

Refused, require = membership.Refused, membership.require

TOOL = "regalia-kms testgenesis/1 (TEST)"
MARK = "TEST"
SCHEMA = "regalia.testgenesis/v1"

# (b) the explicit allow-list: the TEST roots this tool signs for, by key id (the raw Ed25519 public key, 64 hex)
TEST_ROOTS = frozenset({
    # the dx7-14 staging TEST root: ~/.config/regalia-staging/dx7-14/test-root/root-key.json (regalia-kms-dx7.14)
    "6df81ed70ee55731c409a4c8c676203f69c55bb8c2d0b394f76919d77bb88c30",
})

# (a) the deny-list: real or ceremony roots, refused even if one is put on TEST_ROOTS. No production root is pinned
# anywhere yet (no ceremony has run); these are the roots regalia-ceremony's REAL writers produced, kept in this
# repository as vectors (their records are public: a root whose signed records are published is never a staging root)
REAL_ROOTS = types.MappingProxyType({
    "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c": "tests/vectors/card-ceremony-record/root.hex",
    "8e119683841b2edd12a3f01c1a1985b49a373f782ce4c0bb0ed90e182dd8346f": "tests/vectors/card-ceremony-record/writer-run/root.hex",
    "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394":
        "tests/vectors/card-ceremony-record/other-root.json (freshness/marker-other-root)",
    "c62f5b68e34b9abd5c417cdc610eb544b6b7d141d7e8cf7fd4b6a367c029b5ad": "tests/vectors/offline-keys-record/root.hex",
    "d253f87454a3717ca6d4aa59b0a64db1e1e0a1a0d6c577d701f02580fd62cb95": "tests/vectors/offline-keys-record/root-fd8df0a.hex",
    "5a91603f023794dd2c8acc92fd470da260bbf06a4d08e2b916dca643c9b605a9": "tests/vectors/offline-keys-record/root-rc133.hex",
    "becd9865eb9eef864694071aa83d221a85edc9f137ddae0224a9c0d0a2b53b76": "tests/vectors/ownerauth-v1.json (root)",
})

# the TEST card serials (decimal, no leading zero: cardrecord.SERIAL), none a bench YubiKey's
OWNER_SERIALS = ("91000001", "91000002")
RELEASE_SERIALS = ("91000003", "91000004")
PCR_SURVEY_INDICES = {str(i) for i in range(8)}
HOST_UNLOCK_PCRS = tuple(str(i) for i in bootcreds.UNLOCK_PCRS if i not in (11, 12))
LOCKOUT_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"   # printable, no space, none easily misread
LOCKOUT_LENGTH = 32
MAX_KEY_FILE = 16 * 1024
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def check_root(root, allow=None, deny=None):
    """The guard (module text): `root` (64 hex) refused if it is a real or ceremony root, whatever `allow` says, and
    unless it is on `allow` (default TEST_ROOTS). REAL_ROOTS ALWAYS applies: `deny` (ids) only adds to it (#787 review).
    Returns it."""
    allow = TEST_ROOTS if allow is None else allow
    deny = dict(REAL_ROOTS, **{extra: "a caller's deny-list" for extra in (deny or ()) if extra not in REAL_ROOTS})
    require(isinstance(root, str) and re.fullmatch(r"[0-9a-f]{64}", root) is not None,
            "--root-key is not a raw Ed25519 public key (64 lowercase hex, root-key.json's value)")
    require(root not in deny, "the root %s is a real or ceremony root (%s): TEST material is never made for it, whatever the "
            "allow-list says" % (root, deny.get(root, "the deny-list")))
    require(root in allow, "the root %s is not on the TEST allow-list (testgenesis.TEST_ROOTS): only a named TEST root is "
            "accepted, never an unknown one" % root)
    return root


def root_key_pins(root):
    """The SHA-256 values initrd_review.root_key takes for an image that pins `root` alone: uki.py hashes the --root-key
    file's bytes (review_initrd's root_key_sha256 = sha256(read(--root-key))), which build-initrd.sh and check_root_key
    require to be canonical JSON accepted by membership.root_entries. For one Ed25519 root that is the bare string
    "<hex>" (typed entries are for ecdsa-p256 only, membership.revocation_entry) or the one-element list ["<hex>"]."""
    return {hashlib.sha256(membership.canonical(form)).hexdigest() for form in (root, [root])}


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stand_in(*parts):
    """A named stand-in SHA-256: what a TEST record holds where a ceremony would name a real artifact."""
    return hashlib.sha256(b"\0".join([b"regalia testgenesis stand-in (TEST)"] + [p.encode() for p in parts])).hexdigest()


def _fingerprint_stand_in(*parts):
    """A stand-in OpenPGP fingerprint (40 upper-case hex), named as one in TEST-genesis.json."""
    # SHA-1 only to name the stand-in label in this TEST material (an OpenPGP fingerprint's 40-hex shape): no trust decision is made on it
    return hashlib.sha1(b"\0".join([b"regalia testgenesis OpenPGP stand-in (TEST)"] + [p.encode() for p in parts])).hexdigest().upper()


# ---- the root's private key ----

def read_root_private(path, root):
    """The root's private key from `path` (module text): a regular file of this user's, mode 0600, not a link; one
    unencrypted PKCS#8 PEM Ed25519 key whose public key is `root`. The buffer is zeroed once the key is loaded."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as error:
        raise Refused("--root-pk8 %s cannot be opened (%s): it is never read through a link" % (path, error.strerror)) from None
    buffer = bytearray()
    try:
        held = os.fstat(fd)
        require(stat.S_ISREG(held.st_mode) and held.st_uid == os.geteuid() and held.st_mode & 0o077 == 0,
                "--root-pk8 %s is not a regular file of this user's, mode 0600" % path)
        while len(buffer) <= MAX_KEY_FILE:
            chunk = os.read(fd, MAX_KEY_FILE + 1 - len(buffer))
            if not chunk:
                break
            buffer += chunk
        require(len(buffer) <= MAX_KEY_FILE, "--root-pk8 %s is larger than %d bytes" % (path, MAX_KEY_FILE))
        try:
            # the bytearray itself (a bytes-like is taken), so no unzeroable bytes copy of the key is made here
            key = serialization.load_pem_private_key(buffer, password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise Refused("--root-pk8 %s is not one unencrypted PKCS#8 PEM private key" % path) from None
    finally:
        os.close(fd)
        for i in range(len(buffer)):
            buffer[i] = 0
    require(isinstance(key, Ed25519PrivateKey), "--root-pk8 %s is not an Ed25519 key: the membership root is one (D28)" % path)
    require(hmac.compare_digest(_raw_public(key), root), "--root-pk8 %s is not the private key of --root-key %s" % (path, root))
    return key


def _raw_public(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _pk8(key):
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _spki_b64(key):
    from cryptography.hazmat.primitives import serialization
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def _signed(root_key, domain, record):
    """{record, signature}: the root's Ed25519 signature over `domain` + canonical(record), as each verifier checks it."""
    return {"record": record, "signature": root_key.sign(domain + membership.canonical(record)).hex()}


def _proven(key, sign_verify):
    """A key's operation proof, as the generation record's operation_proof says "verified": it signed a fresh challenge
    that verified under its own public key."""
    challenge = secrets.token_bytes(32)
    sign_verify(key, challenge)
    return "verified"


# ---- the output directory ----

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _identity(info):
    return info.st_dev, info.st_ino


def _require_outside_checkout(fd, path):
    """Search the ancestors of the held directory for a checkout marker, including a worktree's .git file."""
    here = os.dup(fd)
    try:
        while True:
            try:
                os.stat(".git", dir_fd=here, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Refused("--out is inside the git checkout %s: use a directory outside any checkout" % path)
            up = os.open("..", DIR_FLAGS, dir_fd=here)
            previous, here = here, up
            try:
                if _identity(os.fstat(previous)) == _identity(os.fstat(here)):
                    return
            finally:
                os.close(previous)
            path = os.path.dirname(path)
    finally:
        os.close(here)


def _destination(path):
    """Return a held, trusted parent and a single destination name. The caller closes the parent."""
    given = os.path.abspath(path)
    name = os.path.basename(given)
    require(name not in ("", ".", ".."), "--out %s does not name a file or directory of its own" % path)
    parent = os.path.dirname(given)
    try:
        fd = enrol._open_trusted(parent)
    except enrol.Refused as refusal:
        raise Refused("--out %s: %s" % (path, refusal)) from None
    try:
        _require_outside_checkout(fd, parent)
        return fd, name, os.path.join(parent, name)
    except BaseException:
        os.close(fd)
        raise


class Output:
    """The caller's directory, and nothing outside it: every write is a plain name (or one TEST sub-directory) under the
    directory's own descriptor, O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600. It remembers what THIS run made, so discard()
    removes exactly that (and the directory itself only if this run made it), never anything else."""

    def __init__(self, path):
        self.parent, self.name, self.path = _destination(path)
        self.files, self.dirs, self.made = [], {}, False
        self.fd = None
        try:
            require(self.path != os.path.realpath(os.path.expanduser("~")),
                    "--out %s is the home directory itself: name a directory of its own" % self.path)
            try:
                try:
                    self.fd = os.open(self.name, DIR_FLAGS, dir_fd=self.parent)
                except FileNotFoundError:
                    os.mkdir(self.name, 0o700, dir_fd=self.parent)
                    self.made = True
                    self.fd = os.open(self.name, DIR_FLAGS, dir_fd=self.parent)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Refused("--out %s is not a directory of this user's (a link is refused)" % self.path) from None
                raise
            held = os.fstat(self.fd)
            require(stat.S_ISDIR(held.st_mode) and held.st_uid == os.geteuid(),
                    "--out %s is not a directory of this user's (a link is refused)" % self.path)
            _require_outside_checkout(self.fd, self.path)
            require(not (held.st_mode & (stat.S_IWGRP | stat.S_IWOTH)),
                    "--out %s is writable by group or others" % self.path)
            require(not os.listdir(self.fd), "--out %s is not empty: TEST material is written only into an empty directory" % self.path)
            os.fchmod(self.fd, 0o700)
        except BaseException:
            self.close()
            raise

    def _parts(self, name):
        parts = name.split("/")
        require(1 <= len(parts) <= 2 and all(NAME.fullmatch(p) for p in parts) and all(p not in (".", "..") for p in parts),
                "%r is not a plain name inside --out" % name)
        require(parts[0].startswith(MARK + "-"), "%r is not marked TEST" % name)
        return parts

    def mkdir(self, name):
        self._parts(name)
        os.mkdir(name, 0o700, dir_fd=self.fd)
        dfd = os.open(name, DIR_FLAGS, dir_fd=self.fd)
        self.dirs[name] = dfd
        held = os.fstat(dfd)
        require(stat.S_ISDIR(held.st_mode) and held.st_uid == os.geteuid(), "%s is not this user's directory" % name)
        os.fchmod(dfd, 0o700)

    def _dir(self, parts):
        if len(parts) == 1:
            return self.fd
        return self.dirs[parts[0]]

    def write(self, name, data):
        parts = self._parts(name)
        where = self._dir(parts)
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=where)
        self.files.append(name)                    # made by this run: discard() removes it, whatever follows
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        return os.path.join(self.path, *parts)

    def json(self, name, obj):
        return self.write(name, json.dumps(obj, indent=1, sort_keys=True).encode() + b"\n")

    def read(self, name):
        parts = self._parts(name)
        return _read_at(self._dir(parts), parts[-1], membership.MAX_BYTES)

    @staticmethod
    def _attached(parent, name, fd):
        return _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == _identity(os.fstat(fd))

    def require_attached(self):
        """Flush the file names, including the signing record, before publishing success."""
        for directory in self.dirs.values():
            os.fsync(directory)
        os.fsync(self.fd)
        os.fsync(self.parent)
        require(self._attached(self.parent, self.name, self.fd), "--out changed after it was opened")

    def discard(self):
        """Removes what this run made, by name under the directory's descriptor: its files, then its sub-directories,
        then --out itself if this run made it (and it is empty). Returns the names it could not remove."""
        left = []
        for name in reversed(self.files):
            parts = self._parts(name)
            try:
                os.unlink(parts[-1], dir_fd=self._dir(parts))
            except FileNotFoundError:
                pass
            except OSError:
                left.append(name)
        for name, fd in reversed(list(self.dirs.items())):
            try:
                if self._attached(self.fd, name, fd):
                    os.rmdir(name, dir_fd=self.fd)
                else:
                    left.append(name + "/")
            except FileNotFoundError:
                pass
            except OSError:
                left.append(name + "/")
        self.files = []
        if self.made and not left:
            try:
                if self._attached(self.parent, self.name, self.fd):
                    os.rmdir(self.name, dir_fd=self.parent)
                else:
                    left.append(".")
            except OSError:
                left.append(".")
        return left

    def close(self):
        for fd in self.dirs.values():
            os.close(fd)
        if self.fd is not None:
            os.close(self.fd)
        os.close(self.parent)


# ---- the inputs ----

def _load_json(path, limit, what):
    try:
        with open(path, "rb") as f:
            return membership.load(f.read(limit + 1), limit)
    except OSError as error:
        raise Refused("%s %s cannot be read (%s)" % (what, path, error.strerror)) from None


def _validate_pcr_survey(pcrs):
    require(isinstance(pcrs, dict) and set(pcrs) == PCR_SURVEY_INDICES,
            "--pcrs is not exactly PCRs 0-7 ({\"0\": \"<64 hex>\", ..., \"7\": ...}): 11 comes from the build record, 12 from the "
            "site credential")
    for index, value in pcrs.items():
        membership.hex_field(value, 64, "--pcrs PCR %s" % index)


def read_pcrs(path):
    """Read the host's PCR 0-7 survey from the operator's file."""
    pcrs = _load_json(path, 65536, "--pcrs")
    _validate_pcr_survey(pcrs)
    return pcrs


def read_verified_record(path, expected_sha256, image):
    """Bind the input bytes to the operator's successful UKI verification."""
    membership.hex_field(expected_sha256, 64, "--verified-record-sha256")
    raw = uki.read(path, membership.MAX_BYTES)
    require(hmac.compare_digest(uki.sha256(raw), expected_sha256),
            "--build-record differs from the verified UKI build record")
    record = uki.load_record(raw, signed=True)
    require(hmac.compare_digest(uki.sha256(uki.read(image)), record["signed"]["image_sha256"]),
            "--uki differs from the image named by the verified build record")
    return record


def _endpoint(text, what):
    parts = text.split(":")
    require(len(parts) == 3 and parts[1] in ("tcp", "udp") and parts[2].isdigit(), "%s %r is not CIDR:PROTO:PORT" % (what, text))
    return {"cidr": parts[0], "proto": parts[1], "port": int(parts[2])}


def site_document(args):
    """regalia.baremetal-site/v1 of a single-node host, from the command line (sitecfg validates it)."""
    outbound = [dict(_endpoint(args.audit, "--audit"), name="audit")]
    for item in args.outbound:
        name, _, rest = item.partition("=")
        outbound.append(dict(_endpoint(rest, "--outbound"), name=name))
    nts = []
    for item in args.nts:
        name, _, cidrs = item.partition("=")
        nts.append({"name": name, "cidrs": [c for c in cidrs.split(",") if c]})
    return {"schema": sitecfg.SCHEMA, "site": args.site, "host_ipv4": args.host_ipv4, "kms_port": args.kms_port,
            "ssh_port": args.ssh_port, "client_cidrs": args.client_cidr, "monitoring_cidrs": args.monitoring_cidr,
            "admin_cidrs": args.admin_cidr, "outbound": outbound, "time": {"nts": nts},
            "boot_mesh": {"node_id": args.node_id, "interface": args.boot_interface, "listen_port": args.listen_port,
                          "address": args.boot_address, "unlock_port": args.unlock_port, "nic_mac": args.nic_mac,
                          "prefix": args.prefix, "gateway": args.gateway, "peers": [],
                          "owner": {"underlay": args.owner_underlay, "address": args.owner_address}},
            "service_mesh": None}


def _recipients(given):
    """Read both owner cards' TEST OpenPGP fingerprints in role order."""
    require(len(given) == 2, "give --owner-recipient twice (owner-main, then owner-backup)")
    out = []
    for item in given:
        primary, _, subkey = item.partition(":")
        for fpr in (primary, subkey):
            require(cardrecord.OPENPGP_FPR.fullmatch(fpr) is not None,
                    "--owner-recipient is PRIMARY:SUBKEY, 40 upper-case hex each")
        out.append((primary, subkey))
    require(len({fpr for pair in out for fpr in pair}) == 4, "the owner recipient fingerprints must be distinct")
    return out


# ---- the material ----

def generate(root, root_pk8, out, node_id, site, build_record, pcrs, tpm_firmware_version, device, recipients, label=None,
             allow=None, deny=None, say=print):
    """Everything the module text lists, written into `out` and verified from disk by the existing verifiers. `site` is
    the site document, `build_record` the verified signed record, and `pcrs` the PCR 0–7 map. `recipients` holds
    two preflighted PRIMARY:SUBKEY pairs. `allow` is the tests' hook for a throwaway root. Returns TEST-genesis.json."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
    from cryptography.hazmat.primitives import hashes
    check_root(root, allow, deny)
    recipients = _recipients(recipients)
    require(isinstance(node_id, str) and enrol.NODE_ID.fullmatch(node_id) is not None,
            "--node-id %r is not an enrolment node ID: start with a lowercase letter" % (node_id,))
    require(node_id != membership.OWNER, "--node-id %r is reserved for the owner party" % (node_id,))
    require(isinstance(device, str) and unlock.ROOT_DEVICE_RE.fullmatch(device) is not None,
            "--device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
    # the inputs judged before any key is read or any file written
    try:
        cfg = sitecfg.validate(site)
        sitecfg.resolver(cfg)          # regalia-kms-r1s.14: enrol commit refuses a site whose NTS names nothing resolves
    except sitecfg.InvalidSite as invalid:
        raise Refused("the site: %s" % invalid) from None
    require(sitecfg.profile(cfg) == sitecfg.SINGLE_NODE and cfg["boot_mesh"]["node_id"] == node_id,
            "the site is not a single-node host's (boot_mesh.owner) for %s" % node_id)
    record = uki.load_record(membership.canonical(build_record), signed=True)
    require(record["initrd_review"]["passed"] is True, "the build record's initrd review did not pass (%s): TEST material is made "
            "only for a reviewed image" % "; ".join(record["initrd_review"]["findings"]))
    pinned = record["initrd_review"]["root_key"]
    # council on #787: an image that pins NO root is refused too (staging images always pin the TEST root they trust)
    require(pinned is not None, "the build record's image pins no membership root (initrd_review.root_key is null): TEST "
            "material is made only for an image that trusts this TEST root")
    require(pinned in root_key_pins(root),
            "the build record's image pins another membership root (initrd_review.root_key %s is the SHA-256 of neither form of "
            "root-key.json for %s alone): TEST material is made only for an image that trusts this TEST root" % (pinned, root))
    _validate_pcr_survey(pcrs)
    host_pcrs = {index: pcrs[index] for index in HOST_UNLOCK_PCRS}
    site_cred = bootcreds.site_document(cfg, device)
    # Bootstrap keeps PCR 12 selected. The enrolled ESP digest is known only after the two seals are written.
    entry = uki.measurement_set(record, label or record["name"], tpm_firmware_version, host_pcrs, {"regalia.site.cred": site_cred})
    root_key = read_root_private(root_pk8, root)

    output = Output(out)
    done = False
    try:
        summary = _write_all(output, root, root_key, node_id, site, cfg, site_cred, entry, record, recipients, say,
                             serialization, ec, ed25519, x25519, hashes)
        done = True
        return summary
    except (Refused, OSError) as failure:
        left = output.discard()
        done = True
        if left:
            raise Refused("%s; %s is INCOMPLETE and still holds TEST material this run could not remove (%s): delete it, nothing "
                          "in it is to be used" % (failure, output.path, ", ".join(left))) from None
        raise Refused("%s; everything this run wrote under %s was removed" % (failure, output.path)) from None
    finally:
        if not done:                                   # any other exception, including an interrupt
            left = output.discard()
            if left:
                print("testgenesis: %s is INCOMPLETE and still holds TEST material this run could not remove (%s): "
                      "delete it, nothing in it is to be used" % (output.path, ", ".join(left)), file=sys.stderr)
        output.close()


def _write_all(output, root, root_key, node_id, site, cfg, site_cred, entry, record, recipients, say, serialization, ec, ed25519,
               x25519, hashes):
    at, session = _now(), secrets.token_hex(16)
    fingerprint = hashlib.sha256(bytes.fromhex(root)).hexdigest()
    root_entry = {"alg": "ed25519", "key": root}
    stand_ins = []

    # TM-6: the owner "cards'", the release card's and the SSH signers' keys, plain TEST Ed25519 keys
    owners = {role: ed25519.Ed25519PrivateKey.generate() for role in cardrecord.ROLES}
    release = ed25519.Ed25519PrivateKey.generate()
    ssh = {role: ed25519.Ed25519PrivateKey.generate() for role in cardrecord.ROLES}
    serial = dict(zip(cardrecord.ROLES, OWNER_SERIALS))
    release_fpr = _fingerprint_stand_in("release", _raw_public(release))
    stand_ins.append("release_key.fingerprint (the release card's OpenPGP fingerprint): a stand-in")
    stand_ins.append("owner_keys[].attestation_sha256: stand-ins, as for every record today (cardrecord.py's limitations, #400)")
    recipient_of = dict(zip(cardrecord.ROLES, recipients))

    # TM-3: the card ceremony record, signed by the root
    card = {"schema": cardrecord.SCHEMA, "event": cardrecord.EVENT, "session": session, "tool": TOOL, "at": at, "sequence": 1,
            "supersedes": "", "root_entry": root_entry, "root_fingerprint": fingerprint,
            "owner_keys": [{"role": role, "serial": serial[role], "alg": "ed25519", "key": _raw_public(owners[role]), "attested": True,
                            "attestation_sha256": {k: _stand_in("attestation", role, k, _raw_public(owners[role])) for k in ("sig", "dec", "aut")}}
                           for role in cardrecord.ROLES],
            "release_key": {"alg": "ed25519", "key": _raw_public(release), "fingerprint": release_fpr, "cards": list(RELEASE_SERIALS),
                            "imported": True, "attested": False},
            "ownerauth_recipients": [{"serial": serial[role], "primary": recipient_of[role][0], "subkey": recipient_of[role][1]}
                                     for role in cardrecord.ROLES],
            "ssh_signers": [{"serial": serial[role], "key": ssh[role].public_key().public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()} for role in cardrecord.ROLES]}
    card_envelope = _signed(root_key, cardrecord.RECORD_DOMAIN, card)
    output.json("TEST-cards.record.json", card_envelope)
    output.mkdir("TEST-signing-state")
    output.write("TEST-signing-state/" + cardrecord.SIGNING_STATE,
                 membership.canonical({"root": root, "schema": cardrecord.SIGNING_STATE_SCHEMA}))
    output.write("TEST-signing-state/" + cardrecord.SIGNING_RECORD, json.dumps(
        {"at": at, "digest": cardrecord.digest(card), "key": root, "kind": "card-record", "sequence": 1}, sort_keys=True).encode() + b"\n")

    # TM-4: the offline-keys generation record, K_A beside it
    anchor = ec.generate_private_key(ec.SECP256R1())
    anchor_point = anchor.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
    proof = {"root": _proven(root_key, lambda k, c: k.public_key().verify(k.sign(c), c)),
             "anchor-policy": _proven(anchor, lambda k, c: k.public_key().verify(k.sign(c, ec.ECDSA(hashes.SHA256())), c,
                                                                                    ec.ECDSA(hashes.SHA256())))}
    offline = {"schema": manifest.OFFLINE_KEYS_SCHEMA, "event": "generate", "threshold": 1, "shares": 1,
               "slip39_identifier": secrets.randbelow(32768), "master_id": secrets.token_hex(16),
               "publics": {"root": {"alg": "ed25519", "spki": _spki_b64(root_key)},
                           "anchor-policy": {"alg": "ecdsa-p256", "spki": _spki_b64(anchor)}},
               "root_entry": root_entry, "anchor_policy_entry": {"alg": "ecdsa-p256", "key": anchor_point},
               "root_fingerprint": fingerprint, "files": {}, "operation_proof": proof, "tool": TOOL, "at": at}
    output.json("TEST-offline-keys.record.json", _signed(root_key, manifest.OFFLINE_KEYS_DOMAIN, offline))
    output.write("TEST-anchor-policy.p256.pk8.pem", _pk8(anchor))
    stand_ins.append("offline-keys record: threshold 1 of 1, no Shamir shares and no sealed files (files {}): a TEST root is a "
                     "plain key file, not a sealed set")

    # TM-5: the owner-authorization record and the node's value
    value = secrets.token_bytes(32)
    oa = {"schema": ownerauth.SCHEMA, "event": ownerauth.EVENT, "at": at, "session": session, "master_id": offline["master_id"],
          "share_indices": [1], "slip39_identifier": offline["slip39_identifier"], "tool": TOOL,
          "root_entry": root_entry, "root_fingerprint": fingerprint,
          "nodes": {node_id: {"yk_sha256": _stand_in("ownerauth", node_id, "yk.gpg"), "bg_sha256": _stand_in("ownerauth", node_id, "bg"),
                              "check": ownerauth.Auth(value).check(node_id)}},
          "yk_recipients": [{"primary": p, "subkey": s} for p, s in recipients],
          "verify_keys": {s: _stand_in("verify", s) for _, s in recipients}}
    output.json("TEST-ownerauth.record.json", _signed(root_key, ownerauth.RECORD_DOMAIN, oa))
    output.write("TEST-ownerauth-%s.value" % node_id, value.hex().encode() + b"\n")
    stand_ins.append("ownerauth record: yk_sha256, bg_sha256 and verify_keys are stand-in digests (no envelope is made; the value "
                     "is TEST-ownerauth-%s.value)" % node_id)

    # TM-6, the key files
    for role in cardrecord.ROLES:
        output.write("TEST-%s.ed25519.pk8.pem" % role, _pk8(owners[role]))
        output.write("TEST-ssh-%s.key" % role, ssh[role].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                                         serialization.NoEncryption()))
        output.write("TEST-ssh-%s.pub" % role, card["ssh_signers"][cardrecord.ROLES.index(role)]["key"].encode() + b"\n")
    output.write("TEST-release.ed25519.pk8.pem", _pk8(release))
    output.write("TEST-owner-recipients.txt", "".join("%s\n" % s for _, s in recipients).encode())

    # TM-7: the owner's WireGuard pair, `wg genkey` form (a clamped X25519 private key, base64)
    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    wg = x25519.X25519PrivateKey.from_private_bytes(bytes(raw))
    wg_pub = wg.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    output.write("TEST-owner-wg.key", base64.b64encode(bytes(raw)) + b"\n")
    output.write("TEST-owner-wg.pub", base64.b64encode(wg_pub) + b"\n")
    output.write("TEST-owner-wg.pub.hex", wg_pub.hex().encode() + b"\n")

    # TM-8: the site, and the credential PCR 12 is computed from
    output.json("TEST-site.json", site)
    output.write("TEST-regalia.site.cred", site_cred)

    # TM-9: the measurements document
    name = ("TEST-" + entry["label"])[:64]
    document = {"schema": measurements.SCHEMA, "name": name, "nodes": {node_id: {"accepted": [entry]}}}
    output.json("TEST-measurements.json", document)

    # TM-10: the lockout authorization
    output.write("TEST-lockout.value", "".join(secrets.choice(LOCKOUT_ALPHABET) for _ in range(LOCKOUT_LENGTH)).encode() + b"\n")

    summary = {MARK: True, "schema": SCHEMA, "tool": TOOL, "at": at, "session": session, "root": root, "root_fingerprint": fingerprint,
               "node_id": node_id, "site": cfg["site"], "topology": membership.SINGLE_NODE,
               "owner_keys": {role: {"serial": serial[role], "key": _raw_public(owners[role])} for role in cardrecord.ROLES},
               "release_key": _raw_public(release), "card_record": {"sequence": 1, "digest": cardrecord.digest(card)},
               "anchor_policy_key": {"alg": "ecdsa-p256", "key": anchor_point}, "owner_wg_pub": wg_pub.hex(),
               "measurements": {"name": name, "policy_version": measurements.version(document), "label": entry["label"],
                                "build_record": record["name"], "pcr12": entry["pcrs"]["12"]},
               "ownerauth_recipients": [s for _, s in recipients], "stand_ins": stand_ins}
    output.json("TEST-genesis.json", summary)
    output.write("TEST-README.txt", _readme(summary).encode())

    verify_outputs(output.fd, root, node_id)
    sums = ["%s  %s\n" % (hashlib.sha256(output.read(name)).hexdigest(), name) for name in sorted(output.files)]
    output.write("TEST-SHA256SUMS", "".join(sums).encode())
    output.require_attached()
    say("TEST genesis material for %s under the TEST root %s... written to %s and verified by the existing verifiers "
        "(card_record_keys, offline_keys_record, ownerauth.verify, sitecfg.validate, measurements.load)"
        % (node_id, root[:16], output.path))
    return summary


def verify_outputs(directory, root, node_id):
    """Verify the on-disk TEST bundle. Generation gives its open output descriptor; callers may also give a path."""
    fd = os.dup(directory) if isinstance(directory, int) else os.open(directory, DIR_FLAGS)
    try:
        _verify_outputs(fd, root, node_id)
    finally:
        os.close(fd)


def _verify_outputs(directory, root, node_id):
    def load(name):
        return membership.load(_read_at(directory, name, membership.MAX_BYTES))
    card = load("TEST-cards.record.json")
    state = os.open("TEST-signing-state", DIR_FLAGS, dir_fd=directory)
    try:
        cards = manifest.card_record_keys(card, root, state)
    finally:
        os.close(state)
    require(cards["sequence"] == 1 and cards["of"] == 1, "the card record is not the newest (1 of 1)")
    offline = load("TEST-offline-keys.record.json")
    manifest.offline_keys_record(offline, root)
    envelope = load("TEST-ownerauth.record.json")
    with _regular_at(directory, "TEST-ownerauth-%s.value" % node_id) as f:
        ownerauth.from_envelope(f, envelope, root, node_id)
    try:
        sitecfg.resolver(sitecfg.validate(load("TEST-site.json")))         # as enrol commit takes it (regalia-kms-r1s.14)
    except sitecfg.InvalidSite as invalid:
        raise Refused("TEST-site.json: %s" % invalid) from None
    document = measurements.load(_read_at(directory, "TEST-measurements.json", measurements.MAX_BYTES))
    cred = _read_at(directory, "TEST-regalia.site.cred", uki.MAX_CREDENTIAL_BYTES)
    require(document["nodes"][node_id]["accepted"][0]["pcrs"]["12"] == espcreds.pcr12({"regalia.site.cred": cred}),
            "the bootstrap PCR 12 does not describe the TEST site credential")
    require(re.fullmatch(rb"[!-~]{16,32}\n", _read_at(directory, "TEST-lockout.value", 64)) is not None,
            "TEST-lockout.value is not 16-32 printable characters and a newline")
    verify_keys(directory, root, card["record"], offline["record"], envelope["record"], load("TEST-genesis.json"))


@contextlib.contextmanager
def _regular_at(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "%s is not a regular file" % name)
        with os.fdopen(fd, "rb", closefd=False) as f:
            yield f
    finally:
        os.close(fd)


def _read_at(directory, name, limit=MAX_KEY_FILE):
    with _regular_at(directory, name) as f:
        data = f.read(limit + 1)
    require(len(data) <= limit, "%s is larger than %d bytes" % (name, limit))
    return data


def verify_keys(directory, root, card, offline, oa, summary):
    """Every TEST key file read back, its public key held to what the SIGNED records (and TEST-genesis.json) name: the
    owner and release keys to the card record, the SSH keys to its ssh_signers, K_A to the offline-keys record, the
    WireGuard pair to itself and its hex, the recipients file to both records. Raises Refused."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    def private(name):
        try:
            return serialization.load_pem_private_key(_read_at(directory, name), None)
        except (ValueError, TypeError):
            raise Refused("%s is not an unencrypted PKCS#8 PEM key" % name) from None
    require(summary.get(MARK) is True and summary.get("root") == root, "TEST-genesis.json is not this run's TEST summary")
    for entry in card["owner_keys"]:
        require(_raw_public(private("TEST-%s.ed25519.pk8.pem" % entry["role"])) == entry["key"] == summary["owner_keys"][entry["role"]]["key"],
                "TEST-%s.ed25519.pk8.pem is not the key the card record names for %s" % (entry["role"], entry["role"]))
    require(_raw_public(private("TEST-release.ed25519.pk8.pem")) == card["release_key"]["key"] == summary["release_key"],
            "TEST-release.ed25519.pk8.pem is not the release key the card record names")
    for role, signer in zip(cardrecord.ROLES, card["ssh_signers"]):
        try:
            key = serialization.load_ssh_private_key(_read_at(directory, "TEST-ssh-%s.key" % role), None)
        except (ValueError, TypeError):
            raise Refused("TEST-ssh-%s.key is not an OpenSSH private key" % role) from None
        public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        require(public == signer["key"] and _read_at(directory, "TEST-ssh-%s.pub" % role).decode("ascii", "replace") == public + "\n",
                "TEST-ssh-%s.key/.pub is not the SSH signer the card record names" % role)
    anchor = private("TEST-anchor-policy.p256.pk8.pem").public_key()
    point = anchor.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
    require(point == offline["anchor_policy_entry"]["key"] == summary["anchor_policy_key"]["key"],
            "TEST-anchor-policy.p256.pk8.pem is not K_A as the offline-keys record names it")
    require(offline["publics"]["root"]["spki"] == base64.b64encode(
        bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(root)).decode(), "the offline-keys record publishes another root")
    raw = base64.b64decode(_read_at(directory, "TEST-owner-wg.key", 64).strip(), validate=True)
    require(len(raw) == 32, "TEST-owner-wg.key is not a WireGuard private key")
    wg = X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    require(_read_at(directory, "TEST-owner-wg.pub", 64) == base64.b64encode(wg) + b"\n"
            and _read_at(directory, "TEST-owner-wg.pub.hex", 80) == wg.hex().encode() + b"\n" and summary["owner_wg_pub"] == wg.hex(),
            "TEST-owner-wg.pub/.pub.hex is not TEST-owner-wg.key's public key")
    subkeys = [r["subkey"] for r in card["ownerauth_recipients"]]
    require([r["subkey"] for r in oa["yk_recipients"]] == subkeys and sorted(oa["verify_keys"]) == sorted(subkeys)
            and _read_at(directory, "TEST-owner-recipients.txt").decode("ascii", "replace").split() == subkeys,
            "the ownerauth recipients are not the card record's, or TEST-owner-recipients.txt is not them")


def _readme(summary):
    return """TEST GENESIS MATERIAL -- TEST ONLY, NEVER A PRODUCTION GENESIS (regalia-kms-223)

Made by %(tool)s at %(at)s for node %(node_id)s (site %(site)s, single-node) under the TEST
membership root %(root)s. Every record here verifies under that root only.

Using it (manifest.py's genesis; see deploy/baremetal/README.md, "Staging TEST genesis material"):
  Check the fresh bundle before signing: sha256sum -c TEST-SHA256SUMS
  manifest sign appends to TEST-signing-state/signing-record.jsonl, which then differs from the original checksum.
  Follow the runbook's Node identity step to obtain BUNDLE, KEEP and ACTIVATION.
  From the approved owner checkout, set GENESIS to this directory and TEST_SYSTEM_PUB to
  the trusted staging system PCR public key. Choose a new PROPOSAL path and run:
  python3 -Es -m deploy.baremetal.manifest propose --genesis --topology single-node --root-key %(root)s \\
      --card-record "$GENESIS/TEST-cards.record.json" --measurements "$GENESIS/TEST-measurements.json" \\
      --state-dir "$GENESIS/TEST-signing-state" --offline-keys-record "$GENESIS/TEST-offline-keys.record.json" \\
      --system-pub "$TEST_SYSTEM_PUB" --owner-wg-pub "$(cat "$GENESIS/TEST-owner-wg.pub.hex")" \\
      --node "$BUNDLE" "$KEEP" "$ACTIVATION" --out "$PROPOSAL"
  At the controlling terminal in Bash, set TEST_ROOT_PK8 to the original TEST key and
  choose new SIGNED and CHAIN paths:
  python3 -Es -m deploy.baremetal.manifest sign --genesis --root-key %(root)s --proposal "$PROPOSAL" \\
      --signer root --offline-session %(session)s --state-dir "$GENESIS/TEST-signing-state" \\
      --out "$SIGNED" --chain-out "$CHAIN" --key-fd 3 3< <(cat "$TEST_ROOT_PK8")
  On the node, follow the runbook's one-time lockout and owner authorization setup.
  Set TEST_INPUTS to the private directory of TEST inputs on the node. Check an already-installed
  value from /usr/lib/regalia-kms:
  sudo python3 -Es -m deploy.baremetal.enrol ownerauth --check --node-id %(node_id)s --root-key %(root)s \\
      --record "$TEST_INPUTS/TEST-ownerauth.record.json" < "$TEST_INPUTS/TEST-ownerauth-%(node_id)s.value"

The owner "cards" are plain key files (TEST-owner-main.ed25519.pk8.pem, TEST-owner-backup.ed25519.pk8.pem: unencrypted
PKCS#8 PEM, Ed25519). owner.py opens the owner's key through PKCS#11 by --serial and --key-id (p11sign.Pkcs11Signer); to
use one there, import it on the machine that runs owner.py using a dedicated TEST token and tooling that supports
Ed25519 PKCS#8 import. SoftHSM import is unverified here. Confirm signing with the same key via the runbook probe.
The card serials in the record (%(serials)s) are TEST
stand-ins: owner.py's --serial is the TEST token's own serial.

TEST-measurements.json is for epoch-1 bootstrapping. After enrol paths, run testgenesis finalize on the signed
enrolment record and the live ESP. Replace the bootstrap set with the full ESP measurements before an owner-assisted
reboot, using the TEST root signature and the explicit lockout acknowledgement in the staging runbook.

The checked TEST OpenPGP subkeys for owner.py contribute are in TEST-owner-recipients.txt.
Before owner unlock, prove that the imported key signs through the staging PKCS#11 module against the
public key in TEST-genesis.json. See "Staging TEST genesis material" in deploy/baremetal/README.md.

Stand-ins (nothing in deploy.baremetal checks them beyond their form):
%(stand_ins)s
""" % dict(summary, serials=", ".join(v["serial"] for v in summary["owner_keys"].values()),
           stand_ins="".join("  * %s\n" % s for s in summary["stand_ins"]))


def enrolled_measurements(root, document, site_cred, chain, signed_record, *, live_esp, allow=None):
    """Prepare the sole first-boot set after the live ESP matches the node's signed enrolment record."""
    check_root(root, allow)
    tip = manifest.verify_chain(chain, root)
    require(tip["schema"] in membership.TOPOLOGY_SCHEMAS and tip["epoch"] == 1
            and membership.profile(tip) == membership.SINGLE_NODE,
            "finalization needs the signed epoch-1 single-node TEST genesis")
    accepted = measurements.bind(tip, document)
    require(document["name"].startswith("TEST-"), "finalization needs the TEST bootstrap measurements")
    enrol.verify_record(signed_record, chain, root)
    record = signed_record["record"]
    node_id = record["node_id"]
    require(set(accepted) == {node_id} and len(accepted[node_id]["accepted"]) == 1,
            "the TEST bootstrap measurements must name only this enrolled node, with one set")
    # as enrol.check_manifest does (regalia-kms-8uuc): nothing here reads the live disk's header, so a wrong one would pass
    require("root_volume" not in membership.validate(tip)[node_id], "the genesis names a root_volume for %s, and its comparison with "
            "this host's disk is not built yet: finalize a regalia.membership/v5 genesis" % node_id)
    current = accepted[node_id]["accepted"][0]
    site_file = "regalia.site.cred"
    site_only = espcreds.record({site_file: site_cred})
    require(current["pcrs"].get("12") == site_only["pcr12"], "the bootstrap PCR 12 does not describe the TEST site credential")

    esp = record["espcreds"]
    membership.exact(esp, ("pcr12", "credentials"), "enrolled ESP")
    pcr12 = esp["pcr12"]
    membership.hex_field(pcr12, 64, "enrolled ESP PCR 12")
    expected = {site_file, *(name + espcreds.SUFFIX for name, _ in enrol.SEALED)}
    entries = esp["credentials"]
    require(isinstance(entries, list) and len(entries) == len(expected), "expected exactly the three enrolled ESP credentials")
    by_file = {}
    for entry in entries:
        membership.exact(entry, ("file", "name", "sha256", "size"), "enrolled ESP credential")
        name = entry["file"]
        require(isinstance(name, str) and name in expected and name not in by_file and entry["name"] == name[:-len(espcreds.SUFFIX)],
                "expected exactly the three enrolled ESP credentials")
        membership.hex_field(entry["sha256"], 64, "enrolled ESP credential digest")
        require(type(entry["size"]) is int and 0 < entry["size"] <= uki.MAX_CREDENTIAL_BYTES,
                "enrolled ESP credentials must be nonempty and within the size limit")
        by_file[name] = entry
    require(pcr12 not in (espcreds.ZERO, site_only["pcr12"]), "enrolled ESP PCR 12 must cover more than the TEST site credential")
    require(by_file[site_file] == site_only["credentials"][0], "the enrolled site credential differs from the TEST bundle")
    require(espcreds.record(uki.credential_files(live_esp)) == esp,
            "live ESP credentials differ from the signed enrolment record: do not approve the first boot")

    enrolled = dict(current, label="TEST-enrolled-" + pcr12[:16], pcrs=dict(current["pcrs"], **{"12": pcr12}))
    updated = dict(document, name=document["name"][:55] + "-enrolled",
                   nodes={node_id: {"accepted": [enrolled]}})
    require(measurements.transition(document, updated, emergency=True) == "replace-without-overlap",
            "the enrolled measurements must replace the TEST bootstrap set without overlap")
    return updated


def _finalize(argv):
    parser = argparse.ArgumentParser(prog="testgenesis finalize", description="Verify the live TEST ESP and prepare its first-boot measurements")
    parser.add_argument("--root-key", required=True, help="the pinned TEST membership root")
    parser.add_argument("--bundle", required=True, help="directory with TEST-measurements.json and TEST-regalia.site.cred from genesis")
    parser.add_argument("--chain", required=True, help="the signed epoch-1 TEST chain")
    parser.add_argument("--enrolment-record", required=True, help="the signed enrolment.json from enrol paths")
    parser.add_argument("--esp", required=True, help="the live enrolled ESP, mounted read-only in a trusted inspection environment")
    parser.add_argument("--out", required=True, help="a new measurement document for the TEST root's approval")
    args = parser.parse_args(argv)
    try:
        check_root(args.root_key)
        bundle = os.open(args.bundle, DIR_FLAGS)
        try:
            document = measurements.load(_read_at(bundle, "TEST-measurements.json", measurements.MAX_BYTES))
            site_cred = _read_at(bundle, "TEST-regalia.site.cred", uki.MAX_CREDENTIAL_BYTES)
        finally:
            os.close(bundle)
        chain = _load_json(args.chain, membership.MAX_CHAIN_BYTES, "--chain")
        record = _load_json(args.enrolment_record, membership.MAX_BYTES, "--enrolment-record")
        updated = enrolled_measurements(args.root_key, document, site_cred, chain, record, live_esp=args.esp)
        parent, name, _ = _destination(args.out)
        try:
            manifest._write_new(name, membership.canonical(updated) + b"\n", mode=0o600, dir_fd=parent)
        finally:
            os.close(parent)
        print("Verified live TEST ESP and wrote measurements %s; replace the bootstrap set before owner unlock" % measurements.version(updated))
    except (Refused, enrol.Refused, attest.Refused, OSError, ValueError, TypeError, KeyError) as refusal:
        print("REFUSED: %s" % refusal, file=sys.stderr)
        return 1
    return 0


# ---- the command ----

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["finalize"]:
        return _finalize(argv[1:])
    parser = argparse.ArgumentParser(prog="python3 -I %s" % os.path.realpath(__file__), description=__doc__.split("\n\n")[0],
                                     epilog="After enrol paths, use finalize --help to approve the full ESP measurements.")
    parser.add_argument("--root-key", required=True, help="the TEST membership root: 64 hex, root-key.json's value")
    parser.add_argument("--root-pk8", required=True, help="its private key: unencrypted PKCS#8 PEM, a file of this user's, mode 0600")
    parser.add_argument("--out", required=True, help="the output directory: created 0700, or an existing empty one")
    parser.add_argument("--node-id", required=True)
    # TM-8: the site
    parser.add_argument("--site", required=True, help="the site's short name")
    parser.add_argument("--host-ipv4", required=True)
    parser.add_argument("--prefix", type=int, required=True, help="host_ipv4's prefix length on the initrd's card")
    parser.add_argument("--gateway", required=True, help="the initrd's gateway to the owner's underlay, or 'none' (on the link)")
    parser.add_argument("--nic-mac", required=True, help="the initrd's network card, by MAC address (lower case)")
    parser.add_argument("--boot-address", required=True, help="this node's address inside the boot tunnel")
    parser.add_argument("--owner-underlay", required=True, help="the owner's unlock endpoint, outside the tunnel")
    parser.add_argument("--owner-address", required=True, help="the owner's unlock endpoint, inside the tunnel")
    parser.add_argument("--boot-interface", default="wg-unlock")
    parser.add_argument("--listen-port", type=int, default=51820)
    parser.add_argument("--unlock-port", type=int, default=7443)
    parser.add_argument("--kms-port", type=int, default=8443)
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--client-cidr", action="append", required=True)
    parser.add_argument("--monitoring-cidr", action="append", required=True)
    parser.add_argument("--admin-cidr", action="append", required=True)
    parser.add_argument("--audit", required=True, metavar="CIDR:PROTO:PORT", help="the audit sink")
    parser.add_argument("--outbound", action="append", default=[], metavar="NAME=CIDR:PROTO:PORT")
    parser.add_argument("--nts", action="append", required=True, metavar="NAME=CIDR[,CIDR]", help="an NTS server (two at least)")
    # TM-9: the measurements
    parser.add_argument("--uki", required=True, help="the signed TEST UKI verified against the build record")
    parser.add_argument("--build-record", required=True, help="the image's SIGNED build record (uki.py sign)")
    parser.add_argument("--verified-record-sha256", required=True, help="SHA-256 of the exact build record checked by uki verify")
    parser.add_argument("--pcrs", required=True, help="a JSON file of the host's PCR 0-7 survey (only the initrd's host PCR is used)")
    parser.add_argument("--tpm-firmware-version", required=True, help="16 hex")
    parser.add_argument("--device", required=True,
                        help="the staging root volume (/dev/disk/by-uuid/<luks_uuid> from install-host.sh)")
    parser.add_argument("--label", help="the measurement set's label (default: the build record's name)")
    parser.add_argument("--owner-recipient", action="append", required=True, metavar="PRIMARY:SUBKEY",
                        help="both usable TEST OpenPGP pairs (owner-main, then owner-backup)")
    args = parser.parse_args(argv)
    if args.gateway == "none":
        args.gateway = None
    try:
        # the device is an argument: refuse a bad one before the root, the record or any key is looked at
        require(unlock.ROOT_DEVICE_RE.fullmatch(args.device) is not None,
                "--device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
        check_root(args.root_key)
        record = read_verified_record(args.build_record, args.verified_record_sha256, args.uki)
        generate(args.root_key, args.root_pk8, args.out, args.node_id, site_document(args), record, read_pcrs(args.pcrs),
                 args.tpm_firmware_version, args.device, recipients=args.owner_recipient, label=args.label)
    except (Refused, OSError) as refusal:
        print("REFUSED: %s" % refusal, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
