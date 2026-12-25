"""regalia-node enrol, phase 1: `init` makes this host's keys, on this host, and prints what the
manifest ceremony needs to name it (#190).

    sudo python3 -Es -m deploy.baremetal.enrol init --node-id a --system-pub SYSTEM-PCR-KEY.pem
    python3 -Es -m deploy.baremetal.enrol challenge --bundle bundle.json --out CRED.bin --keep KEEP.json   (the root's side, no TPM)
    sudo python3 -Es -m deploy.baremetal.enrol activate --credential CRED.bin --out ACTIVATION.json   (on the node)
    python3 -Es -m deploy.baremetal.enrol entry --bundle bundle.json --system-pub SYSTEM-PCR-KEY.pem --keep KEEP.json --activation ACTIVATION.json
    gpg --decrypt ownerauth-a.yk.gpg | sudo python3 -Es -m deploy.baremetal.enrol ownerauth --node-id a --root-key ROOT \
        --record ownerauth.record.json [--check]    (after `init`, before `commit`: the TPM owner authorization, #242)
    sudo python3 -Es -m deploy.baremetal.enrol etcd [--renew]    (after `commit`: this node's etcd files; `--renew`, a new peer key, is the single-node one for now)
    sudo python3 -Es -m deploy.baremetal.enrol render --pairs PAIRS.json --rtt 120    (a multi-node member, after every member has committed: its bundle and configuration)

WHAT IT MAKES, each on the host and never imported (ADR-0002 D5's rule, applied to node keys):
  * the EK and a restricted signing AK, persistent in the TPM (attest.node_init, 0x81010001/0x81010002);
  * the SIGNING KEY (#199, schema v4's signing_key: signkey.py), persistent at 0x81010003, usable only under
    PolicyAuthorize of the system-phase PCR key given with --system-pub, and certified by the AK;
  * the WG-SERVICE key, /etc/regalia/wg-service.key, root 0600 (kept on /var: hostpaths, #61);
  * the WG-BOOT key, kept root 0600 in the enrolment directory until `commit` seals it to this TPM.
It READS, and records in the bundle, the serial of every hardware token the node serves from (#363), in each form a
backend pins it: its SmartCard-HSM's PKCS#11 serial, and its YubiKey's decimal serial (PIV) and OpenPGP-applet PKCS#11
serial (yubikey-openpgp), for the manifest's hsm_serials. It reads the host's SSH host key the same way, from
/etc/ssh/ssh_host_ed25519_key.pub, for ssh_host_pub (refused when missing or not Ed25519).
The local unlock contribution is NOT made here: `commit` makes it and seals it in one step, so it is never
on disk in the clear between the two phases. It then stays root 0600 in the enrolment directory (local.bin)
only until the peers' LUKS paths are enrolled, which need it; its sealed copy opens only in the initrd.

PHASE 2, `commit` (root, at the console): the manifest chain checked under the root fingerprint typed by
hand; the boot image checked (uki.verify on the image, its signed record, both PCR keys and the Secure Boot
certificate, and its PCR 11 among the sets the measurements accept for this node); the configuration; the ESP's
boot files, the site document FIRST (write_boot_files: from then on the host boots by asking for the recovery key,
wherever commit stops), with regalia.unlock-local and regalia.wg-boot-key sealed to this TPM (PCR 7, and PCR 11 through
the initrd key), never replacing a file, journalled for PCR 12 (espcreds.record); then the anchor, the store and the
heartbeat counter as regalia-sync. The WG-BOOT private key file is removed once its sealed copy is published. Last, under the
single-node profile, the four files its etcd starts on (enrol_etcd): without them the daemon has no operational state and the
host never issues itself a runtime lease; a multi-node member makes its half of them (ETCD.md) — the sealed key, certificate,
binding — and `render` makes the bundle and the configuration from the owner's pairs file and the round trip.

WHAT IT PRINTS: the identity bundle (bundle.json in the enrolment directory), public values only: the EK
and AK public areas and Names, the EK certificate when the TPM carries one (checked here to certify THIS
EK; the ceremony verifies it to the manufacturer's CA), both WireGuard public keys, the signing key's public
area with the AK's certification of it, and the TPM's firmware version. `activate` (on the node) answers the root's
challenge AND has the AK quote PCRs 7 and 11 over the bundle's identity fields, bound to that challenge (#399).
`entry`, on the root's machine, checks a bundle without a TPM: the answer, the signing key (signkey.verify_certification
against the root's own system-phase PCR key) and the identity quote over the bundle's own fields, and prints the node's
identity fields as a v4 manifest entry carries them (`manifest propose --genesis --node` runs the same checks itself, and
judges the quoted PCR 11 against the genesis measurements). Without an EK certificate, the EK Name and its SHA-256 are shown on screen, to be copied
by hand to the ceremony (the fallback the ceremony records).

WHAT IT REFUSES: an object at the EK, AK or signing key handle, or a WG-SERVICE key, not made by this enrolment. An enrolled host is re-enrolled only as a new node, through replacement (#76).

BETWEEN THE PHASES the WG-BOOT private key is in the clear on the encrypted root, 0600 in a root-only directory; `commit` seals it
to the TPM and removes it. Host backups must exclude /var/lib/regalia-enrol (the local contribution is there too, until the peers' paths are enrolled).

A CRASH AT ANY STEP: every step is recorded in the journal (journal.json, root, in a 0700 directory)
as started before it acts and as done, with what it produced, after. Run `init` again: a done step is
checked against what it recorded and skipped; a step that started and did not finish is done again, and
removes only what it can PROVE it made: an AK whose Name, or a key file whose public key, it journalled
before that object or file existed. Anything else at its handle or path is refused, never removed.
"""
import argparse
import base64
import contextlib
import glob
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

from deploy.baremetal import attest, espcreds, hostpaths, measurements, membership, ownerauth, signkey

SCHEMA_JOURNAL = "regalia.enrol-journal/v1"
SCHEMA_BUNDLE = "regalia.enrol-bundle/v1"
ENROL_DIR = "/var/lib/regalia-enrol"
WG_SERVICE_KEY = "/etc/regalia/wg-service.key"      # its /etc name; written at its /var name (stored, #61)
EK_CERT_INDICES = ("0x01c00002", "0x01c0000a")       # TCG EK credential profile: RSA 2048, ECC P-256
NODE_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")
WG_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")


class Refused(Exception):
    pass


def require(cond, message):
    if not cond:
        raise Refused(message)


def stored(path):
    """Where enrolment writes, and reads back, one of this host's /etc files: its /var name (hostpaths.persistent).
    / is a tmpfs on a verity-/usr host and /etc is made from the image at every boot, so a file written under /etc
    would be gone at the next (#61); its /etc name is a link to the /var one (units/00-regalia-etc.tmpfiles.conf), which
    readers keep. An /etc path that is not one of hostpaths.PER_HOST is refused. A path outside /etc (a test's
    directory) is itself."""
    if path == "/etc" or path.startswith("/etc/"):
        try:
            return hostpaths.persistent(path)
        except hostpaths.NotPerHost as e:
            raise Refused(str(e))
    return path


def _write_private(path, data, exclusive=True):
    """data to path, 0600, fsynced; with exclusive, a file already there is a refusal, not a replacement."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | (os.O_EXCL if exclusive else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_json(path, value):
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".journal-")
    try:
        os.write(fd, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    dfd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class Journal:
    def __init__(self, directory, node_id, *, create=True):
        self.path = os.path.join(directory, "journal.json")
        try:
            with open(self.path) as f:
                self.doc = json.load(f)
        except FileNotFoundError:
            require(create, "this host has no enrolment journal: run `enrol init` first")
            self.doc = {"schema": SCHEMA_JOURNAL, "node_id": node_id, "steps": {}}
            _atomic_json(self.path, self.doc)
        else:
            require(self.doc.get("schema") == SCHEMA_JOURNAL, "%s is not an enrolment journal" % self.path)
            require(self.doc.get("node_id") == node_id,
                    "this host's enrolment was started as node %r, not %r: one host is one node (replacement is #76)"
                    % (self.doc.get("node_id"), node_id))

    def state(self, step):
        return self.doc["steps"].get(step, {}).get("state")

    def get(self, step):
        return self.doc["steps"].get(step, {})

    def started(self, step):
        self.doc["steps"][step] = {"state": "started", "at": int(time.time())}
        _atomic_json(self.path, self.doc)

    def done(self, step, **facts):
        self.doc["steps"][step] = dict(facts, state="done", at=int(time.time()))
        _atomic_json(self.path, self.doc)


def _run(argv, run, check=True, **kwargs):
    done = run(argv, capture_output=True, **kwargs)
    if check:
        err = done.stderr if isinstance(done.stderr, str) else (done.stderr or b"").decode(errors="replace")
        require(done.returncode == 0, "%s failed: %s" % (argv[0], err.strip()[-300:]))
    return done


def persistent_handles(run):
    out = _run(["tpm2_getcap", "handles-persistent"], run, text=True).stdout
    return {h.lower() for h in re.findall(r"0x[0-9a-fA-F]{8}", out)}


def _evict(handle, run, owner_auth=None):
    with ownerauth.owner_call(owner_auth) as (owner, kw):
        _run(["tpm2_evictcontrol", *owner, "-c", handle], run, text=True, **kw)


def _name_at(handle, directory, run):
    """The Name of the persistent object at `handle`, from its public area."""
    path = os.path.join(directory, ".probe.pub")
    _run(["tpm2_readpublic", "-c", handle, "-o", path], run, text=True)
    try:
        with open(path, "rb") as f:
            return attest.name_of(attest.public_area(f.read(), handle)).hex()
    finally:
        os.unlink(path)


def _this_tpms_ek(directory, run):
    """The EK this TPM derives from its endorsement seed, made transiently: (public area, Name). The same
    template gives the same key every time, so an EK at our handle with this Name is this TPM's own."""
    ctx, pub = os.path.join(directory, ".ek.ctx"), os.path.join(directory, ".ek.pub")
    try:
        _run(["tpm2_createek", "-c", ctx, "-G", "rsa", "-u", pub], run, text=True)
        with open(pub, "rb") as f:
            blob = f.read()
        _run(["tpm2_flushcontext", ctx], run, check=False, text=True)
        if os.environ.get("TPM2TOOLS_TCTI", "").startswith(("swtpm", "mssim")):
            _run(["tpm2_flushcontext", "-t"], run, check=False, text=True)   # no resource manager (see attest.node_init)
        return blob, attest.name_of(attest.public_area(blob, "the EK")).hex()
    finally:
        for p in (ctx, pub):
            if os.path.exists(p):
                os.unlink(p)


def identity(journal, directory, run, owner_auth=None):
    """The EK and AK, persistent; their public areas in the enrolment directory.

    RESUME EVICTS ONLY WHAT IT CAN PROVE IT MADE. The EK is derived from the TPM's seed: an object at the EK
    handle whose Name equals this TPM's own EK is that EK, whoever persisted it. The AK is random: its Name
    is recorded in the journal right after TPM2_Create and BEFORE it is made persistent, so any AK this
    enrolment persisted has a recorded Name, and an object at the AK handle with another Name is not ours
    and is refused, never evicted."""
    ek_h, ak_h = attest.EK_HANDLE.lower(), attest.AK_HANDLE.lower()
    if journal.state("identity") == "done":
        facts = journal.get("identity")
        for k in ("ek", "ak"):
            with open(os.path.join(directory, k + ".pub"), "rb") as f:
                require(attest.name_of(attest.public_area(f.read(), k)).hex() == facts[k + "_name"],
                        "%s.pub no longer matches the journal" % k)
        require({ek_h, ak_h} <= persistent_handles(run), "the EK or AK this enrolment made is no longer in the TPM")
        for handle, k in ((attest.EK_HANDLE, "ek"), (attest.AK_HANDLE, "ak")):
            require(_name_at(handle, directory, run) == facts[k + "_name"],
                    "the object at %s is not the %s this enrolment recorded" % (handle, k.upper()))
        return facts
    ek_blob, ek_name = _this_tpms_ek(directory, run)
    present = persistent_handles(run)
    started = journal.state("identity") == "started"
    if ek_h in present:
        require(_name_at(attest.EK_HANDLE, directory, run) == ek_name,
                "the TPM holds an object at %s that is not this TPM's EK. A host that was enrolled is re-enrolled "
                "only as a new node, through replacement (#76)" % attest.EK_HANDLE)
        # This TPM's own EK, persisted by whoever (some distributions provision it): the same key, so it is
        # used as it is. What marks a host as already enrolled is an AK at the AK handle (below).
    if ak_h in present:
        recorded = journal.get("identity").get("ak_name") if started else None
        require(recorded is not None and _name_at(attest.AK_HANDLE, directory, run) == recorded,
                "the TPM already holds a persistent object at %s, which this enrolment did not make. A host that "
                "was enrolled is re-enrolled only as a new node, through replacement (#76)" % attest.AK_HANDLE)
        _evict(attest.AK_HANDLE, run, owner_auth)  # recorded right after it was created: ours, unseen
    journal.started("identity")
    with tempfile.TemporaryDirectory(prefix="enrol-") as d:
        if ek_h not in persistent_handles(run):
            _run(["tpm2_createek", "-c", attest.EK_HANDLE, "-G", "rsa", "-u", os.path.join(d, "ek.pub")], run, text=True)
        ctx, ak_pub = os.path.join(d, "ak.ctx"), os.path.join(d, "ak.pub")
        attest.create_ak(ctx, ak_pub, run=run)
        with open(ak_pub, "rb") as f:
            ak_blob = f.read()
        name, _ = attest.ak_identity(ak_blob, require_noda=True)
        ak_name = name.hex()
        journal.doc["steps"]["identity"]["ak_name"] = ak_name       # recorded BEFORE it is made persistent
        _atomic_json(journal.path, journal.doc)
        with ownerauth.owner_call(owner_auth) as (owner, kw):
            _run(["tpm2_evictcontrol", *owner, "-c", ctx, attest.AK_HANDLE], run, text=True, **kw)
        if os.environ.get("TPM2TOOLS_TCTI", "").startswith(("swtpm", "mssim")):
            _run(["tpm2_flushcontext", "-t"], run, check=False, text=True)   # no resource manager (see attest.node_init)
    for k, blob in (("ek", ek_blob), ("ak", ak_blob)):
        path = os.path.join(directory, k + ".pub")
        if os.path.exists(path):
            os.unlink(path)
        _write_private(path, blob)
        os.chmod(path, 0o644)
    facts = {"ek_public": ek_blob.hex(), "ek_name": ek_name, "ak_public": ak_blob.hex(), "ak_name": ak_name}
    journal.done("identity", **facts)
    return facts


def signing_key(journal, directory, system_pub, ids, run, owner_auth=None):
    """The signing key (signkey.py) at signkey.HANDLE, made once and certified by the AK. #234's rules: an object at
    the handle is removed only when the journal recorded its Name before it was made persistent (a crash between the
    two); anything else there is refused, never evicted."""
    handle = signkey.HANDLE.lower()
    if journal.state("signing_key") == "done":
        facts = journal.get("signing_key")
        require(handle in persistent_handles(run) and _name_at(signkey.HANDLE, directory, run) == facts["signing_name"],
                "the signing key this enrolment made is no longer at %s" % signkey.HANDLE)
        require(facts["system_pkfp"] == signkey.pcr_key_fingerprint(system_pub),
                "the signing key was made for another system-phase PCR key (%s...); a host's signing key is made once"
                % facts["system_pkfp"][:16])
        return facts
    if handle in persistent_handles(run):
        recorded = journal.get("signing_key").get("signing_name") if journal.state("signing_key") == "started" else None
        require(recorded is not None and _name_at(signkey.HANDLE, directory, run) == recorded,
                "the TPM already holds a persistent object at %s, which this enrolment did not make. A host that was "
                "enrolled is re-enrolled only as a new node, through replacement (#76)" % signkey.HANDLE)
        _evict(signkey.HANDLE, run, owner_auth)  # recorded right after it was created: ours, unseen

    def record(name):
        journal.doc["steps"]["signing_key"]["signing_name"] = name         # BEFORE it is made persistent
        _atomic_json(journal.path, journal.doc)

    journal.started("signing_key")
    blob = signkey.create(system_pub, run=run, record=record, owner_auth=owner_auth)
    info, sig = signkey.certify(run=run)
    entry = signkey.verify_certification(blob, info, sig, bytes.fromhex(ids["ak_public"]), ids["ek_name"], system_pub, run=run)
    facts = {"signing_public": blob.hex(), "signing_certify": info.hex(), "signing_sig": sig.hex(), "signing_key": entry["key"],
             "signing_name": signkey.identity(blob, system_pub)[0].hex(), "system_pkfp": signkey.pcr_key_fingerprint(system_pub)}
    journal.done("signing_key", **facts)
    return facts


TOKEN_SERIAL = re.compile(r"[A-Za-z0-9]{1,32}")     # membership's hsm_serials entry
CARDCONTACT = "CardContact"                       # the SmartCard-HSM's PKCS#11 manufacturer (Nitrokey HSM 2, Pico HSM)
YUBICO_VENDOR = "1050"
# OpenSC told to use its OpenPGP card driver only: how the yubikey-openpgp backend (D26, regalia#541) sees a YubiKey
OPENPGP_ONLY = "app default {\n  card_drivers = openpgp;\n}\n"


def _pkcs11_tokens(module, run, env=None):
    """pkcs11-tool's slot listing as one dict per slot, each field taken from its own slot's block (a slot with no
    token prints no serial)."""
    done = run(["pkcs11-tool", "--module", module, "--list-token-slots"], capture_output=True, text=True, env=env)
    require(done.returncode == 0, "pkcs11-tool could not list the token slots: %s" % (done.stderr or "").strip()[-200:])
    slots, slot = [], None
    for line in done.stdout.splitlines():
        if line.startswith("Slot "):
            slot = {}
            slots.append(slot)
        elif slot is not None and ":" in line:
            key, _, value = line.partition(":")
            slot[key.strip()] = value.strip()
    return [slot for slot in slots if slot.get("serial num")]


def token_serials(module, run=subprocess.run, usb_root="/sys/bus/usb/devices"):
    """The serials of the hardware tokens this host serves from, in every form a backend pins them (#363, #72 G1), all
    read from the devices, never typed:
      * the SmartCard-HSM's PKCS#11 token serial (TokenInfo.serialNumber, trimmed): nitrokey-pkcs11. Exactly one.
      * each YubiKey's decimal serial (ykman): yubikey-piv.
      * each YubiKey's OpenPGP-applet PKCS#11 serial, as OpenSC's openpgp driver presents it: yubikey-openpgp. Measured
        2026-10-04 on YubiKey 35718625 (OpenSC 0.26, ykman 5.6.1): 000635718625, Yubico's manufacturer 0006 then the
        decimal serial, on two tokens (User PIN, User PIN (sig)). Each must be an attached YubiKey's, or it is refused.
    A YubiKey attached with no ykman to read it, or whose serial ykman cannot read, is refused rather than left out."""
    hsm = [slot["serial num"] for slot in _pkcs11_tokens(module, run) if CARDCONTACT in slot.get("token manufacturer", "")]
    require(len(hsm) == 1, "%d SmartCard-HSM tokens are attached; a node serves from exactly one (attach only its own)" % len(hsm))
    attached = 0
    for vendor in glob.glob(os.path.join(usb_root, "*", "idVendor")):
        with open(vendor) as f:
            attached += f.read().strip() == YUBICO_VENDOR
    yubikeys = []
    if shutil.which("ykman"):
        done = run(["ykman", "list", "--serials"], capture_output=True, text=True)
        require(done.returncode == 0, "ykman could not list the YubiKeys")
        yubikeys = [line.strip() for line in done.stdout.splitlines() if line.strip()]
    else:
        require(not attached, "a YubiKey is attached and ykman is not installed to read its serial: install yubikey-manager")
    # a YubiKey whose serial is hidden from USB (serial-api-visible off) lists nothing: refused, never left out (ed)
    require(len(yubikeys) == attached, "%d YubiKeys are attached and ykman read %d serials: a YubiKey's serial is not readable "
            "over USB (serial-api-visible), and it is not left out" % (attached, len(yubikeys)))
    require(all(re.fullmatch(r"[0-9]{1,8}", s) for s in yubikeys), "ykman listed a serial that is not a YubiKey's: %s" % yubikeys)
    openpgp = []
    if yubikeys:
        with tempfile.TemporaryDirectory() as conf_dir:
            conf = os.path.join(conf_dir, "opensc.conf")
            with open(conf, "w") as f:
                f.write(OPENPGP_ONLY)
            env = dict(os.environ, OPENSC_CONF=conf)
            for slot in _pkcs11_tokens(module, run, env):
                if slot["serial num"] not in openpgp:
                    openpgp.append(slot["serial num"])
        expected = {"0006%08d" % int(s) for s in yubikeys}
        require(set(openpgp) <= expected, "an OpenPGP card is attached that is not one of this host's YubiKeys (%s): attach only "
                "the node's own tokens" % ", ".join(sorted(set(openpgp) - expected)))
    serials = hsm + yubikeys + openpgp
    require(all(TOKEN_SERIAL.fullmatch(s) for s in serials), "a token serial is not one the manifest can list: %s" % serials)
    require(len(set(serials)) == len(serials), "a token serial appears twice: %s" % serials)
    return serials


def tokens(journal, module, run):
    """The token serials, journalled: read once at init, and the same tokens required at every later init."""
    serials = token_serials(module, run)
    if journal.state("tokens") == "done":
        require(journal.get("tokens")["hsm_serials"] == serials, "the tokens attached (%s) are not the ones this enrolment recorded (%s)"
                % (", ".join(serials), ", ".join(journal.get("tokens")["hsm_serials"])))
        return serials
    journal.done("tokens", hsm_serials=serials)
    return serials


SSH_HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"


def ssh_host_pub(path=SSH_HOST_KEY):
    """This host's SSH host key, as the manifest's ssh_host_pub carries it (membership v2: the raw Ed25519 public key,
    64 lowercase hex), read from the host's own public key file. Missing, or not ssh-ed25519, is refused."""
    try:
        with open(path) as f:
            line = f.read(4096).strip()
    except FileNotFoundError:
        raise Refused("%s is missing: this host has no Ed25519 SSH host key (on a verity-/usr host it is kept on /var, #61: "
                      "ssh-keygen -t ed25519 -N '' -f %s)" % (path, stored(SSH_HOST_KEY[:-len(".pub")])))
    fields = line.split()
    require(len(fields) >= 2 and fields[0] == "ssh-ed25519", "%s is not an ssh-ed25519 public key" % path)
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError:
        raise Refused("%s does not hold a base64 key" % path)
    parts, at = [], 0
    while at < len(blob) and len(parts) < 3:
        require(at + 4 <= len(blob), "%s holds a malformed key" % path)
        (size,) = struct.unpack(">I", blob[at:at + 4])
        parts.append(blob[at + 4:at + 4 + size])
        at += 4 + size
    require(at == len(blob) and len(parts) == 2 and parts[0] == b"ssh-ed25519" and len(parts[1]) == 32,
            "%s does not hold exactly one 32-byte Ed25519 key" % path)
    return parts[1].hex()


def ssh_host(journal, path):
    """The SSH host key, journalled as the tokens are: read at init, and the same key required at every later init."""
    key = ssh_host_pub(path)
    if journal.state("ssh_host") == "done":
        require(journal.get("ssh_host")["ssh_host_pub"] == key, "this host's SSH host key (%s) is not the one this enrolment "
                "recorded (%s)" % (key, journal.get("ssh_host")["ssh_host_pub"]))
        return key
    journal.done("ssh_host", ssh_host_pub=key)
    return key


def recheck_signing_key(journal, directory, run):
    """Before `commit` writes anything: the signing key this enrolment made is still the object at its handle (its Name
    the journal recorded), and it is the one the bundle names. A key removed or replaced after `init` would otherwise
    go into a v4 manifest this TPM cannot sign for. Nothing to check for an enrolment made before #199."""
    if journal.state("signing_key") != "done":
        return
    facts = journal.get("signing_key")
    require(signkey.HANDLE.lower() in persistent_handles(run) and _name_at(signkey.HANDLE, directory, run) == facts["signing_name"],
            "the signing key this enrolment made is no longer at %s: nothing was written" % signkey.HANDLE)
    require(_bundle(directory).get("signing_key") == facts["signing_key"], "bundle.json names another signing key than the one this "
            "enrolment made: nothing was written")


ENTRY_KEYS = ("node_id", "ek_name", "ak_name", "wg_service_pub", "wg_boot_pub", "signing_key", "hsm_serials", "ssh_host_pub")
CHALLENGE_SCHEMA = "regalia.enrol-challenge/v1"
# #399: the node's identity as its AK quotes it at `activate`, and what activate gives back
IDENTITY_SCHEMA = "regalia.enrol-identity/v1"
IDENTITY_FIELDS = ("node_id", "ek_name", "ak_name", "signing_key", "wg_service_pub", "wg_boot_pub", "hsm_serials", "ssh_host_pub")
IDENTITY_PCRS = (7, 11)                 # the Secure Boot state and the image, as booted when the node was enrolled
ACTIVATION_SCHEMA = "regalia.enrol-activation/v1"
ACTIVATION_FIELDS = ("schema", "node_id", "answer", "pcr_values", "quote", "signature")


def _bundle_identity(bundle):
    """The bundle's EK and AK public areas, with their Names recomputed and required to be the ones it states."""
    require(isinstance(bundle, dict) and bundle.get("schema") == SCHEMA_BUNDLE, "not an identity bundle")
    for k in ("node_id", "ek_public", "ek_name", "ak_public", "ak_name"):
        require(isinstance(bundle.get(k), str), "the bundle has no %s" % k)
    require(NODE_ID.fullmatch(bundle["node_id"]), "the bundle's node ID is not a node ID")
    ek_public, ak_public = bytes.fromhex(bundle["ek_public"]), bytes.fromhex(bundle["ak_public"])
    require(attest.name_of(attest.public_area(ek_public, "the EK public area")).hex() == bundle["ek_name"], "the bundle's EK Name is not its EK's")
    require(attest.ak_identity(ak_public)[0].hex() == bundle["ak_name"], "the bundle's AK Name is not its AK's")
    return ek_public, ak_public


def challenge(bundle, run=subprocess.run, rand=os.urandom):
    """The root's side, no TPM: a credential to the bundle's EK and AK Name (TPM2_MakeCredential in software) and what to
    KEEP to check the answer: only the SHA-256 of the secret, never the secret. Only the TPM that holds that EK and an
    object of that AK Name under it can release the secret (enrol activate), which is what proves the AK is in the TPM
    the EK names: the AK's certification of the signing key is worth nothing without it (a software "AK" could sign any
    TPMS_ATTEST; CodeRabbit's finding on #358). This is an AK enrolment challenge, carrying nothing else, as
    attest.make_credential's invariant requires. Returns (credential bytes, keep document)."""
    ek_public, _ = _bundle_identity(bundle)
    secret = bytearray(rand(32))
    try:
        credential = attest.make_credential(ek_public, bytes.fromhex(bundle["ak_name"]), bytes(secret), run)
        keep = {"schema": CHALLENGE_SCHEMA, "node_id": bundle["node_id"], "ek_name": bundle["ek_name"], "ak_name": bundle["ak_name"],
                "secret_sha256": hashlib.sha256(secret).hexdigest()}
    finally:
        secret[:] = bytes(len(secret))
    return credential, keep


def identity_payload(bundle):
    """What a node's AK quotes at `activate` and the root's side checks at `entry` (#399): the bundle's identity fields as
    the bundle states them, canonical. Built from the bundle both times, so a field changed after the quote, or a
    stale quote over older fields, never matches."""
    require(isinstance(bundle, dict), "not an identity bundle")
    missing = [k for k in IDENTITY_FIELDS if k not in bundle]
    require(not missing, "the bundle has no %s" % ", ".join(missing))
    return membership.canonical(dict({k: bundle[k] for k in IDENTITY_FIELDS}, schema=IDENTITY_SCHEMA))


def _pcr_values(pcrs, run):
    """This TPM's current SHA-256 PCR values for `pcrs`, as {str(index): hex}."""
    with tempfile.TemporaryDirectory(prefix="enrol-pcrs-") as d:
        out = os.path.join(d, "pcrs")
        attest.tpm2("pcrread", "sha256:" + ",".join(str(i) for i in sorted(pcrs)), "-o", out, run=run)
        with open(out, "rb") as f:
            raw = f.read()
    require(len(raw) == 32 * len(pcrs), "tpm2_pcrread gave %d bytes for %d PCRs" % (len(raw), len(pcrs)))
    return {str(i): raw[32 * n:32 * n + 32].hex() for n, i in enumerate(sorted(pcrs))}


def activate(credential, bundle, run=subprocess.run):
    """On the node (root): the secret its TPM releases for `credential` under its persistent EK and AK (attest.node_activate),
    then the AK's quote of PCRs 7 and 11 over this node's identity (`bundle`, its own bundle.json), bound to this very
    challenge by the secret's SHA-256 (#399; regalia-kms-d9). Returns the activation the operator carries back to the
    root's machine: the answer, the PCR values the quote covers (read just before it: the root's side checks them
    against the quote's digest, so a PCR that moved in between is refused), and the quote. Nothing in it is a lasting
    secret: the answer opens this one challenge only, whose keep holds only its hash."""
    require(isinstance(bundle, dict) and bundle.get("schema") == SCHEMA_BUNDLE, "not an identity bundle")
    payload = identity_payload(bundle)
    with tempfile.TemporaryDirectory(prefix="enrol-activate-") as d:
        path, out = os.path.join(d, "credential"), os.path.join(d, "secret")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(credential)
        attest.node_activate(path, out, run=run)
        with open(out, "rb") as f:
            secret = f.read()
        values = _pcr_values(IDENTITY_PCRS, run)
        qpath, spath = os.path.join(d, "quote"), os.path.join(d, "sig")
        attest.quote_identity(payload, hashlib.sha256(secret).digest(), IDENTITY_PCRS, qpath, spath, run=run)
        with open(qpath, "rb") as q, open(spath, "rb") as s:
            quote, signature = q.read(), s.read()
    return {"schema": ACTIVATION_SCHEMA, "node_id": bundle["node_id"], "answer": secret.hex(), "pcr_values": values,
            "quote": quote.hex(), "signature": signature.hex()}


def entry(bundle, system_pub, keep, activation, run=subprocess.run):
    """The root's side, on its own machine and without a TPM: a node's identity fields as a v4 manifest entry carries
    them, from its bundle, once everything in it that can be checked is. The EK and AK Names are recomputed from their
    public areas, and the signing key is accepted only as signkey.verify_certification accepts it: certified by THIS
    AK under THIS EK, with the attributes and the PolicyAuthorize of `system_pub` (the root's own copy of the
    system-phase PCR key, never the node's word). The EK certificate is the ceremony's to verify, as before.

    `keep` and `activation` are the AK's proof (challenge, then activate on the node): the secret only the TPM holding this
    EK and this AK could release. Without it the AK's certification proves nothing, and nothing is printed. With it, the
    AK's quote over the bundle's identity fields, bound to this challenge (#399), says every printed field is what THAT
    TPM's node stated at activation: a WireGuard key, SSH host key or serial changed on the way is refused."""
    return proven_entry(bundle, system_pub, keep, activation, run)[0]


def proven_entry(bundle, system_pub, keep, activation, run=subprocess.run):
    """entry(), and the PCR 7 and 11 values the node's AK quoted when it was activated ({"7": hex, "11": hex}), for the
    genesis to judge against the measurements (manifest propose --genesis, #399)."""
    for k in ("wg_service_pub", "wg_boot_pub", "signing_public", "signing_certify", "signing_sig"):
        require(isinstance(bundle.get(k), str), "the bundle has no %s%s" % (k, ": it was made before #199" if k.startswith("signing") else ""))
    ek_public, ak_public = _bundle_identity(bundle)
    wg = {k: base64.b64decode(bundle[k], validate=True).hex() for k in ("wg_service_pub", "wg_boot_pub")}
    require(all(len(v) == 64 for v in wg.values()), "a WireGuard public key is 32 bytes")
    serials = bundle.get("hsm_serials")
    require(isinstance(serials, list) and serials and all(isinstance(x, str) and TOKEN_SERIAL.fullmatch(x) for x in serials)
            and len(set(serials)) == len(serials), "the bundle has no hsm_serials, or a malformed list: it was made before #363")
    require(isinstance(bundle.get("ssh_host_pub"), str) and re.fullmatch(r"[0-9a-f]{64}", bundle["ssh_host_pub"]) is not None,
            "the bundle has no ssh_host_pub (64 hex): it was made before #371")
    require(isinstance(keep, dict) and keep.get("schema") == CHALLENGE_SCHEMA, "the kept challenge is not one `enrol challenge` wrote")
    require((keep.get("node_id"), keep.get("ek_name"), keep.get("ak_name")) == (bundle["node_id"], bundle["ek_name"], bundle["ak_name"]),
            "the kept challenge was made for another bundle")
    require(isinstance(activation, dict) and activation.get("schema") == ACTIVATION_SCHEMA,
            "the activation is not one `enrol activate` wrote (a bare answer, from before #399, is not taken)")
    membership.exact(activation, ACTIVATION_FIELDS, "the activation")
    require(activation["node_id"] == bundle["node_id"], "the activation is another node's (%s)" % activation["node_id"])
    answer = activation["answer"]
    require(isinstance(answer, str) and re.fullmatch(r"[0-9a-f]{64}", answer) is not None, "the activation's answer is not 64 hex")
    import hmac
    require(hmac.compare_digest(hashlib.sha256(bytes.fromhex(answer)).hexdigest(), keep.get("secret_sha256", "")),
            "the answer is not the challenge's secret: the AK is not proven to be in the TPM this EK names")
    signing = signkey.verify_certification(bytes.fromhex(bundle["signing_public"]), bytes.fromhex(bundle["signing_certify"]),
                                           bytes.fromhex(bundle["signing_sig"]), ak_public, bundle["ek_name"], system_pub, run=run)
    for k in ("quote", "signature"):
        require(isinstance(activation[k], str) and re.fullmatch(r"(?:[0-9a-f]{2})+", activation[k]) is not None, "the activation's %s is not hex" % k)
    quoted = attest.verify_identity(identity_payload(bundle), hashlib.sha256(bytes.fromhex(answer)).digest(), ak_public, bundle["ek_name"],
                                    bytes.fromhex(activation["quote"]), bytes.fromhex(activation["signature"]), run)
    require(quoted["pcrs"] == sorted(IDENTITY_PCRS), "the identity quote covers PCRs %s, not %s" % (quoted["pcrs"], sorted(IDENTITY_PCRS)))
    require(activation["pcr_values"] is not None, "the activation reports no PCR values")
    values = attest.check_reported_values(activation["pcr_values"], sorted(IDENTITY_PCRS), bytes.fromhex(quoted["pcr_digest"]))
    return dict(zip(ENTRY_KEYS, (bundle["node_id"], bundle["ek_name"], bundle["ak_name"], wg["wg_service_pub"], wg["wg_boot_pub"], signing,
                                 list(serials), bundle["ssh_host_pub"]))), dict(values)


def _der_exact(raw, index):
    """The certificate in an NV index, cut at the length its outer DER SEQUENCE gives. The rest of the index
    must be padding (0x00 or 0xFF). Anything else is a refusal: a certificate that is there but cannot be
    read is not "no certificate"."""
    require(len(raw) >= 4 and raw[0] == 0x30, "the EK certificate at %s is not DER (no outer SEQUENCE)" % index)
    if raw[1] < 0x80:
        size, head = raw[1], 2
    else:
        count = raw[1] & 0x7f
        require(1 <= count <= 3 and len(raw) >= 2 + count, "the EK certificate at %s has a malformed DER length" % index)
        size, head = int.from_bytes(raw[2:2 + count], "big"), 2 + count
    end = head + size
    require(end <= len(raw), "the EK certificate at %s is truncated (%d of %d bytes)" % (index, len(raw), end))
    rest = raw[end:]
    require(rest.strip(b"\x00") == b"" or rest.strip(b"\xff") == b"",
            "the EK certificate at %s is followed by data that is not padding" % index)
    return raw[:end]


def ek_certificate(journal, directory, run):
    """The TPM's EK certificate for the RSA EK this enrolment uses (TCG index 0x01c00002), checked to
    certify THAT key. Only a missing index means "no certificate"; one that is there and cannot be read
    (an index whose read is refused, for example locked by its authorisation, included), or certifies
    another key, is a refusal. An ECC EK certificate (0x01c0000a) certifies the ECC EK, which
    this enrolment does not use: its presence is recorded, nothing is decided on it. Not a trust decision
    either way: the ceremony verifies the issuer against the manufacturer's CA."""
    if journal.state("ek_certificate") == "done":
        return journal.get("ek_certificate")
    journal.started("ek_certificate")
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    _run(["tpm2_readpublic", "-c", attest.EK_HANDLE, "-f", "pem", "-o", os.path.join(directory, "ek.pem")], run, text=True)
    with open(os.path.join(directory, "ek.pem"), "rb") as f:
        ek_spki = serialization.load_pem_public_key(f.read()).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    defined = _nv_indices(run)
    found = None
    rsa_index, ecc_index = EK_CERT_INDICES
    if rsa_index in defined:
        path = os.path.join(directory, "ek-cert.der")
        _run(["tpm2_nvread", rsa_index, "-o", path], run, text=True)
        with open(path, "rb") as f:
            der = _der_exact(f.read(), rsa_index)
        try:
            cert = x509.load_der_x509_certificate(der)
            spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        except ValueError as error:
            raise Refused("the EK certificate at %s cannot be read: %s" % (rsa_index, error))
        require(spki == ek_spki, "the EK certificate at %s certifies another key than this TPM's EK: refused, the "
                "ceremony could not tell this TPM from another" % rsa_index)
        found = {"index": rsa_index, "der": base64.b64encode(der).decode(),
                 "claimed_issuer": cert.issuer.rfc4514_string(), "certifies_this_ek": True}
    facts = {"certificate": found, "ecc_certificate_present": ecc_index in defined}
    journal.done("ek_certificate", **facts)
    return facts


def _nv_indices(run):
    out = _run(["tpm2_getcap", "handles-nv-index"], run, text=True).stdout
    return {h.lower() for h in re.findall(r"0x[0-9a-fA-F]{7,8}", out)} | {
        "0x%08x" % int(h, 16) for h in re.findall(r"0x[0-9a-fA-F]{7,8}", out)}


def _wg_pair(run):
    private = _run(["wg", "genkey"], run, text=True).stdout.strip()
    require(WG_KEY.fullmatch(private), "wg genkey gave no key")
    public = _run(["wg", "pubkey"], run, text=True, input=private + "\n").stdout.strip()
    require(WG_KEY.fullmatch(public), "wg pubkey gave no key")
    return private, public


def _wg_public_of(path, run):
    with open(path) as f:
        private = f.read().strip()
    require(WG_KEY.fullmatch(private), "%s does not hold a WireGuard key" % path)
    return _run(["wg", "pubkey"], run, text=True, input=private + "\n").stdout.strip()


def wg_key(journal, step, path, run):
    """A WireGuard key made here. Its PUBLIC half is journalled before the private file is written, so on a
    resume a file at `path` is removed only if it holds that very key; anything else is refused and left."""
    if journal.state(step) == "done":
        recorded = journal.get(step)["public"]
        require(os.path.exists(path) and _wg_public_of(path, run) == recorded,
                "%s no longer holds the key this enrolment made" % path)
        return recorded
    if os.path.lexists(path):
        recorded = journal.get(step).get("public") if journal.state(step) == "started" else None
        mine = recorded is not None and os.path.isfile(path) and not os.path.islink(path)
        if mine and os.path.getsize(path) == 0:
            pass                         # created (O_EXCL) and killed before the one write: our empty file
        elif mine:
            try:
                mine = _wg_public_of(path, run) == recorded
            except Refused:
                mine = False
        require(mine, "%s already exists and this enrolment did not make it. A host that was enrolled is re-enrolled "
                "only as a new node, through replacement (#76); a stray file is removed by hand: rm %s" % (path, path))
        os.unlink(path)
    private, public = _wg_pair(run)
    journal.doc["steps"][step] = {"state": "started", "at": int(time.time()), "public": public}
    _atomic_json(journal.path, journal.doc)                     # one write: recorded BEFORE the private file exists
    _ensure_trusted_dir(os.path.dirname(path))
    _write_private(path, (private + "\n").encode())
    journal.done(step, public=public, path=path)
    return public


def firmware_version(run):
    out = _run(["tpm2_getcap", "properties-fixed"], run, text=True).stdout
    words = []
    for name in ("TPM2_PT_FIRMWARE_VERSION_1", "TPM2_PT_FIRMWARE_VERSION_2"):
        m = re.search(name + r":\s*\n?\s*raw:\s*(0x[0-9a-fA-F]+)", out)
        words.append(int(m.group(1), 16) if m else None)
    return "%08x%08x" % tuple(words) if None not in words else None


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _check_ancestor(name, st, child_uid):
    """One directory on the way down: owned by root (or this user) and closed to group and others, OR sticky
    (/tmp, 1777) with the entry below it owned by root or this user: in a sticky directory only an entry's owner
    can rename or remove it, so nobody else can swap what lies beneath. The SAME rule as admission.ancestorsTrusted
    (#233, Go); kept identical by hand until one shared helper exists."""
    me = os.geteuid()                    # root, in production: main() refuses anything else, and _hand_over requires it
    open_to_others = st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0, me)
            and (not open_to_others or (st.st_mode & stat.S_ISVTX and child_uid in (0, me))),
            "%s is not a root-owned directory closed to group and others (nor a sticky one): what enrolment puts "
            "under it could be replaced" % name)


def _open_trusted(path, create=None):
    """A descriptor on the directory `path`, reached from / one component at a time, each opened without
    following a link (O_NOFOLLOW at EVERY level, not only the last) and each checked by _check_ancestor before
    anything is made in it or below it. With `create`, a missing component is made with that mode, inside the
    descriptor of the one above (never os.makedirs, which follows links). The last directory is checked as an
    ancestor of what will be put in it, by this user."""
    path = os.path.abspath(path)
    fd, name, st = os.open("/", _DIR_FLAGS), "/", None
    try:
        st = os.fstat(fd)
        for part in [p for p in path.split("/") if p]:
            below = os.path.join(name, part)
            try:
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                require(create is not None, "%s does not exist" % below)
                _check_ancestor(name, st, os.geteuid())        # before anything is made in it
                os.mkdir(part, create, dir_fd=fd)
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
                os.fchmod(child, create)                        # the mode asked for, whatever the umask
            except OSError as error:                            # ELOOP: a link; ENOTDIR: not a directory
                raise Refused("%s is not a real directory (%s): enrolment does not follow it" % (below, error.strerror))
            child_st = os.fstat(child)
            _check_ancestor(name, st, child_st.st_uid)
            os.close(fd)
            fd, name, st = child, below, child_st
        _check_ancestor(name, st, os.geteuid())
        return fd
    except BaseException:
        os.close(fd)
        raise


def _ensure_trusted_dir(path, mode=0o755):
    """`path` and every directory above it trusted (see _open_trusted), missing ones made with `mode`. Only root
    can then change what lies there, so the path-based writes after it cannot be redirected."""
    os.close(_open_trusted(path, create=mode))


def _safe_directory(directory):
    """The enrolment directory holds the journal and, between the phases, the WG-BOOT private key: it must be a
    real directory (not a link), owned by root, 0700, and every directory above it trusted (_check_ancestor:
    otherwise someone could swap it). Created if absent; never trusted if it is not so."""
    directory = os.path.abspath(directory)
    parent = _open_trusted(os.path.dirname(directory))
    try:
        base = os.path.basename(directory)
        try:
            os.mkdir(base, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        try:
            fd = os.open(base, _DIR_FLAGS, dir_fd=parent)
        except OSError as error:
            raise Refused("%s is not a real directory (%s)" % (directory, error.strerror))
        try:
            st = os.fstat(fd)
            _check_ancestor(os.path.dirname(directory), os.fstat(parent), st.st_uid)
            require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid(),
                    "%s is not a real directory owned by this user (root)" % directory)
            os.fchmod(fd, 0o700)
            require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700, "%s could not be made 0700" % directory)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


OPENSC_MODULE = "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"


def init(node_id, system_pub, directory=ENROL_DIR, wg_service_key=WG_SERVICE_KEY, run=subprocess.run, out=sys.stdout, module=OPENSC_MODULE,
         ssh_host_key=SSH_HOST_KEY):
    """`system_pub`: the system-phase PCR public key (PEM bytes) the signing key's policy names."""
    require(NODE_ID.fullmatch(node_id or ""), "a node ID is a lower-case name, such as a")
    signkey.pcr_key_name(system_pub)                 # an RSA-2048 PEM, before anything is made
    _safe_directory(directory)
    journal = Journal(directory, node_id)
    ids = identity(journal, directory, run)
    cert = ek_certificate(journal, directory, run)
    signing = signing_key(journal, directory, system_pub, ids, run)     # after the EK checks: nothing more is made on a refusal
    hsm_serials = tokens(journal, module, run)
    ssh_key = ssh_host(journal, ssh_host_key)
    service = wg_key(journal, "wg_service", stored(wg_service_key), run)
    boot = wg_key(journal, "wg_boot", os.path.join(directory, "wg-boot.key"), run)
    bundle = {"schema": SCHEMA_BUNDLE, "node_id": node_id,
              "ek_public": ids["ek_public"], "ek_name": ids["ek_name"],
              "ak_public": ids["ak_public"], "ak_name": ids["ak_name"],
              "ek_certificate": cert["certificate"],
              "wg_service_pub": service, "wg_boot_pub": boot,
              "signing_public": signing["signing_public"], "signing_certify": signing["signing_certify"],
              "signing_sig": signing["signing_sig"], "signing_key": signing["signing_key"],
              "hsm_serials": hsm_serials, "ssh_host_pub": ssh_key, "tpm_firmware_version": firmware_version(run)}
    _atomic_json(os.path.join(directory, "bundle.json"), bundle)
    os.chmod(os.path.join(directory, "bundle.json"), 0o644)
    print("ENROL INIT: node %s, identity bundle %s (public values only; take it to the manifest ceremony)"
          % (node_id, os.path.join(directory, "bundle.json")), file=out)
    if cert["certificate"] is None:
        print("NO EK CERTIFICATE in this TPM. Copy BY HAND to the ceremony:\n  EK Name   %s\n  sha256    %s"
              % (ids["ek_name"], hashlib.sha256(bytes.fromhex(ids["ek_name"])).hexdigest()), file=out)
    else:
        print("EK certificate from %s, which CLAIMS to be issued by %s. It certifies this TPM's EK; whether that issuer "
              "is the manufacturer is for the ceremony to verify" % (cert["certificate"]["index"], cert["certificate"]["claimed_issuer"]), file=out)
    return bundle


def fingerprint(root_key):
    """The root key's fingerprint as the ceremony prints it and the operator types it: SHA-256 of the raw
    Ed25519 public key, hex."""
    return hashlib.sha256(bytes.fromhex(root_key)).hexdigest()


def sole_node_replacement(envelopes, root_key, node_id):
    """regalia-kms-dx7.19, regalia-kms-0ws: the node `node_id` replaces when the chain's LAST manifest is the first to
    name it and is a single-node chain's replacement: either
      * one-step root-signed replacement (docs/design/single-node.md 4.1, replacement._check_replacement): the manifest
        before it has one live node, and this one, root-signed, moves it to a terminal state and enrols `node_id` in its
        place; or
      * two-step replacement after the owner's revocation (replacement.check_sole_node_replacement): the manifest before
        it revoked the only live node of the one before that as REVOKED_STOLEN, and this one, root-signed, enrols
        `node_id` in its place.
    None for any other chain: a gap epoch between, or a later tip, which may already carry heartbeats, stays on the usual
    rules. A chain that looks like one and breaks the rules is refused."""
    from deploy.baremetal import replacement
    manifests, current = [], None
    for envelope in envelopes:
        current = membership.accept(current, envelope, root_key)
        manifests.append(current)
        if node_id in membership.validate(current):
            break
    if len(manifests) != len(envelopes) or len(manifests) < 2 or node_id not in membership.validate(manifests[-1]):
        return None
    previous, candidate = manifests[-2], manifests[-1]
    if any(m.get("topology", {}).get("profile") != membership.SINGLE_NODE for m in (previous, candidate)):
        return None
    prev_nodes = membership.validate(previous)
    live = [n for n, entry in prev_nodes.items() if entry["state"] not in replacement.TERMINAL]
    if len(live) == 1:
        if membership.validate(candidate).get(live[0], {}).get("state") not in replacement.TERMINAL:
            return None
        try:
            replacement._check_replacement(previous, candidate, live[0], node_id, policy_version_may_change=True)
        except membership.Refused as refusal:
            raise Refused("the replacement of %s by %s is refused: %s" % (live[0], node_id, refusal))
        return live[0]
    if len(manifests) < 3:
        return None
    before, revoked = manifests[-3], previous
    if before.get("topology", {}).get("profile") != membership.SINGLE_NODE:
        return None
    live = [n for n, entry in membership.validate(before).items() if entry["state"] not in replacement.TERMINAL]
    if len(live) != 1 or prev_nodes.get(live[0], {}).get("state") != "REVOKED_STOLEN":
        return None
    try:
        replacement.check_sole_node_replacement(before, revoked, candidate, live[0], node_id)
    except membership.Refused as refusal:
        raise Refused("the replacement of %s by %s after the owner's revocation is refused: %s" % (live[0], node_id, refusal))
    return live[0]


def _check_replacement_step(envelopes, root_key, node_id, replace):
    """The step of the chain that first names `node_id`: a replacement only with `replace`, and `replace` only for one.
    Returns the ID of the node it replaces in a single-node replacement (sole_node_replacement), else None."""
    from deploy.baremetal import replacement
    sole = sole_node_replacement(envelopes, root_key, node_id)
    if sole is not None:
        epoch = envelopes[-1]["manifest"]["epoch"]
        after_revocation = len(envelopes) >= 3 and membership.validate(envelopes[-2]["manifest"]).get(sole, {}).get("state") == "REVOKED_STOLEN"
        if after_revocation:
            require(replace is not None, "the manifest that first names %s (epoch %d) is the replacement of %s after the owner's "
                    "revocation: enrolled only with `commit --replace %s`" % (node_id, epoch, sole, sole))
            require(replace == sole, "the manifest that first names %s (epoch %d) does not replace %s (it replaces %s after its "
                    "revocation): not the replacement typed" % (node_id, epoch, replace, sole))
        else:
            require(replace is not None, "the manifest that first names %s (epoch %d) retires %s: it is a replacement, enrolled only "
                    "with `commit --replace %s`" % (node_id, epoch, sole, sole))
            require(replace == sole, "the manifest that first names %s (epoch %d) does not replace %s (it retires %s): not the "
                    "replacement typed" % (node_id, epoch, replace, sole))
        return sole
    previous = None
    for envelope in envelopes:
        current = membership.accept(previous, envelope, root_key)
        if node_id in membership.validate(current):
            break
        previous = current
    else:
        return                                             # not named at all: check_manifest says so next
    before = membership.validate(previous) if previous is not None else {}
    after = membership.validate(current)
    retired = sorted(n for n, entry in after.items() if n in before and before[n]["state"] not in replacement.TERMINAL
                     and entry["state"] in replacement.TERMINAL)
    if replace is None:
        require(not retired, "the manifest that first names %s (epoch %d) retires %s: it is a replacement, enrolled only with "
                "`commit --replace %s`" % (node_id, current["epoch"], ", ".join(retired), retired[0] if retired else ""))
        return None
    require(previous is not None, "%s is named from epoch 1: it replaces nobody" % node_id)
    require(replace in retired, "the manifest that first names %s (epoch %d) does not replace %s%s: not the replacement typed"
            % (node_id, current["epoch"], replace, " (it retires %s)" % ", ".join(retired) if retired else ""))
    try:
        # policy_version changes with a replacement whose measurements name the new node: the documents are the
        # root's to compare (measurements.check_replacement); here the identities are asserted
        replacement._check_replacement(previous, current, replace, node_id, policy_version_may_change=True)
    except membership.Refused as refusal:
        raise Refused("the replacement of %s by %s is refused: %s" % (replace, node_id, refusal))
    return None


def check_manifest(directory, chain, root_key, typed, document, replace=None):
    """Phase 2's first step, and the only one before anything is written: `chain` (one envelope, or the list
    of envelopes from epoch 1 to N) verifies from the root-signed epoch 1 onwards under the root key whose
    fingerprint the operator typed by hand (a file alone never sets a trust anchor, ADR-0002 D21.2); its LAST
    manifest names THIS host exactly as its identity bundle says, and commits to the measurements document
    given. The first three hosts enrol on epoch 1; a host added later (a fourth node, or a replacement under
    #76) is named first at some epoch N and enrols on the whole chain to N. Returns the last manifest; writes
    nothing.

    A REPLACEMENT (#76): when the manifest that first names this host also moves a node to RETIRED or
    REVOKED_STOLEN, it is a replacement, and it is enrolled only as one: with `replace` = the old node's ID, typed
    by the operator, and replacement.check_replacement's rules on that step (the old node terminal and kept, no
    identity of any node ever listed reused, nothing else changed). A replacement is never enrolled by accident as
    a plain addition, nor an addition as a replacement of a node the operator did not name. The measurement
    document of that step is the root's ceremony to compare (measurements.check_replacement); enrolment asserts the
    identities. Under the single-node profile the owner revokes the only node and the root's NEXT manifest enrols its
    replacement (regalia-kms-dx7.19, sole_node_replacement): that too only with `replace` = the revoked node's ID."""
    require(isinstance(root_key, str) and re.fullmatch(r"[0-9a-f]{64}", root_key), "the root key is 64 lower-case hex")
    typed = re.sub(r"[\s:]", "", (typed or "").lower())
    require(re.fullmatch(r"[0-9a-f]{64}", typed), "the fingerprint typed is not 64 hex digits")
    require(typed == fingerprint(root_key), "the root key's fingerprint is not the one typed: this is not the root "
            "key the ceremony made. Nothing was written")
    bundle = _bundle(directory)
    envelopes = chain if isinstance(chain, list) else [chain]
    require(envelopes, "the chain is empty")
    try:
        manifest = membership.accept_chain(None, envelopes, root_key)
    except membership.Refused as refusal:
        raise Refused("the manifest chain is refused: %s" % refusal)
    nodes = membership.validate(manifest)
    node_id = bundle["node_id"]
    sole = _check_replacement_step(envelopes, root_key, node_id, replace)
    require(node_id in nodes, "the manifest does not name this host (%s)" % node_id)
    node = nodes[node_id]
    require(membership.CAPABILITIES[node["state"]] & {"request", "serve"},
            "the manifest names %s %s: a node in that state is not enrolled" % (node_id, node["state"]))
    # a single-node node enrols at its genesis (epoch 1), or as a sole-node replacement in one of two forms: the root's
    # enrolment of a replacement right after the owner's REVOKED_STOLEN of the only node (regalia-kms-dx7.19), or the
    # root's one-step replacement moving the old node to RETIRED (or another terminal state) and enrolling the new node
    # ACTIVE in the same epoch (regalia-kms-0ws). In both forms it is the only signer of its epoch's heartbeat, and its
    # counter starts at 0 (define_first_counter). Everything else after epoch 1 would have no source for its first
    # heartbeat, and commit would stop after installing (CodeRabbit on #734): refused here, before anything is written.
    require(manifest.get("topology", {}).get("profile") != membership.SINGLE_NODE or manifest["epoch"] == 1 or sole is not None,
            "a single-node manifest enrols its node at epoch 1, or as the replacement that follows the owner's revocation of "
            "its only node, not at epoch %d: its first heartbeat would have no source (regalia-kms-dx7.19). Nothing was written"
            % manifest["epoch"])
    wg = {k: base64.b64decode(bundle[k]).hex() for k in ("wg_service_pub", "wg_boot_pub")}
    mine_all = [("ek_name", bundle["ek_name"]), ("ak_name", bundle["ak_name"]),
                ("wg_service_pub", wg["wg_service_pub"]), ("wg_boot_pub", wg["wg_boot_pub"])]
    if "signing_key" in node:                        # v4 (#199): the key this host made and its AK certified
        require(isinstance(bundle.get("signing_key"), str), "this host's bundle has no signing key: it was made before #199")
        mine_all.append(("signing_key", {"alg": "ecdsa-p256", "key": bundle["signing_key"]}))
    if "ssh_host_pub" in node:                       # v2 on: the host key init read from this host
        require(isinstance(bundle.get("ssh_host_pub"), str), "this host's bundle has no ssh_host_pub: it was made before #371")
        mine_all.append(("ssh_host_pub", bundle["ssh_host_pub"]))
    for field, mine in mine_all:
        require(node[field] == mine, "the manifest's %s for %s is not this host's: it was made from another bundle, or "
                "for another host. Nothing was written" % (field, node_id))
    # the tokens this host read at init (#363): the manifest lists exactly them, so the daemon serves from them and no other
    require(isinstance(bundle.get("hsm_serials"), list), "this host's bundle has no hsm_serials: it was made before #363")
    require(sorted(node["hsm_serials"]) == sorted(bundle["hsm_serials"]),
            "the manifest's hsm_serials for %s (%s) are not this host's tokens (%s): the daemon would refuse to serve. Nothing was written"
            % (node_id, ", ".join(node["hsm_serials"]), ", ".join(bundle["hsm_serials"])))
    # v6 (regalia-kms-8uuc): the bundle does not say which volume this host's root is, and nothing here reads the disk's header.
    # A wrong root_volume must not pass unnoticed: refused until it is compared, as every field above is
    require("root_volume" not in node, "the manifest names a root_volume for %s, and its comparison with this host's disk is not "
            "built yet: a wrong one would pass unnoticed. Nothing was written" % node_id)
    try:
        measurements.bind(manifest, document)
    except membership.Refused as refusal:            # measurements raises the same class
        raise Refused("the measurements are refused: %s" % refusal)
    return manifest


def signing_note(directory, manifest):
    """What the operator is told when this host has a signing key (#199) that the manifest does not name (a manifest
    before v4): nothing is wrong, but the key waits, and heartbeats under v4 will need it. None otherwise."""
    bundle = _bundle(directory)
    entry = {n["node_id"]: n for n in manifest["nodes"]}.get(bundle["node_id"], {})
    if isinstance(bundle.get("signing_key"), str) and "signing_key" not in entry:
        return ("NOTE: the manifest (%s) names no signing key for %s; this host's key at %s (%s...) waits for a v4 manifest, "
                "under which the nodes sign the heartbeats (#199)" % (manifest["schema"], bundle["node_id"], signkey.HANDLE, bundle["signing_key"][:18]))
    return None


NODE_JSON = "/etc/regalia/node.json"
# regalia-kms-dx7.26: while it exists, neither etcd nor the daemon starts (units/*/10-restore-pending.conf); the same as
# etcdconf.RESTORE_PENDING and restore.PENDING (held equal by a test)
RESTORE_PENDING = "/etc/regalia/restore-pending"
RESTORE_PENDING_SCHEMA = "regalia.restore-pending/v1"


def hold_restore_pending(manifest, marker, node_json, bootstrap, out=sys.stdout):
    """regalia-kms-dx7.26: under the single-node profile, a commit WITHOUT --bootstrap enrols a node whose disk holds no etcd
    history (a replacement: its etcd would form a new, empty cluster, and the daemon serve on it at state epoch 0), so it
    writes `marker` (its /var name), whole and its directory fsynced, BEFORE `node_json` is installed: no crash leaves
    node.json without it. Etcd and the daemon then stay stopped at every boot until restore.py exchanges in a store holding a
    raised state epoch, which removes it. Nothing is written at genesis (--bootstrap: no history exists to lose), under
    multi-node, or once node.json is there (a resumed commit: its first run decided). A marker already there is never
    removed here; under --bootstrap it is named. Returns whether it was written."""
    if membership.profile(manifest) != membership.SINGLE_NODE:
        return False
    if bootstrap:
        if os.path.lexists(marker):
            print("NOTE: %s is kept: etcd and the daemon stay stopped at every boot while it is there. If this is the cluster's "
                  "genesis (no etcd history ever existed), remove it by hand after commit succeeds. For a lost disk, "
                  "keep the marker and revoke and replace the node (#76)" % marker, file=out)
        return False
    if os.path.lexists(node_json):
        return False
    directory = os.path.dirname(marker)
    _ensure_trusted_dir(directory)
    data = (json.dumps({"schema": RESTORE_PENDING_SCHEMA, "reason": "enrol commit: a single-node node enrolled without --bootstrap "
                        "(a replacement disk, no etcd history); removed by restore.py once its restored store is exchanged in",
                        "written_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, sort_keys=True) + "\n").encode()
    tmp = marker + ".enrol-new"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.fchmod(fd, 0o644)
    finally:
        os.close(fd)
    os.replace(tmp, marker)
    dfd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    print("RESTORE-PENDING: %s written: etcd and the daemon stay stopped at every boot until an etcd restore (restore.py run) "
          "raises the state epoch on this node" % marker, file=out)
    return True


def node_config(node_id, root_key, example, site):
    """The node configuration enrolment writes: the shipped example (deploy/baremetal/node.example.json) with
    this host's node ID, the root key whose fingerprint was typed, and the NTS servers of the validated site
    config's time.nts (#303: chrony.conf and the firewall are rendered from the same list, so the names chrony
    uses and the names authtime judges cannot differ). Checked by node.validate."""
    from deploy.baremetal import node as node_module           # imported here: node imports most of the package
    doc = dict(example, node_id=node_id, root_key=root_key, time_servers=[server["name"] for server in site["time"]["nts"]])
    node_module.validate(doc)
    return doc


CONFIG_DIR = "/etc/regalia/"
# chronyd -f, by units/chrony.service.d/regalia.conf (#303). In /etc/chrony, not CONFIG_DIR: the distribution's AppArmor
# profile for chronyd reads /etc/chrony/** and nothing else of /etc. A file of its own: Debian's chrony.conf, a package
# conffile, is never touched.
CHRONY_CONF = "/etc/chrony/regalia.conf"   # the same as authtime.CHRONY_CONF (held equal by a test)
# the resolver for the NTS servers' names (regalia-kms-r1s.14): rendered from the site's outbound "dns" entry by
# sitecfg.resolv_conf; the image has none (regalia-kms-r1s.6), and /etc/resolv.conf links to its /var name
RESOLV_CONF = "/etc/resolv.conf"


def _same(target, digest):
    with open(target, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest() == digest


def _install(journal, step, path, data, prefix=""):
    """Write `data` to `path` (0644, root's), recording its SHA-256 in the journal, WITHOUT EVER REPLACING a file:
    the bytes go to a temporary file whose exact name is journalled first, and are published with link(2),
    which fails if the target exists (a rename would replace it silently). A file already there, or one that
    appears meanwhile, is accepted only if it is byte-for-byte what this step writes (a resumed run); anything
    else is refused and left. Enrolment never overwrites a node's configuration (re-enrolment is #76). `path` is the
    file's /var name (stored, #61): /etc is made from the image at every boot, and its /etc name links there."""
    config_dir, files = stored(CONFIG_DIR.rstrip("/")) + "/", (stored(CHRONY_CONF), stored(RESOLV_CONF))
    require((path.startswith(config_dir) or path in files) and os.path.normpath(path) == path and "\0" not in path,
            "%s is not under %s: enrolment writes configuration only there (and %s)" % (path, config_dir, ", ".join(files)))
    target = prefix + path
    digest = hashlib.sha256(data).hexdigest()
    facts = {k: v for k, v in journal.get(step).items() if k not in ("state", "at")}

    def existing():
        require(os.path.isfile(target) and not os.path.islink(target), "%s exists and is not a regular file" % path)
        require(_same(target, digest), "%s already exists with other content. Enrolment does not overwrite a node's "
                "configuration (re-enrolment is replacement, #76); remove it by hand if it is a leftover: rm %s" % (path, path))
        require(facts.get(path) in (None, digest), "%s changed since this enrolment wrote it" % path)

    tmp = target + ".enrol-new"
    if facts.get("tmp:" + path) and os.path.lexists(tmp):
        os.unlink(tmp)                   # this step's own temporary file, by the exact name it journalled
    if os.path.lexists(target):
        existing()
    else:
        directory = os.path.dirname(target)
        _ensure_trusted_dir(directory)
        facts["tmp:" + path] = os.path.basename(tmp)
        journal.done(step, **facts)       # the temporary name, recorded before the file exists
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            os.write(fd, data)
            os.fsync(fd)
            os.fchmod(fd, 0o644)
        finally:
            os.close(fd)
        try:
            os.link(tmp, target)          # no-clobber publish
        except FileExistsError:
            existing()
        finally:
            os.unlink(tmp)
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    facts.pop("tmp:" + path, None)
    facts[path] = digest
    journal.done(step, **facts)
    return digest


def enrollable_site(site):
    """(the validated site, its resolv.conf text or None) (regalia-kms-r1s.14): sitecfg.validate, then sitecfg.resolv_conf,
    a site whose NTS names could not be resolved (no "dns" entry, or no TCP port 53 beside UDP port 53) REFUSED by name.
    commit calls it before hold_restore_pending, its first persistent write, so such a site leaves nothing behind, the
    marker included; install_config calls it again for its direct callers."""
    from deploy.baremetal import sitecfg
    validated = sitecfg.validate(site)
    try:
        resolv = sitecfg.resolv_conf(validated)
    except sitecfg.InvalidSite as error:
        raise Refused("the site configuration cannot be enrolled: %s. Nothing of the configuration was written" % error)
    return validated, resolv


def install_config(journal, node_id, root_key, example, site, prefix=""):
    """Phase 2's configuration: node.json and the site configuration, each where node.json says, and chrony.conf
    (#303), rendered from the site's time.nts by authtime.conf, at CHRONY_CONF, where the shipped chrony drop-in points chronyd (Debian's own
    /etc/chrony/chrony.conf, a package conffile, is never touched), and resolv.conf (regalia-kms-r1s.14), rendered from the
    site's outbound "dns" entry by sitecfg.resolv_conf, at RESOLV_CONF: chronyd resolves the NTS servers' names with it.
    Each refused if something else is already there. A site whose NTS names could not be resolved (no "dns" entry, or no
    TCP port 53 beside UDP port 53) is refused by name before any of them is written. The measurements document is not
    configuration: commit puts it into the node's store by digest (#332)."""
    from deploy.baremetal import authtime
    validated, resolv = enrollable_site(site)
    config = node_config(node_id, root_key, example, validated)
    for key in ("site", "measurements"):
        require(config[key].startswith(CONFIG_DIR), "node.json puts %s at %s, outside %s" % (key, config[key], CONFIG_DIR))
    pretty = lambda doc: (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()        # noqa: E731
    _install(journal, "config", stored(config["site"]), pretty(site), prefix)
    _install(journal, "config", stored(CHRONY_CONF), authtime.conf(config["time_servers"]).encode(), prefix)
    if resolv is not None:              # a site whose NTS servers are all addresses resolves nothing, and needs none
        _install(journal, "config", stored(RESOLV_CONF), resolv.encode(), prefix)
    _install(journal, "config", stored(NODE_JSON), pretty(config), prefix)
    return config


def _check_config_path(path):
    config_dir, files = stored(CONFIG_DIR.rstrip("/")) + "/", (stored(CHRONY_CONF), stored(RESOLV_CONF))
    require((path.startswith(config_dir) or path in files) and os.path.normpath(path) == path and "\0" not in path,
            "%s is not under %s: enrolment writes configuration only there (and %s)" % (path, config_dir, ", ".join(files)))


def _require_regular_if_present(target, path):
    if os.path.lexists(target):
        require(os.path.isfile(target) and not os.path.islink(target), "%s exists and is not a regular file" % path)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _replace_config(path, data, prefix="", chown=None):
    """Atomically write `data` to `path` (0644, root:root when run as root), replacing any existing regular file.
    `path` is the file's /var name (stored, #61), confined to CONFIG_DIR, CHRONY_CONF or RESOLV_CONF."""
    _check_config_path(path)
    _require_regular_if_present(prefix + path, path)
    _replace_file(prefix + path, data, 0o644, chown)


def _replace_file(target, data, mode, chown=None):
    """`data` at `target`, `mode`, root:root when run as root: whole or not at all, and on the disk when this returns."""
    directory = os.path.dirname(target)
    _ensure_trusted_dir(directory)
    do_chown = (os.geteuid() == 0) if chown is None else chown
    fd, tmp = tempfile.mkstemp(dir=directory, prefix="." + os.path.basename(target) + ".rerender-")
    try:
        try:
            _write_all(fd, data)
            os.fchmod(fd, mode)
            if do_chown:
                os.fchown(fd, 0, 0)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    dfd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _remove_config(path, prefix=""):
    """Remove `path` if present (regular file only, never a symlink), fsyncing its trusted directory."""
    _check_config_path(path)
    target = prefix + path
    if not os.path.lexists(target):
        return False
    _require_regular_if_present(target, path)
    directory = os.path.dirname(target)
    os.close(_open_trusted(directory))
    os.unlink(target)
    dfd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return True


def rerender_site(site, prefix="", chown=None):
    """Re-render the three files enrolment derives from the site configuration (regalia-kms-6beu):
    chrony.conf (authtime.conf), resolv.conf (sitecfg.resolv_conf, or removed when the site names its NTS
    servers by address only) and node.json's time_servers (every other node.json field preserved).

    Validates `site` with enrollable_site (the same sitecfg checks as install_config) and validates both the
    existing and updated node.json before writing or removing anything, so a refused site changes nothing.
    Each file is written atomically at its /var name (stored, #61), 0644, root:root when run as root."""
    from deploy.baremetal import authtime, node as node_module
    validated, resolv = enrollable_site(site)
    node_stored = stored(NODE_JSON)
    chrony_stored = stored(CHRONY_CONF)
    resolv_stored = stored(RESOLV_CONF)
    node_target = prefix + node_stored
    require(os.path.lexists(node_target),
            "%s does not exist: enrol this host before re-rendering its site configuration" % node_stored)
    for path in (chrony_stored, resolv_stored, node_stored):
        _check_config_path(path)
        os.close(_open_trusted(os.path.dirname(prefix + path)))
    _require_regular_if_present(node_target, node_stored)
    try:
        fd = os.open(node_target, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        raise Refused("%s cannot be read (%s)" % (node_stored, error.strerror)) from None
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode), "%s exists and is not a regular file" % node_stored)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as f:
        current = node_module.validate(membership.load(f.read(node_module.MAX_BYTES + 1), node_module.MAX_BYTES))
    updated = dict(current, time_servers=[server["name"] for server in validated["time"]["nts"]])
    node_module.validate(updated)
    chrony_data = authtime.conf(updated["time_servers"]).encode()
    resolv_data = None if resolv is None else resolv.encode()
    node_data = (json.dumps(updated, indent=2, sort_keys=True) + "\n").encode()
    for path in (chrony_stored, resolv_stored, node_stored):
        _check_config_path(path)
        _require_regular_if_present(prefix + path, path)
    _replace_config(chrony_stored, chrony_data, prefix=prefix, chown=chown)
    if resolv_data is None:
        _remove_config(resolv_stored, prefix=prefix)
    else:
        _replace_config(resolv_stored, resolv_data, prefix=prefix, chown=chown)
    _replace_config(node_stored, node_data, prefix=prefix, chown=chown)
    return {"site": validated["site"], "config": updated, "resolv": resolv}


SYNC_USER = "regalia-sync"
PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def first_epoch(envelopes, root_key, node_id):
    """The epoch of the first manifest of the chain that names `node_id` (None if none does). A node first named
    above epoch 1 (a replacement, or a node added later) joins a network whose heartbeats have long been running."""
    current = None
    for envelope in envelopes:
        current = membership.accept(current, envelope, root_key)
        if node_id in membership.validate(current):
            return current["epoch"]
    return None


def is_genesis_member(envelopes, root_key, node_id):
    """Whether `node_id` is exactly a GENESIS member: first named at epoch 1 of the verified chain. `--bootstrap`
    is refused UNLESS this holds (a commit under --bootstrap whose verified chain proves otherwise is not the
    network's first bring-up). first_epoch > 1 is a node that joined after heartbeats ran. None is a node no
    manifest in the verified chain names, which check_manifest already refuses earlier (enrol.py:954,
    `require(node_id in nodes, ...)`); this None arm is kept as defence in depth and fails closed, because a
    signing KMS never treats "unknown" as genesis."""
    epoch = first_epoch(envelopes, root_key, node_id)
    # None (not named by any manifest) is not == 1, so the guard refuses it: fail closed
    return epoch == 1


def anchor_and_store(config_path, chain, run=subprocess.run, owner_auth=None):
    """Phase 2's trust anchors, run AS regalia-sync (the user that owns them from then on, #214): the
    membership epoch anchor (membership.HighWater: the counter, its base and the two record slots, #68),
    the store committed with the whole chain, so the anchor stands at its last epoch N, the heartbeat counter
    checked, and the signing counter (#199) defined at 0. Returns (epoch, digest of the last manifest).

    RESUMED, it never takes over indices it cannot prove are this chain's: a store that exists must load
    (Store checks it against the anchor) and be a PREFIX of `chain`, and the rest is committed; indices
    without a store are accepted only as `define` leaves them (epoch 0, the zero record), the state of an
    enrolment stopped before its first commit. Anything else is refused and left."""
    from deploy.baremetal import heartbeat, node as node_module
    with open(config_path, "rb") as f:
        cfg = node_module.validate(membership.load(f.read(node_module.MAX_BYTES + 1), node_module.MAX_BYTES))
    n = node_module.Node(cfg, run)
    envelopes = chain if isinstance(chain, list) else [chain]
    # Enrolment DEFINES the anchor (#242): under the node's approved-image policy when the signed measurements the
    # chain's last manifest commits to name a system-phase key for this node (node.define_policy; its measurements are
    # in the store already, #332), from the chain it is given, since nothing is committed yet; and it reads and writes
    # by that same policy. Owner-written when they name none.
    tip = membership.accept_chain(None, envelopes, cfg["root_key"])
    policy = lambda: node_module.define_policy(cfg, manifest=tip)
    hw = membership.HighWater(cfg["nv_epoch"], cfg["tcti"], run, lock_path=n.path("highwater.lock"), define_policy=policy,
                              image_key=lambda: node_module.image_key(cfg, manifest=tip), owner_auth=owner_auth)
    store = membership.Store(n.path("membership.json"), cfg["root_key"], hw, documents=n.documents().require_for)
    counter = heartbeat.Counter(cfg["nv_heartbeat"], cfg["tcti"], run, lock_path=n.path("heartbeat-counter.lock"), policy=policy,
                                owner_auth=owner_auth)
    # the signing counter (#199: the highest heartbeat sequence this node has signed): defined HERE, at 0, under the same
    # policy as the anchor, since a node that has signed nothing starts there
    signing = heartbeat.Counter(cfg["nv_signing"], cfg["tcti"], run, lock_path=n.path("signing-counter.lock"), define_policy=policy,
                                image_key=lambda: node_module.image_key(cfg, manifest=tip), owner_auth=owner_auth)

    def defined(owner, indices):
        return [i for i in indices if owner._tpm("nvreadpublic", i).returncode == 0]
    anchor_indices = hw._indices()
    # Every refusal before the first write: the heartbeat counter is checked BEFORE the anchor is defined or the
    # store committed, so a counter someone else advanced leaves the TPM and the store as they were.
    counter_present = defined(counter, (counter.index, counter.base_index))
    require(not counter_present or (len(counter_present) == 2 and counter.value() == 0),
            "the TPM already holds the heartbeat counter's indices (%s) at a value other than a fresh one: enrolment "
            "does not take them over" % ", ".join(counter_present))
    # The heartbeat counter is NOT defined here: first_heartbeat defines it AT the network's current sequence (or at
    # 0, only at a network's bootstrap, by the operator's --bootstrap), whenever the node enrols (#190, d9's read).
    # The signing counter is: at 0, a node new to signing. Taken over only as this step leaves it (both indices, at 0).
    signing_present = defined(signing, (signing.index, signing.base_index))
    require(not signing_present or (len(signing_present) == 2 and signing.value() == 0),
            "the TPM already holds the signing counter's indices (%s), not as an enrolment leaves them (both, at 0): "
            "enrolment does not take them over" % ", ".join(signing_present))
    already = 0
    if os.path.exists(store.path):
        store.load()                                   # refuses a store the TPM anchor does not vouch for
        held = [membership.digest(m) for m in store.manifests]
        current, mine = None, []
        for envelope in envelopes:
            current = membership.accept(current, envelope, cfg["root_key"])
            mine.append(membership.digest(current))
        require(held == mine[:len(held)], "%s holds a chain that is not the beginning of this one: an enrolment of "
                "another manifest, or a node already in service. Enrolment does not touch it (re-enrolment is #76)" % store.path)
        already = len(held)
    else:
        present = defined(hw, anchor_indices)
        if present:
            require(len(present) == len(anchor_indices) and hw.value() == 0 and hw.record() == (0, membership.HighWater.ZERO),
                    "the TPM already holds the anchor's indices (%s) and no store goes with them: they are not an enrolment "
                    "stopped before its first commit. Enrolment does not take them over (re-enrolment is replacement, #76)"
                    % ", ".join(present))
        else:
            hw.define()
    rest = envelopes[already:]                       # what the store holds already is this chain's beginning (checked)
    for index, envelope in enumerate(rest):
        # the chain's last epoch is the one the node is left at: its measurements are in the store already (#332)
        store.commit(envelope, final=index == len(rest) - 1)
    if not signing_present:
        signing.define()                              # at 0, under the anchor's policy; written by policy from then on
    manifest = store.load()
    return manifest["epoch"], membership.digest(manifest)


def first_heartbeat(config_path, run=subprocess.run, bootstrap=False, owner_auth=None):
    """As regalia-sync (it owns the heartbeat state and the counter's lock), for a node first named above epoch 1:
    the highest heartbeat any reachable peer holds, verified under this node's manifest, taken as
    its FIRST (heartbeat.Freshness.accept_first: same checks as accept, live by authenticated time with no
    system-clock fallback, its counter defined AT that sequence with no increment loop, and its issued_at the
    held time). A `heartbeat-first` event goes to the sync trail before (INCOMPLETE) and after (ALLOW). Returns
    (sequence, seconds left); (None, None) when a heartbeat is already held (done before)."""
    from deploy.baremetal import node as node_module
    with open(config_path, "rb") as f:
        cfg = node_module.validate(membership.load(f.read(node_module.MAX_BYTES + 1), node_module.MAX_BYTES))
    n = node_module.Node(cfg, run)
    store = n.store()
    manifest = store.load()             # the store the anchor step committed, checked against the TPM anchor (the
    #                                     published chain does not exist yet: the sync service writes it)
    return take_first_heartbeat(n.node_id, manifest, store, n.freshness(owner_auth), n.sources(manifest),
                                node_module.Trail(n.path("sync-audit.jsonl")), bootstrap, note=lambda text: print("NOTE " + " ".join(text.split())))


def take_first_heartbeat(node_id, manifest, store, freshness, sources, trail, bootstrap=False, note=lambda text: None):
    """first_heartbeat's decision, given the node's parts. WHENEVER the node enrols with no heartbeat counter yet (a
    founding node whose hardware came late, a re-imaged one, a replacement: the network's heartbeats may be far past
    the jump bound), its counter is defined at the highest heartbeat a source holds that verifies under its
    manifest. At 0 only at a network's BOOTSTRAP, when no heartbeat was ever issued: the operator says so
    (`bootstrap`), and no reachable source may hold one. Returns (sequence, seconds left); (None, None) when there is
    nothing to do (a heartbeat held, or the counter defined already)."""
    from deploy.baremetal import convergence, heartbeat, sync
    counter = freshness.counter
    present = [i for i in (counter.index, counter.base_index) if counter._tpm("nvreadpublic", i).returncode == 0]
    if freshness.held() is not None:
        return None, None
    require(len(present) != 1, "the heartbeat counter is half defined (%s): that is recount.py's case, not enrolment's" % ", ".join(present))
    client = sync.Client(node_id, store, None, sources, lambda event: None)
    found, failures = [], []
    for name in sorted(sources):
        try:
            answer = client._ask(name, "pull", summary=convergence.summary(store), sequence=0)
            envelope = answer["bundle"]["heartbeat"]
            if envelope is None:
                failures.append("%s: holds none newer" % name)
                continue
            found.append((heartbeat.verify(envelope, manifest)["sequence"], name, envelope))
        except (Refused, membership.Refused, KeyError, TypeError) as refusal:
            failures.append("%s: %s" % (name, refusal))
    if len(present) == 2:
        # a counter from an earlier life of this TPM (the same board re-enrolled, an earlier commit cut after the define),
        # with no heartbeat held: fine only if it is within the jump bound of the network (regalia-kms-d9 on #279)
        # Safe to keep only when a verified heartbeat is within the jump bound of it: accept() then takes that heartbeat
        # as it would any other, and the node becomes fresh. Otherwise refused, never "nothing to do".
        value = counter.value()
        if found:
            highest = max(f[0] for f in found)
            require(highest - value <= counter.MAX_JUMP, "the TPM holds a heartbeat counter at %d with no heartbeat held, %d "
                    "behind the network's %d (more than the jump bound %d): the node would never be fresh. recount.py sets its "
                    "floor" % (value, highest - value, highest, counter.MAX_JUMP))
            return None, None
        require(bootstrap and value == 0 and manifest["epoch"] == 1,
                "the TPM holds a heartbeat counter at %d with no heartbeat held, and no source gave one to check it against (%s): "
                "run commit again once one answers, or recount.py sets its floor" % (value, "; ".join(failures) or "none reachable"))
        return None, None                     # the bootstrap's own counter, before any heartbeat exists
    event = {"event": "heartbeat-first", "node": node_id, "epoch": manifest["epoch"]}
    if not found:
        require(bootstrap, "no peer gave a heartbeat that verifies under epoch %d (%s): the node cannot start "
                "its heartbeat counter yet; run commit again once one answers (or, at a network's bootstrap, before any "
                "heartbeat was ever issued, with --bootstrap)" % (manifest["epoch"], "; ".join(failures) or "none reachable"))
        require(manifest["epoch"] == 1, "--bootstrap is the first bring-up of a cluster, under epoch 1; this manifest is epoch %d: "
                "a heartbeat has been issued since, run commit again once a source answers" % manifest["epoch"])
        # an unreachable source and one that holds none look alike from here: the operator is shown which is which
        note("bootstrap: no source gave a heartbeat. %s" % ("; ".join(failures) or "no source is configured"))
        trail(dict(event, sequence=0, outcome="INCOMPLETE", reason="bootstrap (--bootstrap): no source holds a heartbeat (%s)"
                   % ("; ".join(failures) or "no source configured")))
        counter.define()
        trail(dict(event, sequence=0, outcome="ALLOW", reason="bootstrap: the counter starts at 0"))
        return 0, None
    sequence, source, envelope = max(found, key=lambda f: f[0])
    # who signed it: the revocation key (v1 to v3), or the quorum's parties (v4, #199)
    issuer = envelope["signature"]["key"] if "signature" in envelope else ",".join(sorted(s.get("party", "?") for s in envelope.get("signatures", [])))
    event.update(sequence=sequence, issuer=issuer, source=source)
    trail(dict(event, outcome="INCOMPLETE", reason="taking the first heartbeat"))
    try:
        left = freshness.accept_first(envelope, manifest)
    except (Refused, membership.Refused) as refusal:
        trail(dict(event, outcome="DENY", reason=str(refusal)))           # the trail never ends open
        raise Refused("the first heartbeat (sequence %d, from %s) is refused: %s. Run commit again" % (sequence, source, refusal))
    trail(dict(event, outcome="ALLOW", reason=""))
    return sequence, left


def define_anchors(config_path, chain, directory, owner_auth, run=subprocess.run):
    """#419, as ROOT (enrol commit's parent), under v4: every owner-authorized definition of enrolment, so the owner
    authorization never enters a process of regalia-sync. The membership anchor (at epoch 0, the zero record) and the
    signing counter (at 0), both under the node's define policy from the chain's tip (node.define_policy: the system key
    its measurements name). Then anchor_and_store, as regalia-sync, finds them "as define leaves them" (its resumable
    state) and commits the chain by policy sessions, with no owner authorization. Locks are root's, in the enrolment
    directory: nothing else writes these indices during enrolment, and a lock file root made in regalia-sync's state
    directory would be one regalia-sync could not open. Already defined (a resumed commit): left as it is; half defined:
    refused (that is recount's case, not enrolment's). Returns what was defined."""
    from deploy.baremetal import heartbeat, node as node_module
    with open(config_path, "rb") as f:
        cfg = node_module.validate(membership.load(f.read(node_module.MAX_BYTES + 1), node_module.MAX_BYTES))
    envelopes = chain if isinstance(chain, list) else [chain]
    tip = membership.accept_chain(None, envelopes, cfg["root_key"])
    policy = lambda: node_module.define_policy(cfg, manifest=tip)
    image_key = lambda: node_module.image_key(cfg, manifest=tip)
    hw = membership.HighWater(cfg["nv_epoch"], cfg["tcti"], run, lock_path=os.path.join(directory, "define-anchor.lock"),
                              define_policy=policy, image_key=image_key, owner_auth=owner_auth)
    signing = heartbeat.Counter(cfg["nv_signing"], cfg["tcti"], run, lock_path=os.path.join(directory, "define-signing.lock"),
                                define_policy=policy, image_key=image_key, owner_auth=owner_auth)
    defined = []
    for name, held, indices in (("anchor", hw, hw._indices()), ("signing counter", signing, (signing.index, signing.base_index))):
        present = [i for i in indices if held._tpm("nvreadpublic", i).returncode == 0]
        if len(present) == len(indices):
            # a resumed commit: adopted only as this definer lays it down (HighWater._as_defined: the attributes, and an
            # authPolicy that is the node's approved-image policy), never an index planted with another (regalia-kms-d9)
            held.value()
            continue
        require(not present, "the TPM holds part of the %s's indices (%s): not as an enrolment leaves them; enrolment does not "
                "take them over" % (name, ", ".join(present)))
        held.define()
        defined.append(name)
    return defined


def probe_heartbeats(config_path, run=subprocess.run):
    """#419, as regalia-sync (it holds the sources' tunnels and its store): the heartbeat envelopes the node's sources
    hold, as they gave them, and why a source gave none. Nothing is verified here and nothing is defined: the root parent
    verifies them itself (define_first_counter), so the counter's start never rests on this process's word."""
    from deploy.baremetal import convergence, node as node_module, sync
    with open(config_path, "rb") as f:
        cfg = node_module.validate(membership.load(f.read(node_module.MAX_BYTES + 1), node_module.MAX_BYTES))
    n = node_module.Node(cfg, run)
    store = n.store()
    manifest = store.load()
    sources = n.sources(manifest)
    client = sync.Client(n.node_id, store, None, sources, lambda event: None)
    envelopes, failures = [], []
    for name in sorted(sources):
        try:
            envelope = client._ask(name, "pull", summary=convergence.summary(store), sequence=0)["bundle"]["heartbeat"]
        except (Refused, membership.Refused, KeyError, TypeError) as refusal:
            failures.append("%s: %s" % (name, refusal))
            continue
        if envelope is None:
            failures.append("%s: holds none newer" % name)
        else:
            envelopes.append({"source": name, "envelope": envelope})
    return envelopes, failures


def _present_heartbeat_indices(counter):
    """Read the public area of each index without acquiring a disk lock or using owner authorization."""
    present = [i for i in (counter.index, counter.base_index) if counter._tpm("nvreadpublic", i).returncode == 0]
    require(len(present) != 1,
            "the heartbeat counter is half defined (%s): that is recount.py's case, not enrolment's" % ", ".join(present))
    return present


def define_first_counter(config_path, manifest, probed, directory, owner_auth, bootstrap=False, run=subprocess.run, now=None,
                         sole_replacement=False):
    """#419, as ROOT, under v4: the heartbeat counter's one definition, from heartbeats the root parent VERIFIES ITSELF
    (heartbeat.verify under `manifest`, pure: no network, no owner authorization; regalia-kms-24). `probed` is what
    probe_heartbeats fetched, as regalia-sync: (envelopes, failures). Defined at max(highest verified sequence - 1, 0), so
    the node's own sync takes that heartbeat at its first pull, as new (one above the counter, within the jump bound).
    With nothing verified: at 0 only at a network's BOOTSTRAP (`bootstrap`, epoch 1, no source holding one); otherwise
    refused, nothing defined (a counter at 0 on a running network would strand the node past the jump bound, #279).
    Only a LIVE heartbeat counts: issued and unexpired by authenticated time (`now`, default authtime's, the check sync
    applies, Freshness._live). So a probe that withholds the newest and returns an older valid one can lower the start
    by at most one heartbeat lifetime, within the jump bound by construction; one that returns nothing live makes it
    refuse (regalia-kms-d9). Already defined: adopted only as defined here. Returns the value it was defined at, or None
    when it was there already.
    `sole_replacement`: the manifest is a single-node chain's replacement, either one-step root-signed or after the
    owner's revocation (check_manifest, sole_node_replacement; regalia-kms-dx7.19, regalia-kms-0ws). This node is its
    epoch's only heartbeat signer, so no source can hold a
    heartbeat under it, and with nothing verified the counter starts at 0 without --bootstrap: a heartbeat binds its
    epoch and manifest digest, nothing signed before this epoch verifies under it, and the node's own first heartbeat,
    sequence 1, is the next one. Adoption on a resume and the half-defined refusal are as for every enrolment."""
    from deploy.baremetal import heartbeat, node as node_module
    with open(config_path, "rb") as f:
        cfg = node_module.validate(membership.load(f.read(node_module.MAX_BYTES + 1), node_module.MAX_BYTES))
    counter = heartbeat.Counter(cfg["nv_heartbeat"], cfg["tcti"], run, lock_path=os.path.join(directory, "define-heartbeat.lock"),
                                define_policy=lambda: node_module.define_policy(cfg, manifest=manifest),
                                image_key=lambda: node_module.image_key(cfg, manifest=manifest), owner_auth=owner_auth)
    if _present_heartbeat_indices(counter):
        counter.value()                                    # a resumed commit: adopted only as defined here (see define_anchors)
        return None
    envelopes, failures = probed
    verified, seconds = [], None
    for item in envelopes:
        try:
            beat = heartbeat.verify(item["envelope"], manifest)
            if seconds is None:                            # authenticated time, as sync judges a heartbeat (fail closed)
                if now is not None:
                    seconds = now()
                else:
                    n = node_module.Node(cfg, run)
                    seconds, _ = heartbeat.authenticated_now(n.clock(), n.tpm_clock(), None)
            heartbeat.Freshness._live(beat, seconds)       # issued, and not expired: an old valid one does not count
            verified.append(beat["sequence"])
        except (Refused, membership.Refused, KeyError, TypeError) as refusal:
            failures = failures + ["%s: %s" % (item.get("source", "?"), refusal)]
    if verified:
        start = max(max(verified) - 1, 0)
        counter.define_at(start)
        return start
    if sole_replacement:
        counter.define_at(0)
        return 0
    require(bootstrap, "no source gave a heartbeat that verifies under epoch %d (%s): the node cannot start its heartbeat counter "
            "yet; run commit again once one answers (or, at a network's bootstrap, before any heartbeat was ever issued, "
            "with --bootstrap)" % (manifest["epoch"], "; ".join(failures) or "none reachable"))
    require(manifest["epoch"] == 1, "--bootstrap is the first bring-up of a cluster, under epoch 1; this manifest is epoch %d"
            % manifest["epoch"])
    counter.define_at(0)
    return 0


def _no_sync_process(run):
    """Refused while any process of uid regalia-sync exists (regalia-kms-d9 on #418): the owner authorization handed to
    enrolment's regalia-sync step is readable by every process of that uid (/proc/<pid>/fd) while the step runs, so
    none may be there. A residual race with a process starting meanwhile stays (stated; #419 removes the handoff).
    Under v4 (#419) no authorization is handed, and the reason is the definitions: commit defines the anchor and counter
    indices as root, whose locks are not the service's, so only no regalia-sync process keeps its writers out meanwhile
    (regalia-kms-d9 on #435). A non-C locale's translated pgrep message refuses (fails closed)."""
    done = run(["pgrep", "-u", SYNC_USER], capture_output=True, text=True)
    if done.returncode == 2 and "invalid user name" in (done.stderr or ""):
        return                                          # no such user (yet): no process of it
    require(done.returncode == 1, "a process of %s is running (%s): the owner authorization is handed to enrolment's %s step "
            "only while none is (stop regalia-sync and its services first; pgrep -u %s)" % (
                SYNC_USER, (done.stdout or "pgrep failed").split()[:5], SYNC_USER, SYNC_USER) if done.returncode == 0 else
            "cannot tell whether a process of %s is running (pgrep exit %d): the owner authorization is not handed over" % (
                SYNC_USER, done.returncode))


@contextlib.contextmanager
def _owner_fd(owner_auth, run=subprocess.run):
    """(argv, kw) handing the owner authorization to a regalia-sync step: an inherited memfd (ownerauth.child_fd) named
    by --ownerauth-fd, closed here after the step; nothing when there is none (an empty owner authorization)."""
    if owner_auth is None:
        yield [], {}
        return
    _no_sync_process(run)
    fd = ownerauth.child_fd(owner_auth)
    try:
        yield ["--ownerauth-fd", str(fd)], {"pass_fds": (fd,)}
    finally:
        os.close(fd)


def run_first_heartbeat_as_sync(config_path, run=subprocess.run, bootstrap=False, owner_auth=None):
    with _owner_fd(owner_auth, run) as (extra, kw):
        done = run(["runuser", "-u", SYNC_USER, "-g", SYNC_USER, "-G", "tss", "--", "env", "-i", *membership.handover_env(),
                     sys.executable, "-Es", "-m", "deploy.baremetal.enrol", "_first-heartbeat", "--config", config_path]
                   + (["--bootstrap"] if bootstrap else []) + extra,
                   cwd=PACKAGE_ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL, **kw)
    require(done.returncode == 0, "the first-heartbeat step, as %s, did not finish: %s" % (SYNC_USER, (done.stderr or done.stdout).strip()[-400:]))
    m = re.search(r"^FIRST-HEARTBEAT (\S+) (\S+)$", done.stdout, re.M)
    require(m is not None, "the first-heartbeat step did not report its result")
    for line in re.findall(r"^NOTE (.*)$", done.stdout, re.M):
        print("  " + line)                                     # to the operator at the console
    if m.group(1) == "held":
        return None, None
    return int(m.group(1)), (None if m.group(2) == "-" else float(m.group(2)))


def run_probe_as_sync(config_path, run=subprocess.run):
    """probe_heartbeats, in a process of regalia-sync (#419): (envelopes, failures), as it fetched them, unverified."""
    done = run(["runuser", "-u", SYNC_USER, "-g", SYNC_USER, "-G", "tss", "--", "env", "-i", *membership.handover_env(),
                 sys.executable, "-Es", "-m", "deploy.baremetal.enrol", "_first-heartbeat", "--config", config_path, "--probe"],
               cwd=PACKAGE_ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    require(done.returncode == 0, "the heartbeat probe, as %s, did not finish: %s" % (SYNC_USER, (done.stderr or done.stdout).strip()[-400:]))
    m = re.search(r"^PROBE (.*)$", done.stdout, re.M)
    require(m is not None, "the heartbeat probe did not report what it fetched")
    probed = membership.load(m.group(1).encode(), membership.MAX_CHAIN_BYTES)
    require(isinstance(probed, dict) and isinstance(probed.get("envelopes"), list) and isinstance(probed.get("failures"), list),
            "the heartbeat probe's report is not {envelopes, failures}")
    return probed["envelopes"], probed["failures"]


def run_as_sync(config_path, chain, run=subprocess.run, owner_auth=None):
    """anchor_and_store, in a process of regalia-sync with the tss group (the TPM), started from the package
    root so `-m` finds it. The chain goes on its standard input: the enrolment directory is root's (0700),
    and regalia-sync could not read a file there. The journal stays with the caller."""
    # env -i: nothing of root's environment reaches the step (the TCTI comes from node.json, not from here)
    with _owner_fd(owner_auth, run) as (extra, kw):
        done = run(["runuser", "-u", SYNC_USER, "-g", SYNC_USER, "-G", "tss", "--", "env", "-i", *membership.handover_env(),
                     sys.executable, "-Es", "-m", "deploy.baremetal.enrol", "_anchor", "--config", config_path, "--chain", "-"]
                   + extra, cwd=PACKAGE_ROOT, capture_output=True, text=True, input=membership.canonical(chain).decode(), **kw)
    require(done.returncode == 0, "the anchor step, as %s, did not finish: %s" % (SYNC_USER, (done.stderr or done.stdout).strip()[-400:]))
    m = re.search(r"^ANCHORED epoch (\d+) digest ([0-9a-f]{64})$", done.stdout, re.M)
    require(m is not None, "the anchor step did not report its result")
    return int(m.group(1)), m.group(2)


def store_documents(state, document, chown=True):
    """`document` into the measurement store of the state directory `state` (measurements.Documents), owned like the
    state directory: regalia-sync's (`chown` False in tests: the caller's). Immutable by digest: a resumed run finds
    the same file and passes."""
    from deploy.baremetal import measurements
    st = os.stat(state)
    store = measurements.Documents(os.path.join(state, measurements.STORE_DIR), owner=(st.st_uid, st.st_gid) if chown else None)
    return store.put(document)


# ---- design steps 6 and 7: the peers' AKs, and this node's LUKS path from each peer (#190) ----

def detect_root_device(run=subprocess.run):
    """Discover this host's /var LUKS2 volume as /dev/disk/by-uuid/<canonical lowercase uuid> from the live
    /dev/mapper/root mapping (cryptsetup status root -> cryptsetup luksUUID). Never guesses a partlabel (C1)."""
    from deploy.baremetal import unlock
    status = run(["cryptsetup", "status", "root"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    require(status.returncode == 0, "cannot inspect /dev/mapper/root with cryptsetup status: pass --device /dev/disk/by-uuid/<luks_uuid>")
    match = re.search(r"^\s*device:\s*(\S+)\s*$", status.stdout, re.M)
    require(match is not None, "cryptsetup status root reported no backing device: pass --device /dev/disk/by-uuid/<luks_uuid>")
    backing = match.group(1)
    done = run(["cryptsetup", "luksUUID", backing], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    require(done.returncode == 0, "cryptsetup luksUUID %s failed: pass --device /dev/disk/by-uuid/<luks_uuid>" % backing)
    device = "/dev/disk/by-uuid/" + done.stdout.strip().lower()
    require(unlock.ROOT_DEVICE_RE.fullmatch(device) is not None,
            "unexpected LUKS2 UUID from %s: %r" % (backing, done.stdout.strip()))
    return device


def _site_device_from_esp(esp):
    """Read the host's validated LUKS2 UUID device from ESP/loader/credentials/regalia.site.cred."""
    from deploy.baremetal import bootcreds
    path = os.path.join(esp, bootcreds.CREDENTIALS_DIR, "regalia.site.cred")
    with open(path, "rb") as f:
        raw = f.read(bootcreds.SITE_MAX_BYTES + 1)
    _, device = bootcreds.read_site(raw)
    return device


def _ask_for(node, manifest, peer):
    """`ask(op, **fields)` to `peer` over the service tunnel (sync's transport and answer rules)."""
    from deploy.baremetal import sync
    transports = node.sources(manifest)
    require(peer in transports, "%s is not reachable over the service tunnel by this node's manifest" % peer)
    client = sync.Client(node.node_id, None, None, transports, lambda event: None)
    return lambda op, **fields: client._ask(peer, op, **fields)


def peers_to_enrol(manifest, node_id):
    """Every other node that may authorize: each must give this node a path before local.bin goes."""
    return sorted(n["node_id"] for n in manifest["nodes"] if n["node_id"] != node_id and membership.may(manifest, n["node_id"], "authorize"))


def enrol_aks(config_path, run=subprocess.run):
    """As regalia-sync (it owns the verifier's state): this node's AK into every peer's verifier, and theirs into
    its own. Returns {peer: "ok" or the refusal}; a peer that is down is named, the others go on."""
    from deploy.baremetal import enrolpeer, node as node_module
    node = node_module.Node(node_module.load(config_path), run)
    manifest = node.manifest()
    verifier = node.attester_for(manifest)
    identity, activate = enrolpeer.tpm_identity(node.tcti, run), enrolpeer.tpm_activate(node.tcti, run)
    out = {}
    for peer in peers_to_enrol(manifest, node.node_id):
        try:
            enrolpeer.enrol_aks(manifest, node.node_id, peer, _ask_for(node, manifest, peer), identity, activate, verifier)
            out[peer] = "ok"
        except (Refused, membership.Refused, attest.Refused, OSError) as refusal:
            out[peer] = str(refusal)
    return out


def run_aks_as_sync(config_path, run=subprocess.run):
    done = run(["runuser", "-u", SYNC_USER, "-g", SYNC_USER, "-G", "tss", "--", "env", "-i", *membership.handover_env(),
                 sys.executable, "-Es", "-m", "deploy.baremetal.enrol", "_aks", "--config", config_path],
               cwd=PACKAGE_ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    require(done.returncode == 0, "the AK step, as %s, did not finish: %s" % (SYNC_USER, (done.stderr or done.stdout).strip()[-400:]))
    found = re.findall(r"^AK (\S+) (.*)$", done.stdout, re.M)
    require(found, "the AK step did not report")
    return dict(found)


def _quote_with(node):
    """request_path's `quote`: this node's TPM quote over its boot session, binding the enrolment key."""
    def quote(epoch, session_id, session_key, nonce, binding):
        env = dict(os.environ, TPM2TOOLS_TCTI=node.tcti) if node.tcti else None
        with tempfile.TemporaryDirectory(prefix="enrol-quote-") as d:
            paths = (os.path.join(d, "quote"), os.path.join(d, "signature"))
            attest.node_quote(node.node_id, epoch, bytes.fromhex(session_id), session_key, nonce, node.cfg["pcrs"], *paths,
                              run=lambda argv, **kw: node.run(argv, **dict(kw, **({"env": env} if env else {}))), binding=binding)
            quote_bytes, signature = (open(p, "rb").read() for p in paths)
        return {"ephemeral_public": session_key.hex(), "nonce": nonce.hex(), "quote": quote_bytes.hex(), "signature": signature.hex()}
    return quote


def owner_exchange(directory, out=sys.stdout, typed=None):
    """enrolpeer.request_owner_path's `exchange` at the console (single-node, regalia-kms-dx7.5): the request is written to
    owner-path-request.json in the enrolment directory (public values only), the enrolment key's fingerprint is shown, and
    the path of the owner's answer (owner.py contribute --wrapped-out) is typed at the host's console. This process keeps
    the one-time key until then."""
    def exchange(request, fingerprint):
        path = os.path.join(directory, "owner-path-request.json")
        _atomic_json(path, request)
        os.chmod(path, 0o644)
        print("OWNER PATH: carry %s to the owner's machine and run there:\n"
              "  owner.py contribute --request owner-path-request.json ... (it asks for the fingerprint below)\n"
              "  the enrolment key's SHA-256: %s\n"
              "Keep this command running; then bring back the file it writes (--wrapped-out)." % (path, fingerprint), file=out)
        from deploy.baremetal import keyfd
        answer = (typed or keyfd.tty_line)("Path of the owner's answer file: ")
        require(answer, "no answer file was given: nothing was written to the disk")
        with open(answer.strip(), "rb") as f:
            return membership.load(f.read(membership.MAX_BYTES + 1), membership.MAX_BYTES)
    return exchange


def enrol_paths(directory, esp, recovery, device=None, run=subprocess.run, aks=None, out=sys.stdout, config_path=None, owner=None):
    """Design steps 6 and 7 of #190, after `commit` (resumable, run again until it finishes):
      1. the AKs both ways, as regalia-sync (`aks`, default run_aks_as_sync);
      2. as root, this node's LUKS path from every peer that may authorize (enrolpeer.request_path), each
         journalled ("path:<peer>") once its keyslot opens and its token is written;
      3. only when EVERY such peer has a path IN THE HEADER (read again, not the journal's word): "paths" done in
         the journal, then local.bin overwritten and unlinked, then "local_removed" journalled. Nothing else
         removes it.
    A path the journal holds but the header no longer has (a reseal, a killed keyslot) is asked for again.
    `recovery()` returns the recovery key (typed at the console) as a bytearray, zeroed here once used.
    Under the single-node profile (regalia-kms-dx7.5) the one peer is the owner: no AK step, and the path comes from
    the owner's machine through `owner` (owner_exchange by default; enrolpeer.request_owner_path).
    Returns the peers still without a path."""
    from deploy.baremetal import enrolpeer, node as node_module, unlock
    device = device if device is not None else _site_device_from_esp(esp)
    require(isinstance(device, str) and unlock.ROOT_DEVICE_RE.fullmatch(device) is not None,
            "device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
    node_id = _bundle(directory)["node_id"]
    journal = Journal(directory, node_id)
    require(all(journal.state(step) == "done" for step in COMMITTED), "`enrol commit` has not finished on this host: run it first")
    sealed_file = os.path.join(esp, "loader", "credentials", SEALED[0][0] + espcreds.SUFFIX)
    with open(sealed_file, "rb") as f:
        sealed = f.read(1 << 20)
    require(hashlib.sha256(sealed).hexdigest() == journal.get("seal")["files"][os.path.basename(sealed_file)]["sha256"],
            "%s is not the credential this enrolment sealed" % sealed_file)
    sealed_local = "".join(sealed.decode("ascii").split())

    def without_path(peers):
        return _without_path(unlock.luks_meta(device, run), node_id, peers, sealed_local)

    if journal.state("paths") == "done" and not without_path(journal.get("paths").get("peers") or []):
        if journal.state("record") != "done":            # a crash between the two: the record is written now
            node = node_module.Node(node_module.load(config_path or NODE_JSON), run)
            write_record(journal, directory, node, node.manifest(), journal.get("paths")["peers"], run)
        _remove_local(journal, directory, without_path)
        return []
    config_path = config_path or NODE_JSON
    node = node_module.Node(node_module.load(config_path), run)
    manifest = node.manifest()
    single = membership.profile(manifest) == membership.SINGLE_NODE
    # under single-node the owner is the one peer (docs/design/single-node.md 4.5): there is no other node to ask
    peers = [unlock.OWNER] if single else peers_to_enrol(manifest, node.node_id)
    require(peers, "no other node may authorize under epoch %d: no path can be made" % manifest["epoch"])
    ak_results = {unlock.OWNER: "ok"} if single else (aks or run_aks_as_sync)(config_path)
    local = local_contribution(journal, directory)
    session = node_module.boot_session(node.runtime)      # (ID hex, key): the one this boot presents to everyone
    lost = set(without_path(peers))
    key, missing, made = None, [], []
    try:
        for peer in peers:
            if journal.state("path:" + peer) == "done":
                if peer not in lost:
                    continue
                print("PATH from %s: journalled, but no longer in the header: asked for again" % peer, file=out)
            if ak_results.get(peer) != "ok":
                missing.append("%s (AK step: %s)" % (peer, ak_results.get(peer, "not reached")))
                continue
            if key is None:
                key = recovery()
            try:
                if single:
                    with open(os.path.join(directory, "bundle.json"), "rb") as f:
                        ak_public = bytes.fromhex(membership.load(f.read(membership.MAX_BYTES + 1))["ak_public"])
                    result = enrolpeer.request_owner_path(manifest, node.node_id, owner or owner_exchange(directory, out), ak_public,
                                                          local, sealed_local, device, key, run)
                else:
                    result = enrolpeer.request_path(manifest, node.node_id, peer, _ask_for(node, manifest, peer), session, _quote_with(node),
                                                    local, sealed_local, device, key, run)
            except (Refused, membership.Refused, attest.Refused, OSError) as refusal:
                missing.append("%s (%s)" % (peer, refusal))
                continue
            journal.done("path:" + peer, **{k: v for k, v in result.items() if v is not None})
            made.append(peer)
            print("PATH from %s: %s" % (peer, "already in the header" if result.get("existing") else
                                        "path epoch %d, keyslot %d" % (result["path_epoch"], result["keyslot"])), file=out)
    finally:
        _zero(key)
        del key, local
    if not missing:
        missing = ["%s (journalled, but the header has no path from it)" % peer for peer in without_path(peers)]
    if missing:
        print("NOT FINISHED: no path yet from %s. local.bin stays; run `enrol paths` again once they answer" % "; ".join(missing), file=out)
        return missing
    journal.done("paths", peers=peers)
    if journal.state("record") != "done" or made:      # a path made again (the header had lost it): the record follows
        write_record(journal, directory, node, manifest, peers, run)
    _remove_local(journal, directory, without_path)
    print("ENROLLED: a path from every peer (%s); the local contribution is only sealed now" % ", ".join(peers), file=out)
    return []


RECORD_SCHEMA = "regalia.enrolment-record/v1"
RECORD_FILE = "enrolment.json"
RECORD_KEYS = ("schema", "node_id", "epoch", "manifest_digest", "root_fingerprint", "ek_name", "ak_name", "ak_public",
               "wg_service_pub", "wg_boot_pub", "nv", "espcreds", "peers", "paths", "tool", "at")


VERSION_FILE = os.path.join(PACKAGE_ROOT, "deploy", "baremetal", "VERSION")


def _tool():
    """This tool's version, for the record: the one line the package build writes to deploy/baremetal/VERSION, or
    "unknown". Never by running git: enrolment runs as root, and git in a tree another user can write would run
    that tree's configured helpers as root (regalia-kms-3e on #277)."""
    try:
        with open(VERSION_FILE, "rb") as f:
            text = f.read(129).decode("ascii", "replace").strip()
    except OSError:
        return "unknown"
    return text if re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", text) else "unknown"


def record_peers(nodes, peers):
    """The record's `peers`: the AK of each peer that gave a path. The owner (a single-node host's one peer, dx7.5) has no
    AK and no manifest entry: only its path is recorded."""
    return [{"peer": p, "ak_name": nodes[p]["ak_name"]} for p in peers if p != membership.OWNER]


def write_record(journal, directory, node, manifest, peers, run=subprocess.run, now=time.time, tool=_tool):
    """Design step 8 of #190: the enrolment record, public values only, signed by this node's AK in a TPM quote over
    its system-phase PCRs (attest.quote_document: qualifying data = the record's digest under its own label), so it
    chains to what the ceremony saw: the root key, the manifest naming this AK, the quote, the record. The `enrol`
    event (with the record's SHA-256) goes to the enrolment trail BEFORE the file is written; the journal's "record"
    step comes last. Returns the record."""
    from deploy.baremetal import node as node_module
    bundle = _bundle(directory)
    with open(os.path.join(directory, "bundle.json"), "rb") as f:
        full = membership.load(f.read(membership.MAX_BYTES + 1))
    hw = node.anchor()
    from deploy.baremetal import heartbeat
    from deploy.baremetal.node import image_policy
    counter = heartbeat.Counter(node.cfg["nv_heartbeat"], node.tcti, run, lock_path=node.path("heartbeat-counter.lock"),
                                policy=lambda: image_policy(node.cfg))      # read with the node's policy (#242)
    paths = []
    for peer in peers:
        fact = journal.get("path:" + peer)
        paths.append({"peer": peer, "path_epoch": fact.get("path_epoch"), "keyslot": fact.get("keyslot")})
    nodes = membership.validate(manifest)
    record = {"schema": RECORD_SCHEMA, "node_id": bundle["node_id"], "epoch": manifest["epoch"],
              "manifest_digest": membership.digest(manifest), "root_fingerprint": fingerprint(node.cfg["root_key"]),
              "ek_name": bundle["ek_name"], "ak_name": bundle["ak_name"], "ak_public": full["ak_public"],
              "wg_service_pub": bundle["wg_service_pub"], "wg_boot_pub": bundle["wg_boot_pub"],
              "nv": {"anchor": {"indices": list(hw._indices()), "attributes": dict(membership.HighWater.ATTRIBUTES),
                                "epoch": hw.value(), "record": list(hw.record())},
                     "heartbeat": {"index": counter.index, "base": counter.base_index}},
              "espcreds": {k: v for k, v in journal.get("espcreds").items() if k not in ("state", "at")},
              "peers": record_peers(nodes, peers), "paths": paths,
              "tool": tool(), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now()))}
    payload = membership.canonical(record)
    from deploy.baremetal import trails
    trail = node_module.Trail(trails.where("enrol"))     # the registry's one path for this trail (#278)
    # requested, then the outcome (reanchor's order): a crash before the file is in place leaves INCOMPLETE, and the
    # rerun's ALLOW names the one record that exists (regalia-kms-3e on #277)
    trail({"event": "enrol", "node": record["node_id"], "epoch": record["epoch"], "manifest_digest": record["manifest_digest"],
           "outcome": "INCOMPLETE", "reason": "writing the enrolment record"})
    env = dict(os.environ, TPM2TOOLS_TCTI=node.tcti) if node.tcti else None
    with tempfile.TemporaryDirectory(prefix="enrol-record-") as d:
        qpath, spath = os.path.join(d, "quote"), os.path.join(d, "signature")
        attest.quote_document(payload, node.cfg["pcrs"], qpath, spath,
                              run=lambda argv, **kw: run(argv, **dict(kw, **({"env": env} if env else {}))))
        with open(qpath, "rb") as f:
            quote = f.read(1025)
        with open(spath, "rb") as f:
            signature = f.read(257)
    attest.verify_document(payload, bytes.fromhex(record["ak_public"]), record["ek_name"], quote, signature)
    document = {"record": record, "quote": quote.hex(), "signature": signature.hex()}
    digest = hashlib.sha256(membership.canonical(document)).hexdigest()
    _atomic_json(os.path.join(directory, RECORD_FILE), document)        # written, fsynced, renamed, directory fsynced
    os.chmod(os.path.join(directory, RECORD_FILE), 0o644)
    with open(os.path.join(directory, RECORD_FILE), "rb") as f:
        read_back = membership.load(f.read(membership.MAX_BYTES + 1))
    require(hashlib.sha256(membership.canonical(read_back)).hexdigest() == digest, "the record read back is not the one written")
    trail({"event": "enrol", "node": record["node_id"], "epoch": record["epoch"], "manifest_digest": record["manifest_digest"],
           "record_sha256": digest, "outcome": "ALLOW", "reason": ""})
    journal.done("record", sha256=digest)
    return record


def verify_record(document, chain, root_key):
    """`enrol verify-record`: the record (as written) against a root-signed manifest chain, with no TPM. The root key
    is the record's fingerprint's; the manifest at the record's epoch is in the chain with the record's digest and
    names this node with the record's EK, AK and WireGuard keys; and the quote is by that AK under that EK over
    exactly this record. Returns the quote's facts."""
    membership.exact(document, ("record", "quote", "signature"), "enrolment record")
    record = document["record"]
    membership.exact(record, RECORD_KEYS, "record")
    require(record["schema"] == RECORD_SCHEMA, "schema must be %s" % RECORD_SCHEMA)
    require(fingerprint(root_key) == record["root_fingerprint"], "the root key given is not the one the record names")
    envelopes = chain if isinstance(chain, list) else [chain]
    manifests, current = [], None
    for envelope in envelopes:
        current = membership.accept(current, envelope, root_key)
        manifests.append(current)
    at = [m for m in manifests if m["epoch"] == record["epoch"]]
    require(at and membership.digest(at[0]) == record["manifest_digest"], "the chain has no manifest at epoch %d with the record's digest" % record["epoch"])
    node = membership.validate(at[0]).get(record["node_id"])
    require(node is not None, "the manifest does not name %s" % record["node_id"])
    wg = {k: base64.b64decode(record[k]).hex() for k in ("wg_service_pub", "wg_boot_pub")}
    for field, mine in (("ek_name", record["ek_name"]), ("ak_name", record["ak_name"]), ("wg_service_pub", wg["wg_service_pub"]),
                        ("wg_boot_pub", wg["wg_boot_pub"])):
        require(node[field] == mine, "the record's %s is not the manifest's" % field)
    # the peers too: each AK the record names is the one that manifest gives that peer, so nothing in the record
    # is only its own claim (regalia-kms-1e on #277)
    every = membership.validate(at[0])
    for entry in record["peers"]:
        require(isinstance(entry, dict) and entry.get("peer") in every and entry.get("ak_name") == every[entry["peer"]]["ak_name"],
                "the record's AK for peer %r is not the manifest's" % (entry.get("peer") if isinstance(entry, dict) else entry,))
    facts = attest.verify_document(membership.canonical(record), bytes.fromhex(record["ak_public"]), record["ek_name"],
                                   bytes.fromhex(document["quote"]), bytes.fromhex(document["signature"]))
    require(facts["ak_name"] == node["ak_name"], "the record's AK public area is not the manifest's AK")
    return facts


def _without_path(meta, node_id, peers, sealed_local):
    """The peers of `peers` the LUKS2 header `meta` holds no live path from: a well-formed token for this node
    from that peer, naming a keyslot that exists, over the local half this enrolment sealed."""
    from deploy.baremetal import unlock
    keyslots = set(meta.get("keyslots") or {})
    live = set()
    for _, token in unlock.path_tokens(meta):
        try:
            unlock.validate_token(token)
        except (Refused, membership.Refused):
            continue
        if token["target"] == node_id and token["keyslots"][0] in keyslots and token["local"] == sealed_local:
            live.add(token["peer"])
    return [peer for peer in peers if peer not in live]


def _zero(buffer):
    """Overwrite a bytearray in place. Python may have copied it before (a slice, a subprocess pipe): this
    clears the one buffer this module holds, no more."""
    if isinstance(buffer, bytearray):
        buffer[:] = bytes(len(buffer))


def _remove_local(journal, directory, without_path):
    """The last step: local.bin goes only after "paths" and the record are journalled done AND the header, read again now, holds
    a path from every journalled peer (`without_path(peers)` is empty). It is overwritten with zeros, synced,
    unlinked, and the directory synced; then that is journalled. On an SSD the overwrite is best effort (the
    flash translation layer may keep the old blocks); what protects them is that the root volume is encrypted."""
    require(journal.state("paths") == "done", "local.bin is removed only once every peer's path is journalled")
    require(journal.state("record") == "done", "local.bin is removed only once the enrolment record is written")
    gone = without_path(journal.get("paths").get("peers") or [])
    require(not gone, "local.bin stays: the header has no path from %s" % ", ".join(gone))
    path = os.path.join(directory, LOCAL_FILE)
    if os.path.lexists(path):
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
        try:
            size = os.fstat(fd).st_size
            os.pwrite(fd, bytes(size), 0)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.unlink(path)
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    if journal.state("local_removed") != "done":
        journal.done("local_removed")


def console_key(prompt, tty="/dev/tty"):
    """A secret typed at the console, as a bytearray: only when standard input is a terminal AND this process
    has a controlling terminal it reads from directly, with echo off. Never a pipe, a here-string or a script
    (getpass would fall back to standard input when /dev/tty cannot be opened)."""
    import termios
    require(sys.stdin.isatty(), "the recovery key is typed at the console: standard input is not a terminal")
    try:
        fd = os.open(tty, os.O_RDWR | os.O_NOCTTY)
    except OSError as error:
        raise Refused("the recovery key is typed at the console: no controlling terminal (%s)" % error.strerror) from None
    typed = bytearray()
    try:
        require(os.isatty(fd), "the recovery key is typed at the console: %s is not a terminal" % tty)
        old = termios.tcgetattr(fd)
        new = list(old)
        new[3] &= ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(fd, termios.TCSAFLUSH, new)      # echo off and typeahead dropped, THEN the prompt
        try:
            os.write(fd, prompt.encode())
            while len(typed) <= 1024:
                chunk = os.read(fd, 1)
                if not chunk or chunk in (b"\n", b"\r"):
                    break
                typed += chunk
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, old)
            os.write(fd, b"\n")
        require(len(typed) <= 1024, "the recovery key is longer than 1024 bytes")
        require(typed, "no recovery key was typed")
        return typed
    except BaseException:
        _zero(typed)
        raise
    finally:
        os.close(fd)


def _hand_over(state, chown=True):
    """The state directory, made regalia-sync's: every directory above it trusted and made one level at a time
    (_open_trusted), then the directory itself opened without following a link and judged by descriptor, so what
    is checked is what is changed. Taken over only when it is root's and empty; one that is regalia-sync's
    already (an enrolment resumed) only at 0755, the mode this step gives it. `chown` False (tests, which
    cannot change an owner): the user that owns it is taken to be regalia-sync."""
    if chown:
        # _check_ancestor trusts directories of this user as well as root's: right for root, which main()
        # requires, and for tests; a handover to regalia-sync is never done by anyone else
        require(os.geteuid() == 0, "the state directory is handed to %s by root only" % SYNC_USER)
        import pwd
        user = pwd.getpwnam(SYNC_USER)
        uid, gid = user.pw_uid, user.pw_gid
    else:
        uid, gid = os.geteuid(), os.getegid()
    parent = _open_trusted(os.path.dirname(os.path.abspath(state)), create=0o755)
    try:
        base, created = os.path.basename(state), False
        try:
            os.mkdir(base, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            pass
        try:
            fd = os.open(base, _DIR_FLAGS, dir_fd=parent)
        except OSError as error:
            raise Refused("%s is not a real directory (%s): enrolment does not follow it" % (state, error.strerror))
    finally:
        os.close(parent)
    try:
        st = os.fstat(fd)
        if created:                                      # ours, just made (root's on a host): handed over below
            os.fchown(fd, uid, gid)
            os.fchmod(fd, 0o755)
        elif (st.st_uid, st.st_gid) == (uid, gid):
            require(stat.S_IMODE(st.st_mode) == 0o755, "%s is %s's but mode %o, not 0755: enrolment did not leave it so, "
                    "and does not take it over" % (state, SYNC_USER, stat.S_IMODE(st.st_mode)))
        else:
            require(st.st_uid == 0 and not os.listdir(fd), "%s is neither %s's nor an empty directory of root's: "
                    "enrolment does not take it over" % (state, SYNC_USER))
            os.fchown(fd, uid, gid)
            os.fchmod(fd, 0o755)
    finally:
        os.close(fd)


def _bundle(directory):
    with open(os.path.join(directory, "bundle.json"), "rb") as f:
        bundle = membership.load(f.read(membership.MAX_BYTES + 1))
    require(isinstance(bundle, dict) and bundle.get("schema") == SCHEMA_BUNDLE
            and all(isinstance(bundle.get(k), str) for k in ("node_id", "ek_name", "ak_name", "wg_service_pub", "wg_boot_pub")),
            "bundle.json is not a complete identity bundle")
    return bundle


def approved_image(image, record_path, initrd_pub, system_pub, secure_boot_cert, document, node_id, run=subprocess.run):
    """The boot image this host's sealed credentials will open in, and the key they are sealed to, taken ONLY
    from the root's chain. uki.verify checks the image against its record, both PCR keys and the Secure Boot
    certificate against the record and the image's own signatures. That proves the files given are consistent,
    not that anyone approved them: PCR 11 does not cover .pcrsig, so a re-signed copy of an approved image,
    with its own key and record, measures the same (regalia-kms-d9 on #265). So the set the measurements
    document accepts for this node (the document the root-signed manifest commits to, measurements.bind) must
    match the image's PCR 11 per phase AND name, under "signing", the very keys verified here: both PCR keys'
    pkfp and the Secure Boot certificate's SHA-256 (#267). A set without "signing" is refused: there is no
    second, typed path to trust a key. Returns (initrd, system): the two phases' public keys (PEM bytes) to seal to."""
    from deploy.baremetal import uki
    with open(record_path, "rb") as f:
        record = membership.load(f.read(membership.MAX_BYTES + 1))
    keys = {}
    for phase, path in (("initrd", initrd_pub), ("system", system_pub)):
        with open(path, "rb") as f:
            keys[phase] = f.read(65537)
    try:
        pcr11 = uki.verify(image, record, keys, secure_boot_cert, run)
    except (uki.Refused, membership.Refused) as refusal:
        raise Refused("the boot image is refused: %s" % refusal)
    # what uki.verify has just proven the given files to be: the keys' pkfp and the certificate's SHA-256
    verified = {"initrd": record["signed"]["pcr_signatures"]["initrd"]["pkfp"], "system": record["signed"]["pcr_signatures"]["system"]["pkfp"],
                "secure_boot_cert": record["signed"]["secure_boot_cert_sha256"]}
    sets = measurements.validate(document).get(node_id, [])
    matched = [s for s in sets if {phase: values.get("11") for phase, values in (s.get("phases") or {}).items()} == pcr11]
    require(matched, "the measurements the manifest commits to accept no set with this image's PCR 11 (%s) for %s: "
            "the credentials would be sealed to an image this node may not run" % (
                ", ".join("%s %s" % (p, v[:16]) for p, v in sorted(pcr11.items())), node_id))
    require(any("signing" in s for s in matched), "the set the measurements accept for this image names no signing keys: the "
            "initrd key cannot be taken from the root's chain. Regenerate the set from the SIGNED record (uki.py set, #267)")
    require(any(s.get("signing") == verified for s in matched),
            "the image is signed with keys the approved set does not name (initrd %s, system %s, Secure Boot %s): a re-signed "
            "copy of an approved image is not an approved image. Nothing was sealed" % (
                verified["initrd"][:16], verified["system"][:16], verified["secure_boot_cert"][:16]))
    return keys["initrd"], keys["system"]


LOCAL_FILE = "local.bin"
SEALED = (("regalia.unlock-local", "local"), ("regalia.wg-boot-key", "wg_boot"))


def local_contribution(journal, directory):
    """The local unlock contribution, 32 random bytes made here (unlock.SECRET_BYTES). Its SHA-256 is journalled
    BEFORE the file exists, so a resumed run removes only the file it made. It stays root 0600 in the enrolment
    directory until the LUKS paths with the peers are enrolled (they need it, and its sealed copy opens only in
    the initrd); then it is removed."""
    from deploy.baremetal import unlock
    path, step = os.path.join(directory, LOCAL_FILE), "local"
    digest = lambda data: hashlib.sha256(data).hexdigest()      # noqa: E731
    if journal.state(step) == "done":
        with open(path, "rb") as f:
            local = f.read(unlock.SECRET_BYTES + 1)
        require(digest(local) == journal.get(step)["sha256"], "%s no longer holds the contribution this enrolment made" % path)
        return local
    if os.path.lexists(path):
        recorded = journal.get(step).get("sha256") if journal.state(step) == "started" else None
        mine = recorded is not None and os.path.isfile(path) and not os.path.islink(path)
        if mine and os.path.getsize(path):
            with open(path, "rb") as f:
                mine = digest(f.read(unlock.SECRET_BYTES + 1)) == recorded
        require(mine, "%s already exists and this enrolment did not make it; a stray file is removed by hand: rm %s" % (path, path))
        os.unlink(path)
    local = os.urandom(unlock.SECRET_BYTES)
    journal.doc["steps"][step] = {"state": "started", "at": int(time.time()), "sha256": digest(local)}
    _atomic_json(journal.path, journal.doc)                     # recorded BEFORE the file exists
    _write_private(path, local)
    journal.done(step, sha256=digest(local))
    return local


def _seal(name, plaintext, initrd_pub, run):
    """`plaintext` as a systemd credential named `name`, bound to this TPM: PCR 7 directly, PCR 11 through the
    initrd-phase signature (e2e-enrol's binding). The bytes systemd-creds prints, exactly as the ESP gets them."""
    from deploy.baremetal import unlock
    with tempfile.NamedTemporaryFile(prefix="initrd-pub.", suffix=".pem") as key:
        key.write(initrd_pub)
        key.flush()
        done = run(["systemd-creds", "encrypt", "--name=" + name, "--with-key=tpm2-with-public-key", "--tpm2-pcrs=7",
                    "--tpm2-public-key=" + key.name, "--tpm2-public-key-pcrs=11", "-", "-"], input=plaintext, capture_output=True)
    require(done.returncode == 0, "systemd-creds could not seal %s to the TPM (exit %d)" % (name, done.returncode))
    try:
        kind = unlock.local_key_type(done.stdout.decode("ascii", "replace"))
    except unlock.Refused:
        kind = None
    require(kind == "tpm2-with-public-key", "systemd-creds did not seal %s to the TPM and the initrd key (it does that "
            "silently when it is not root): nothing was written" % name)
    return done.stdout


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_renamed(fd, *directories):
    """What makes a rename on the ESP outlast a power cut, before anything is written or defined after it. `fd`: the renamed
    file, still open. On FAT the new name is an entry with no cluster and size 0 until the file itself is written back, and
    its directory's sync does not do that: it can put the empty entry on the disk. So the file is synced again, then the
    directory it is in now, then the one it left (else the old name can come back, on the clusters of the new one)."""
    os.fsync(fd)
    for directory in directories:
        _sync_directory(directory)


def _ensure_esp_dir(esp, relative):
    """The directory `relative` of the ESP, trusted and made where missing (_ensure_trusted_dir), and every directory above
    it, up to `esp`, synced: a directory's name is on the disk only then. Always, not only when this run made one: a run
    that was stopped may have made it and not synced it. Returns its path."""
    directory = os.path.join(esp, relative)
    _ensure_trusted_dir(directory)
    while relative:
        relative = os.path.dirname(relative)
        _sync_directory(os.path.join(esp, relative))
    return directory


def _publish_esp(journal, step, directory, filename, data):
    """`data` to directory/filename on the ESP, never replacing a file. The ESP is FAT: no link(2), so the
    target's absence is checked and the temporary file renamed onto it (only root writes the ESP). Its digest
    is journalled as PENDING before the rename and as the file's after it, so a resumed run accepts exactly
    what this enrolment published, and refuses anything else there. It is on the disk (_sync_renamed) when this returns:
    the clear copy of what was sealed is removed next."""
    facts = {k: v for k, v in journal.get(step).items() if k not in ("state", "at")}
    target, tmp = os.path.join(directory, filename), os.path.join(os.path.dirname(directory), "." + filename + ".enrol-new")
    if facts.get("tmp:" + filename) and os.path.lexists(tmp):
        os.unlink(tmp)                   # this step's own temporary file, by the exact name it journalled
    if os.path.lexists(target):
        with open(target, "rb") as f:
            held = hashlib.sha256(f.read(1 << 20)).hexdigest()
        require(os.path.isfile(target) and not os.path.islink(target)
                and held in (facts.get(filename), facts.get("pending:" + filename)),
                "%s already exists and this enrolment did not write it. Enrolment does not replace a node's sealed "
                "credentials (re-enrolment is replacement, #76); a leftover is removed by hand: rm %s" % (target, target))
        facts[filename] = held
    else:
        facts["tmp:" + filename], facts["pending:" + filename] = os.path.basename(tmp), hashlib.sha256(data).hexdigest()
        _journal_facts(journal, step, facts)          # the temporary name and the digest, before the file exists
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
            require(not os.path.lexists(target), "%s appeared while it was being written" % target)
            os.rename(tmp, target)
            _sync_renamed(fd, directory, os.path.dirname(tmp))
        finally:
            os.close(fd)
        facts[filename] = facts["pending:" + filename]
    facts.pop("tmp:" + filename, None)
    facts.pop("pending:" + filename, None)
    _journal_facts(journal, step, facts)
    return facts[filename]


def _journal_facts(journal, step, facts):
    """`facts` for a step still under way: written at once, the state kept "started"."""
    journal.doc["steps"][step] = dict(facts, state="started", at=int(time.time()))
    _atomic_json(journal.path, journal.doc)


def seal_credentials(journal, directory, esp, initrd_pub, run=subprocess.run):
    """Design step 4 of #190: regalia.unlock-local (the local contribution, made here) and regalia.wg-boot-key (the
    WG-BOOT private key init made) sealed to this TPM and the initrd key (approved_image), on the ESP in
    loader/credentials. Returns {file: {"sha256", "size"}} of the two sealed files as read back off the ESP: the
    part of PCR 12 a peer cannot render from the manifest and the site (espcreds.record).

    THE CLEAR COPIES. The WG-BOOT private key file is removed once its sealed copy is published (or, after a
    crash between the two, on the next run). The local contribution (local.bin) stays until the peers' LUKS
    paths are enrolled (step "paths", which removes it): they need it, and its sealed copy opens only in the
    initrd. If local.bin is gone before then, the sealed copy could never be paired with a path, so it is made
    again and resealed: this enrolment's unlock-local.cred (by its journalled digest) is replaced, and the
    returned record changes with it (no stranding)."""
    directory_esp = os.path.join(esp, "loader", "credentials")
    local_path = os.path.join(directory, LOCAL_FILE)
    unlock_file = SEALED[0][0] + espcreds.SUFFIX
    if journal.state("local") == "done" and not os.path.lexists(local_path) and journal.state("paths") != "done":
        # ORDER: a reseal changes PCR 12, so it is possible only before the enrolment record publishes the sealed
        # files' digests to the peers (the record comes after "paths"; regalia-kms-d9 on #265)
        require(journal.state("record") is None, "local.bin is gone after the enrolment record was written: resealing now would "
                "change the PCR 12 the peers expect. This is a re-enrolment (#76)")
        target = os.path.join(directory_esp, unlock_file)
        facts = {k: v for k, v in journal.get("seal").items() if k not in ("state", "at")}
        recorded = ((facts.get("files") or {}).get(unlock_file, {}).get("sha256") or facts.get(unlock_file)
                    or facts.get("pending:" + unlock_file))     # published, then a crash before the digest moved
        if os.path.lexists(target):
            with open(target, "rb") as f:
                require(recorded is not None and hashlib.sha256(f.read(1 << 20)).hexdigest() == recorded,
                        "%s is not the one this enrolment sealed, and local.bin is gone: remove it by hand" % target)
            os.unlink(target)
        journal.doc["steps"].pop("local")
        kept = {k: v for k, v in facts.items() if k != "files" and not k.endswith(unlock_file)}
        kept.update({f: v["sha256"] for f, v in (facts.get("files") or {}).items() if f != unlock_file})
        _journal_facts(journal, "seal", kept)    # sealed again below, from a new contribution
    if journal.state("seal") == "done":
        files = journal.get("seal")["files"]
        for filename, fact in files.items():
            path = os.path.join(directory_esp, filename)
            with open(path, "rb") as f:
                require(hashlib.sha256(f.read(1 << 20)).hexdigest() == fact["sha256"], "%s changed since this enrolment sealed it" % path)
    else:
        _ensure_esp_dir(esp, "loader/credentials")
        if journal.state("seal") is None:
            _journal_facts(journal, "seal", {})
        boot_key = journal.get("wg_boot")["path"]
        for name, source in SEALED:
            filename = name + espcreds.SUFFIX
            if os.path.lexists(os.path.join(directory_esp, filename)):
                _publish_esp(journal, "seal", directory_esp, filename, None)    # ours (journalled) is kept; anything else refused
                continue
            if source == "local":
                plain = local_contribution(journal, directory)
            else:
                with open(boot_key, "rb") as f:
                    plain = f.read(4096)
                require(WG_KEY.fullmatch(plain.decode("ascii", "replace").strip()), "%s does not hold a WireGuard key" % boot_key)
            _publish_esp(journal, "seal", directory_esp, filename, _seal(name, plain, initrd_pub, run))
        files = {}
        for name, _ in SEALED:
            filename = name + espcreds.SUFFIX
            with open(os.path.join(directory_esp, filename), "rb") as f:
                data = f.read(1 << 20)
            files[filename] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        journal.done("seal", files=files)
    boot_key = journal.get("wg_boot").get("path")
    if boot_key and os.path.lexists(boot_key):
        os.unlink(boot_key)              # sealed and published: the clear copy goes
    return files


RENDERED_DIRS = ("loader/credentials/", "EFI/regalia/")   # where bootcreds.esp_files may write or remove, at any B3 stage
# the steps a finished commit has left done, which `enrol paths` needs: the ESP is written before the anchor and the
# heartbeat counter, so the seal alone no longer says that they are there
COMMITTED = ("seal", "espcreds", "heartbeat_first")
SITE_ON_ESP = "loader/credentials/regalia.site.cred"      # the same as node.SITE_ON_ESP, which imports this module


def _rendered_path(path):
    """`path` from esp_files, normalized and confined: under loader/credentials/ or EFI/regalia/ (FAT compares names
    without case), never absolute, never climbing out."""
    require(isinstance(path, str) and path and "\0" not in path, "bootcreds named %r" % (path,))
    relative = os.path.normpath(path.lstrip("/"))
    require(not os.path.isabs(relative) and relative != ".." and not relative.startswith("../")
            and any((os.path.dirname(relative) + "/").lower() == d.lower() for d in RENDERED_DIRS),   # one level, no deeper
            "bootcreds named %r, outside %s" % (path, " and ".join(RENDERED_DIRS)))
    return relative


def _replace_esp(directory, filename, data, staging=None):
    """A RENDERED file (public, re-derivable from the anchored chain) written over whatever is there: a temporary
    file in the same directory (or in `staging`, on the same filesystem), fsynced, renamed onto the name, then the file
    again and the directory fsynced (_sync_renamed). The sealed files are never replaced (_publish_esp); a rendered one
    must be, after every manifest change (regalia-kms-ed on #276)."""
    target, tmp = os.path.join(directory, filename), os.path.join(staging or directory, "." + filename + ".enrol-new")
    for leftover in {tmp, os.path.join(directory, os.path.basename(tmp))}:
        if os.path.lexists(leftover):
            os.unlink(leftover)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.replace(tmp, target)
        _sync_renamed(fd, directory, *([staging] if staging else []))
    finally:
        os.close(fd)


class EspChain:
    """THE writer of the membership chain on the ESP (#468), for node.esp_advance and reanchor.write_esp (#391), which
    kept two identical copies by hand. In two steps, because esp_advance records its request BETWEEN them (#449, #278):
    the request names whether the ESP is to be rewritten, and must come before the write.

      EspChain(esp, chain)  the chain's directory made a trusted one (_ensure_trusted_dir), and the file there read,
                            a regular file never through a link, never blocking on a FIFO: `rewritten` says whether it
                            differs from `chain`. No FILE is written; the chain's directory may be CREATED
                            here (_ensure_trusted_dir makes a missing one, 0700, on a fresh ESP), which is not
                            chain content, so a caller's "request before the chain changes" still holds, but the
                            ESP is not untouched until .write() (df-grafana-b9 on #574).
      .write()              when it differs, `chain` written over it (_replace_esp: a temporary file fsynced, renamed,
                            the directory fsynced), read back, and refused if it is not `chain`. Returns `rewritten`.

    `relative` names another RENDERED file to write the same way (default: the chain). node.site_advance (#615) writes
    the site document with it, under the same lock and trusted-path rules; it is still enrolment's rendered-file
    writer, never the sealed files' (_publish_esp).

    Only the file: the trail lines, the anchor's move and the chain's verification stay with each caller, which
    verify against different things (the advance against the anchor; reanchor against the peers' agreed chain and the
    pinned root). Refusals are this module's Refused; each caller turns them into its own."""

    def __init__(self, esp, chain, relative=None):
        from deploy.baremetal import bootcreds
        relative = _rendered_path(bootcreds.CHAIN_ON_ESP if relative is None else relative)
        self.directory, self.filename = os.path.join(esp, os.path.dirname(relative)), os.path.basename(relative)
        self.target = os.path.join(self.directory, self.filename)
        self.chain = chain
        _ensure_trusted_dir(self.directory)
        self.rewritten = self._read() != chain

    def _read(self):
        try:
            fd = os.open(self.target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as error:                    # ELOOP: a link
            raise Refused("%s cannot be read as a regular file (%s): it is not followed" % (self.target, error.strerror)) from None
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode), "%s is not a regular file" % self.target)
            limit, chunks, size = len(self.chain) + 1, [], 0
            while size < limit:
                chunk = os.read(fd, min(1 << 20, limit - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def write(self):
        if self.rewritten:
            _replace_esp(self.directory, self.filename, self.chain)
            require(self._read() == self.chain, "the chain read back from %s is not the one written" % self.target)
        return self.rewritten


def resolve_root_device(device=None, run=subprocess.run):
    """Resolve and strictly validate the root LUKS2 device path (/dev/disk/by-uuid/<canonical lowercase uuid>)."""
    from deploy.baremetal import unlock
    resolved = device if device is not None else detect_root_device(run)
    require(isinstance(resolved, str) and unlock.ROOT_DEVICE_RE.fullmatch(resolved) is not None,
            "device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
    return resolved


def render_credentials(journal, esp, site, chain, root_key, anchor, device=None, run=subprocess.run, first=False):
    """The ESP files rendered from the anchored chain and the site (bootcreds.esp_files, #271: the ONE call enrol and
    the update path make; what it returns depends on #66's B3 stage, so its paths are taken as they come, confined
    to RENDERED_DIRS). {path: bytes} is written, replacing what is there (public, re-derivable: a resumed enrolment
    whose manifest moved on is not stranded); {path: None} is removed if present (the B3 switch retires files the
    peers no longer expect). Each is journalled. A chain the TPM did not anchor is refused by esp_files before anything
    is written; `first` (commit, on a TPM that holds no anchor) takes them from bootcreds.first_esp_files instead.

    THE SITE DOCUMENT GOES FIRST (regalia-kms-u3zp): with it on the ESP the initrd attaches the disk it names and asks for
    the recovery key, whatever else is missing; without it, any other file here has the boot refused before it asks. Its
    temporary file is made one directory up, as the sealed ones are (_publish_esp): the pre-genesis boot is refused for any
    entry in loader/credentials (cmd/regalia-unlock/pregenesis.go). Each file, and the directories above it, is on the disk
    before the next one is begun (_ensure_esp_dir, _sync_renamed): an empty site document has the boot refused too."""
    from deploy.baremetal import bootcreds
    envelopes = chain if isinstance(chain, list) else [chain]
    resolved = resolve_root_device(device, run=run)
    files = (bootcreds.first_esp_files if first else bootcreds.esp_files)(site, envelopes, root_key, resolved, anchor)
    require(all(data is None or isinstance(data, bytes) for data in files.values()), "bootcreds gave something that is neither bytes nor None")
    planned = sorted(((_rendered_path(path), data) for path, data in files.items()),
                     key=lambda item: (item[0].lower() != SITE_ON_ESP, item[0]))
    journal.started("render")
    journal.started("espcreds")                         # what it recorded is what this changes: record_credentials says it again
    done = {}
    for relative, data in planned:
        directory, filename = _ensure_esp_dir(esp, os.path.dirname(relative)), os.path.basename(relative)
        target = os.path.join(directory, filename)
        if data is None:
            removed = False
            for name in (target, os.path.join(directory, "." + filename + ".enrol-new")):    # and a crash's leftover
                if os.path.lexists(name):
                    require(not os.path.islink(name) and os.path.isfile(name), "%s is not a regular file" % name)
                    os.unlink(name)
                    removed = True
            if removed:                                 # durable: a retired credential must not come back after a power cut
                dfd = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            done[relative] = None
        else:
            measured_dir = (os.path.dirname(relative) + "/").lower() == RENDERED_DIRS[0]
            _replace_esp(directory, filename, data, os.path.dirname(directory) if measured_dir else None)
            done[relative] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    journal.done("render", files=done)


def record_credentials(journal, esp):
    """The record of EVERY credential the stub will measure (espcreds.record over loader/credentials as uki reads it), made
    once the rendered and the sealed files are all there: the PCR 12 the peers must expect, journalled as "espcreds"."""
    from deploy.baremetal import uki
    record = espcreds.record(uki.credential_files(esp))
    journal.done("espcreds", **record)
    return record


def write_boot_files(journal, directory, esp, site, chain, root_key, anchor, initrd_pub, device, run=subprocess.run,
                     out=sys.stdout, first=False):
    """Everything commit puts on the ESP, in the order that leaves a boot at every step: the site document, the chain, the
    two sealed credentials, then the record of what the stub will measure. `first`: see render_credentials."""
    render_credentials(journal, esp, site, chain, root_key, anchor, device=device, run=run, first=first)
    files = seal_credentials(journal, directory, esp, initrd_pub, run)
    print("SEALED to this TPM and the initrd key, on the ESP: %s" % ", ".join(
        "%s (sha256 %s, %d bytes)" % (f, v["sha256"][:16], v["size"]) for f, v in sorted(files.items())), file=out)
    record = record_credentials(journal, esp)
    print("RENDERED the boot credentials onto the ESP; PCR 12 the peers must expect: %s (from %s)" % (
        record["pcr12"], ", ".join(c["file"] for c in record["credentials"])), file=out)


def stopped_note(directory, esp, run=subprocess.run):
    """What a commit that stopped tells the operator about the next boot. With no site document on the ESP: that it is
    refused, when the TPM holds an anchor index (an enrolment cut short by the earlier order, or an ESP made again); None
    when the TPM holds none (nothing has changed: the pre-genesis boot), or does not say. With one: that it asks for the
    recovery key, or None when the host unlocks by itself already (`enrol paths` is done)."""
    from deploy.baremetal import node as node_module
    try:
        if not os.path.isfile(os.path.join(esp, SITE_ON_ESP)):
            config = node_module.load(stored(NODE_JSON))
            anchor = membership.HighWater(config["nv_epoch"], config["tcti"], run)
            if not anchor._defined() & anchor.indices():
                return None
            return ("DO NOT REBOOT this host: its TPM holds a membership anchor, or part of one, and the ESP has no site document, "
                    "so the next boot is refused before it asks for the recovery key. Once what was refused is put right, run the "
                    "same `enrol commit` again, here, before any reboot: it writes the site document after the anchor and the first "
                    "heartbeat, and from then on the boot asks for the recovery key. If what it refuses is the anchor itself, no "
                    "rerun finishes: the host is enrolled again as a replacement (#76)")
        if Journal(directory, _bundle(directory)["node_id"], create=False).state("paths") == "done":
            return None
    except (Refused, membership.Refused, OSError, ValueError, KeyError, TypeError):
        return None
    return ("THE NEXT BOOT asks for the recovery key at the console: the ESP names this host's disk and its enrolment is not "
            "finished. Once what was refused is put right, run the same `enrol commit` again: it goes on from where it stopped")


def commit_owner_auth(manifest, given, root_key, node_id, run=subprocess.run, directory=None):
    """The owner authorization enrolment commits with (#242): `given` (Auth, record), read from standard input before
    the fingerprint was typed, judged against the record under `root_key` (the typed fingerprint's by now). Under v4
    (production) the TPM's owner and lockout authorizations must both be SET, and the value given: refused otherwise,
    before anything is written. None: an empty owner authorization (a v1-v3 lab chain without --ownerauth). The record
    given must be the one the node holds (`directory`'s ownerauth.json, #460): a stale one is refused before the TPM."""
    if given is not None:
        ownerauth.require_held(given[1], directory)
    owner_auth = None if given is None else ownerauth.confirm(given[0], given[1], root_key, node_id)
    if manifest["schema"] in membership.QUORUM_SCHEMAS:
        ownerauth.require_production(run=run)
        require(owner_auth is not None, "under %s the TPM's owner authorization is set and enrolment takes it from this "
                "node's envelope: gpg --decrypt ownerauth-%s.yk.gpg | enrol commit ... --ownerauth ownerauth.record.json"
                % (membership.SCHEMA_V4, node_id))
    return owner_auth


ETCD_PEER_CREDENTIAL = "/etc/credstore.encrypted/regalia-etcd-peer.key"    # regalia-etcd.service's LoadCredentialEncrypted=
ETCD_PEER_NAME = "etcd-peer.key"          # its name there, sealed inside: systemd opens the credential under no other
ETCD_CERT_DAYS = 3650                     # the peer certificate's life: ten years, replaced by `enrol etcd --renew` (LIMITATIONS.md)


def seal_to_host(name, plaintext, system_pub, run=subprocess.run):
    """`plaintext` as a systemd credential named `name` that a service of this host opens once it has booted: sealed to the host
    key AND the TPM, PCR 7 directly and PCR 11 through the system-phase signature (seal-hsm-pin.sh's binding for the PINs).
    systemd-creds seals to less without failing when it is not root or finds no TPM, so the credential's type is read back; and
    it is opened once here, on the boot it was sealed on, since a credential that does not open is found only when its service
    fails to start. The plaintext is on pipes alone, never in an argument or a file."""
    from deploy.baremetal import host_probe
    _run(["systemd-creds", "setup"], run)           # makes the host key where there is none; one already there is kept
    try:
        st = os.lstat(host_probe.HOST_KEY)
    except FileNotFoundError:
        raise Refused("systemd-creds setup made no host key at %s: nothing was sealed" % host_probe.HOST_KEY)
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o400,
            "the host key %s must be a regular file, root's, mode 0400: nothing was sealed" % host_probe.HOST_KEY)
    with tempfile.NamedTemporaryFile(prefix="system-pub.", suffix=".pem") as key:
        key.write(system_pub)
        key.flush()
        done = run(["systemd-creds", "encrypt", "--name=" + name, "--with-key=host+tpm2-with-public-key", "--tpm2-pcrs=7",
                    "--tpm2-public-key=" + key.name, "--tpm2-public-key-pcrs=11", "-", "-"], input=plaintext, capture_output=True)
    require(done.returncode == 0, "systemd-creds could not seal %s to the host key and the TPM (exit %d)" % (name, done.returncode))
    try:
        kind = base64.b64decode(b"".join(done.stdout.split()), validate=True)[:16].hex()
    except ValueError:
        kind = None
    require(kind == host_probe.CRED_HOST_TPM2_PK, "systemd-creds did not seal %s to the host key and the TPM under the system-phase "
            "key (it does that silently when it is not root): nothing was written" % name)
    opened = run(["systemd-creds", "decrypt", "--name=" + name, "-", "-"], input=done.stdout, capture_output=True)
    require(opened.returncode == 0 and opened.stdout == plaintext, "%s does not open on this boot (exit %d), so its service could not "
            "load it: is this the approved image, booted with Secure Boot, and past systemd-pcrphase.service? Nothing was written"
            % (name, opened.returncode))
    return done.stdout


def _etcd_certificate(key, node_id):
    """`key`'s self-signed certificate (PEM text), etcd's as server and as client. Nothing trusts it for its signature or its
    name: a peer is trusted because the node's TPM key bound this certificate (etcdconf)."""
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "regalia-etcd-" + node_id)])
    begins = datetime.datetime.fromtimestamp(int(time.time()), datetime.timezone.utc) - datetime.timedelta(days=1)
    usage = dict.fromkeys(("content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
                           "encipher_only", "decipher_only"), False)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(begins).not_valid_after(begins + datetime.timedelta(days=ETCD_CERT_DAYS))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=True, **usage), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                   .sign(key, hashes.SHA256()))
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def _held_digest(target, path):
    """The SHA-256 of the file at `target` (`path`'s), or None where there is none."""
    _require_regular_if_present(target, path)
    if not os.path.lexists(target):
        return None
    with open(target, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def enrol_etcd(journal, manifest, genesis_digest, tcti, system_pub=None, run=subprocess.run, seal=None, renew=False, prefix="",
               out=sys.stdout):
    """The files this node's etcd starts on (regalia-kms-2kmi, ETCD.md): a P-256 peer key made in memory and written only
    sealed (`seal`, default seal_to_host; tests alone give another), its certificate, bound once by this node's TPM signing
    key. Under the single-node profile that is the whole set: the trusted bundle and etcd.conf.yml, LAST, so
    regalia-etcd.service, skipped until that one is there, never starts on a part of a set. A multi-node member makes its
    half: the sealed key and the certificate, with the binding in the journal; the bundle and the configuration wait on
    the other members' bindings and the measured round trip (the render step, docs/design/multi-node-etcd-enrolment.md) and
    are not written here. A node that is not a member of the manifest is refused. `manifest` is verified by the caller;
    `genesis_digest` is its epoch-1 manifest's; `system_pub` the system-phase PCR key (PEM), default the running image's:
    signkey.sign proves it is the one this node's signing key obeys before anything is sealed to it.

    A CRASH: the digests are journalled before the first file is written, so a later run knows its own files. A whole set is
    kept as it is, with no TPM call; a part of one is made again, a new key with it; a file whose digest this step never
    recorded is refused and left. Once done, a file missing or changed is refused: `renew` (`enrol etcd --renew`) makes a new
    set — the single-node one for now; renewal of a multi-node member is not built yet (ETCD.md). It takes the old
    configuration away first, then does the same."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from deploy.baremetal import etcdconf
    me = journal.doc["node_id"]
    if membership.profile(manifest) == membership.SINGLE_NODE:
        last = etcdconf.CONFIG_PATH
        paths = (ETCD_PEER_CREDENTIAL, etcdconf.CERT_DIR + "/peer.crt", etcdconf.CERT_DIR + "/peers.pem", last)
    else:
        # a multi-node member makes its half of the files; the bundle and the configuration wait on the other members
        require(not renew, "renewal of a multi-node member is not built yet: every other member must trust the new "
                "certificate first (ETCD.md, Replacing the peer key)")
        members = etcdconf.members(manifest)
        require(me in members, "%s is not a member of the manifest at epoch %d: enrolment makes etcd's files "
                "only for the manifest's members (ETCD.md)" % (me, manifest["epoch"]))
        require("signing_key" in members[me], "%s has no signing key in the manifest at epoch %d: the binding is signed by "
                "the node's TPM signing key, which no manifest before schema v4 carries, and a member without one "
                "makes no etcd files (ETCD.md)" % (me, manifest["epoch"]))
        last, paths = None, (ETCD_PEER_CREDENTIAL, etcdconf.CERT_DIR + "/peer.crt")
    step, state = {k: v for k, v in journal.get("etcd").items() if k not in ("state", "at")}, journal.state("etcd")
    files, previous = step.get("files", {}), step.pop("previous", {})
    held = {path: _held_digest(prefix + stored(path), path) for path in paths}
    if files and held == files and not renew:
        if state != "done":                         # cut between the last file and this line
            step.pop("seen", None)
            journal.done("etcd", **step)
        return files
    for path in paths:
        require(held[path] is None or held[path] in (files.get(path), previous.get(path)),
                "%s is there and this enrolment did not write it. Enrolment replaces no file but its own; if it is a leftover, remove "
                "it by hand, then run `enrol etcd --renew`: rm %s" % (path, stored(path)))
    require(renew or state != "done", "%s is gone since enrolment made it: `enrol etcd --renew` makes a new peer key and its files"
            % ", ".join(path for path in paths if held[path] != files.get(path)))

    if system_pub is None:
        with open(signkey.PCR_PUBLIC_KEY_PATH, "rb") as f:
            system_pub = f.read(65537)
    # the binding rendered last is never gone back on (etcdconf.choose); one a cut run made and never rendered does not count
    seen = step.get("issued_at") if state == "done" else step.get("seen")
    key = ec.generate_private_key(ec.SECP256R1())
    certificate, issued_at = _etcd_certificate(key, me), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time()))
    binding = etcdconf.sign(etcdconf.binding(me, certificate, issued_at), lambda raw: signkey.sign(raw, system_pub, tcti, run))
    if last:                                    # the single-node set: rendered and checked before anything is sealed
        certs = etcdconf.choose(manifest, {me: [{"cert": certificate, "binding": binding}]}, {me: seen} if seen else None)
        config, bundle = etcdconf.render(manifest, me, genesis_digest, certs, None)
        etcdconf.check(config, membership.SINGLE_NODE)
    sealed = (seal or seal_to_host)(ETCD_PEER_NAME, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), system_pub, run)

    new = {ETCD_PEER_CREDENTIAL: (sealed, 0o600), etcdconf.CERT_DIR + "/peer.crt": (certificate.encode(), 0o644)}
    if last:
        new[etcdconf.CERT_DIR + "/peers.pem"] = (bundle.encode(), 0o644)
        new[last] = (config.encode(), 0o644)
    step = {"files": {path: hashlib.sha256(data).hexdigest() for path, (data, _) in new.items()}, "binding": binding, "issued_at": issued_at}
    _journal_facts(journal, "etcd", dict(step, previous={path: digest for path, digest in held.items() if digest},
                                         **({"seen": seen} if last and seen else {})))
    if last and held[last]:
        os.unlink(prefix + stored(last))
        _sync_directory(os.path.dirname(prefix + stored(last)))
    credstore = os.path.dirname(prefix + stored(ETCD_PEER_CREDENTIAL))
    _ensure_trusted_dir(os.path.dirname(credstore))
    _ensure_trusted_dir(credstore, 0o700)           # the image's tmpfiles make it so at every boot
    for path, (data, mode) in new.items():
        _replace_file(prefix + stored(path), data, mode)
    journal.done("etcd", **step)
    if last:
        print("ETCD: %s, its certificate and %s written; regalia-etcd.service starts on them at the next boot (README.md, After enrolment)"
              % (ETCD_PEER_CREDENTIAL, last), file=out)
    else:
        print("ETCD: %s and its certificate written, its binding in the journal; the trusted bundle and %s are the render "
              "step's: `enrol render` makes them from the owner's file of the members' pairs and the measured round trip (ETCD.md)"
              % (ETCD_PEER_CREDENTIAL, etcdconf.CONFIG_PATH), file=out)
    return step["files"]


def etcd_again(directory, renew=False, run=subprocess.run, seal=None, prefix="", out=sys.stdout):
    """`enrol etcd`: enrol_etcd on a host whose commit has finished its trust anchors, from this node's own store (verified, and
    the manifest its TPM records). Without `renew`, for a host enrolled before commit made these files, or cut in that step.
    With it, a new peer key: the old one lost, exposed or near its certificate's end, or unreadable since a change of the Secure
    Boot keys (PCR 7). A running etcd keeps the key it loaded until it is restarted; the daemon reads none of these files."""
    from deploy.baremetal import node as node_module
    journal = Journal(directory, _bundle(directory)["node_id"], create=False)
    require(journal.state("heartbeat_first") == "done", "this host's trust anchors are not finished: run `enrol commit` first, which makes "
            "etcd's files itself")
    here = node_module.Node(node_module.load(prefix + stored(NODE_JSON)), run)
    store = here.store()
    manifest = store.load()
    return enrol_etcd(journal, manifest, membership.digest(store.envelopes()[0]["manifest"]), here.tcti, run=run, seal=seal, renew=renew,
                      prefix=prefix, out=out)


RENDER_PAIRS_SCHEMA = "regalia.etcd-pairs/v1"


def load_pairs(path):
    """The owner's file of the members' (certificate, binding) pairs (docs/design/multi-node-etcd-enrolment.md, step 2): the certificate each member's enrolment put on its disk, and the binding its journal holds,
    one pair per member. {"schema", "pairs": [{"cert", "binding"}, ...]}; `cert` is the PEM text, `binding` the
    envelope the member signed ({"binding", "sig"}). Nothing here is trusted yet: every pair is verified under the
    node's own verified manifest by the caller, and a pair for a node the manifest does not name is refused among them.
    The file is the owner's, at the path given, and is read, never written: nothing the owner's ceremony wrote is
    written back."""
    with open(path, "rb") as f:
        document = membership.load(f.read(membership.MAX_BYTES + 1), membership.MAX_BYTES)
    membership.exact(document, ("schema", "pairs"), "the etcd pairs file")
    require(document["schema"] == RENDER_PAIRS_SCHEMA, "the pairs file's schema must be %s" % RENDER_PAIRS_SCHEMA)
    pairs = document["pairs"]
    require(isinstance(pairs, list) and pairs, "the pairs are a non-empty list of {\"cert\", \"binding\"}")
    for pair in pairs:
        membership.exact(pair, ("cert", "binding"), "a pair of the etcd pairs file")
        require(isinstance(pair["cert"], str) and pair["cert"], "a pair's certificate is PEM text")
    return pairs


def enrol_render(journal, manifest, genesis_digest, pairs_path, rtt_p99_ms, prefix="", out=sys.stdout):
    """The multi-node member's bundle and configuration (docs/design/multi-node-etcd-enrolment.md, the render step):
    the owner's file of the members' (certificate, binding) pairs (load_pairs) and the measured round trip, every pair
    verified under this node's own manifest, then choose + render + check under the multi-node profile, and written —
    the trusted bundle (the members' certificates, member order), then etcd.conf.yml LAST, so regalia-etcd.service,
    skipped until the configuration is there, never starts on part of a set. `manifest` is verified by the caller;
    `genesis_digest` is its epoch-1 manifest's. The step signs and seals nothing and runs no command: the certificates
    are public, the bindings were signed by each member's own TPM signing key at its enrolment, and the peer key this
    member's configuration names was sealed to this host by the etcd step (`enrol commit`). Journaled: the epoch it
    rendered from, each rendered binding's issued_at per member (the `seen` set etcdconf.choose consumes: a render never
    goes back to an older one), and the files' digests before the first is written — so a cut run is finished by the
    next one, a second run with the same input writes nothing new, and a member re-rendering with a newer binding re-
    renders its bundle: both files are re-written, the configuration with its content unchanged (it names the
    bundle's path, not its content)."""
    from deploy.baremetal import etcdconf, heartbeat
    me = journal.doc["node_id"]
    require(manifest["schema"] in membership.QUORUM_SCHEMAS,
            "the render step takes the production schemas (v4 and later): no manifest before v4 carries a signing key "
            "for its members, so no binding verifies under it")
    profile = membership.profile(manifest)
    require(profile == membership.MULTI_NODE,
            "the render step is the multi-node one: under the single-node profile the bundle and the configuration are "
            "the commit's (enrol_etcd)")
    members = etcdconf.members(manifest)
    require(me in members, "%s is not a member of the manifest at epoch %d: the render step writes files only for the "
            "manifest's members (ETCD.md)" % (me, manifest["epoch"]))
    paths = (etcdconf.CERT_DIR + "/peers.pem", etcdconf.CONFIG_PATH)
    step, state = {k: v for k, v in journal.get("etcd_render").items() if k not in ("state", "at")}, journal.state("etcd_render")
    files, previous = step.get("files", {}), step.pop("previous", {})
    held = {path: _held_digest(prefix + stored(path), path) for path in paths}
    for path in paths:
        require(held[path] is None or held[path] in (files.get(path), previous.get(path)),
                "%s is there and this step did not write it. The render step replaces no file but its own; if it is a "
                "leftover, remove it by hand, then run the step again: rm %s" % (path, stored(path)))
    # every pair verifies under this node's own verified manifest, before anything is written: a pair for a node the
    # manifest does not name is refused by verify, and so is a binding the member's signing key did not make
    offered, newest = {}, {}        # newest is keyed by the certificate's DER: the carried text is the operator's, its shape untrusted
    for pair in load_pairs(pairs_path):
        body = etcdconf.verify(manifest, pair["binding"], pair["cert"])
        node_id = body["node_id"]
        offered.setdefault(node_id, []).append({"cert": pair["cert"], "binding": pair["binding"]})
        at = heartbeat.parse_time(body["issued_at"], "issued_at")
        best = newest.get((node_id, etcdconf.cert_der(pair["cert"])))
        if best is None or (at, body["issued_at"]) > (best[0], best[1]):
            newest[(node_id, etcdconf.cert_der(pair["cert"]))] = (at, body["issued_at"])
    certs = etcdconf.choose(manifest, offered, step.get("seen"))
    # seen is only ever raised: a node that leaves the members (quarantined) keeps its newest rendered issued_at, so
    # when it returns, choose refuses any binding older than what was rendered before — the rollback stays refused
    seen = dict(step.get("seen") or {})
    for node_id, pem in certs.items():
        stamp = newest[(node_id, etcdconf.cert_der(pem))][1]
        if node_id not in seen or heartbeat.parse_time(stamp, "seen") >= heartbeat.parse_time(seen[node_id], "seen"):
            seen[node_id] = stamp
    config, bundle = etcdconf.render(manifest, me, genesis_digest, certs, rtt_p99_ms)
    checked = etcdconf.check(config, profile)
    new = {etcdconf.CERT_DIR + "/peers.pem": (bundle.encode(), 0o644), etcdconf.CONFIG_PATH: (config.encode(), 0o644)}
    digests = {path: hashlib.sha256(data).hexdigest() for path, (data, _) in new.items()}
    if files and held == files and digests == files:        # a second run with the same input
        # the files stand as they are, with no write: the record still takes the newer epoch and seen this run
        # carries, so a newer binding of a rendered certificate, or a newer epoch that renders the same set, is
        # not lost (the epoch is what the consoles compare, the seen is what the next choose never goes back on)
        if state != "done" or seen != step.get("seen") or manifest["epoch"] != step.get("epoch"):
            journal.done("etcd_render", files=files, epoch=manifest["epoch"], seen=seen)
        return files
    facts = {"files": digests, "epoch": manifest["epoch"], "seen": seen,
             "previous": {path: digest for path, digest in held.items() if digest}}
    _journal_facts(journal, "etcd_render", facts)
    for path, (data, mode) in new.items():                  # the bundle, then the configuration LAST
        _replace_file(prefix + stored(path), data, mode)
    facts.pop("previous", None)
    journal.done("etcd_render", **facts)
    print("ETCD: rendered from epoch %d: %s (the members' certificates, member order) and %s written last; the initial "
          "cluster is %s — compare it on the three consoles before any of them starts etcd (ETCD.md)"
          % (manifest["epoch"], etcdconf.CERT_DIR + "/peers.pem", etcdconf.CONFIG_PATH, checked["initial-cluster"]), file=out)
    return digests


def render_again(directory, pairs_path, rtt_p99_ms, run=subprocess.run, prefix="", out=sys.stdout):
    """`enrol render`: enrol_render on a host whose commit has finished its trust anchors, from this node's own store
    (verified, and the manifest its TPM records). The owner has read the members' certificates (on each node's disk)
    and bindings (in each node's journal) into one file, and has measured the round trip between every pair of sites
    over the mesh and taken the worst p99; this node verifies every pair under its own verified manifest and writes
    its bundle and its configuration from them. The command takes no key: nothing here is signed or sealed. It runs
    no command of its own, but the store's load reads the TPM anchor and verifies the manifest against it before any
    pair is verified."""
    from deploy.baremetal import node as node_module
    journal = Journal(directory, _bundle(directory)["node_id"], create=False)
    require(journal.state("heartbeat_first") == "done", "this host's trust anchors are not finished: run `enrol commit` first, which makes "
            "etcd's files itself")
    here = node_module.Node(node_module.load(prefix + stored(NODE_JSON)), run)
    store = here.store()
    manifest = store.load()
    return enrol_render(journal, manifest, membership.digest(store.envelopes()[0]["manifest"]), pairs_path, rtt_p99_ms,
                        prefix=prefix, out=out)


def commit(directory, chain, root_key, typed, document, site, example, boot=None, run=subprocess.run, prefix="", as_sync=None,
           out=sys.stdout, replace=None, first_beat=None, bootstrap=False, ownerauth_given=None, probe=None, seal=None):
    """Phase 2 (#190): this host's TPM identity re-checked by Name, the manifest chain checked again (never trusted
    from an earlier `check`), the boot image checked (approved_image), the configuration installed, the state
    directory made regalia-sync's, the ESP's boot files written, the two sealed credentials among them (write_boot_files),
    and the anchor, the store and the heartbeat counter set up AS regalia-sync. `boot` = {"image", "record", "initrd_pub",
    "system_pub", "secure_boot_cert", "esp"}; the CLI always gives it, and only tests of the other steps leave it out,
    which write no ESP. Last, under the production schemas (v4 and later; a manifest before v4 makes no etcd files, as
    before), etcd's files (enrol_etcd; `seal` is its argument, a test's only: no option of the command line gives it):
    under the single-node profile the four, for a multi-node member its half (the sealed key, the certificate and
    the binding), sealed to the image's system-phase key approved_image verified, or without `boot` to the running image's. The peers' paths and the enrolment record follow in later steps.
    A CRASH OR A REFUSAL leaves a host that boots (regalia-kms-u3zp): the pre-genesis boot until the site document is on the
    ESP, then the attach of the disk it names, asking for the recovery key. Nothing more is written there or defined in the
    TPM until that document is on the disk; only a power cut between its rename and the sync right after it can leave it
    empty, and that boot refused (LIMITATIONS.md). An anchor without the site document would have the initrd refuse the boot
    before it asks, so the ESP comes first. On a TPM that already holds an anchor index (a resumed commit, a node in
    service) it comes after: only a chain that anchor vouches for is written there.
    `ownerauth_given`: (ownerauth.Auth, ownerauth.record.json) as read from standard input before the operator typed the
    root's fingerprint; judged here once that fingerprint has confirmed the root key, before anything is written. Under
    v4 the TPM's owner and lockout authorizations must both be set (#242: ownerauth.require_production).
    Under v4 every owner-authorized step is THIS process's (#419): define_anchors before the regalia-sync step, which
    then commits by policy with no owner authorization, and define_first_counter after the sync step's heartbeat probe
    (`probe`, default run_probe_as_sync), from heartbeats this process verifies itself. v1-v3 (a lab chain): as before."""
    journal = Journal(directory, _bundle(directory)["node_id"], create=False)
    require(journal.state("identity") == "done", "this host has no identity yet: run `enrol init` first")
    manifest = check_manifest(directory, chain, root_key, typed, document, replace)
    # regalia-kms-dx7.19, regalia-kms-0ws: a single-node replacement (one-step root or post-revocation) starts its own
    # heartbeat counter
    sole = replace is not None and sole_node_replacement(chain if isinstance(chain, list) else [chain], root_key,
                                                         journal.doc["node_id"]) == replace
    # --bootstrap is the network's GENESIS (epoch 1, no replacement): the owner's own first bring-up, where no etcd
    # history exists to lose (regalia-kms-dx7.26). It is refused when the verified chain proves this host is not exactly
    # a genesis member: a later epoch (heartbeats were issued), a replacement (--replace typed, or the sole node's
    # revocation), or this node not first named at epoch 1 -- is_genesis_member is the last of these, and its None case
    # (a node no manifest names) fails closed because a signing KMS never treats "unknown" as genesis. It is refused
    # here, before anything is written. The same epoch-1 manifest cannot distinguish a lost disk from genesis.
    # Operators recover a lost disk by revoking and replacing the node (#76).
    if bootstrap and (manifest["epoch"] != 1 or replace or sole
                      or not is_genesis_member(chain if isinstance(chain, list) else [chain], root_key,
                                               journal.doc["node_id"])):
        raise Refused("--bootstrap is the network's genesis (epoch 1, no replacement): the verified manifest proves this "
                       "is not one. For a lost disk, revoke and replace the node (#76). Nothing was written")
    production = manifest["schema"] in membership.QUORUM_SCHEMAS
    # At epoch 1 a single node has no peer heartbeat source. Without bootstrap, only the disk with the store
    # can resume. anchor_and_store still checks the counter values and verifies the store against this TPM and chain.
    if (production and manifest["epoch"] == 1 and membership.profile(manifest) == membership.SINGLE_NODE
            and not sole and not bootstrap):
        from deploy.baremetal import heartbeat, sitecfg
        config = node_config(journal.doc["node_id"], root_key, example, sitecfg.validate(site))
        counter = heartbeat.Counter(config["nv_heartbeat"], config["tcti"], run)
        require(_present_heartbeat_indices(counter),
                "the first single-node epoch-1 enrolment requires --bootstrap: there is no peer heartbeat source. "
                "For a lost disk, revoke and replace the node (#76). "
                "Nothing was written")
        require(os.path.isfile(os.path.join(prefix + config["state_dir"], "membership.json")),
                "this TPM holds a previous enrolment's heartbeat indices and this disk has no membership store: "
                "enrolment does not take them over (anchor_and_store; re-enrolment is replacement, #76). "
                "Revoke and replace the node. Nothing was written")
    identity(journal, directory, run)                               # a done identity is re-checked by Name at both handles
    recheck_signing_key(journal, directory, run)                    # and the signing key at its own (#199)
    owner_auth = commit_owner_auth(manifest, ownerauth_given, root_key, journal.doc["node_id"], run, directory)
    note = signing_note(directory, manifest)
    if note:
        print(note, file=out)
    initrd_pub, system_pub, boot_device = None, None, None
    if boot is not None:                                            # checked before anything is written
        initrd_pub, system_pub = approved_image(boot["image"], boot["record"], boot["initrd_pub"], boot["system_pub"],
                                                boot["secure_boot_cert"], document, journal.doc["node_id"], run)
        boot_device = resolve_root_device(boot.get("device"), run=run)
    # regalia-kms-r1s.14: a site whose NTS names cannot be resolved is refused here, before the first write below
    enrollable_site(site)
    # regalia-kms-dx7.26: a single-node replacement's first persistent write, before node.json
    hold_restore_pending(manifest, prefix + stored(RESTORE_PENDING), prefix + stored(NODE_JSON), bootstrap, out)
    config = install_config(journal, journal.doc["node_id"], root_key, example, site, prefix)
    _hand_over(prefix + config["state_dir"], as_sync is None)
    # the measurements document the manifest commits to, into the node's store by digest (#332), regalia-sync's,
    # before the anchor: the store commits no epoch whose document it does not hold
    store_documents(prefix + config["state_dir"], document, as_sync is None)
    first = False
    if boot is not None:                            # the ESP before the first NV index (see above)
        held = membership.HighWater(config["nv_epoch"], config["tcti"], run)
        first = not held._defined() & held.indices()
        if first:
            write_boot_files(journal, directory, boot["esp"], site, chain, root_key, held, initrd_pub, boot_device, run, out, first=True)
    journal.started("anchor")
    if production:                                  # #419: the owner's definitions here, as root; the sync step gets none
        # no regalia-sync process meanwhile: its service's locks are not these, so only that keeps its writers out
        # while root defines (regalia-kms-d9); it was also the handoff's guard
        _no_sync_process(run)
        defined = define_anchors(prefix + stored(NODE_JSON), chain, directory, owner_auth, run)
        if defined:
            print("DEFINED as root, under the node's policy: %s" % ", ".join(defined), file=out)
    owner = {} if owner_auth is None or production else {"owner_auth": owner_auth}   # a lab chain's owner-written writes
    epoch, digest = (as_sync or run_as_sync)(prefix + stored(NODE_JSON), chain if isinstance(chain, list) else [chain], **owner)
    require(epoch == manifest["epoch"] and digest == membership.digest(manifest),
            "the anchor stands at epoch %d (%s), not at the manifest checked (%d)" % (epoch, digest[:16], manifest["epoch"]))
    journal.done("anchor", epoch=epoch, digest=digest)
    if journal.state("heartbeat_first") != "done":
        # the heartbeat counter starts AT the network's current sequence whenever the node enrols (#190), at 0 only at
        # the network's bootstrap (--bootstrap)
        journal.started("heartbeat_first")
        if production:                              # #419: fetched as regalia-sync, verified and defined here
            probed = (probe or run_probe_as_sync)(prefix + stored(NODE_JSON))
            start = define_first_counter(prefix + stored(NODE_JSON), manifest, probed, directory, owner_auth, bootstrap, run,
                                         sole_replacement=sole)
            sequence, left = start, None
            print("FIRST HEARTBEAT: %s" % ("the counter was defined already" if start is None else
                                          "sole-node replacement: the counter starts at 0; the node signs heartbeat 1 itself"
                                          if sole and start == 0 else
                                          "the counter defined at %d, by this process from heartbeats it verified; the node's "
                                          "sync takes the next at its first pull" % start), file=out)
        else:
            sequence, left = (first_beat or run_first_heartbeat_as_sync)(prefix + stored(NODE_JSON), bootstrap=bootstrap, **owner)
        journal.done("heartbeat_first", sequence=sequence, bootstrap=bool(bootstrap and sequence == 0 and left is None and not sole),
                     **({"replacement": True} if sole else {}))
        if not production:
            print("FIRST HEARTBEAT: %s" % ("nothing to do (a heartbeat held, or the counter defined)" if sequence is None else
                                          "network bootstrap: the counter starts at 0" if left is None else
                                          "sequence %d, the counter defined at it; live for %.0f s more" % (sequence, left)), file=out)
    print("ENROLLED (trust anchors): node %s, membership epoch %d (%s) anchored in the TPM and committed as %s"
          % (journal.doc["node_id"], epoch, digest[:16], SYNC_USER), file=out)
    if boot is not None:
        if not first:
            from deploy.baremetal import node as node_module
            anchor = node_module.Node(node_module.load(prefix + stored(NODE_JSON)), run).anchor()
            write_boot_files(journal, directory, boot["esp"], site, chain, root_key, anchor, initrd_pub, boot_device, run, out)
    # last: etcd starts only on a host whose anchors stand. Under the production schemas (v4 and later, `production`),
    # the host ends its commit with its etcd files: the four under the single-node profile, a multi-node member's half.
    # A manifest before v4 carries no signing key for its members, and its commit makes no etcd files, as it did
    # before the multi-node half (enrol_etcd refuses a node that is not a member, or one the manifest names without a
    # signing key; check_manifest admits ACTIVE, MAINTENANCE and DRAINING, which are etcdconf.MEMBER_STATES, so a
    # committed host is always one):
    genesis = (chain if isinstance(chain, list) else [chain])[0]["manifest"]
    if production:
        enrol_etcd(journal, manifest, membership.digest(genesis), config["tcti"], system_pub, run, seal=seal, prefix=prefix, out=out)
    if boot is not None:
        print("NOT FINISHED: the local contribution stays in %s until the peers' LUKS paths are enrolled: run "
              "`enrol paths` next; the host cannot unlock unattended before then" % os.path.join(directory, LOCAL_FILE), file=out)
    return epoch, digest


def enrolled_ek_name(directory, node_id):
    """The Name (hex) of the EK `enrol init` recorded for this host: what the owner authorization's salted session is
    salted to (#414). Refused before init has run (or finished)."""
    journal = Journal(directory, node_id)
    require(journal.state("identity") == "done", "%s has no finished identity step: run `enrol init` first (its EK salts "
            "the session the owner authorization is set in)" % directory)
    return journal.get("identity")["ek_name"]


OWNERAUTH_STATE = ownerauth.HELD_FILE


def ownerauth_current(directory):
    """The SHA-256 of the owner-authorization record this node's TPM answers to (ownerauth.held), or None."""
    return ownerauth.held(directory)


def _ownerauth_hold(directory, digest):
    _atomic_json(os.path.join(directory, OWNERAUTH_STATE), {"current": digest})


def _ownerauth_replace(directory, digest, untrusted):
    """Hold `digest`, first keeping an untrustworthy held file aside under the first free name (ownerauth.json.untrusted,
    then .untrusted.2, ...): hard-linked, never followed (a link is kept as a link) and never over an earlier one, whose
    evidence stays (regalia-kms-d9). Returns the name it is kept under, or None."""
    kept = None
    if untrusted:
        path = os.path.join(directory, OWNERAUTH_STATE)
        for n in range(1, 100):
            name = OWNERAUTH_STATE + ".untrusted" + ("" if n == 1 else ".%d" % n)
            try:
                os.link(path, os.path.join(directory, name), follow_symlinks=False)   # fails if the name exists: no overwrite
            except FileExistsError:
                continue
            except OSError as error:
                # not a file a link can be made to (a directory in its place: EPERM), or no room: refused by name, with
                # nothing recorded, never a traceback (b9 on #502)
                raise Refused("%s cannot be kept aside as %s (%s): move it out of the way by hand, then run this again. "
                              "Nothing was recorded" % (path, name, error.strerror)) from None
            kept = name
            break
        require(kept is not None, "%s already keeps 99 untrustworthy owner-authorization files: inspect and move them. "
                "Nothing was recorded" % directory)
    _ownerauth_hold(directory, digest)            # renamed over the held name: the kept link is the old file
    return kept


def set_ownerauth(node_id, root_key, record_path, stream, check=False, tcti=None, run=subprocess.run, directory=ENROL_DIR,
                  ek_name=None, rotate_from=None, adopt=False):
    """`enrol ownerauth` (#242 step C): this TPM's owner authorization from the node's envelope, the value on `stream`
    (gpg --decrypt ownerauth-<node>.yk.gpg | ...), checked against ownerauth.record.json verified under the pinned
    root BEFORE the TPM is touched. Sets it from EMPTY only (ownerauth.set_owner refuses one already set, never
    overwriting it). `check`: changes nothing, and proves in ONE owner-authorized call that the TPM's owner
    authorization is this node's envelope value. The value is set in a session salted to the EK `enrol init` recorded
    (`ek_name`, else read from `directory`'s journal; #414).
    `rotate_from` (a rotation, ownerauth.rotate_owner): the record of the value the TPM holds now. Then `stream` carries
    that CURRENT value first and the NEW one (of `record_path`) second, each "<64 hex>\n", and BOTH are checked against
    their records under the pinned root before the TPM is touched.
    THE NODE REMEMBERS which record it is on (ownerauth_current; regalia-kms-d9): set and rotate write the record's
    SHA-256 once the TPM answers to it; a rotation is refused unless its current record is that one (a stale record never
    reaches the TPM); `adopt` (with `check`) writes it, one way, for a node set up before this: only when none is held,
    and only after the TPM answered to the record given. Returns what to print."""
    require(not (check and rotate_from), "--check and --rotate-from are different commands: give one")
    require(not adopt or check, "--adopt goes with --check: it records the record the TPM answers to")
    digest_of = ownerauth.record_digest
    try:
        held, untrusted = ownerauth_current(directory), False
    except membership.Refused:
        # an untrustworthy held file (not root's 0600, a link, malformed): a rotation or a plain check is refused with the
        # way on, which is this command's adopt, or a set from empty; each replaces it only after the TPM has answered,
        # keeping it as .untrusted (no stranding by the guard itself: regalia-kms-d9 on #502)
        if rotate_from is not None or (check and not adopt):
            raise
        held, untrusted = None, True
    if rotate_from is not None:
        # both values in one read: read_value reads one byte past its 65 to see trailing input, which would eat the
        # second value's first; so exactly 130 bytes, each half judged by read_value on its own
        raw = stream.read(131)
        raw = raw.encode() if isinstance(raw, str) else raw
        require(len(raw) == 130, "a rotation takes, on standard input, the CURRENT value then the NEW one, each 64 lowercase "
                "hex and a newline (e.g. (gpg --decrypt old.yk.gpg; gpg --decrypt new.yk.gpg) | ...), nothing else")
        with open(rotate_from, "rb") as f:
            current_envelope = membership.load(f.read(membership.MAX_BYTES + 1), membership.MAX_BYTES)
        require(held is not None, "this node holds no record of which owner-authorization record it is on (%s): prove the "
                "current one first with `enrol ownerauth --check --adopt --record CURRENT_RECORD` (its value on standard "
                "input). Nothing was changed" % os.path.join(directory, OWNERAUTH_STATE))
        require(digest_of(current_envelope) == held, "the current record given is not the one this node is on (%s..., the "
                "node holds %s...): a stale record's value would only be refused by the TPM. Nothing was changed"
                % (digest_of(current_envelope)[:16], held[:16]))
        current = ownerauth.from_envelope(io.BytesIO(raw[:65]), current_envelope, root_key, node_id)
        stream = io.BytesIO(raw[65:])
    with open(record_path, "rb") as f:
        envelope = membership.load(f.read(membership.MAX_BYTES + 1), membership.MAX_BYTES)
    auth = ownerauth.from_envelope(stream, envelope, root_key, node_id)
    if rotate_from is not None:
        # never back to an older record (regalia-kms-51): a rotation cuts out retired or lost cards, whose envelopes an older
        # record's are. Both records are root-signed and the TPM's answer to the current value proves which is current, so
        # their `at` is a signed order, not a clock: the new one must be later
        stamps = [e["record"]["at"] for e in (current_envelope, envelope)]
        require(all(isinstance(t, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t) for t in stamps),
                "a record's `at` is not a UTC time (%%Y-%%m-%%dT%%H:%%M:%%SZ): the records cannot be ordered. Nothing was changed")
        require(stamps[1] > stamps[0], "the new record is not newer than the current one (%s, not after %s): a rotation never "
                "goes back to an older record, whose envelopes retired or lost cards may open. Nothing was changed" % (stamps[1], stamps[0]))
        changed = ownerauth.rotate_owner(current, auth, ek_name or enrolled_ek_name(directory, node_id), tcti, run)
        _ownerauth_hold(directory, digest_of(envelope))
        if changed:
            return ("the TPM's owner authorization is rotated to %s's NEW envelope value, and answers to it; from now on every "
                    "owner-authorized tool takes the new record (--ownerauth %s)" % (node_id, record_path))
        return ("the TPM's owner authorization already answers to %s's NEW envelope value: nothing was changed on the TPM; "
                "the node now holds the new record" % node_id)
    if check:
        require(ownerauth.posture(tcti, run)["owner"], "the TPM's owner authorization is empty: nothing to check; set it "
                "(this command without --check)")
        require(ownerauth.holds(auth, tcti, run), "the TPM's owner authorization is NOT %s's envelope value: this TPM was "
                "provisioned otherwise, or the envelope is another node's. Nothing was changed" % node_id)
        if adopt:
            # one way (regalia-kms-d9): missing -> written; a node that already holds another record is not overwritten
            require(held is None or held == digest_of(envelope), "this node already holds another owner-authorization record "
                    "(%s...): --adopt only records one for a node that holds none. Nothing was changed" % (held or "")[:16])
            kept = _ownerauth_replace(directory, digest_of(envelope), untrusted)
            return "the TPM's owner authorization is %s's envelope value; the node now holds this record%s" % (
                node_id, " (the untrustworthy file it replaced is kept as %s)" % kept if kept else "")
        on = ("the node holds this record" if held == digest_of(envelope) else "the node holds NO record of it (--adopt)"
              if held is None else "but the node holds ANOTHER record (%s...)" % held[:16])
        return "the TPM's owner authorization is %s's envelope value; %s" % (node_id, on)
    ownerauth.set_owner(auth, ek_name or enrolled_ek_name(directory, node_id), tcti, run)
    _ownerauth_replace(directory, digest_of(envelope), untrusted)
    return "the TPM's owner authorization is set to %s's envelope value, and answers to it; keep the envelope, never the value" % node_id


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -Es -m deploy.baremetal.enrol", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="make this host's keys and print its identity bundle")
    p.add_argument("--node-id", required=True)
    p.add_argument("--enrol-dir", default=ENROL_DIR)
    p.add_argument("--wg-service-key", default=WG_SERVICE_KEY)
    p.add_argument("--pkcs11-module", default=OPENSC_MODULE, help="the PKCS#11 module that reads the SmartCard-HSM's serial")
    p.add_argument("--system-pub", required=True, help="the system-phase PCR key's public half (PEM): the signing key is usable "
                   "only under PCR 11 policies it signed")
    o = sub.add_parser("ownerauth", help="set this TPM's owner authorization from the node's envelope, on standard input (#242)")
    o.add_argument("--node-id", required=True)
    o.add_argument("--root-key", required=True, help="the membership root's public key, 64 hex: the record is verified under it")
    o.add_argument("--record", required=True, help="the ceremony's ownerauth.record.json")
    o.add_argument("--check", action="store_true", help="change nothing: prove the TPM's owner authorization is this envelope's")
    o.add_argument("--adopt", action="store_true", help="with --check: record that this node is on this record (a node "
                   "set up before the node held one; one way)")
    o.add_argument("--rotate-from", metavar="OLD_RECORD.json", help="rotate a SET owner authorization: the record of the value "
                   "the TPM holds now; standard input carries that current value, then the new one (of --record)")
    o.add_argument("--enrol-dir", default=ENROL_DIR, help="the enrolment directory: the EK `init` recorded salts the session")
    g = sub.add_parser("challenge", help="(the root's side, no TPM) a credential to the bundle's EK and AK, for `activate`")
    g.add_argument("--bundle", required=True)
    g.add_argument("--out", required=True, help="the credential, to carry to the node")
    g.add_argument("--keep", required=True, help="what the root's machine keeps: the secret's SHA-256, never the secret")
    a = sub.add_parser("activate", help="(on the node, root) the secret its TPM releases for the root's credential, and its AK's "
                       "quote of this node's identity bound to it (#399)")
    a.add_argument("--credential", required=True)
    a.add_argument("--directory", default=ENROL_DIR, help="this node's enrolment directory (its bundle.json is what is quoted)")
    a.add_argument("--out", required=True, help="the activation, to carry back to the root's machine (written once, never replaced)")
    e = sub.add_parser("entry", help="(the root's side, no TPM) check a bundle and print the node's v4 identity fields")
    e.add_argument("--bundle", required=True)
    e.add_argument("--system-pub", required=True, help="the root's own copy of the system-phase PCR key's public half (PEM)")
    e.add_argument("--keep", required=True, help="the file `challenge` kept")
    e.add_argument("--activation", required=True, help="the file `activate` wrote on the node")
    c = sub.add_parser("check", help="check the root-signed manifest against this host, writing nothing")
    c.add_argument("--manifest", required=True, help="the root-signed epoch-1 envelope, or a JSON list of the "
                   "envelopes from epoch 1 to the one that first names this host")
    c.add_argument("--root-key", required=True, help="the membership root's public key, 64 hex")
    c.add_argument("--measurements", required=True, help="the measurements document the manifest commits to")
    c.add_argument("--enrol-dir", default=ENROL_DIR)
    c.add_argument("--replace", metavar="OLD_NODE_ID", help="this host replaces that node (#76): the manifest must say so")
    k = sub.add_parser("commit", help="enrol this host's trust anchors from the checked manifest chain")
    k.add_argument("--manifest", required=True, help="the root-signed envelope, or the JSON list of envelopes from epoch 1")
    k.add_argument("--root-key", required=True, help="the membership root's public key, 64 hex")
    k.add_argument("--measurements", required=True, help="the measurements document the manifest commits to")
    k.add_argument("--site", required=True, help="this host's site configuration (with boot_mesh and service_mesh)")
    k.add_argument("--example", default=os.path.join(PACKAGE_ROOT, "deploy", "baremetal", "node.example.json"),
                   help="the node configuration this enrolment starts from (default: the shipped example)")
    k.add_argument("--image", required=True, help="the signed boot image (UKI) on the ESP")
    k.add_argument("--image-record", required=True, help="its signed record (uki.py sign)")
    k.add_argument("--initrd-pub", required=True, help="the initrd-phase PCR key's public half: the sealed credentials are bound to it")
    k.add_argument("--system-pub", required=True, help="the system-phase PCR key's public half")
    k.add_argument("--secure-boot-cert", required=True, help="the Secure Boot certificate the record names")
    k.add_argument("--esp", required=True, help="the ESP's mount point: the sealed credentials go to ESP/loader/credentials")
    k.add_argument("--device", default=None, help="root LUKS2 device (/dev/disk/by-uuid/<luks_uuid>; default: detected from /dev/mapper/root)")
    k.add_argument("--enrol-dir", default=ENROL_DIR)
    k.add_argument("--replace", metavar="OLD_NODE_ID", help="this host replaces that node (#76): the manifest must say so")
    ownerauth.add_arguments(k)
    k.add_argument("--bootstrap", action="store_true", help="the network has issued no heartbeat yet: start the counter at 0 "
                   "if no reachable peer holds one")
    h = sub.add_parser("_first-heartbeat", help=argparse.SUPPRESS)
    h.add_argument("--config", required=True)
    h.add_argument("--bootstrap", action="store_true")
    h.add_argument("--ownerauth-fd", type=int, help=argparse.SUPPRESS)     # commit's memfd (_owner_fd): commit verified it
    h.add_argument("--probe", action="store_true", help=argparse.SUPPRESS)  # #419: fetch only; commit verifies and defines
    q = sub.add_parser("paths", help="the peers' AKs and this node's LUKS path from each peer; then local.bin goes")
    q.add_argument("--esp", required=True, help="the ESP's mount point (the sealed unlock-local credential is read from it)")
    q.add_argument("--device", default=None, help="root LUKS2 device (/dev/disk/by-uuid/<luks_uuid>; default: read from ESP regalia.site.cred)")
    q.add_argument("--enrol-dir", default=ENROL_DIR)
    v = sub.add_parser("verify-record", help="check an enrolment record against the root-signed chain (no TPM needed)")
    v.add_argument("--record", required=True)
    v.add_argument("--manifest", required=True, help="the root-signed envelope, or the JSON list of envelopes from epoch 1")
    v.add_argument("--root-key", required=True, help="the membership root's public key, 64 hex")
    r = sub.add_parser("rerender-site", help="re-render node.json time_servers, chrony.conf and resolv.conf from a new site file")
    r.add_argument("--site", required=True, help="this host's new site configuration")
    t = sub.add_parser("etcd", help="(root, after commit) the files etcd starts on, where commit did not make them: the four "
                   "under the single-node profile, a multi-node member's half")
    t.add_argument("--renew", action="store_true", help="make a new peer key, certificate and configuration in place of "
                   "this enrolment's (the single-node one for now; a multi-node member's renewal is not built yet)")
    t.add_argument("--enrol-dir", default=ENROL_DIR)
    rd = sub.add_parser("render", help="(root, after every member has committed) the multi-node member's trusted bundle and "
                   "configuration, from the owner's file of the members' (certificate, binding) pairs and the measured "
                   "round trip; the bundle first, the configuration last")
    rd.add_argument("--pairs", required=True, help="the owner's file: one (certificate, binding) pair per member, as read "
                   "from the members' disks and journals (regalia.etcd-pairs/v1)")
    rd.add_argument("--rtt", required=True, type=int, help="the worst measured p99 round trip between two sites, in "
                   "milliseconds; at most 500, above which it is a commissioning failure: refused, not tuned around")
    rd.add_argument("--enrol-dir", default=ENROL_DIR)
    x = sub.add_parser("_aks", help=argparse.SUPPRESS)
    x.add_argument("--config", required=True)
    a = sub.add_parser("_anchor", help=argparse.SUPPRESS)
    a.add_argument("--config", required=True)
    a.add_argument("--chain", required=True, choices=["-"], help="always -: the chain comes on standard input")
    a.add_argument("--ownerauth-fd", type=int, help=argparse.SUPPRESS)     # commit's memfd (_owner_fd): commit verified it
    args = ap.parse_args(argv)
    if args.command == "rerender-site":
        if os.geteuid() != 0:
            print("REFUSED: enrolment runs as root, at the host's console", file=sys.stderr)
            return 2
        try:
            from deploy.baremetal import sitecfg
            site = sitecfg.load(args.site)
            result = rerender_site(site)
        except (Refused, membership.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        resolv_status = "removed" if result["resolv"] is None else "written"
        print("RERENDERED from site %s: %s, %s, %s (%s)" % (
            result["site"], stored(NODE_JSON), stored(CHRONY_CONF), stored(RESOLV_CONF), resolv_status))
        return 0
    if args.command == "etcd":
        if os.geteuid() != 0:
            print("REFUSED: enrolment runs as root, at the host's console", file=sys.stderr)
            return 2
        try:
            etcd_again(args.enrol_dir, renew=args.renew)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        return 0
    if args.command == "render":
        if os.geteuid() != 0:
            print("REFUSED: enrolment runs as root, at the host's console", file=sys.stderr)
            return 2
        try:
            render_again(args.enrol_dir, args.pairs, args.rtt)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        return 0
    if args.command == "ownerauth":
        try:
            ownerauth.measured_once()             # the value stays off the TPM bus only on measured tools (#414)
            print(set_ownerauth(args.node_id, args.root_key, args.record, sys.stdin.buffer, check=args.check, directory=args.enrol_dir,
                                rotate_from=args.rotate_from, adopt=args.adopt))
        except (Refused, membership.Refused, OSError, ValueError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        return 0
    if args.command == "verify-record":
        try:
            with open(args.record, "rb") as f:
                document = membership.load(f.read(membership.MAX_BYTES + 1))
            with open(args.manifest, "rb") as f:
                chain = membership.load(f.read(membership.MAX_CHAIN_BYTES + 1), membership.MAX_CHAIN_BYTES)
            facts = verify_record(document, chain, args.root_key)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        record = document["record"]
        # only what was checked: the quote's PCR VALUES are not in it (only their digest), so the record's expected PCR 12
        # is the record's claim, not something this verification shows
        print("VERIFIED: node %s enrolled on epoch %d (manifest %s); the record is signed by its AK %s, the manifest's, under its "
              "EK, in a quote over PCRs %s (TPM reset count %d)"
              % (record["node_id"], record["epoch"], record["manifest_digest"][:16], facts["ak_name"][:20],
                 ",".join(str(p) for p in facts["pcrs"]), facts["reset_count"]))
        return 0
    if args.command == "_aks":                       # run by paths, as regalia-sync
        try:
            results = enrol_aks(args.config)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        for peer, result in sorted(results.items()):
            print("AK %s %s" % (peer, " ".join(str(result).split())))
        return 0
    if args.command == "paths":
        if os.geteuid() != 0:
            print("REFUSED: enrolment runs as root, at the host's console", file=sys.stderr)
            return 2

        def recovery():
            # the recovery key from the console only: never argv, the environment, a pipe, a file or the journal
            return console_key("The recovery key of this host's root volume (from its card; not shown): ")
        try:
            missing = enrol_paths(args.enrol_dir, args.esp, recovery, args.device)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, EOFError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        return 3 if missing else 0
    if args.command == "_first-heartbeat" and args.probe:   # run by commit, as regalia-sync (#419): fetch, never define
        try:
            envelopes, failures = probe_heartbeats(args.config)
        except (Refused, membership.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        print("PROBE %s" % membership.canonical({"envelopes": envelopes, "failures": failures}).decode())
        return 0
    if args.command == "_first-heartbeat":           # run by commit, as regalia-sync
        try:
            owner_auth = None if args.ownerauth_fd is None else ownerauth.read_fd(args.ownerauth_fd)
            sequence, left = first_heartbeat(args.config, bootstrap=args.bootstrap, owner_auth=owner_auth)
        except (Refused, membership.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        print("FIRST-HEARTBEAT held -" if sequence is None else "FIRST-HEARTBEAT %d %s" % (sequence, "-" if left is None else "%.0f" % left))
        return 0
    if args.command == "_anchor":                    # run by commit, as regalia-sync
        try:
            chain = membership.load(sys.stdin.buffer.read(membership.MAX_CHAIN_BYTES + 1), membership.MAX_CHAIN_BYTES)
            owner_auth = None if args.ownerauth_fd is None else ownerauth.read_fd(args.ownerauth_fd)
            epoch, digest = anchor_and_store(args.config, chain, owner_auth=owner_auth)
        except (Refused, membership.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        print("ANCHORED epoch %d digest %s" % (epoch, digest))
        return 0
    if args.command == "commit":
        if os.geteuid() != 0:
            print("REFUSED: enrolment runs as root, at the host's console", file=sys.stderr)
            return 2
        try:
            with open(args.manifest, "rb") as f:
                chain = membership.load(f.read())
            loaded = {}
            for name in ("measurements", "site", "example"):
                with open(getattr(args, name)) as f:
                    loaded[name] = json.load(f)
            # the envelope's value FIRST, on standard input (gpg asks for the card's PIN on the console and exits), judged
            # once the fingerprint is typed; then the fingerprint, at the terminal
            given = ownerauth.read_arguments(args)
            if given is not None:
                ownerauth.measured_once()         # the value stays off the TPM bus only on measured tools (#414)
            prompt = "The root key's SHA-256 fingerprint, read from the ceremony record (typed by hand): "
            if given is not None:
                typed = ownerauth.console(prompt)
                require(typed is not None, "no fingerprint was typed")
            else:
                require(sys.stdin.isatty(), "the root key's fingerprint is typed at the console; standard input is not a terminal")
                typed = input(prompt)
            boot = {"image": args.image, "record": args.image_record, "initrd_pub": args.initrd_pub, "system_pub": args.system_pub,
                    "secure_boot_cert": args.secure_boot_cert, "esp": args.esp, "device": args.device}
            commit(args.enrol_dir, chain, args.root_key, typed, loaded["measurements"], loaded["site"], loaded["example"], boot,
                   replace=args.replace, bootstrap=args.bootstrap, ownerauth_given=given)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, EOFError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            note = stopped_note(args.enrol_dir, args.esp)
            if note:
                print(note, file=sys.stderr)
            return 1
        return 0
    if args.command == "check":
        try:
            with open(args.manifest) as f:
                envelope = membership.load(f.read())
            with open(args.measurements) as f:
                document = json.load(f)
            # TYPED, from a terminal: piped from a file, the fingerprint would be a file again (D21.2)
            require(sys.stdin.isatty(), "the root key's fingerprint is typed at the console; standard input is not a terminal")
            typed = input("The root key's SHA-256 fingerprint, read from the ceremony record (typed by hand): ")
            manifest = check_manifest(args.enrol_dir, envelope, args.root_key, typed, document, args.replace)
        except (Refused, membership.Refused, OSError, ValueError, EOFError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        print("OK: the manifest (epoch %d, %s) is root-signed by the key whose fingerprint was typed, names this host "
              "as its bundle says, and commits to these measurements. Nothing was written." % (manifest["epoch"],
              membership.digest(manifest)[:16]))
        note = signing_note(args.enrol_dir, manifest)
        if note:
            print(note)
        return 0
    if args.command == "challenge":
        try:
            with open(args.bundle, "rb") as f:
                credential, keep = challenge(membership.load(f.read(membership.MAX_BYTES + 1)))
            for path, data in ((args.out, credential), (args.keep, json.dumps(keep, sort_keys=True).encode())):
                with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(data)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        print("WRITTEN: the credential %s (to the node: enrol activate) and the kept hash %s" % (args.out, args.keep))
        return 0
    if args.command == "activate":
        try:
            _safe_directory(args.directory)                      # root's, 0700, trusted ancestors: what is quoted is the node's own
            with open(os.path.join(args.directory, "bundle.json"), "rb") as f:
                bundle = membership.load(f.read(membership.MAX_BYTES + 1))
            with open(args.credential, "rb") as f:
                done = activate(f.read(4096), bundle)
            with open(os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), "w") as f:
                f.write(json.dumps(done, sort_keys=True) + "\n")
            print("WRITTEN: the activation %s (to the root's machine, beside the kept challenge). PCR 7 %s, PCR 11 %s, as booted now"
                  % (args.out, done["pcr_values"]["7"], done["pcr_values"]["11"]))
        except (Refused, membership.Refused, attest.Refused, OSError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        return 0
    if args.command == "entry":
        try:
            with open(args.bundle, "rb") as f:
                document = membership.load(f.read(membership.MAX_BYTES + 1))
            with open(args.keep, "rb") as f:
                keep = membership.load(f.read(4096))
            with open(args.activation, "rb") as f:
                activation = membership.load(f.read(65536))
            with open(args.system_pub, "rb") as f:
                got, pcrs = proven_entry(document, f.read(65536), keep, activation)
            print(json.dumps(got, indent=1, sort_keys=True))
            print("quoted at activation (informational; the genesis judges them): PCR 7 %s, PCR 11 %s" % (pcrs["7"], pcrs["11"]), file=sys.stderr)
        except (Refused, membership.Refused, attest.Refused, OSError, ValueError, KeyError, TypeError) as error:
            print("REFUSED: %s" % error, file=sys.stderr)
            return 1
        return 0
    if os.geteuid() != 0:
        print("REFUSED: enrolment runs as root, at the host's console", file=sys.stderr)
        return 2
    try:
        with open(args.system_pub, "rb") as f:
            init(args.node_id, f.read(65536), args.enrol_dir, args.wg_service_key, module=args.pkcs11_module)
    except (Refused, attest.Refused, OSError, ValueError) as error:       # json.JSONDecodeError is a ValueError
        print("REFUSED: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
