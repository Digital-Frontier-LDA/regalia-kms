#!/usr/bin/env python3
"""The boot image of a KMS host: one unified kernel image (UKI), built the same on any machine, with a
record of what it will measure, and signed in a separate step by keys that are on no host (#57).

    python3 -Es -m deploy.baremetal.uki build   INPUTS --name NAME --out DIR
    python3 -Es -m deploy.baremetal.uki sign    INPUTS --record DIR/NAME.record.json --second-record OTHER/NAME.record.json --out DIR
                                            --initrd-key K --initrd-cert C --system-key K --system-cert C
                                            --secure-boot-key K --secure-boot-cert C [--key-source file|engine:pkcs11]
                                            (a TEST key — a certificate whose CN says TEST — signs only the staging
                                             variant: regalia.staging=1 on the measured command line and "variant": "staging" in the /usr
                                             record; a production build is refused at signing, before anything is written)
                                            [--usr usr.erofs --usr-verity usr.verity]
                                            (a production build: also writes NAME.manifest.json, the set's production marker)
    python3 -Es -m deploy.baremetal.uki verify  --image IMAGE --record RECORD --initrd-pub P --system-pub P --secure-boot-cert C
    python3 -Es -m deploy.baremetal.uki set     --record RECORD --label LABEL --tpm-firmware-version HEX --pcrs FILE
                                            --esp ROOT [--credentials-record OUT]
    python3 -Es -m deploy.baremetal.uki initrd-review --initrd INITRD [--initrd-inventory FILE]   (the review build records, #198)
    python3 -Es -m deploy.baremetal.uki initrd-inventory --initrd INITRD [--root /]                (its inventory, to read in a PR)

    build, sign and verify take --initrd-inventory FILE (default deploy/baremetal/initrd/initrd-inventory.txt);
    build also takes --unlock-client FILE, the client the build compiled, which the image's must be

    INPUTS: --linux VMLINUZ --initrd INITRD [--microcode FILE] --cmdline FILE --os-release FILE
            --uname VERSION --stub LINUX-STUB --pcrpkey SYSTEM-KEY.pub --initrd-build INITRD-BUILD.json
            --usr-record ROOTFS-BUILD.json
            (the initrd and its build record from deploy/baremetal/initrd/build-initrd.sh, #248; the /usr image's
            record from deploy/baremetal/image/build-rootfs.sh, #61)

THE /usr IT RUNS (#61, the dm-verity design). The image's command line is --cmdline's words followed by three this
tool adds from --usr-record's "usr": `root=tmpfs usrhash=<root hash> systemd.verity_usr_options=panic-on-corruption`, and
the /var mount (VAR_MOUNT: the LUKS2 volume, mounted by the initrd, #61 K61V-4).
The initrd's systemd-veritysetup-generator opens /usr from the partition pair the root hash names (its PARTUUIDs are
the hash's halves), every block read is checked against it, and a block that fails stops the host. --cmdline may give
none of the four, nor anything else that says where /usr, / or /var come from: they come from the record and this tool or not
at all.
The command line is a measured section, so the root hash is in PCR 11: another /usr is another PCR 11. The record
names it ("usr_roothash") and `set` puts it in the measurement set (attest.USR_KEY), for the installer to check.

WHAT IS MEASURED. systemd-stub extends PCR 11 with every section of the image it boots, in a fixed order,
and systemd then extends it with the name of each boot phase. So one image has one PCR 11 value in the
initrd (phase path `enter-initrd`), where a host asks a peer for its disk, and another once booted
(`enter-initrd:leave-initrd:sysinit:ready`), where it asks for a lease. `build` writes both into the
RECORD; they are what the measurement document's per-phase set holds (`set` prints that set;
attest.py, "PCR VALUES PER BOOT PHASE"). The values are computed here from the bytes of the built
image and must equal what this machine's systemd-measure says, or nothing is written: a systemd that
measures differently from this code is found at build time, not by a host that does not come back.

build   runs `ukify build` with no key, reads the image back, and requires every measured section to be
        the input it was given, byte for byte. ukify is deterministic (measured on 257: the same inputs
        give the same file), so the record's `unsigned_sha256` is what a second builder must also get.
        The image may hold only the sections this tool knows how to measure; any other is refused.
sign    refuses a record whose initrd review did not pass (#198). It
        takes TWO records of the same image built on two machines, which must be identical: one builder
        alone decides nothing. It copies every input into its private work directory ONCE and builds only
        from those copies, so no input can change between the builds it makes. It then builds the image
        again from the same inputs, which must hash to the record's values and hold the command line and the
        sections the record states (the comparison `verify` makes), before any key is used; signs the
        initrd-phase PCR 11 with one key and the booted-phase PCR 11 with another (two keys, so a secret
        sealed for the booted system does not open in the initrd); checks both signatures itself with
        OpenSSL against the policy it computed; attaches them (.pcrsig); requires EVERY section (the
        stub's code as well as the measured ones) to be unchanged apart from the added .pcrsig; then signs
        the file for Secure Boot, checks that, and requires every section unchanged by it.
        The key options take files, or with --key-source engine:pkcs11 the PKCS#11 URIs of keys in a
        token (the certificates are always files). A URI must name the card and the key: serial=, token=,
        object= or id=, and type=private, and nothing else (no query, no module path). No option takes
        a PIN, and a PIN in a URI is refused. WHO ASKS FOR THE PIN: systemd-measure asks through systemd's
        own password prompt (and keeps it in the user keyring as "measure-private-key-pin", which this
        tool purges after each signature; an inherited $CREDENTIALS_DIRECTORY is removed so the PIN cannot
        come in as a credential); sbsign asks through OpenSSL's engine. Three prompts in all.
        ONE CARD ATTACHED: the engine loads its PKCS#11 module, which enumerates EVERY slot before any
        login, and this tool cannot list them itself (it does not know the module). serial= in the URI is
        what selects the card, but a session with other cards attached exposes them to every load: the
        signing session attaches the signing HSM alone (a ceremony step, regalia#554).
        THE PRODUCTION MARKER (regalia-kms-3nct): with --usr and --usr-verity, the two /usr image files that
        --usr-record names, it also writes NAME.manifest.json, the marker install-host.sh requires (--manifest):
        "test_only": false, "variant": "production", and the sha256 of the five files that script installs, by
        their own names (so they keep them): the two images, the /usr record, NAME.efi and NAME.signed.json.
        Refused before any key is used: a TEST certificate, a set that is not the production variant, or an image
        that is not the record's. Nothing signs the marker: it says which files belong together, not who made them.
verify  what a host's operator runs before installing an image: its measured sections AND the stub's
        sections are the record's, its two PCR signatures verify under the keys the record names, for the
        PCR 11 the record predicts, and its Secure Boot signature verifies under the certificate the
        record names (required: the stub is not in PCR 11, and only that signature covers it).

THE KEYS. Three RSA-2048 keys: the two PCR keys and the Secure Boot key, each different from the others
(refused otherwise). RSA because systemd seals only to an RSA key (systemd-measure itself would sign
with an EC key, and nothing could use the result); 2048 because the host's TPM has to load the public
key, and that is the size every TPM 2.0 has. The public half of the SYSTEM key is a section of the image
(.pcrpkey) and so is itself measured: it is an input of `build`. The initrd-phase key's public half is
given where the initrd's secret is sealed (unlock.seal_local).

THE INITRD'S REVIEW (#198, KERNEL-UPDATE.md step 2.2a). `build` unpacks the initrd it measures and
records whether it opens the root disk only through the unlock client (the rules are above
review_initrd); `sign` refuses a record whose review did not pass, and runs the review again on its own
copy; `verify` runs it again on the image's .initrd section.

The build checks the kernel, optional microcode and EFI stub against boot-inputs.json.
It takes these files as inputs and does not fetch them, build the initrd, or install anything. The command-line check is a short refusal list
(disk-unlock words, debug shells), not a review. Whether a real machine measures what the record says is
shown on a software TPM by e2e/uki-build.sh (the same sections replayed) and has not been shown by a
boot. Nothing here has run with a hardware token.
"""
import argparse
import base64
import contextlib
import errno
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile

from deploy.baremetal import attest, bootpins, debverify, espcreds, keyfd, membership, p11uri

Refused, require = membership.Refused, membership.require

SCHEMA = "regalia.uki-build/v1"
PINNED_SCHEMA = "regalia.uki-build/v2"
# systemd-stub measures these sections into PCR 11, in this order, each as its name (".linux\0") then its
# content (systemd 257: src/fundamental/uki.h; .pcrsig is the one section left out). OURS are the ones a
# KMS host's image may hold; an image with any of the others is refused rather than measured by guess.
ORDER = ("linux", "osrel", "cmdline", "initrd", "ucode", "splash", "dtb", "uname", "sbat", "pcrpkey", "profile", "dtbauto", "hwids")
OURS = ("linux", "osrel", "cmdline", "initrd", "ucode", "uname", "sbat", "pcrpkey")
STUB_SECTIONS = (".text", ".rodata", ".data", ".reloc", ".sdmagic")
PHASE_PATHS = {"initrd": "enter-initrd", "system": "enter-initrd:leave-initrd:sysinit:ready"}
assert tuple(PHASE_PATHS) == attest.PHASES
KEY_BITS = 2048
KEY_SOURCES = ("file", "engine:pkcs11", "fd")      # fd: the offline keys from offline-keys.py (ADR-0002 D28, keyfd.py)
MAX_IMAGE = 512 * 1024 * 1024
# Words that have no place on a KMS host's command line. NOT a review: it catches the obvious.
#   rd.luks*, luks*   every form, rd.luks=0 included: the root volume is opened by the unit regalia-cryptsetup-generator
#                     writes, and no command-line word may change how
#   rd.break, rd.shell, systemd.debug_shell, init=, systemd.unit=, emergency, rescue, single
#                     a shell or another target before the disk is judged (also dracut's older
#                     spellings rdbreak and rdshell, which its getarg still reads)
#   root=UUID=…, root=PARTUUID=…   names ONE host's disk, so the image would be per host (/ is a tmpfs, root=tmpfs,
#                     a required word below; /usr is found by usrhash= and /var by its GPT label)
#   roothash=, systemd.verity=, systemd.verity_root_*=, systemd.verity_usr_data=, systemd.verity_usr_hash=,
#   mount.usr=, mount.usrfstype=, mount.usrflags=
#                     anything that turns the verity generator off or says where / or /usr come from other than the
#                     one usrhash= (#61): systemd.verity=no would leave /usr unopened, mount.usr= would mount another
#                     /usr unverified, and _data=/_hash= would point the generator at other partitions
CMDLINE_REFUSED = (r"(rd\.)?luks(\.[a-z0-9_.-]+)?(=.*)?", r"rd\.?break(=.*)?", r"rd\.?shell(=.*)?", r"(rd\.)?systemd\.debug[-_]shell(=.*)?",
                   r"(rd)?init=.*", r"(rd\.)?systemd\.unit=.*", r"emergency", r"rescue", r"single", r"[sS1]", r"-b",
                   r"root=(UUID|PARTUUID|LABEL|PARTLABEL)=.*",
                   r"(rd\.)?roothash=.*", r"(rd\.)?systemd\.verity=.*", r"(rd\.)?systemd\.verity[-_]root[-_](data|hash|options)=.*",
                   r"(rd\.)?systemd\.verity[-_]usr[-_](data|hash)=.*", r"(rd\.)?mount\.usr(fstype|flags)?=.*",
                   # root=tmpfs is a writable tmpfs (#722 review): another filesystem type for it, or a read-only mount option
                   r"rootfstype=.*", r"rootflags=(.*,)?ro(,.*)?",
                   # regalia-kms-dc7 G1: systemd.setenv= (and direct SYSTEMD_*= PID 1 env assignments) can feed
                   # SYSTEMD_EFI_OPTIONS to fstab-generator (systemd v257.13 src/core/manager.c#L3792-L3806;
                   # src/basic/proc-cmdline.c#L191-L224)
                   r"(rd\.)?systemd\.setenv(=.*)?", r"SYSTEMD_[A-Za-z0-9_]*=.*")
# ... except the forms that turn a shell OFF, which a KMS host's image should carry (rd.shell=0).
CMDLINE_HARDENING = r"(rd\.shell|(rd\.)?systemd\.debug[-_]shell)=(0|no|false|off)"
# Words the command line MUST carry. systemd.import_credentials=no: systemd in the initrd would otherwise
# import every credential on the ESP by name, and a credential named after a unit drop-in, a tmpfiles line
# or another unit changes what the initrd does (#66). The unlock units load the node's credentials by
# absolute path instead. A later image that dropped the word would quietly give that back.
# The words are compared as systemd compares a key: "-" and "_" are the same (proc_cmdline_key_streq), and
# an "rd." form applies in the initrd; any other spelling of the key beside the required word is refused,
# since the LAST value wins. WHAT ELSE CAN ADD WORDS on a host: signed addons (*.addon.efi) and, per
# systemd-stub's documentation, an SMBIOS type 11 io.systemd.stub.kernel-cmdline-extra. Both are measured
# into PCR 12, which the peers attest (#218), and `set --esp` refuses an ESP that holds addons at all.
# In addition (regalia-kms-dc7 G1), _ukify prepends a deterministic cpio segment carrying a byte-for-byte
# copy of .cmdline at /usr/lib/regalia/cmdline into .initrd; the initrd refuses the boot before root attach
# unless /proc/cmdline matches that baked copy (allowing at most one trailing newline) and /etc/fstab has
# no non-comment lines.
# init_on_free=1 and init_on_alloc=1: the kernel zeroes every page when it is freed and when it is handed
# out (#221). The pre-root unlock client holds the local half, the boot session's RSA key and the volume's
# key through the initrd phase; Go cannot erase crypto/rsa's internal copy of the key, and the Go runtime
# does not clear memory it frees. With these words nothing the client held survives the process in RAM
# the booted system can reuse. The boot test checks the kernel actually enabled them (its boot log), since
# a kernel built without the options ignores the words.
# rd.shell=0 and rd.emergency=reboot: a boot whose unlock fails (peers refuse the disk, as they do for a
# retired image) reaches dracut's emergency path, which then reboots rather than offering a shell. A shell
# in the initrd could extend PCR 11 by hand to the booted phase, the value that authorizes writes to the
# TPM anchor (#242). The root device's own wait must not time out into that path while the recovery-key
# prompt is up; that timeout is set on the root's entry alone (#70), never as systemd's default, which
# the booted system would also apply to every other device.
# rootflags=x-systemd.device-timeout=0: /sysroot's wait for /dev/mapper/root, the volume the console's
# recovery key or the unlock client opens, is infinite (fstab-generator writes it from rootflags= as
# JobRunningTimeoutSec=infinity on that device; 0 is infinity). Without it systemd's default 90 s would end
# in emergency, and so in a reboot, under an operator still typing (#70). The partition's own wait is
# infinite too, by the drop-in regalia-cryptsetup-generator writes for its device unit. rootflags= is compared as ONE key: an image that needs other
# root mount flags puts them in this same word, comma-separated.
# UNDER root=tmpfs (#61) / is a tmpfs, which waits for no device, so rootflags= no longer bounds anything and is no
# longer required (a word that carries it is harmless: fstab-generator passes x-systemd.* to no filesystem). The volume
# the recovery key or the client opens is /var now, and VAR_MOUNT below carries its wait.
# root=tmpfs and systemd.verity_usr_options=panic-on-corruption (#61, the dm-verity design): / is a tmpfs, nothing on
# it survives a reboot, and everything that runs comes from the verity /usr; a /usr block that fails its hash halts the
# host rather than handing a program an I/O error and running on half-verified (systemd-veritysetup sets the option
# only when asked). With usrhash= (exactly one, 64 hex: cmdline_text) these three come from the /usr record, never
# from --cmdline (image_cmdline).
# VAR_MOUNT (#61 K61V-4): /var is the LUKS2 volume the initrd opens as /dev/mapper/root (the unit that
# regalia-cryptsetup-generator writes, 90regalia-unlock), mounted BY THE INITRD at /sysroot/var: systemd-fstab-generator reads
# systemd.mount-extra= in the initrd and, with x-initrd.mount, prefixes /sysroot and orders the mount before
# initrd-fs.target (systemd 257, src/fstab-generator: add_mounts_from_cmdline, mount_in_initrd). So PID 1 starts with
# /var there: the machine ID kept on it (etc-inventory.txt [boot]) is read before any unit. After switch-root the
# same word is the system's var.mount. x-systemd.device-timeout=0: the wait for the volume is infinite, as the root's
# was (#70: the operator may still be typing the recovery key); nodev,nosuid: nothing on the per-host volume is a
# device node or a set-uid program. The same word on every host: nothing in it names a disk. Any other
# systemd.mount-extra= is refused (by key, below): one naming /usr would mount another /usr, unverified.
VAR_MOUNT = "systemd.mount-extra=/dev/mapper/root:/var:ext4:x-initrd.mount,x-systemd.device-timeout=0,nodev,nosuid,noexec"
CMDLINE_REQUIRED = ("systemd.import_credentials=no", "init_on_free=1", "init_on_alloc=1", "rd.shell=0", "rd.emergency=reboot",
                    "root=tmpfs", "systemd.verity_usr_options=panic-on-corruption", VAR_MOUNT)
# the words image_cmdline adds, and --cmdline may not give (compared by key)
VERITY_WORDS = ("root=tmpfs", "usrhash=", "systemd.verity_usr_options=panic-on-corruption", VAR_MOUNT)


def _cmdline_key(word):
    """A command-line word's key as systemd compares it: "-" and "_" alike, without an "rd." prefix,
    case-folded (systemd's keys are case-sensitive; folding here only refuses more)."""
    key = word.split("=", 1)[0].casefold().replace("-", "_")
    return key[3:] if key.startswith("rd.") else key
TOOLS = {"ukify": "ukify", "measure": "/usr/lib/systemd/systemd-measure", "sbsign": "sbsign", "sbverify": "sbverify", "openssl": "openssl"}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit=MAX_IMAGE):
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    require(len(data) <= limit, "%s is larger than %d bytes" % (path, limit))
    return data


def sections(data):
    """The sections of a PE image as [(name, content)], content cut to its virtual size (what the stub
    measures). Refuses anything it would have to guess about."""
    require(len(data) >= 0x40 and data[:2] == b"MZ", "not a PE image (no MZ header)")
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    require(pe + 24 <= len(data) and data[pe:pe + 4] == b"PE\0\0", "not a PE image (no PE signature)")
    count, optional = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    table = pe + 24 + optional
    require(1 <= count <= 96 and table + 40 * count <= len(data), "the PE section table is not inside the file")
    # SizeOfImage, at offset 56 of the optional header (PE32 and PE32+ alike): every section must lie in it
    require(optional >= 60, "the PE optional header is too short to say how large the image is")
    size_of_image = struct.unpack_from("<I", data, pe + 24 + 56)[0]
    out, seen, spans = [], set(), []
    for i in range(count):
        entry = table + 40 * i
        raw_name = data[entry:entry + 8].rstrip(b"\0")
        require(re.fullmatch(rb"\.[a-z]{1,7}", raw_name) is not None, "section %d has the name %r" % (i, raw_name))
        name = raw_name.decode("ascii")
        virtual_size, address, raw_size, pointer = struct.unpack_from("<IIII", data, entry + 8)
        require(name not in seen, "the image has two %s sections" % name)
        seen.add(name)
        # where the loader puts it: inside the image, overlapping no other section
        require(address + virtual_size <= size_of_image, "section %s lies beyond the image's size" % name)
        require(all(address + virtual_size <= a or b <= address for a, b in spans), "section %s overlaps another in memory" % name)
        spans.append((address, address + max(virtual_size, 1)))
        # a virtual size above the raw size would be padded with zeros in memory; ukify never writes one
        require(virtual_size <= raw_size and pointer + raw_size <= len(data), "section %s is not inside the file" % name)
        out.append((name, data[pointer:pointer + virtual_size]))
    return out


def measured(data):
    """{section name without the dot: content} for the measured sections, refusing an image that holds a
    section this tool does not measure or does not know."""
    found = dict(sections(data))
    unknown = sorted(n for n in found if n[1:] not in OURS and n not in STUB_SECTIONS and n != ".pcrsig")
    require(not unknown, "the image has sections a KMS host's image does not hold: %s" % ", ".join(unknown))
    for needed in ("linux", "initrd", "cmdline", "osrel", "uname", "sbat"):
        require("." + needed in found, "the image has no .%s section" % needed)
    return {name: found["." + name] for name in ORDER if "." + name in found}


def pcr11(parts, phase_path):
    """PCR 11 (SHA-256) after systemd-stub measured `parts` and systemd passed the phases of `phase_path`."""
    value = bytes(32)
    for name in ORDER:
        if name in parts:
            value = hashlib.sha256(value + hashlib.sha256(b"." + name.encode() + b"\0").digest()).digest()
            value = hashlib.sha256(value + hashlib.sha256(parts[name]).digest()).digest()
    for phase in phase_path.split(":"):
        value = hashlib.sha256(value + hashlib.sha256(phase.encode()).digest()).digest()
    return value.hex()


def policy_digest(pcr11_hex):
    """The TPM2 policy digest of PolicyPCR(SHA-256 bank, PCR 11 = value): what the PCR key signs ("pol")."""
    select = struct.pack(">IHB", 1, 0x000b, 3) + bytes([0x00, 0x08, 0x00])           # one bank, PCR 11
    return hashlib.sha256(bytes(32) + struct.pack(">I", 0x0000017f) + select + hashlib.sha256(bytes.fromhex(pcr11_hex)).digest()).hexdigest()


def _clean_env():
    """The environment systemd-measure runs in: no inherited $CREDENTIALS_DIRECTORY, through which its
    password prompt would take a PIN nobody typed."""
    return {k: v for k, v in os.environ.items() if k not in ("CREDENTIALS_DIRECTORY", "ENCRYPTED_CREDENTIALS_DIRECTORY")}


def _purge_pin(run):
    """systemd-measure keeps the PIN it asked for in the user keyring, and asks with ACCEPT_CACHED: a PIN
    cached by anything else under this user would be used with no prompt. Purged BEFORE each signature
    and after it; a purge that fails is a refusal, so nobody believes a PIN gone that is not."""
    try:
        done = run(["keyctl", "purge", "user", "measure-private-key-pin"], capture_output=True)
    except OSError:
        return                                  # no keyctl: nothing could have been cached through it either
    require(done.returncode == 0, "keyctl could not purge the cached token PIN (measure-private-key-pin): %s"
            % (done.stderr or b"").decode("utf-8", "replace").strip()[-200:])


def _run(run, argv, what, **kw):
    try:
        done = run(argv, capture_output=True, **kw)
    except OSError as error:
        raise Refused("%s: cannot run %s (%s)" % (what, argv[0], error))
    require(done.returncode == 0, "%s failed: %s" % (what, (done.stderr or b"").decode("utf-8", "replace").strip()[-600:] or "no message"))
    return done.stdout


def public_key(pem, what, run=subprocess.run, tools=TOOLS):
    """(fingerprint, PKCS#1 DER) of an RSA public key or certificate in PEM. The fingerprint is systemd's
    `pkfp`: the SHA-256 of the PKCS#1 DER public key."""
    if b"BEGIN CERTIFICATE" in pem:
        pem = _run(run, [tools["openssl"], "x509", "-pubkey", "-noout"], "reading %s" % what, input=pem)
    text = _run(run, [tools["openssl"], "pkey", "-pubin", "-noout", "-text"], "reading %s" % what, input=pem).decode("ascii", "replace")
    bits = re.match(r"(RSA )?Public-Key: \((\d+) bit\)", text)
    require(bits is not None and "Modulus" in text, "%s is not an RSA public key: systemd seals only to RSA" % what)
    require(int(bits.group(2)) == KEY_BITS, "%s is RSA-%s; the keys are RSA-%d, the size every TPM 2.0 loads" % (what, bits.group(2), KEY_BITS))
    # a TPM loads an RSA public key with exponent 65537 only: another passes every check here and fails at the first
    # policy session (regalia-kms-95, #357); refused at build instead
    require(re.search(r"^Exponent: 65537 \(0x10001\)$", text, re.M) is not None, "%s's exponent is not 65537: a TPM loads no other" % what)
    der = _run(run, [tools["openssl"], "rsa", "-pubin", "-RSAPublicKey_out", "-outform", "der"], "reading %s" % what, input=pem)
    return sha256(der), pem


def certificate_subject(pem, what, run=subprocess.run, tools=TOOLS):
    """The certificate's subject, RFC 2253, as `openssl x509 -noout -subject -nameopt RFC2253` shows it: what
    the key calls itself. The staging build's TEST certificates say TEST in their CN ("CN=TEST …"); a file's name
    says nothing, and is read by no check in this module."""
    shown = _run(run, [tools["openssl"], "x509", "-noout", "-subject", "-nameopt", "RFC2253"], "reading the subject of %s" % what, input=pem)
    return shown.decode("ascii", "replace").strip().removeprefix("subject=").strip()


def cmdline_text(raw):
    """The kernel command line as the image will hold it: one line of printable ASCII, no word of the
    refusal list. A trailing newline would become part of the measured section, so it is cut here and the
    section is compared with the result."""
    try:
        text = raw.decode("ascii").rstrip("\n")
    except UnicodeDecodeError:
        raise Refused("the command line is not ASCII")
    require(text and re.fullmatch(r"[\x20-\x7e]+", text) is not None, "the command line must be one line of printable ASCII")
    # no quote and no backslash, before any word is read: systemd removes them when it reads the line (#722 review), so
    # "mount.usr=/dev/sda2" would pass every check below under one spelling and act under another (a /usr not
    # verified; a second value of a required word, which systemd takes as the last). The image's words are never quoted
    require(re.search(r"[\"'\\]", text) is None, "the command line holds a quote or a backslash: systemd unquotes the line it reads, "
            "so a quoted word would pass these checks and act as another; a KMS host's image quotes nothing")
    words = text.split()
    # root=tmpfs is a WRITABLE root: the initrd creates /usr in it, the mount point of the verity /usr's bind mount;
    # a bare ro makes it read-only and the mount point cannot be made (#722 review)
    require("ro" not in words, "the command line holds a bare 'ro': root=tmpfs must stay writable, the initrd makes /usr's mount point in it")
    for word in words:
        if re.fullmatch(CMDLINE_HARDENING, word):
            continue
        for pattern in CMDLINE_REFUSED:
            require(re.fullmatch(pattern, word) is None, "the command line holds %r, which a KMS host's image does not carry" % word)
    for needed in CMDLINE_REQUIRED:
        require(needed in words, "the command line does not carry %s, which every KMS host's image must" % needed)
        # ... and nothing that says otherwise: the kernel and systemd take the LAST value of a repeated word,
        # so a second systemd.import_credentials= (any value, the same one included) is refused
        key = _cmdline_key(needed)
        given = [w for w in words if _cmdline_key(w) == key]
        require(given == [needed], "the command line gives %s more than once or with another value or spelling (%s): it must say %s, once"
                % (needed.split("=", 1)[0], " ".join(given), needed))
    usrhash(text)
    return text


def usrhash(text):
    """The /usr root hash the command line names: exactly one usrhash=, 64 lowercase hex (#61). The generator would
    take the LAST of two, and a short or upper-case one names no partition pair the installer wrote."""
    given = [w for w in text.split() if _cmdline_key(w) == "usrhash"]
    require(len(given) == 1, "the command line must carry exactly one usrhash= (the /usr root hash, #61); it carries %d" % len(given))
    value = given[0].split("=", 1)[1] if "=" in given[0] else ""
    require(given[0] == "usrhash=" + value and attest.is_hex(value, 64), "the command line's %r is not usrhash=<64 lowercase hex>" % given[0])
    return value


ROOTFS_SCHEMA = "regalia.rootfs-build/v1"


def _uuid(half):
    return "-".join((half[0:8], half[8:12], half[12:16], half[16:20], half[20:32]))


def usr_roothash(raw):
    """The /usr root hash of build-rootfs.sh's record (rootfs-build.json, "usr"), checked as install-host.sh checks it:
    64 lowercase hex, and the two PARTUUIDs the installer writes are its halves (systemd-veritysetup-generator's
    convention), so the usrhash= built from it names the partitions the installer made. The record is unsigned: what
    binds it is the signed UKI's PCR 11 and the measurement set that names the hash."""
    try:
        record = membership.load(raw, limit=1024 * 1024)
    except (Refused, RecursionError, ValueError):
        raise Refused("--usr-record is not a JSON object (build-rootfs.sh's rootfs-build.json)")
    require(isinstance(record, dict) and record.get("schema") == ROOTFS_SCHEMA,
            "--usr-record is not a %s record (build-rootfs.sh's rootfs-build.json)" % ROOTFS_SCHEMA)
    usr = record.get("usr")
    require(isinstance(usr, dict), "--usr-record has no \"usr\": built before the /usr image (#61)?")
    roothash = usr.get("roothash")
    require(attest.is_hex(roothash, 64), "--usr-record's usr.roothash is not 64 lowercase hex")
    require(usr.get("usr_partuuid") == _uuid(roothash[:32]), "--usr-record's usr.usr_partuuid is not the root hash's first 128 bits")
    require(usr.get("usr_verity_partuuid") == _uuid(roothash[32:]), "--usr-record's usr.usr_verity_partuuid is not the root hash's last 128 bits")
    return roothash


def image_cmdline(cmdline_raw, usr_record_raw):
    """The image's command line: --cmdline's words, then root=tmpfs, usrhash=<the /usr record's root hash> and
    systemd.verity_usr_options=panic-on-corruption, all checked as one (cmdline_text). --cmdline giving any of the
    three keys itself is refused: they come from the record, never from a file beside it."""
    try:
        base = cmdline_raw.decode("ascii").rstrip("\n")
    except UnicodeDecodeError:
        raise Refused("the command line is not ASCII")
    keys = {_cmdline_key(w) for w in VERITY_WORDS}
    own = [w for w in base.split() if _cmdline_key(w) in keys]
    require(not own, "--cmdline gives %s: root=, usrhash=, systemd.verity_usr_options= and systemd.mount-extra= come from the /usr "
            "record (--usr-record) and this tool, never from --cmdline" % " ".join(own))
    roothash = usr_roothash(usr_record_raw)
    return cmdline_text(("%s root=tmpfs usrhash=%s systemd.verity_usr_options=panic-on-corruption %s" % (base, roothash, VAR_MOUNT)).encode("ascii"))


# ---- the initrd's review (#198): what the measured initrd does to open the root disk ----
#
# The image's initrd carries its own crypttab, command-line fragments, units and generators, and once a host
# has booted nothing on it shows what they were (#135). So they are read HERE, from the exact bytes that are
# measured, and the result goes into the record; `sign` refuses an image whose initrd did not pass.
#
# TWO LAYERS (#198; decided by regalia-kms-24 after d9's reads).
# 1. THE RULES, so that a refusal says why (KERNEL-UPDATE.md step 2.2a):
#   crypttab    etc/crypttab holds exactly the one generic line of the dracut module
#   cmdline.d   no fragment (etc/cmdline.d/*.conf, etc/cmdline) holds a word of the command line's refusal list
#   our files   the unlock client's units, enable links, the module's drop-ins and the boot mesh script are this
#               repository's; the client binary is the one the build compiled from this commit (required)
#   the path    no copy of our units elsewhere in systemd's search path, and no drop-in that applies to a unit
#               of the unlock path (per unit, every dash prefix, the template, the type-wide service.d,
#               socket.d, target.d, cryptsetup, sockets.target, the initrd targets) other than the module's
#   instructions  modprobe.d runs no install/remove command, sysctl.d pipes no core_pattern, tmpfiles.d
#               touches nothing at the unlock client's paths
#   outside     the unlock units and every script they run name no path outside the image: what they source,
#               execute or read is in the initrd, a runtime or kernel directory (/run, /proc, /sys, /dev,
#               /tmp), or a credential the stub unpacked from the ESP by its fixed name
#   links       a link that loops, or leads to nothing the image holds (other than a mask, /dev/null), in the
#               directories systemd, udev and dracut read
# 2. THE WHOLE IMAGE, PINNED. deploy/baremetal/initrd/initrd-inventory.txt lists EVERY entry of the unpacked
#   initrd (every cpio segment, the early microcode one included): its type, mode, owner, and its sha256 or
#   link target. Any entry added, removed or changed is refused, with a diff naming it. The initrd is built
#   once, on one machine (dracut is not reproducible), so this is the only check on what it holds; whatever
#   directory the next dodge uses is covered without anyone having thought of it. The list says where each
#   entry comes from, for whoever reads its diff: "ours" (this repository), "generated" (written by dracut:
#   the lines a reviewer reads), "package" (with the Debian package and version that owns it, from the
#   build machine's dpkg database). `uki initrd-inventory` writes it from a build; a dracut or distribution
#   update is a pull request whose diff is read. (Checking every "package" file against the archive-signed
#   .deb is a follow-up, required before the first production image.)
INITRD_REVIEW = "regalia.initrd-review/v5"
INITRD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "initrd")
INVENTORY = os.path.join(INITRD_DIR, "initrd-inventory.txt")
UNIT_DIR = "usr/lib/systemd/system"
UNLOCK_UNITS = ("regalia-boot-render.service", "regalia-unlock.service", "regalia-wg-boot.service")
UNLOCK_SCRIPTS = {"usr/lib/regalia/wg-boot": "wg-boot"}
UNLOCK_BINARIES = ("usr/bin/regalia-unlock",)
# The client's line in the inventory says "the binary this commit compiles", not a hash: its source is what is
# reviewed, and `build --unlock-client` (required) holds the image's client to the binary the build compiled.
# sign and verify hold it to the hash the record states, which two builders compiled alike.
COMPILED = "=compiled"
# The membership root the initrd trusts (#156, read by the client with membership.LoadRoot): canonical JSON, one
# key or, during a root rotation, a list. Its line in the inventory says "the root this build was given", not a
# hash: a deployment's root is not this repository's to pin. build --root-key gives it, and every review holds
# the initrd's file to it byte for byte; sign and verify hold it to the hash the record states.
ROOT_KEY_PATH = "usr/lib/regalia/root-key.json"
ROOT_KEY_MARK = "=root-key"
# Baked copy of the UKI's embedded .cmdline section (regalia-kms-dc7 G1), prepended to .initrd by _ukify
# as a deterministic uncompressed cpio segment and checked in the initrd against /proc/cmdline before root attach.
CMDLINE_PATH = "usr/lib/regalia/cmdline"
BOUND = {UNLOCK_BINARIES[0]: COMPILED, ROOT_KEY_PATH: ROOT_KEY_MARK}
# the client, a password agent beside systemd-cryptsetup (#70): enabled under cryptsetup.target
UNLOCK_ENABLED = {"etc/systemd/system/cryptsetup.target.wants/regalia-unlock.service": "/usr/lib/systemd/system/regalia-unlock.service"}
# the initrd cryptsetup generator (regalia-kms-dc7 Option C): symlink to the multi-call regalia-unlock binary,
# writing systemd-cryptsetup@root.service into generator.early from PCR-12-measured regalia.site.cred.
UNLOCK_GENERATORS = {"usr/lib/systemd/system-generators/regalia-cryptsetup-generator": "/usr/bin/regalia-unlock"}
# the module's drop-in (module-setup.sh writes exactly these bytes): the credential reset on every unit that
# takes credentials by name
RESET_DROPIN = ("99-regalia-no-credentials.conf", b"[Service]\nImportCredential=\nLoadCredential=\nLoadCredentialEncrypted=\n")
# The firewall's kernel modules, loaded by the initrd on every boot (regalia-kms-r1s.15). The image's /usr holds no
# kernel modules, so the host's ruleset (nftables.service, after switch-root) loads only with what is loaded already;
# before this, only the boot mesh (wg-boot, after the renderer) loaded them, and a boot whose mesh did not run (any
# boot before genesis) came up with no firewall and the KMS refused. Exactly these three, what the rendered ruleset
# needs (deploy/baremetal/firewall.py: ct state; the inet family is nf_tables'); module-setup.sh writes these bytes,
# and the review refuses an initrd without them or with other bytes (ours()).
FIREWALL_MODULES = ("nf_tables", "nft_ct", "nf_conntrack")
FIREWALL_MODULES_LOAD = ("usr/lib/modules-load.d/regalia-firewall.conf", "".join(m + "\n" for m in FIREWALL_MODULES).encode())
# ESP mounts after switch-root (r1s.19), even before genesis: stock Debian builds these as modules.
# The initrd already carries this set and vfat's fat dependency; loading it here preserves module-free /usr.
# binfmt_misc fixes the same omission for systemd-binfmt (r1s.18). No extra .ko payload is added.
FILESYSTEM_MODULES = ("vfat", "nls_cp437", "nls_ascii", "nls_iso8859-1", "nls_utf8", "binfmt_misc")
FILESYSTEM_MODULES_LOAD = ("usr/lib/modules-load.d/regalia-filesystems.conf", "".join(m + "\n" for m in FILESYSTEM_MODULES).encode())
# Where systemd 257 and udev read what they run, in the initrd (systemd.unit(5) "System Unit Search Path",
# systemd.generator(7), systemd.environment-generator(7), udev(7), systemd-system.conf(5)). /lib is
# /usr/lib on a merged-/usr image, and is read through its link.
SEARCH_DIRS = (
    "etc/systemd/system.control", "run/systemd/system.control", "run/systemd/transient", "run/systemd/generator.early",
    "etc/systemd/system", "etc/systemd/system.attached", "run/systemd/system", "run/systemd/system.attached",
    "run/systemd/generator", "usr/local/lib/systemd/system", "usr/lib/systemd/system", "run/systemd/generator.late",
    "etc/systemd/system-generators", "run/systemd/system-generators", "usr/local/lib/systemd/system-generators",
    "usr/lib/systemd/system-generators",
    "etc/systemd/system-environment-generators", "run/systemd/system-environment-generators",
    "usr/local/lib/systemd/system-environment-generators", "usr/lib/systemd/system-environment-generators",
    "etc/udev/rules.d", "run/udev/rules.d", "usr/local/lib/udev/rules.d", "usr/lib/udev/rules.d",
    "etc/systemd/system.conf.d", "run/systemd/system.conf.d", "usr/local/lib/systemd/system.conf.d", "usr/lib/systemd/system.conf.d",
    # dracut's hooks, which its services run as root before the root mount (hookdir: /usr/lib/dracut/hooks,
    # /var/lib/dracut/hooks in dracut-ng), its configuration and the shell's profile
    "usr/lib/dracut/hooks", "var/lib/dracut/hooks", "etc/conf.d", "etc/profile.d",
    # what else the initrd takes instructions from: module options and install commands, sysctls (a piped
    # core_pattern runs a program), tmpfiles (links and files at the socket's path), modules to load
    "etc/modprobe.d", "run/modprobe.d", "usr/local/lib/modprobe.d", "usr/lib/modprobe.d",
    "etc/sysctl.d", "run/sysctl.d", "usr/local/lib/sysctl.d", "usr/lib/sysctl.d",
    "etc/tmpfiles.d", "run/tmpfiles.d", "usr/local/lib/tmpfiles.d", "usr/lib/tmpfiles.d",
    "etc/modules-load.d", "run/modules-load.d", "usr/local/lib/modules-load.d", "usr/lib/modules-load.d")
# modules-load.d: only the firewall and filesystem files are allowed (r1s.15, r1s.19); every other path
# is refused by rule as well as inventory, since it would load a module on every boot
MODULES_LOAD_DIRS = tuple(d for d in SEARCH_DIRS if d.endswith("/modules-load.d"))
SEARCH_FILES = ("etc/systemd/system.conf", "etc/profile", "etc/modprobe.conf", "etc/sysctl.conf", "etc/udev/udev.conf")
UNIT_SEARCH_DIRS = SEARCH_DIRS[:12]
# the units whose drop-ins must be pinned by content
CRITICAL = re.compile(r"(regalia-.*|systemd-cryptsetup@.*\.service|cryptsetup(-pre)?\.target|sockets\.target|initrd.*\.target)")
RUNTIME_PREFIXES = ("/run", "/proc", "/sys", "/dev", "/tmp")
STUB_CREDENTIAL = r"/\.extra/global_credentials/[A-Za-z0-9._-]+\.cred"
# a path in a unit's value or a script's line: after a start, a separator or a unit's exec prefix (-@:+!)
PATH_TOKEN = re.compile(r"""(?:^|(?<=[\s=:"'(<>|;@+!-]))(/[A-Za-z.][A-Za-z0-9._@+-]*(?:/[A-Za-z0-9._@+-]+)*/?)""")
MAX_INITRD_FILES, MAX_UNPACKED = 200000, 2 * 1024 * 1024 * 1024
TOOLS.update({"zstd": "zstd", "lz4": "lz4"})


def stat_regular(mode):
    return mode & 0o170000 == 0o100000


def stat_link(mode):
    return mode & 0o170000 == 0o120000


def stat_dir(mode):
    return mode & 0o170000 == 0o040000


def _cpio(data, pos, files):
    """Reads ONE newc archive at `pos` into `files` ({path: (mode, bytes, uid, gid, "rdev")}, a link's bytes its target); returns
    where it ends. Hard links carry their data on the last name (newc). A name is taken under "/", normalised."""
    links = {}
    while True:
        head = data[pos:pos + 110]
        require(len(head) == 110 and head[:6] in (b"070701", b"070702"), "a cpio archive in the initrd is cut short or not newc")
        try:
            ino, mode, uid, gid, nlink, _, size, major, minor, rmajor, rminor, namesize, _ = (int(head[i:i + 8], 16) for i in range(6, 110, 8))
        except ValueError:
            raise Refused("a cpio header in the initrd is not hexadecimal")
        name_end = pos + 110 + namesize
        start = (name_end + 3) & ~3
        body = data[start:start + size]
        require(namesize >= 1 and len(body) == size and name_end <= len(data), "a cpio archive in the initrd is cut short")
        raw = data[pos + 110:name_end - 1]
        pos = (start + size + 3) & ~3
        if raw == b"TRAILER!!!":
            return pos
        path = _entry_name(raw)
        if path is None:
            continue
        if stat_link(mode):
            _text(body, "the link %s points at a target" % path)
        # one key, one spelling: two names that would read as the same path are refused, never merged (d9's read)
        spelled = getattr(files, "_raw", None)
        if spelled is not None:
            require(spelled.setdefault(path, raw) == raw, "the initrd names %s twice, spelled differently (%s and %s)"
                    % (path, _hexed(spelled[path]), _hexed(raw)))
        if stat_regular(mode) and nlink > 1:
            group = links.setdefault((ino, major, minor), [])
            group.append(path)
            if size:
                for other in group:
                    files[other] = (mode, body, uid, gid, "%d:%d" % (rmajor, rminor))
                continue
        files[path] = (mode, body, uid, gid, "%d:%d" % (rmajor, rminor))
        require(len(files) <= MAX_INITRD_FILES, "the initrd holds more than %d files" % MAX_INITRD_FILES)


def _hexed(raw):
    """Raw bytes as printable text: anything but printable ASCII as \\xNN."""
    return "".join(chr(b) if 0x21 <= b <= 0x7e and b != 0x5c else "\\x%02x" % b for b in raw)


def _text(raw, what):
    """`raw` as UTF-8, or a refusal that shows the bytes: a name decoded loosely could hide one entry behind another."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("%s that is not UTF-8: %s" % (what, _hexed(raw)))


def _entry_name(raw):
    """The key of an entry: its name as written, without a leading "./" or "/"; None for the root itself. A name with
    an empty, "." or ".." component is refused: it would be the kernel's guess, not the name."""
    name = _text(raw, "an entry with a name")
    for prefix in ("./", "/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
    if name in ("", "."):
        return None
    parts = name.rstrip("/").split("/")
    require(all(p not in ("", ".", "..") for p in parts), "the initrd holds an entry named %s, with an empty, \".\" or \"..\" part" % _hexed(raw))
    return "/".join(parts)


def _stream(data, run, tools):
    """One compressed stream at the start of `data`: (what it decompresses to, what follows it). gzip and xz
    in Python, bounded while they run; zstd and lz4 through the tool, which takes the rest whole."""
    import lzma
    import zlib
    try:
        if data[:2] == b"\x1f\x8b" or data[:6] == b"\xfd7zXZ\x00":
            d = zlib.decompressobj(wbits=31) if data[:2] == b"\x1f\x8b" else lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
            out, chunk = bytearray(), data
            while True:
                out += d.decompress(chunk, MAX_UNPACKED + 1 - len(out)) if not isinstance(d, lzma.LZMADecompressor) else \
                    d.decompress(chunk, max_length=MAX_UNPACKED + 1 - len(out))
                require(len(out) <= MAX_UNPACKED, "the initrd unpacks to more than %d bytes" % MAX_UNPACKED)
                done = d.eof
                if done:
                    return bytes(out), d.unused_data
                chunk = d.unconsumed_tail if hasattr(d, "unconsumed_tail") else b""
                if not chunk and not (isinstance(d, lzma.LZMADecompressor) and not d.needs_input):
                    raise Refused("a compressed stream in the initrd ends before its end marker")
        if data[:4] in (b"\x28\xb5\x2f\xfd", b"\x02\x21\x4c\x18"):
            tool = "zstd" if data[:4] == b"\x28\xb5\x2f\xfd" else "lz4"
            out = _run(run, [tools[tool], "-dc"], "decompressing the initrd (%s)" % tool, input=data, env=_clean_env())
            require(len(out) <= MAX_UNPACKED, "the initrd unpacks to more than %d bytes" % MAX_UNPACKED)
            return out, b""
    except (zlib.error, lzma.LZMAError, EOFError, ValueError) as error:
        raise Refused("a compressed stream in the initrd cannot be read: %s" % error)
    raise Refused("the initrd holds data at byte %d that is neither a cpio archive, padding, nor a compression this tool "
                  "reads (gzip, xz, zstd, lz4)" % 0)


def initrd_files(data, run=subprocess.run, tools=TOOLS, depth=0, files=None):
    """Every file of an initrd as the kernel unpacks it (init/initramfs.c): cpio archives and compressed
    streams one after another, NUL padding between them, to the end; a later file replaces an earlier one.
    A compressed stream holds cpio archives (and padding) only. Read in memory, nothing is written."""
    if files is None:
        files = _Files()
        files._raw = {}                     # key -> the raw name it was first spelled with, across every segment
    pos = 0
    while pos < len(data):
        if data[pos] == 0:
            pos += 1
            continue
        if data[pos:pos + 6] in (b"070701", b"070702"):
            pos = _cpio(data, pos, files)
            continue
        require(depth == 0, "a compressed stream in the initrd holds another compressed stream")
        try:
            inner, rest = _stream(data[pos:], run, tools)
        except Refused as refused:
            raise Refused(str(refused).replace("at byte 0", "at byte %d" % pos))
        initrd_files(inner, run, tools, depth + 1, files)
        data, pos = rest, 0
    return files


def _resolve(files, path, depth=0):
    """`path` (relative to the image's root) with every link in it followed inside the image; None when it is
    not in the image. A loop is a refusal."""
    require(depth < 40, "a link loop in the initrd at %s" % path)
    parts, done = [p for p in path.strip("/").split("/") if p not in ("", ".")], ""
    for i, part in enumerate(parts):
        here = os.path.dirname(done) if part == ".." else (done + "/" + part).lstrip("/")
        entry = files.get(here)
        if entry is not None and stat_link(entry[0]):
            target = entry[1].decode("utf-8", "replace")
            base = "" if target.startswith("/") else os.path.dirname(here)
            rest = "/".join([(base + "/" + target).lstrip("/")] + parts[i + 1:])
            return _resolve(files, os.path.normpath("/" + rest).lstrip("/"), depth + 1)
        if entry is None and here not in _directories(files):
            return None
        done = here
    return done


def _directories(files):
    """The directories the image holds, listed or implied by a file under them (cached on the dict)."""
    cached = getattr(files, "_dirs", None)
    if cached is None or len(files) != getattr(files, "_dirs_for", -1):
        cached = set()
        for path, (mode, *_) in files.items():
            if stat_dir(mode):
                cached.add(path)
            parent = os.path.dirname(path)
            while parent and parent not in cached:
                cached.add(parent)
                parent = os.path.dirname(parent)
        if isinstance(files, _Files):
            files._dirs, files._dirs_for = cached, len(files)
    return cached


class _Files(dict):
    """The image's files, with the directory index _directories caches."""


def _regular(files, path):
    where = _resolve(files, path)
    entry = files.get(where) if where else None
    return entry[1] if entry is not None and stat_regular(entry[0]) else None


def _critical_dropin(path):
    """Whether `path` is a drop-in that applies to a unit of the unlock path."""
    parent = os.path.basename(os.path.dirname(path))
    if not parent.endswith(".d") or not any(path.startswith(d + "/") for d in SEARCH_DIRS if "/udev/" not in d):
        return False
    unit = parent[:-2]
    if unit in ("service", "socket", "target"):             # type-wide
        return True
    if unit.endswith(("-.service", "-.socket", "-.target")):  # a dash prefix: does it start a critical unit's name?
        prefix, kind = unit.rsplit(".", 1)
        return any(re.fullmatch(CRITICAL, u) for u in UNLOCK_UNITS + ("systemd-cryptsetup@root.service", "cryptsetup.target",
                   "sockets.target", "initrd.target", "initrd-root-fs.target", "initrd-switch-root.target")
                   if u.startswith(prefix) and u.endswith("." + kind))
    return re.fullmatch(CRITICAL, unit) is not None


def _allowed(files, path, credential=False):
    if any(path == p or path.startswith(p + "/") for p in RUNTIME_PREFIXES):
        return True
    if credential and re.fullmatch(STUB_CREDENTIAL, path):
        return True
    try:
        return _resolve(files, path) is not None
    except Refused:
        return False


def _scan_unit(files, where, text, findings, scripts):
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "[")) or "=" not in line:
            continue
        key, value = (s.strip() for s in line.split("=", 1))
        credential = key in ("LoadCredential", "LoadCredentialEncrypted")
        for path in PATH_TOKEN.findall(value):
            if not _allowed(files, path.rstrip("/") or "/", credential):
                findings.append("%s: %s names %s, which is not in the image" % (where, key, path))
        if key.startswith("Exec") and key != "ExecSearchPath" and value:
            program = value.split()[0].lstrip("@-:+!|")
            if program.startswith("/"):
                scripts.add(program)


def _scan_script(files, path, findings, seen):
    if path in seen:
        return
    seen.add(path)
    body = _regular(files, path)
    if body is None or not body.startswith(b"#!"):
        return
    text = body.decode("utf-8", "replace")
    interpreter = text.splitlines()[0][2:].strip().split()
    if interpreter and not _allowed(files, interpreter[0]):
        findings.append("%s: its interpreter %s is not in the image" % (path, interpreter[0]))
    for number, raw in enumerate(text.splitlines()[1:], 2):
        line = re.sub(r"(^|\s)#.*$", "", raw)
        for sourced in re.findall(r"(?:^|[;&|]\s*|\s)(?:\.|source)\s+(\S+)", line):
            if not sourced.startswith("/") or not _allowed(files, sourced):
                findings.append("%s:%d sources %s, which is not a file of the image" % (path, number, sourced))
        for token in PATH_TOKEN.findall(line):
            if not _allowed(files, token.rstrip("/") or "/"):
                findings.append("%s:%d names %s, which is not in the image" % (path, number, token))


def walk_search(files):
    """What systemd, udev and dracut would read, as {logical path: ("file", sha256) | ("link", target)},
    walking every search directory through the links that lead to it; and the link findings."""
    children = {}
    for path in set(files) | _directories(files):
        children.setdefault(os.path.dirname(path), set()).add(os.path.basename(path))
    found, findings, walked = {}, [], set()

    def walk(logical, real, depth):
        if real in walked or depth > 8:
            return
        walked.add(real)
        for name in sorted(children.get(real, ())):
            here, entry = logical + "/" + name, files.get(real + "/" + name, (0o040000, b""))   # implied: a directory
            if stat_dir(entry[0]):
                walk(here, real + "/" + name, depth + 1)
            elif stat_link(entry[0]):
                target = entry[1].decode("utf-8", "replace")
                found[here] = ("link", target)
                try:
                    resolved = _resolve(files, real + "/" + name)
                except Refused:
                    findings.append("%s: a link loop" % here)
                    continue
                if resolved is None and target != "/dev/null":
                    findings.append("%s: a link to %s, which is not in the image" % (here, target))
                elif resolved is not None and stat_dir(files.get(resolved, (0o040000, b""))[0]) and resolved not in walked:
                    walk(here, resolved, depth + 1)
            elif stat_regular(entry[0]):
                found[here] = ("file", sha256(entry[1]))
    for logical in SEARCH_DIRS:
        try:
            real = _resolve(files, logical)
        except Refused:
            findings.append("%s: a link loop" % logical)
            continue
        if real is not None:
            walk(logical, real, 0)
    for logical in SEARCH_FILES:
        if logical in files and stat_regular(files[logical][0]):
            found[logical] = ("file", sha256(files[logical][1]))
    return found, findings


def entries(files):
    """Every entry of the unpacked image, as the inventory states it: {path: "TYPE MODE UID:GID VALUE"}, VALUE
    the sha256 of a regular file, a link's target, a device's numbers, "-" otherwise."""
    kinds = {0o100000: "f", 0o120000: "l", 0o040000: "d", 0o020000: "c", 0o060000: "b", 0o010000: "p", 0o140000: "s"}
    out = {}
    for path, (mode, body, uid, gid, rdev) in files.items():
        kind = kinds.get(mode & 0o170000, "?")
        value = sha256(body) if kind == "f" else _escape(_text(body, "a link target")) if kind == "l" else rdev if kind in "cb" else "-"
        out[_escape(path)] = "%s %04o %d:%d %s" % (kind, mode & 0o7777, uid, gid, value)
    return out


def _escape(text):
    """A path or link target as one word: whitespace, backslash and anything unprintable as \\ooo."""
    return "".join(c if "!" <= c <= "~" and c != "\\" else "".join("\\%03o" % b for b in c.encode("utf-8")) for c in text)


def load_inventory(path=INVENTORY):
    """{path: "TYPE MODE UID:GID VALUE"} from the inventory's lines: CLASS ORIGIN TYPE MODE UID:GID PATH VALUE. CLASS
    and ORIGIN are for its reader; what is compared is the rest."""
    pinned = {}
    with open(path) as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            words = line.split(" ")
            require(len(words) == 7 and words[0] in ("ours", "generated", "package", "unclassified")
                    and re.fullmatch(r"[fldcbps?] [0-7]{4} \d+:\d+", " ".join(words[2:5])) is not None,
                    "%s:%d is not CLASS ORIGIN TYPE MODE UID:GID PATH VALUE" % (path, number))
            require(words[5] not in pinned, "%s:%d names %s twice" % (path, number, words[5]))
            if words[0] == "generated" and words[1].startswith("dracut-over:"):
                rule = DRACUT_OVER.get(words[5])
                require(rule is not None and rule[0] == words[1][len("dracut-over:"):].partition("=")[0],
                        "%s:%d: %s is not on the pinned list of the paths dracut writes over (uki.DRACUT_OVER)" % (path, number, words[5]))
                require(rule[1][0] != "link" or (words[2], words[6]) == ("l", _escape(rule[1][1])),
                        "%s:%d: %s is not dracut's link to %s" % (path, number, words[5], rule[1][1]))
            pinned[words[5]] = " ".join(words[2:5] + words[6:])
    return pinned


def _owners(root):
    """{path in the image: "package=version"} from the dpkg database under `root` (the machine the initrd was
    built on), for the inventory's ORIGIN column. A merged-/usr path is also looked up without its "usr/"."""
    versions, status = {}, os.path.join(root, "var/lib/dpkg/status")
    if os.path.exists(status):
        with open(status, encoding="utf-8", errors="replace") as f:
            for block in f.read().split("\n\n"):
                fields = dict(l.split(": ", 1) for l in block.splitlines() if ": " in l and not l.startswith(" "))
                if fields.get("Package") and fields.get("Version") and "installed" in fields.get("Status", ""):
                    versions[fields["Package"]] = fields["Version"]
    owners, info = {}, os.path.join(root, "var/lib/dpkg/info")
    for name in sorted(os.listdir(info)) if os.path.isdir(info) else ():
        if name.endswith(".list"):
            package = name[:-5].split(":")[0]
            with open(os.path.join(info, name), encoding="utf-8", errors="replace") as f:
                for line in f:
                    owners.setdefault(line.strip().lstrip("/"), "%s=%s" % (package, versions.get(package, "?")))
    return owners


def ours():
    """Our pinned files: {path: ("file", sha256) | ("link", target)}."""
    pinned = {}
    for name in UNLOCK_UNITS:
        with open(os.path.join(INITRD_DIR, name), "rb") as f:
            pinned[UNIT_DIR + "/" + name] = ("file", sha256(f.read()))
    for path, name in UNLOCK_SCRIPTS.items():
        with open(os.path.join(INITRD_DIR, name), "rb") as f:
            pinned[path] = ("file", sha256(f.read()))
    pinned.update({link: ("link", target) for link, target in UNLOCK_ENABLED.items()})
    pinned.update({link: ("link", target) for link, target in UNLOCK_GENERATORS.items()})
    for path, body in (FIREWALL_MODULES_LOAD, FILESYSTEM_MODULES_LOAD):
        pinned[path] = ("file", sha256(body))
    return pinned


# #246: the paths of a package that dracut writes over, each with what dracut puts there and the line of dracut-core
# 106-6 that does it. Only these are classed "generated dracut-over:OWNER" in the inventory; a package file that
# differs from what the build machine installed anywhere else stays "package", and the archive check refuses it
# (deploy/baremetal/debverify.py). Each is still checked: a link by its target here, a file against dracut-core's
# .deb at the source path here. {path in the image: (owning package, ("link", target) | (package, path in its .deb))}
_DRACUT_SYSTEMD = "usr/lib/dracut/modules.d/98dracut-systemd/"
DRACUT_OVER = {
    # usr/bin/dracut: ln -sfn ../run "$initdir/var/run"; ln -sfn ../run/lock "$initdir/var/lock"
    "var/run": ("base-files", ("link", "../run")),
    "var/lock": ("base-files", ("link", "../run/lock")),
    # 98dracut-systemd/module-setup.sh: ln -sf initrd-release "$initdir"/usr/lib/os-release (and etc/os-release)
    "usr/lib/os-release": ("base-files", ("link", "initrd-release")),
    "etc/os-release": ("base-files", ("link", "initrd-release")),
    # 01systemd-udevd/module-setup.sh: ln_r "$(find_binary true)" "/usr/bin/loginctl"
    "usr/bin/loginctl": ("systemd", ("link", "true")),
    # 98dracut-systemd/module-setup.sh: ln_r "${systemdsystemunitdir}/initrd.target" "${systemdsystemunitdir}/default.target"
    UNIT_DIR + "/default.target": ("systemd", ("link", "initrd.target")),
    # 98dracut-systemd/module-setup.sh: inst_simple "$moddir/emergency.service" .../emergency.service (and .../rescue.service)
    UNIT_DIR + "/emergency.service": ("systemd", ("dracut-core", _DRACUT_SYSTEMD + "emergency.service")),
    UNIT_DIR + "/rescue.service": ("systemd", ("dracut-core", _DRACUT_SYSTEMD + "emergency.service")),
}
# 98dracut-systemd/module-setup.sh installs its own dracut-*.service units over dracut-core's systemd copies
DRACUT_OVER.update({UNIT_DIR + "/" + unit: ("dracut-core", ("dracut-core", _DRACUT_SYSTEMD + unit)) for unit in (
    "dracut-cmdline.service", "dracut-initqueue.service", "dracut-mount.service", "dracut-pre-mount.service",
    "dracut-pre-pivot.service", "dracut-pre-trigger.service", "dracut-pre-udev.service")})


def _ours_path(path, files):
    """Whether an entry of the image is this repository's (for the inventory's CLASS column)."""
    if path in ours() or path in BOUND or path == "etc/crypttab":
        return True
    entry = files.get(path)
    return os.path.basename(path) == RESET_DROPIN[0] and entry is not None and entry[1] == RESET_DROPIN[1]


def _as_installed(root, path, entry):
    """Whether an initrd entry is what the build machine has installed at that path (or at its /lib, /bin, /sbin
    form on a merged-/usr tree): the same type, and the same bytes or link target."""
    for candidate in [path] + ([path[4:]] if path.startswith("usr/") else []):
        full = os.path.join(root, candidate)
        if not os.path.lexists(full):
            continue
        mode = entry[0]
        if stat_link(mode):
            return os.path.islink(full) and os.readlink(full) == entry[1].decode("utf-8", "surrogateescape")
        if stat_regular(mode):
            if os.path.islink(full) or not os.path.isfile(full):
                return False
            with open(full, "rb") as f:
                return sha256(f.read()) == sha256(entry[1])
        return stat_dir(mode) and os.path.isdir(full) and not os.path.islink(full)
    return False


def _reject_embedded_microcode(files):
    require(not any(path.startswith("kernel/x86/microcode/") for path in files),
            "the initrd contains embedded microcode; use the pinned --microcode UKI input")


def initrd_inventory_lines(data, run=subprocess.run, tools=TOOLS, root=None, reject_embedded_microcode=False):
    """The inventory of an initrd (`uki initrd-inventory`): every entry, classed "ours", "generated" (no package
    owns it on the build machine, or dracut put something else at a package's path: origin "dracut-over:PKG=VER")
    or "package" (with its owner, and what the build machine has installed there), sorted so the generated lines
    read together. Only "package" entries are checked against the archive (deploy/baremetal/debverify.py).
    Without `root` (the build machine's root, for its dpkg database) nothing is classed but ours."""
    files = _Files(initrd_files(data, run, tools))
    if reject_embedded_microcode:
        _reject_embedded_microcode(files)
    owners = _owners(root) if root else None
    rows = []
    for path, state in entries(files).items():
        if path in BOUND:                    # bound to the build's input (the compiled client, the root), not a hash here
            state = " ".join(state.split(" ")[:3] + [BOUND[path]])
        raw = path
        if _ours_path(raw, files):
            cls, origin = "ours", "regalia-kms"
        elif owners is None:
            cls, origin = "unclassified", "-"
        else:
            owner = owners.get(raw) or (owners.get(raw[4:]) if raw.startswith("usr/") else None)
            cls, origin = ("package", owner) if owner else ("generated", "dracut")
            if owner and raw in DRACUT_OVER and DRACUT_OVER[raw][0] == owner.partition("=")[0] \
                    and not _as_installed(root, raw, files[raw]):
                # a pinned path dracut writes over (its own unit, a link to initrd-release): dracut's, checked against
                # DRACUT_OVER's source (#246). Anywhere else a difference stays "package", and debverify refuses it.
                cls, origin = "generated", "dracut-over:" + owner
        kind, mode, owner_ids, value = state.split(" ")
        rows.append(({"ours": 0, "generated": 1, "unclassified": 1, "package": 2}[cls], path,
                     " ".join((cls, origin, kind, mode, owner_ids, path, value))))
    return [line for _, _, line in sorted(rows)]


def _instructions(files, findings):
    """The places the initrd takes instructions from, read for what would run something or move the socket."""
    def lines(path):
        body = _regular(files, path) or b""
        return [l.strip() for l in body.decode("utf-8", "replace").splitlines() if l.strip() and not l.lstrip().startswith(("#", ";"))]
    for path in sorted(files):
        directory = os.path.dirname(path)
        if directory.endswith("modprobe.d") and path.endswith(".conf") or path == "etc/modprobe.conf":
            for line in lines(path):
                if line.split()[0] in ("install", "remove"):
                    findings.append("%s: %r runs a command when a module loads or unloads" % (path, line))
        elif directory.endswith("sysctl.d") and path.endswith(".conf") or path == "etc/sysctl.conf":
            for line in lines(path):
                key, _, value = line.partition("=")
                if key.strip().replace("/", ".").lstrip("-") == "kernel.core_pattern" and value.strip().startswith("|"):
                    findings.append("%s: a core_pattern that pipes to a program (%s)" % (path, value.strip()))
        elif directory.endswith("tmpfiles.d") and path.endswith(".conf"):
            for line in lines(path):
                words = line.split()
                if len(words) > 1 and words[1].startswith(("/run/regalia-unlock", "/run/regalia")):
                    findings.append("%s: %r acts at the unlock client's paths" % (path, line))


def review_initrd(path, run=subprocess.run, tools=TOOLS, inventory=None, client_sha256=None, root_key_sha256=None,
                  reject_embedded_microcode=False):
    """The review of the initrd at `path` (see above)."""
    return review_initrd_data(read(path), run, tools, inventory, client_sha256, root_key_sha256, reject_embedded_microcode)


def review_initrd_data(data, run=subprocess.run, tools=TOOLS, inventory=None, client_sha256=None, root_key_sha256=None,
                       reject_embedded_microcode=False):
    """The same review, of an initrd's bytes (an image's .initrd section). `client_sha256`: the unlock client
    the build compiled, when it is given."""
    empty = {"schema": INITRD_REVIEW, "passed": False, "findings": [], "crypttab": None, "units": {}, "clients": {}, "root_key": None, "inventory_sha256": None}
    try:
        files = _Files(initrd_files(data, run, tools))
    except Refused as refused:
        return dict(empty, findings=["the initrd cannot be read: %s" % refused])
    if reject_embedded_microcode:
        _reject_embedded_microcode(files)
    findings = []

    def lines(text):
        return [l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    # ---- layer 1: the rules ----
    with open(os.path.join(INITRD_DIR, "dracut", "90regalia-unlock", "crypttab")) as f:
        want = lines(f.read())
    try:
        crypttab = _regular(files, "etc/crypttab")
    except Refused as refused:
        crypttab, findings = None, findings + ["etc/crypttab: %s" % refused]
    got = lines(crypttab.decode("utf-8", "replace")) if crypttab is not None else None
    if got != want:
        findings.append("etc/crypttab must hold exactly the unlock client's line (%s); it holds %s"
                        % (want[0] if want else "no active entries", "nothing" if got is None else (" | ".join(got) or "no line")))
    fragments = []
    try:
        real = _resolve(files, "etc/cmdline.d")
    except Refused:
        real, findings = None, findings + ["etc/cmdline.d: a link loop"]
    if real is not None:
        fragments = ["etc/cmdline.d/" + os.path.basename(p) for p in sorted(files) if os.path.dirname(p) == real and p.endswith(".conf")]
    for fragment in fragments + (["etc/cmdline"] if "etc/cmdline" in files else []):
        body = _regular(files, fragment) or b""
        if re.search(rb"[\"'\\]", body):
            findings.append("%s holds a quote or a backslash: systemd unquotes the command line, so a quoted word passes these checks and acts as another" % fragment)
        for word in " ".join(lines(body.decode("utf-8", "replace"))).split():
            if re.fullmatch(CMDLINE_HARDENING, word):
                continue
            if any(_cmdline_key(word) == _cmdline_key(needed) and word != needed for needed in CMDLINE_REQUIRED):
                findings.append("%s holds %r: the initrd's command line must not change what the image's command line requires" % (fragment, word))
                continue
            if any(re.fullmatch(p, word) for p in CMDLINE_REFUSED):
                findings.append("%s holds %r: the initrd's command line must not say how the disk is opened" % (fragment, word))
                continue
            if _cmdline_key(word) == "usrhash":
                findings.append("%s holds %r: only the image's command line names the /usr root hash (#61)" % (fragment, word))
    pinned = ours()
    found, walk_findings = walk_search(files)
    findings += walk_findings
    for path, want_state in sorted(pinned.items()):
        entry = files.get(path)
        have = None if entry is None else ("file", sha256(entry[1])) if stat_regular(entry[0]) else \
            ("link", entry[1].decode("utf-8", "replace")) if stat_link(entry[0]) else ("other", None)
        if have is None:
            findings.append("%s is not in the image" % path)
        elif have != want_state:
            findings.append("%s is not this repository's (%s)" % (path, "a link to %s" % have[1] if have[0] == "link" else "other bytes"))
    for path, (kind, value) in sorted(found.items()):
        name = os.path.basename(path)
        if name in UNLOCK_UNITS and path != UNIT_DIR + "/" + name and path not in pinned:      # (our enable links are pinned)
            findings.append("%s: a copy of the unlock client's unit outside %s, where systemd would read it" % (path, UNIT_DIR))
        if any(path.startswith(d + "/") for d in UNIT_SEARCH_DIRS) and _critical_dropin(path) and path not in pinned:
            if not (name == RESET_DROPIN[0] and kind == "file" and value == sha256(RESET_DROPIN[1])):
                findings.append("%s: a drop-in of the unlock path that is not the module's" % path)
        if name == RESET_DROPIN[0] and kind == "file" and value != sha256(RESET_DROPIN[1]):
            findings.append("%s is not the module's credential reset" % path)
        if any(path.startswith(d + "/") for d in MODULES_LOAD_DIRS) and path not in (FIREWALL_MODULES_LOAD[0], FILESYSTEM_MODULES_LOAD[0]):
            findings.append("%s: a modules-load.d file that is not the module's (only %s and %s are allowed)"
                            % (path, FIREWALL_MODULES_LOAD[0], FILESYSTEM_MODULES_LOAD[0]))
    _instructions(files, findings)
    clients = {}
    for path in UNLOCK_BINARIES:
        body = _regular(files, path)
        if body is None:
            findings.append("%s, the unlock client, is not in the image" % path)
            continue
        clients[path] = sha256(body)
        if client_sha256 is None:
            findings.append("%s cannot be held to the client the build compiled: it was not given (build --unlock-client)" % path)
        elif clients[path] != client_sha256:
            findings.append("%s is not the client this build compiled (%s, not %s)" % (path, clients[path], client_sha256))
    root_key = None
    try:
        root_body = _regular(files, ROOT_KEY_PATH)
    except Refused as refused:
        root_body, findings = None, findings + ["%s: %s" % (ROOT_KEY_PATH, refused)]
    if root_body is None:
        findings.append("%s, the membership root the client trusts, is not in the image" % ROOT_KEY_PATH)
    else:
        root_key = sha256(root_body)
        if root_key_sha256 is None:
            findings.append("%s cannot be held to the root this build was given: it was not given (--root-key)" % ROOT_KEY_PATH)
        elif root_key != root_key_sha256:
            findings.append("%s is not the root this build was given (%s, not %s)" % (ROOT_KEY_PATH, root_key, root_key_sha256))
    units, scripts, seen = {}, set(), set()
    for name in UNLOCK_UNITS:
        body = _regular(files, UNIT_DIR + "/" + name)
        if body is not None and sha256(body) == pinned[UNIT_DIR + "/" + name][1]:
            units[name] = sha256(body)
            _scan_unit(files, UNIT_DIR + "/" + name, body.decode("utf-8", "replace"), findings, scripts)
    for script in sorted(scripts):
        _scan_script(files, script, findings, seen)
    if _resolve(files, CMDLINE_PATH) is not None:
        findings.append("%s must not be in the base initrd: uki.py bakes it from the UKI's .cmdline section" % CMDLINE_PATH)
    # ---- layer 2: every entry, pinned ----
    state = entries(files)
    try:
        expected = load_inventory(inventory or INVENTORY)
    except (OSError, Refused) as error:
        expected, findings = None, findings + ["the inventory cannot be read: %s" % error]
    if expected is not None:
        for path in sorted(set(state) | set(expected)):
            if path not in expected:
                findings.append("inventory: + %s %s (not in the inventory)" % (path, state[path]))
            elif path not in state:
                findings.append("inventory: - %s %s (in the inventory, not in the image)" % (path, expected[path]))
            elif state[path] != expected[path] and not (path in BOUND and expected[path].endswith(" " + BOUND[path])
                                                        and state[path].split(" ")[:3] == expected[path].split(" ")[:3]):
                findings.append("inventory: ~ %s %s, the inventory says %s" % (path, state[path], expected[path]))
    canonical = "".join("%s %s\n" % (p, state[p]) for p in sorted(state))
    return {"schema": INITRD_REVIEW, "passed": not findings, "findings": sorted(set(findings))[:200],
            "crypttab": got[0] if got and len(got) == 1 else None, "units": units, "clients": clients, "root_key": root_key,
            "inventory_sha256": sha256(canonical.encode())}


def check_review(review):
    """A record's initrd review, checked for shape: the fields, and passed only with no finding."""
    membership.exact(review, ("schema", "passed", "findings", "crypttab", "units", "clients", "root_key", "inventory_sha256"), "record.initrd_review")
    require(review["schema"] == INITRD_REVIEW, "record.initrd_review is not a %s" % INITRD_REVIEW)
    require(isinstance(review["passed"], bool) and isinstance(review["findings"], list)
            and all(isinstance(f, str) for f in review["findings"]) and review["passed"] == (not review["findings"]),
            "record.initrd_review says passed only with no finding")
    require(review["crypttab"] is None or isinstance(review["crypttab"], str), "record.initrd_review.crypttab is not text")
    require(isinstance(review["units"], dict) and set(review["units"]) <= set(UNLOCK_UNITS)
            and all(attest.is_hex(v, 64) for v in review["units"].values()), "record.initrd_review.units is not a map of the unlock units")
    require(isinstance(review["clients"], dict) and set(review["clients"]) <= set(UNLOCK_BINARIES)
            and all(attest.is_hex(v, 64) for v in review["clients"].values()), "record.initrd_review.clients is not a map of the client binaries")
    require(review["inventory_sha256"] is None or attest.is_hex(review["inventory_sha256"], 64), "record.initrd_review.inventory_sha256 is not a sha256")
    require(review["root_key"] is None or attest.is_hex(review["root_key"], 64), "record.initrd_review.root_key is not a sha256")

INPUTS = ("linux", "initrd", "microcode", "cmdline", "os_release", "stub", "pcrpkey", "initrd_build", "root_key", "usr_record")
OPTIONAL_INPUTS = ("microcode",)
# The initrd's build record (deploy/baremetal/initrd/build-initrd.sh, #248). Every builder builds the initrd
# itself, from pinned inputs, and gets the same bytes and the same record; the record names what the initrd
# came from. As an input it is pinned by its sha256 like the others, so the two builders' identical image
# records also agree on the commit, the Go release, the snapshot and the package set; and it must name THIS
# initrd and THIS client, or the image is not built and not signed.
INITRD_BUILD_SCHEMA = "regalia.initrd-build/v1"
PINNED_INITRD_BUILD_SCHEMA = "regalia.initrd-build/v2"
INITRD_BUILD_KEYS = ("schema", "commit", "go", "snapshot", "source_date_epoch", "suite", "kernel", "dracut", "packages_requested",
                     "client_sha256", "root_key_sha256", "repository_files", "packages_sha256", "packages", "initrd_sha256", "initrd_size", "initrd_entries",
                     "verified_packages")
VERIFIED_SCHEMA = "regalia.initrd-packages/v1"


def inventory_package_origins(path=None):
    """{"name=version"} of the inventory's "package" entries: what the build record's verified_packages must name."""
    return set(_inventory_counts(path)[0])



def check_root_key(inputs, raw=None):
    """The membership root given (--root-key): the canonical bytes of one root, or of a list of one to eight for a
    rotation's overlap (membership.root_entries). Returns [(alg, key hex), ...]; None when none was given (a
    library caller's fixture: the build and sign commands require one). `raw`: its bytes, already read and checked."""
    if not inputs.get("root_key"):
        return None
    raw = read(inputs["root_key"], 65536) if raw is None else raw
    value = membership.load(raw, 65536)
    entries = membership.root_entries(value, "--root-key")
    require(membership.canonical(value) == raw, "--root-key is not canonical JSON (sorted keys, no whitespace, no newline): "
            "the image's file must be the ceremony record's bytes, and nothing rewrites them")
    return entries


def _inventory_counts(path=None):
    """({"name=version": package lines}, dracut-over lines, the file's sha256) of the inventory."""
    with open(path or INVENTORY, "rb") as f:
        raw = f.read()
    load_inventory(path or INVENTORY)                # its shape, and only pinned dracut-over lines
    owned, over = debverify.inventory_entries(raw.decode("utf-8").splitlines())
    return {origin: len(lines) for origin, lines in owned.items()}, len(over), sha256(raw)


# #266: the build record's PROVENANCE, checked against the checkout uki.py runs from (the signer's own clone at the agreed
# commit), in build and in sign: the record's commit is that checkout's HEAD, the tree is clean, and the record names
# exactly the files build-initrd.sh records (its REPO_FILES, read from that checkout's script), each with that checkout's
# SHA-256. A record written by hand, or by a builder at another commit or with another script, is refused by name.
# CURRENT LIMITATIONS (the cross-cutting list is LIMITATIONS.md):
#   * Only REPO_FILES are hashed. Every other file of the build is held by "commit == HEAD and the tree is clean", i.e. by
#     git's object ids, SHA-1 in this repository's object format.
#   * The Go release is compared by NAME with go.mod's; the toolchain binary itself is the builder's to verify (the Go
#     checksum database, build-initrd.sh's limitations).
#   * The build record is unsigned: nothing authenticates which builder wrote it; two builders' records must agree.
#   * Git runs with no global, system or environment configuration and no file under the signer's HOME (Checkout._env),
#     but as the signer: a signer's checkout owned by someone else is read with that user's rights over the files.
#   * "Clean" allows untracked Python bytecode (__pycache__/*.pyc, which running this tool writes). Python runs a .pyc
#     whose recorded source mtime and size match, so the signer's clone must be writable by the signer alone: a .pyc
#     planted by another writer would run in place of the reviewed source.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILDER = "deploy/baremetal/initrd/build-initrd.sh"
BYTECODE = re.compile(r"(?:[^\0]*/)?__pycache__/[^/\0]+\.pyc")       # the one untracked file a clean checkout may hold
# what `git clone`/`git init` + fetch, actions/checkout (gc.auto) and a developer write into a checkout's own config,
# none naming a command: any other key there (a filter or textconv driver, core.pager/editor/sshCommand/worktree, an
# include) is refused (Checkout.check_config)
CLONE_CONFIG = re.compile(r"core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks)"
                          r"|extensions\.(objectformat|worktreeconfig)|user\.(name|email)|gc\.auto"
                          r"|remote\.[^\0\n]+\.(url|pushurl|fetch|tagopt|prune|promisor|partialclonefilter)"
                          r"|branch\.[^\0\n]+\.(remote|merge|rebase|pushremote)")


class Checkout:
    """The repository at `root` (default: the one this file is in), read with git as build-initrd.sh reads it: trusted
    at exactly this path (safe.directory), no index lock taken, and no fsmonitor or hook of the tree's own run. Git
    runs in the environment build-initrd.sh's repo_git gives it (repo-git.sh): PATH, LC_ALL=C, HOME=/nonexistent, no
    global or system configuration, and nothing else of the caller's. So no GIT_* variable reaches it (GIT_DIR,
    GIT_WORK_TREE, GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT/KEY_n/VALUE_n would redirect it or add configuration), nor
    any file under the signer's HOME or XDG_CONFIG_HOME (git/ignore would hide untracked files from status,
    regalia-kms-d9's read of #404): only the checkout's own configuration, which check_config holds to CLONE_CONFIG."""

    def __init__(self, root=REPO_ROOT, run=subprocess.run):
        self.root, self.run = root, run

    @staticmethod
    def _env():
        return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}

    def _git(self, *argv):
        try:
            done = self.run(["git", "-c", "safe.directory=" + self.root, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                             "--no-optional-locks", "-C", self.root] + list(argv), capture_output=True, env=self._env())
        except OSError as error:
            raise Refused("this checkout cannot be read with git (%s): sign from a clone at the build's commit" % error.strerror)
        require(done.returncode == 0, "%s is not a git checkout git can read: sign from a clone at the build's commit" % self.root)
        return done.stdout.decode("utf-8", "replace")

    def check_config(self):
        """Refused unless the checkout's own configuration (local and worktree, includes followed) holds only what a
        clone writes (CLONE_CONFIG). Trusting the path (safe.directory) also trusts its .git/config, and `git status`
        runs a clean filter that config defines (regalia-kms-d9's read): a checkout another user owns would run its
        commands as the signer. A .gitattributes alone names no command; only a driver defined in config does."""
        listed = self._git("config", "--list", "--includes", "--name-only", "--show-scope", "-z").split("\0")
        foreign = sorted({name for scope, name in zip(listed[0::2], listed[1::2])
                          if scope in ("local", "worktree") and CLONE_CONFIG.fullmatch(name) is None})
        require(not foreign, "this checkout's git configuration sets %s, which a clone does not: sign from a fresh clone at the "
                "build's commit" % ", ".join(foreign))

    def go_release(self):
        """The Go release build-initrd.sh builds the client with: go.mod's toolchain line, else its go line."""
        text = read(os.path.join(self.root, "go.mod"), 1024 * 1024).decode("utf-8", "replace")
        release = "\n".join(re.findall(r"^toolchain (go[0-9][0-9.]*)$", text, re.M)) or \
            "\n".join("go" + v for v in re.findall(r"^go ([0-9][0-9.]*)$", text, re.M))
        require(re.fullmatch(r"go1\.[0-9]+\.[0-9]+", release) is not None, "this checkout's go.mod names no exact Go release")
        return release

    def head(self):
        head = self._git("rev-parse", "--verify", "HEAD").strip()
        require(re.fullmatch(r"[0-9a-f]{40}", head) is not None, "this checkout's HEAD is not a commit")
        return head

    def clean(self):
        """No change to a tracked file, and no untracked file but Python bytecode (__pycache__/*.pyc). Untracked files are
        listed with NO exclude rule (ls-files --others): a .gitignore, .git/info/exclude or the signer's own ignore file
        must not hide a file the build reads, e.g. an untracked .go file `go build` would compile (24, d9 on #404)."""
        if self._git("status", "--porcelain", "--untracked-files=all") != "":
            return False
        return all(BYTECODE.fullmatch(path) for path in self._git("ls-files", "-z", "--others").split("\0") if path)

    def sha256(self, path):
        full = os.path.join(self.root, path)
        require(os.path.normpath(path) == path and not path.startswith(("/", "..")) and os.path.isfile(full) and not os.path.islink(full),
                "%s is not a file of this checkout" % path)
        return sha256(read(full))

    def builder_files(self):
        """The files build-initrd.sh records, from this checkout's own copy of it: its REPO_FILES array."""
        text = read(os.path.join(self.root, BUILDER), 1024 * 1024).decode("utf-8", "replace")
        found = re.search(r"^REPO_FILES=\((.*?)\)", text, re.M | re.S)
        require(found is not None, "%s names no REPO_FILES" % BUILDER)
        words = found.group(1).replace("\\\n", " ").split()
        return sorted(BUILDER if w == '"$SCRIPT"' else w for w in words)


def check_provenance(built, checkout):
    """The build record's commit and repository files against `checkout` (Checkout): refused, naming what differs."""
    checkout.check_config()                       # first: before any `git status`, nothing of the checkout's own runs
    files = built["repository_files"]
    require(isinstance(files, dict) and files, "the initrd's build record names no repository files: it was not written by build-initrd.sh")
    expected = checkout.builder_files()
    require(sorted(files) == expected, "the initrd's build record names other repository files than this checkout's %s records "
            "(missing: %s; not recorded by it: %s)" % (BUILDER, ", ".join(sorted(set(expected) - set(files))) or "none",
                                                        ", ".join(sorted(set(files) - set(expected))) or "none"))
    for path in expected:
        require(attest.is_hex(files[path], 64), "the initrd's build record's %s is not a SHA-256" % path)
        mine = checkout.sha256(path)
        require(mine == files[path], "the initrd was built with another %s than this checkout's (%s, not %s): nothing is built or signed"
                % (path, files[path][:16], mine[:16]))
    head = checkout.head()
    require(built["commit"] == head, "the initrd was built from commit %s; this checkout is at %s: sign from a clone at the build's commit"
            % (built["commit"], head))
    require(checkout.clean(), "this checkout has changes or untracked files (ignored ones too, but for __pycache__ bytecode): sign "
            "from a clean clone at commit %s" % head)
    release = checkout.go_release()
    require(built["go"] == release, "the initrd's client was built with %s; this checkout's go.mod names %s" % (built["go"], release))


def check_initrd_build(inputs, client_sha256, inventory=None, checkout=None, *, uname=None, kernel_pin=None):
    """The initrd's build record, read and held to the initrd and the client given; None when there is none
    (a library caller's test fixture: the build and sign commands require one)."""
    if not inputs.get("initrd_build"):
        return None
    built = membership.load(read(inputs["initrd_build"], 16 * 1024 * 1024), 16 * 1024 * 1024)
    schema = built.get("schema") if isinstance(built, dict) else None
    pinned = schema == PINNED_INITRD_BUILD_SCHEMA
    membership.exact(built, INITRD_BUILD_KEYS + (("kernel_input",) if pinned else ()), "the initrd's build record")
    require(pinned or schema == INITRD_BUILD_SCHEMA, "the initrd's build record is not a %s or %s"
            % (INITRD_BUILD_SCHEMA, PINNED_INITRD_BUILD_SCHEMA))
    require(uname is None or pinned == (kernel_pin is not None), "a pinned UKI and a v2 initrd build record must be used together")
    if pinned:
        claim = built["kernel_input"]
        membership.exact(claim, bootpins.METADATA, "initrd kernel_input")
        manifest = bootpins.load()["linux"]
        require(built["kernel"] == manifest["uname"] and claim == {field: manifest[field] for field in bootpins.METADATA}
                and (uname is None or (built["kernel"] == uname and claim == kernel_pin)),
                "the initrd was built against a different pinned kernel package")
    require(isinstance(built["commit"], str) and re.fullmatch(r"[0-9a-f]{40}", built["commit"]) is not None,
            "the initrd's build record names no commit (40 hex)")
    require(isinstance(built["go"], str) and re.fullmatch(r"go1\.[0-9]+\.[0-9]+", built["go"]) is not None,
            "the initrd's build record names no exact Go release")
    require(isinstance(built["snapshot"], str) and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", built["snapshot"]) is not None,
            "the initrd's build record names no archive snapshot")
    for field in ("client_sha256", "root_key_sha256", "initrd_sha256", "packages_sha256"):
        require(attest.is_hex(built[field], 64), "the initrd's build record has no %s" % field)
    for field in ("source_date_epoch", "initrd_size", "initrd_entries"):
        require(type(built[field]) is int and built[field] >= 0, "the initrd's build record's %s is not a count" % field)
    require(isinstance(built["packages"], list) and all(isinstance(p, str) and p for p in built["packages"]),
            "the initrd's build record's packages is not a list of names")
    require(built["initrd_sha256"] == sha256(read(inputs["initrd"])),
            "the initrd's build record is for another initrd (%s, not --initrd's %s)" % (built["initrd_sha256"], sha256(read(inputs["initrd"]))))
    require(client_sha256 is not None and built["client_sha256"] == client_sha256,
            "the initrd's build record names another unlock client (%s, not %s)" % (built["client_sha256"], client_sha256))
    # #246: every package the inventory names was checked by the builder against its .deb along Debian's signed chain
    # (deploy/baremetal/debverify.py): exactly those packages, at those versions, no more and no fewer
    verified = built["verified_packages"]
    membership.exact(verified, ("schema", "packages", "releases", "keyring_sha256", "inventory_sha256", "entries", "dracut_over"),
                     "the initrd's build record's verified_packages")
    require(verified["schema"] == VERIFIED_SCHEMA and isinstance(verified["packages"], dict) and isinstance(verified["releases"], dict)
            and attest.is_hex(verified["keyring_sha256"], 64) and attest.is_hex(verified["inventory_sha256"], 64)
            and type(verified["entries"]) is int and type(verified["dracut_over"]) is int
            and all(isinstance(v, dict) and set(v) == {"version", "deb_sha256"} and isinstance(v["version"], str)
                    and attest.is_hex(v["deb_sha256"], 64) for v in verified["packages"].values())
            and all(attest.is_hex(v, 64) for v in verified["releases"].values()),
            "the initrd's build record's verified_packages is not a %s" % VERIFIED_SCHEMA)
    require(verified["keyring_sha256"] == debverify.KEYRING_SHA256,
            "the initrd's build record's packages were verified with another keyring than the pinned Debian archive keyring")
    owned, over, inventory_sha256 = _inventory_counts(inventory)
    # what the builder verified is this inventory, the reviewed one, byte for byte: its classes and origins included
    require(verified["inventory_sha256"] == inventory_sha256,
            "the initrd's build record verified another inventory than the one reviewed (%s, not %s)" % (verified["inventory_sha256"], inventory_sha256))
    named = {"%s=%s" % (name, v["version"]) for name, v in verified["packages"].items()}
    want = set(owned)
    require(named == want, "the initrd's build record verified other packages than the inventory names (not verified: %s; not in the "
            "inventory: %s)" % (", ".join(sorted(want - named)) or "none", ", ".join(sorted(named - want)) or "none"))
    require((verified["entries"], verified["dracut_over"]) == (sum(owned.values()), over),
            "the initrd's build record verified %d package and %d dracut-over lines, the inventory has %d and %d"
            % (verified["entries"], verified["dracut_over"], sum(owned.values()), over))
    if inputs.get("root_key"):
        require(built["root_key_sha256"] == sha256(read(inputs["root_key"], 65536)),
                "the initrd's build record names another membership root (%s, not --root-key's)" % built["root_key_sha256"])
    check_provenance(built, checkout or Checkout())                # #266: the record is this checkout's build
    return built


def _stage(inputs, work):
    """Every input copied once into the private work directory: every build after this reads the copies,
    so a file changed on disk between two builds changes nothing here."""
    staged = os.path.join(work, "inputs")
    os.mkdir(staged, 0o700)
    out = {}
    for key in INPUTS:
        if inputs.get(key):
            out[key] = os.path.join(staged, key)
            with open(out[key], "wb") as f:
                f.write(read(inputs[key]))
    return out


def stub_sections(data):
    """The sections that are not measured into PCR 11 (the stub's code and data): pinned by their hashes,
    since only the Secure Boot signature covers them on the host."""
    return {n: sha256(c) for n, c in sections(data) if n[1:] not in OURS and n != ".pcrsig"}


def _image_cmdline(inputs):
    require(inputs.get("usr_record"), "--usr-record is required: the image's command line names the /usr it runs (#61)")
    return image_cmdline(read(inputs["cmdline"], 4096), read(inputs["usr_record"], 1024 * 1024))


def _cpio_newc(entries):
    """Deterministic uncompressed newc cpio archive: [(path, mode, bytes)], uid=0, gid=0, mtime=0."""
    out, ino = bytearray(), 1
    for name, mode, data in list(entries) + [("TRAILER!!!", 0, b"")]:
        raw = name.encode("ascii") + b"\0"
        nlink = 2 if stat_dir(mode) else 1
        head = b"070701" + b"".join(b"%08x" % v for v in (ino, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(raw), 0))
        out += head + raw
        out += b"\0" * (-len(out) % 4) + data
        out += b"\0" * (-len(out) % 4)
        ino += 1
    return bytes(out)


def cmdline_initrd_prefix(cmdline_bytes):
    """Deterministic cpio segment prepended to .initrd so the initrd holds a byte-for-byte copy of the
    UKI's embedded .cmdline at /usr/lib/regalia/cmdline (regalia-kms-dc7 G1)."""
    return _cpio_newc([
        ("usr", 0o040755, b""),
        ("usr/lib", 0o040755, b""),
        ("usr/lib/regalia", 0o040755, b""),
        (CMDLINE_PATH, 0o100644, cmdline_bytes),
    ])


def _initrd_with_cmdline(initrd_bytes, cmdline):
    return cmdline_initrd_prefix(cmdline.encode("ascii")) + initrd_bytes


def _ukify(inputs, uname, output, run, tools, pcrsig=None):
    cmdline = _image_cmdline(inputs)
    with tempfile.TemporaryDirectory(dir=os.path.dirname(output) or None) as stage:
        combined_initrd = os.path.join(stage, "initrd.img")
        with open(combined_initrd, "wb") as f:
            f.write(_initrd_with_cmdline(read(inputs["initrd"]), cmdline))
        argv = [tools["ukify"], "build", "--config", "/dev/null", "--linux", inputs["linux"], "--initrd", combined_initrd,
                "--cmdline", cmdline, "--os-release", "@" + inputs["os_release"], "--uname", uname,
                "--stub", inputs["stub"], "--pcrpkey", inputs["pcrpkey"], "--output", output]
        if inputs.get("microcode"):
            argv += ["--microcode", inputs["microcode"]]
        if pcrsig:
            argv += ["--section", ".pcrsig:@" + pcrsig]
        _run(run, argv, "ukify build")
    return read(output)


def _check_sections(parts, inputs, uname):
    """Every measured section is the input it was built from. ukify decides what goes where; this is the
    check that it did what the record will say."""
    cmdline = _image_cmdline(inputs)
    want = {"linux": read(inputs["linux"]), "initrd": _initrd_with_cmdline(read(inputs["initrd"]), cmdline),
            "osrel": read(inputs["os_release"], 65536), "cmdline": cmdline.encode("ascii"), "uname": uname.encode("ascii"),
            "pcrpkey": read(inputs["pcrpkey"], 65536)}
    if inputs.get("microcode"):
        want["ucode"] = read(inputs["microcode"])
    for name, content in want.items():
        require(parts.get(name) == content, "the image's .%s section is not the input it was built from" % name)
    extra = sorted(set(parts) - set(want) - {"sbat"})
    require(not extra, "the image measures sections no input accounts for: %s" % ", ".join("." + n for n in extra))


def _tool_version(run, argv):
    return _run(run, argv, "reading a tool's version").decode("utf-8", "replace").strip().split("\n")[0][:120]


def _predict(parts, run, tools, work):
    """PCR 11 per phase, computed here and required to equal systemd-measure's on this machine."""
    mine = {phase: pcr11(parts, path) for phase, path in PHASE_PATHS.items()}
    argv = [tools["measure"], "calculate", "--bank=sha256", "--json=short"] + ["--phase=" + p for p in PHASE_PATHS.values()]
    flags = {"linux": "--linux", "osrel": "--osrel", "cmdline": "--cmdline", "initrd": "--initrd", "ucode": "--ucode", "uname": "--uname",
             "sbat": "--sbat", "pcrpkey": "--pcrpkey"}
    for name, content in parts.items():
        path = os.path.join(work, "section." + name)
        with open(path, "wb") as f:
            f.write(content)
        argv.append("%s=%s" % (flags[name], path))
    try:
        said = json.loads(_run(run, argv, "systemd-measure calculate"))["sha256"]
        theirs = {entry["phase"]: entry["hash"] for entry in said if entry["pcr"] == 11}
    except (ValueError, KeyError, TypeError):
        raise Refused("systemd-measure calculate did not answer as expected")
    for phase, path in PHASE_PATHS.items():
        require(theirs.get(path) == mine[phase], "this machine's systemd-measure predicts PCR 11 %s for the phase %s and this tool %s: "
                "they measure differently, and nothing is written" % (theirs.get(path), path, mine[phase]))
    return mine, flags


def _name(name):
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}", name) is not None, "the name must be a short plain name")
    return name


def _uname(uname):
    require(isinstance(uname, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}", uname) is not None, "--uname must be a kernel version")
    return uname


def build(inputs, uname, name, out_dir, run=subprocess.run, tools=TOOLS, inventory=None, unlock_client=None, *, packages=None,
          release=False):
    """Builds NAME.unsigned.efi and NAME.record.json in `out_dir`; returns the record."""
    return _build(inputs, uname, name, out_dir, run, tools, inventory, unlock_client, packages or {}, release=release)


def _build(inputs, uname, name, out_dir, run, tools, inventory, unlock_client, packages, *, release=False):
    _name(name), _uname(uname)
    if not inputs.get("microcode"):
        require(not release, "--release requires the pinned --microcode payload and --microcode-package")
        print("WARNING: building a development UKI without microcode", file=sys.stderr)
    with contextlib.ExitStack() as cleanup:
        staging = cleanup.enter_context(tempfile.TemporaryDirectory())
        inputs = _stage(inputs, staging)
        pinned = None
        if packages is not None:
            pins = bootpins.load()
            require(uname == pins["linux"]["uname"], "--uname differs from the pinned kernel release %s" % pins["linux"]["uname"])
            roles = {role for role in bootpins.ROLES if inputs.get(role)}
            require({"linux", "stub"} <= roles and set(packages) == roles,
                    "give the pinned package for each selected boot input (--linux-package, --stub-package, --microcode-package)")
            pinned = {}
            for role in sorted(roles):
                payload = os.path.join(staging, "verified-" + role)
                pinned[role] = bootpins.unpack(role, pins[role], packages[role], payload)
                bootpins.verify(role, pins[role], inputs[role])
                inputs[role] = payload
        client_digest = sha256(read(unlock_client)) if unlock_client else None
        check_root_key(inputs)
        review = review_initrd(inputs["initrd"], run, tools, inventory, client_digest,
                               sha256(read(inputs["root_key"], 65536)) if inputs.get("root_key") else None,
                               reject_embedded_microcode=True)
        check_initrd_build(inputs, client_digest, inventory, uname=uname, kernel_pin=pinned["linux"] if pinned else None)
        fingerprint, _ = public_key(read(inputs["pcrpkey"], 65536), "--pcrpkey", run, tools)
        os.makedirs(out_dir, exist_ok=True)
        for path in (os.path.join(out_dir, name + ".unsigned.efi"), os.path.join(out_dir, name + ".record.json")):
            require(not os.path.lexists(path), "%s already exists: nothing is overwritten" % path)
        work = cleanup.enter_context(tempfile.TemporaryDirectory(dir=out_dir))
        image = os.path.join(work, "image.efi")
        data = _ukify(inputs, uname, image, run, tools)
        parts = measured(data)
        require(".pcrsig" not in dict(sections(data)), "an unsigned image must have no .pcrsig section")
        _check_sections(parts, inputs, uname)
        values, _ = _predict(parts, run, tools, work)
        record = {
            "schema": PINNED_SCHEMA if pinned is not None else SCHEMA, "name": name, "uname": uname,
            "inputs": {k: {"sha256": sha256(read(inputs[k])), "size": os.path.getsize(inputs[k])} for k in INPUTS if inputs.get(k)},
            "sections": {"." + n: sha256(c) for n, c in parts.items()},
            "unsigned_sha256": sha256(data), "stub_sections": stub_sections(data), "cmdline": parts["cmdline"].decode("ascii"),
            "usr_roothash": usrhash(parts["cmdline"].decode("ascii")), "phase_paths": dict(PHASE_PATHS), "pcr11": values, "pcrpkey_pkfp": fingerprint,
            "initrd_review": review,
            "tools": {"ukify": _tool_version(run, [tools["ukify"], "--version"]),
                      "systemd_measure": _tool_version(run, [tools["measure"], "--version"])}}
        if pinned is not None:
            record["boot_pins"] = pinned
            record["release"] = release
        _place(image, os.path.join(out_dir, name + ".unsigned.efi"))
    _write(os.path.join(out_dir, name + ".record.json"), record)
    return record


def _record_bytes(record):
    return json.dumps(record, indent=2, sort_keys=True).encode("ascii") + b"\n"


def _write(path, record):
    # never through a link, never over an existing file
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(_record_bytes(record))
        f.flush()
        os.fsync(f.fileno())


def _place(source, destination):
    """Moves `source` to `destination`, which must not exist (os.link refuses an existing name)."""
    os.link(source, destination)
    os.unlink(source)


RECORD_KEYS = ("schema", "name", "uname", "inputs", "sections", "unsigned_sha256", "stub_sections", "cmdline", "usr_roothash", "phase_paths", "pcr11",
               "pcrpkey_pkfp", "initrd_review", "tools")


def load_record(raw, signed=None):
    """A build record, checked. `signed`: True requires the signing part, False refuses it, None takes either."""
    try:
        record = membership.load(raw, limit=1024 * 1024)
    except RecursionError:
        raise Refused("not a build record: nested too deeply")
    require(isinstance(record, dict), "a build record is one JSON object")
    has = "signed" in record
    require(signed is None or has == signed, "the record %s" % ("is already signed" if has else "is of an unsigned image"))
    schema = record.get("schema")
    require(schema in (SCHEMA, PINNED_SCHEMA), "record schema must be %s or %s" % (SCHEMA, PINNED_SCHEMA))
    membership.exact(record, RECORD_KEYS + (("boot_pins", "release") if schema == PINNED_SCHEMA else ())
                     + (("signed",) if has else ()), "record")
    _name(record["name"]), _uname(record["uname"])
    require(record["phase_paths"] == PHASE_PATHS, "the record's phase paths are not this tool's")
    require(isinstance(record["cmdline"], str), "record.cmdline is not text")
    cmdline_text(record["cmdline"].encode("ascii", "replace"))      # the same rules, read back
    require(sha256(record["cmdline"].encode("ascii")) == record["sections"].get(".cmdline"), "record.cmdline is not the image's .cmdline section")
    # the /usr it names (#61): the one usrhash= of its measured command line, and so of its PCR 11
    require(record["usr_roothash"] == usrhash(record["cmdline"]), "record.usr_roothash is not the usrhash= of its command line")
    require("usr_record" in record["inputs"], "record.inputs names no /usr record (--usr-record): the image's /usr is unaccounted for (#61)")
    membership.exact(record["pcr11"], attest.PHASES, "record.pcr11")
    check_review(record["initrd_review"])
    for field in [record["unsigned_sha256"], record["pcrpkey_pkfp"]] + list(record["pcr11"].values()):
        require(attest.is_hex(field, 64), "the record holds a value that is not a SHA-256 in lowercase hex")
    require(isinstance(record["sections"], dict) and set(record["sections"]) <= {"." + n for n in OURS}
            and all(attest.is_hex(v, 64) for v in record["sections"].values()), "record.sections is not a map of this tool's sections")
    require(isinstance(record["stub_sections"], dict) and record["stub_sections"] and set(record["stub_sections"]) <= set(STUB_SECTIONS)
            and all(attest.is_hex(v, 64) for v in record["stub_sections"].values()), "record.stub_sections is not a map of the stub's sections")
    require(isinstance(record["inputs"], dict) and set(record["inputs"]) <= set(INPUTS), "record.inputs names an input this tool does not take")
    for key, entry in record["inputs"].items():
        label = "record.inputs.%s" % key
        membership.exact(entry, ("sha256", "size"), label)
        require(attest.is_hex(entry["sha256"], 64) and type(entry["size"]) is int, "record.inputs.%s is malformed" % key)
    if schema == PINNED_SCHEMA:
        pins = bootpins.load()
        roles = set(bootpins.ROLES) & set(record["inputs"])
        require({"linux", "stub"} <= roles, "pinned record requires kernel and stub inputs")
        require(type(record["release"]) is bool, "record.release must be a boolean")
        require(not record["release"] or "microcode" in roles, "a release record requires pinned microcode")
        membership.exact(record["boot_pins"], roles, "record.boot_pins")
        require(record["uname"] == pins["linux"]["uname"], "record.uname differs from the pinned kernel release")
        for role in roles:
            claim = record["boot_pins"][role]
            require(claim == {field: pins[role][field] for field in bootpins.METADATA}
                    and claim["sha256"] == record["inputs"][role]["sha256"], "record boot pin for %s differs from the manifest or input" % role)
        require(record["sections"].get(".linux") == pins["linux"]["sha256"], "record .linux differs from the pinned kernel")
        ucode = pins["microcode"]["sha256"] if "microcode" in roles else None
        require(record["sections"].get(".ucode") == ucode, "record .ucode differs from the pinned microcode selection")
    if has:
        membership.exact(record["signed"], ("image_sha256", "pcr_signatures", "secure_boot_cert_sha256")
                         + (("key_provenance",) if "key_provenance" in record["signed"] else ()), "record.signed")
        require("key_provenance" not in record["signed"] or (isinstance(record["signed"]["key_provenance"], str) and re.fullmatch(
            r"offline-keys session [0-9a-f]{32}", record["signed"]["key_provenance"]) is not None),
            "record.signed.key_provenance is not an offline-keys session")
        membership.exact(record["signed"]["pcr_signatures"], attest.PHASES, "record.signed.pcr_signatures")
        for phase, entry in record["signed"]["pcr_signatures"].items():
            membership.exact(entry, ("pkfp", "pol"), "record.signed.pcr_signatures.%s" % phase)
            require(attest.is_hex(entry["pkfp"], 64) and attest.is_hex(entry["pol"], 64), "record.signed.pcr_signatures.%s is malformed" % phase)
        require(attest.is_hex(record["signed"]["image_sha256"], 64) and attest.is_hex(record["signed"]["secure_boot_cert_sha256"], 64),
                "record.signed is malformed")
    return record


def check_pcrsig(raw, record, keys, run=subprocess.run, tools=TOOLS):
    """The image's .pcrsig, checked without systemd: exactly one signature per phase, each by that phase's
    key (`keys`: {phase: (pkfp, public key PEM)}), over the policy of the PCR 11 the record predicts, and
    each verifies. Returns {phase: {"pkfp", "pol"}}."""
    try:
        document = membership.load(raw.rstrip(b"\0"), limit=65536)      # duplicate keys refused, as everywhere here
    except Refused:
        raise Refused("the image's .pcrsig is not a PCR signature document")
    require(isinstance(document, dict) and set(document) == {"sha256"} and isinstance(document["sha256"], list),
            "the PCR signatures cover a bank other than SHA-256, or the document is not one")
    entries = document["sha256"]
    for entry in entries:
        membership.exact(entry, ("pcrs", "pkfp", "pol", "sig"), "a PCR signature")
    require(len(entries) == len(attest.PHASES), "the image carries %d PCR signatures, not one per phase" % len(entries))
    out = {}
    for phase in attest.PHASES:
        fingerprint, pem = keys[phase]
        want = policy_digest(record["pcr11"][phase])
        mine = [e for e in entries if isinstance(e, dict) and e.get("pkfp") == fingerprint]
        require(len(mine) == 1, "the image carries %d signatures by the %s-phase key, not one" % (len(mine), phase))
        entry = mine[0]
        require(entry.get("pcrs") == [11] and entry.get("pol") == want and isinstance(entry.get("sig"), str),
                "the %s-phase key signed something other than the PCR 11 the record predicts for that phase" % phase)
        try:
            signature = base64.b64decode(entry["sig"], validate=True)
        except ValueError:
            raise Refused("the %s-phase signature is not base64" % phase)
        with tempfile.TemporaryDirectory() as work:
            paths = {n: os.path.join(work, n) for n in ("key", "sig", "pol")}
            for n, content in (("key", pem), ("sig", signature), ("pol", bytes.fromhex(want))):
                with open(paths[n], "wb") as f:
                    f.write(content)
            done = run([tools["openssl"], "dgst", "-sha256", "-verify", paths["key"], "-signature", paths["sig"], paths["pol"]], capture_output=True)
        require(done.returncode == 0, "the %s-phase PCR signature does not verify under its key" % phase)
        out[phase] = {"pkfp": fingerprint, "pol": want}
    return out


URI_ATTRIBUTES = p11uri.ATTRIBUTES


def _key_argument(value, source, what):
    """A key option: a file, or with engine:pkcs11 a PKCS#11 URI that names the card by serial and token
    label and the key by label or id, and carries nothing else (p11uri.parse, shared with manifest.py), or with fd
    /dev/fd/N, a sealed memfd of this process that the tool is handed (the offline keys, main's --*-key-fd)."""
    if source == "fd":
        found = re.fullmatch(r"/dev/fd/(\d+)", value)
        require(found is not None, "%s: an offline key is /dev/fd/N" % what)
        fd = int(found.group(1))
        import fcntl
        require(os.readlink("/proc/self/fd/%d" % fd).startswith("/memfd:") and fcntl.fcntl(fd, fcntl.F_GET_SEALS) & fcntl.F_SEAL_WRITE,
                "%s: descriptor %d is not a sealed memfd" % (what, fd))
        return value
    if source == "file":
        require(os.path.isfile(value), "%s: %s is not a file (with a token, pass --key-source engine:pkcs11 and a PKCS#11 URI)" % (what, value))
        return value
    p11uri.parse(value, what)
    return value


@contextlib.contextmanager
def _closing(fds):
    """Close every descriptor `fds` holds when the block ends, however it ends."""
    try:
        yield fds
    finally:
        for fd in fds:
            os.close(fd)


def _offline_key(fd, fingerprint, role, opened, run, tools):
    """The offline key on `fd` (keyfd.read), its buffer zeroed, in a sealed memfd appended to `opened`, as /dev/fd/N:
    refused unless its public half has `fingerprint`, its certificate's."""
    from cryptography.hazmat.primitives import serialization
    what = "the %s key" % role.replace("_", " ")
    buffer = keyfd.read(fd, what)
    try:
        try:
            private = serialization.load_pem_private_key(bytes(buffer), password=None)
        except (ValueError, TypeError) as error:
            raise Refused("%s: not an unencrypted PKCS#8 PEM key (%s)" % (what, type(error).__name__)) from None
        spki = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        del private
        require(public_key(spki, what, run, tools)[0] == fingerprint, "%s is not the key of its certificate: nothing is signed" % what)
        opened.append(keyfd.sealed_memfd(buffer))
    finally:
        keyfd.zero(buffer)
    return "/dev/fd/%d" % opened[-1]


STAGING_VARIANT_WORD = "regalia.staging=1"    # the staging variant's own kernel word, always on its measured command line


def certificate_cns(subject):
    """Every CN attribute of the subject (RFC 2253, as `certificate_subject` reads it), as its values in the
    subject's order, whatever position each holds and whatever its case: empty if the subject names no CN.
    Attributes are separated by ',' or '+' only when preceded by an even number of backslashes, so an escaped
    comma (\\,) stays inside its value while an escaped backslash before a comma (\\\\,) still separates attributes."""
    if not isinstance(subject, str):
        return []
    parts, start, backslashes = [], 0, 0
    for i, ch in enumerate(subject):
        if ch == "\\":
            backslashes += 1
            continue
        if ch in (",", "+") and backslashes % 2 == 0:
            parts.append(subject[start:i])
            start = i + 1
        backslashes = 0
    parts.append(subject[start:])
    cns = []
    for part in parts:
        name, sep, value = part.strip().partition("=")
        if sep and name.strip().casefold() == "cn":
            cns.append(value.strip())
    return cns


def certificate_cn(subject):
    """The subject's first CN (certificate_cns): None if the subject names no CN."""
    cns = certificate_cns(subject)
    return cns[0] if cns else None


def says_test(subject):
    """A certificate that says TEST of itself: the value of ANY of its CNs is TEST as a word — TEST, TEST-… or
    TEST …, whatever the case (TESTNET is not TEST, and TEST in another attribute is not its word). A subject may
    carry more than one CN, and one that says TEST is enough, at whatever position the subject gives it."""
    return any(re.match(r"test(?![0-9a-z])", cn.casefold()) is not None for cn in certificate_cns(subject))


def check_signing_keys(subjects, cmdline, usr_record_raw):
    """The signer's check of the three certificates: a TEST key signs only the staging variant (regalia-kms-kk0p).
    `subjects`: the certificates' subjects, as `certificate_subject` reads them; a certificate with a CN that
    says TEST is a TEST key, by its own word (says_test: any CN of the subject, whatever the case), never by its
    file's name. The staging variant is what the build itself says, in
    the two places the staging build always writes: regalia.staging=1 on the measured command line, once, and
    "variant": "staging" in the /usr record (build-rootfs.sh's). A production build signed with a TEST key is the
    one image that could be taken for the real one: refused here, before anything is written. A production
    certificate is not judged here: the build's own checks decide it."""
    values = subjects.values() if isinstance(subjects, dict) else subjects
    if not any(says_test(subject) for subject in values):
        return
    words = cmdline.split() if isinstance(cmdline, str) else []
    require(words.count(STAGING_VARIANT_WORD) == 1,
            "a TEST key signs only the staging variant: the command line does not carry %s, once (it carries %s): nothing is signed"
            % (STAGING_VARIANT_WORD, " ".join(w for w in words if w == STAGING_VARIANT_WORD) or "none"))
    try:
        record = json.loads(usr_record_raw)
        variant = record.get("variant") if isinstance(record, dict) else None
    except (TypeError, ValueError):
        variant = None
    require(variant == "staging",
            "a TEST key signs only the staging variant: the /usr record says %r, not staging: nothing is signed" % (variant,))


def _file_digest(path):
    """A file's SHA-256 and size, read in pieces: a /usr image may be larger than `read` takes."""
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def production_files(subjects, cmdline, usr_record_raw, name, usr_record, usr, usr_verity):
    """What the production marker says of the three install inputs that exist before the signing (regalia-kms-3nct):
    {file name: sha256} of the /usr record (`usr_record_raw`, the bytes the build record names, from the path
    `usr_record`) and of the two images at `usr` and `usr_verity`, which must be the ones that record names. Refused if a
    certificate says TEST (`subjects`, as check_signing_keys takes them), if the command line or the record says the set
    is not the production variant, or if the set's five files, the image `name`'s two included, do not have five names
    (install-host.sh finds each digest by the file's name)."""
    values = subjects.values() if isinstance(subjects, dict) else subjects
    require(not any(says_test(subject) for subject in values),
            "a TEST key signs no production set: no production marker is written, and nothing is signed")
    require(not any(_cmdline_key(word) == "regalia.staging" for word in cmdline.split()),
            "the command line carries regalia.staging: no production marker is written for the staging variant, and nothing is signed")
    usr_roothash(usr_record_raw)                      # the record's shape, before a field of it is read
    record = membership.load(usr_record_raw, limit=1024 * 1024)
    require(record.get("variant") == "production",
            "the /usr record says %r, not production: no production marker is written, and nothing is signed" % (record.get("variant"),))
    files = {os.path.basename(usr_record): sha256(usr_record_raw)}
    for option, path, what, field in (("--usr", usr, "usr.erofs", "erofs"), ("--usr-verity", usr_verity, "usr.verity", "verity")):
        digest, size = _file_digest(path)
        require((digest, size) == (record["usr"].get(field + "_sha256"), record["usr"].get(field + "_size")),
                "%s is not the %s the /usr record names (sha256 %s, %d bytes): nothing is signed" % (option, what, digest, size))
        files[os.path.basename(path)] = digest
    require(len(set(files) | {name + ".efi", name + ".signed.json"}) == 5,
            "the set's five files must have five different names, the marker lists them by name: nothing is signed")
    return files


def sign(inputs, record, keys, source, out_dir, run=subprocess.run, tools=TOOLS, second_record=None, report=None, inventory=None,
         key_provenance=None, key_fds=None, usr_images=None):
    """_signed, with every key descriptor of `key_fds` closed when it returns: those it read (keyfd.read closes each) and
    those it never reached because a check refused first."""
    unread = dict(key_fds or {})
    try:
        return _signed(inputs, record, keys, source, out_dir, run, tools, second_record, report, inventory, key_provenance, key_fds, unread,
                       usr_images)
    finally:
        for fd in unread.values():
            try:
                os.close(fd)
            except OSError:
                pass


def _signed(inputs, record, keys, source, out_dir, run, tools, second_record, report, inventory, key_provenance, key_fds, unread,
            usr_images):
    """Signs the image `record` describes, rebuilt from `inputs`. `second_record` is the same image's record
    from another builder, and must be identical. `keys`: {"initrd" | "system" | "secure_boot": (key file
    or PKCS#11 URI, certificate file)}; with source "fd" the key is None and `key_fds` names each role's descriptor
    (the offline keys, keyfd.py). A descriptor is read only after EVERY check below has passed, right before the first
    signature, and each key's public half must be its certificate's before any tool signs with it (regalia-kms-d9 on
    #353). `key_provenance` ("offline-keys session <ID>", required with source "fd" and only then) goes into the signed
    record. Writes NAME.efi and NAME.signed.json; with `usr_images` (the paths of usr.erofs and usr.verity), then
    NAME.manifest.json, the production marker (production_files)."""
    require(source in KEY_SOURCES, "--key-source is one of %s" % ", ".join(KEY_SOURCES))
    require((source == "fd") == (key_provenance is not None), "offline keys (fd) and only they carry the offline-keys session")
    if key_provenance is not None:
        require(re.fullmatch(r"offline-keys session [0-9a-f]{32}", key_provenance) is not None, "the key provenance is not an offline-keys session")
    handed = lambda key: {"pass_fds": (int(key.rsplit("/", 1)[1]),)} if source == "fd" else {}       # noqa: E731
    load_record(membership.canonical(record), signed=False)
    require(second_record is not None, "a second builder's record is required: one builder alone does not decide what is signed")
    load_record(membership.canonical(second_record), signed=False)
    require(membership.canonical(second_record) == membership.canonical(record), "the two builders' records differ: nothing is signed")
    # #248: an image is signed only from a reproducible initrd, whatever calls this (not only the command line)
    require("initrd_build" in record["inputs"], "the record names no initrd build record (--initrd-build): an image is signed only "
            "from an initrd every builder built itself (#248), so nothing is signed")
    # #198: no image is signed whose initrd was not reviewed and found to open the disk only as it must
    require(record["initrd_review"]["passed"], "the record's initrd review did not pass, so nothing is signed: %s"
            % "; ".join(record["initrd_review"]["findings"]))
    if source == "fd":
        require(isinstance(key_fds, dict) and set(key_fds) == {"initrd", "system", "secure_boot"}
                and all(keys[role][0] is None for role in key_fds), "offline keys: a descriptor for each of the three, and no key path")
    else:
        require(key_fds is None, "key descriptors are offline keys (source fd)")
        for role in ("initrd", "system", "secure_boot"):
            _key_argument(keys[role][0], source, "the %s key" % role.replace("_", " "))
    # Snapshot each certificate once into a private directory before any check, so the public-key check,
    # TEST-subject check, signing tools and recorded digest all read the exact same bytes (regalia-kms-kk0p).
    with tempfile.TemporaryDirectory(prefix="uki-sign-certs-") as cert_work:
        cert_bytes = {role: read(keys[role][1], 65536) for role in ("initrd", "system", "secure_boot")}
        cert_copies = {}
        for role, content in cert_bytes.items():
            copy_path = os.path.join(cert_work, role + ".crt")
            with open(copy_path, "xb") as stream:
                stream.write(content)
            cert_copies[role] = copy_path
        keys = {role: (keys[role][0], cert_copies[role]) for role in ("initrd", "system", "secure_boot")}
        public = {role: public_key(cert_bytes[role], "the %s certificate" % role.replace("_", " "), run, tools) for role in keys}
        fingerprints = [public[role][0] for role in ("initrd", "system", "secure_boot")]
        require(len(set(fingerprints)) == 3, "the two PCR keys and the Secure Boot key must be three different keys")
        require(public["system"][0] == record["pcrpkey_pkfp"], "the system-phase certificate is not for the key the image carries (.pcrpkey)")
        # each input is read once here, and what is judged or shown before the copies are made is judged from the very
        # bytes whose digest matched, never from a second read of the original path (regalia-kms-kk0p.1)
        checked = {}
        for key, entry in record["inputs"].items():
            content = read(inputs[key]) if inputs.get(key) else None
            require(content is not None and sha256(content) == entry["sha256"], "the input --%s is not the one the record was built from"
                    % key.replace("_", "-"))
            if key in ("cmdline", "usr_record", "root_key"):
                checked[key] = content
        require(set(k for k in INPUTS if inputs.get(k)) == set(record["inputs"]), "the inputs given are not the record's set of inputs")
        # the command line the image gets, made from the checked bytes as the build makes it. The staging word is judged on
        # this one, never on the record's word for it; the built image is held to the same text below (check_image)
        cmdline = image_cmdline(checked["cmdline"], checked["usr_record"])
        require(cmdline == record["cmdline"], "the command line that --cmdline and --usr-record give the image is not the one the record "
                "states: nothing is signed")
        # the certificates' own word, before anything is written: a TEST key (its subject says so) signs only the
        # staging variant; a production build signed with a TEST key is the confusable one (regalia-kms-kk0p)
        subjects = {role: certificate_subject(cert_bytes[role], "the %s certificate" % role.replace("_", " "), run, tools)
                    for role in keys}
        check_signing_keys(subjects, cmdline, checked["usr_record"])
        name, uname = record["name"], record["uname"]
        files = None if usr_images is None else production_files(subjects, cmdline, checked["usr_record"], name,
                                                                 inputs["usr_record"], *usr_images)
        os.makedirs(out_dir, exist_ok=True)
        for path in [os.path.join(out_dir, name + suffix) for suffix in (".efi", ".signed.json") + ((".manifest.json",) if files else ())]:
            require(not os.path.lexists(path), "%s already exists: nothing is overwritten" % path)
        # what is about to be signed, shown before any key is touched
        (report or (lambda line: print(line, file=sys.stderr)))(
            "signing %s: unsigned image %s; inputs %s; the initrd trusts membership root %s" % (name, record["unsigned_sha256"],
                ", ".join("%s %s" % (k, e["sha256"][:16]) for k, e in sorted(record["inputs"].items())),
                ", ".join("%s %s" % (alg, key[:16]) for alg, key in (check_root_key(inputs, checked.get("root_key")) or [])) or "NONE GIVEN"))
        opened = []                                   # the offline keys' memfds: closed whatever happens
        with tempfile.TemporaryDirectory(dir=out_dir) as work, _closing(opened):
            inputs = _stage(inputs, work)
            for key, entry in record["inputs"].items():               # the copies, not the originals, are what is built
                require(sha256(read(inputs[key])) == entry["sha256"], "the input --%s changed while it was copied" % key.replace("_", "-"))
            # the review again, here, on the copy that is about to be built and signed: not taken on the record's word
            # the client held to the hash the record states: the one both builders compiled
            mine = review_initrd(inputs["initrd"], run, tools, inventory, record["initrd_review"]["clients"].get(UNLOCK_BINARIES[0]),
                                 record["initrd_review"]["root_key"])
            require(mine == record["initrd_review"],
                    "this machine's review of the initrd is not the record's: nothing is signed")
            # load_record checked the UKI pin against the manifest and the staged
            # input check above bound its payload digest to this copy of --linux.
            check_initrd_build(inputs, record["initrd_review"]["clients"].get(UNLOCK_BINARIES[0]), inventory,
                               uname=uname, kernel_pin=record.get("boot_pins", {}).get("linux"))
            # the third build: this machine must get the bytes the record names before it signs anything
            data = _ukify(inputs, uname, os.path.join(work, "unsigned.efi"), run, tools)
            require(sha256(data) == record["unsigned_sha256"], "this machine built another image than the record's (%s, not %s): "
                    "nothing is signed" % (sha256(data), record["unsigned_sha256"]))
            parts = check_image(data, record, run, tools)
            _, flags = _predict(parts, run, tools, work)             # and this machine's systemd-measure gives the same PCR 11
            if source == "fd":
                # every check has passed: only now are the offline keys read, each into its own sealed memfd, and each must
                # be the key of its certificate before any tool signs with it
                keys = {role: (_offline_key(unread.pop(role), public[role][0], role, opened, run, tools), keys[role][1]) for role in key_fds}
            pcrsig = None
            for phase in attest.PHASES:
                argv = [tools["measure"], "sign", "--bank=sha256", "--phase=" + PHASE_PATHS[phase], "--private-key=" + keys[phase][0],
                        "--certificate=" + keys[phase][1]] + ["%s=%s" % (flags[n], os.path.join(work, "section." + n)) for n in parts]
                if source == "engine:pkcs11":
                    argv.append("--private-key-source=" + source)
                if pcrsig:
                    argv.append("--append=" + pcrsig)
                _purge_pin(run)
                try:
                    out = _run(run, argv, "signing the %s-phase PCR 11" % phase, env=_clean_env(), **handed(keys[phase][0]))
                finally:
                    _purge_pin(run)
                pcrsig = os.path.join(work, "pcrsig-%s.json" % phase)
                with open(pcrsig, "wb") as f:
                    f.write(out)
            signatures = check_pcrsig(read(pcrsig, 65536), record, public, run, tools)
            carrying = _ukify(inputs, uname, os.path.join(work, "pcrsigned.efi"), run, tools, pcrsig=pcrsig)
            # EVERY section, the stub's code included, must be the third build's, apart from the added .pcrsig
            require([s for s in sections(carrying) if s[0] != ".pcrsig"] == sections(data),
                    "attaching the PCR signatures changed a section of the image (the stub's or a measured one)")
            check_pcrsig(dict(sections(carrying))[".pcrsig"], record, public, run, tools)
            final = os.path.join(work, "signed.efi")
            argv = [tools["sbsign"], "--key", keys["secure_boot"][0], "--cert", keys["secure_boot"][1], "--output", final, os.path.join(work, "pcrsigned.efi")]
            if source == "engine:pkcs11":
                argv[1:1] = ["--engine", source.split(":", 1)[1]]
            _run(run, argv, "the Secure Boot signature", **handed(keys["secure_boot"][0]))
            _run(run, [tools["sbverify"], "--cert", keys["secure_boot"][1], final], "checking the Secure Boot signature")
            signed = read(final)
            require(sections(signed) == sections(carrying), "the Secure Boot signature changed a section of the image")
            certificate = _run(run, [tools["openssl"], "x509", "-outform", "der"], "reading the Secure Boot certificate", input=cert_bytes["secure_boot"])
            _place(final, os.path.join(out_dir, name + ".efi"))
            result = dict(record, signed=dict({"image_sha256": sha256(signed), "pcr_signatures": signatures,
                                               "secure_boot_cert_sha256": sha256(certificate)},
                                              **({"key_provenance": key_provenance} if key_provenance else {})))
            _write(os.path.join(out_dir, name + ".signed.json"), result)
            if files:
                # last, so a signing that stops part way leaves no marker; and whole: it is written and synced here, and only then
                # takes its name, so a crash leaves no part of one there
                files.update({name + ".efi": result["signed"]["image_sha256"], name + ".signed.json": sha256(_record_bytes(result))})
                _write(os.path.join(work, "manifest.json"), {"test_only": False, "variant": "production", "files": files})
                _place(os.path.join(work, "manifest.json"), os.path.join(out_dir, name + ".manifest.json"))
    return result


def check_image(data, record, run, tools):
    """The image `data`, held to what `record` (as load_record takes it) says of its content: every measured section, the
    stub's, the PCR 11 they give, and the key it carries. Its command line is then record["cmdline"], which load_record
    holds to the .cmdline digest. The one comparison of `sign`, on the image it built, before any key is used, and of
    `verify`, on the signed one, so the two cannot differ. Returns the measured sections."""
    parts = measured(data)
    require({"." + n: sha256(c) for n, c in parts.items()} == record["sections"], "the image's measured sections are not the record's")
    require(stub_sections(data) == record["stub_sections"], "the image's stub is not the record's")
    require({phase: pcr11(parts, path) for phase, path in PHASE_PATHS.items()} == record["pcr11"], "the image does not measure what its record says")
    require(public_key(parts["pcrpkey"], "the image's .pcrpkey", run, tools)[0] == record["pcrpkey_pkfp"],
            "the image's .pcrpkey is not the system-phase key")
    return parts


def verify(image, record, public_keys, secure_boot_cert, run=subprocess.run, tools=TOOLS, inventory=None):
    """`image` is the signed image `record` (a signed record) describes. `public_keys`: {phase: PEM} of the
    two PCR keys; their fingerprints must be the record's. `secure_boot_cert` is required: the stub's code
    is not in PCR 11, and the Secure Boot signature is what covers it. Returns the record's PCR 11 values."""
    load_record(membership.canonical(record), signed=True)
    require(secure_boot_cert, "the Secure Boot certificate is required: without it nothing vouches for the stub")
    data = read(image)
    require(sha256(data) == record["signed"]["image_sha256"], "the image is not the file the record names")
    parts = check_image(data, record, run, tools)
    keys = {phase: public_key(public_keys[phase], "the %s-phase public key" % phase, run, tools) for phase in attest.PHASES}
    for phase in attest.PHASES:
        require(keys[phase][0] == record["signed"]["pcr_signatures"][phase]["pkfp"], "the %s-phase key given is not the one the record names" % phase)
    require(keys["system"][0] == record["pcrpkey_pkfp"], "the image's .pcrpkey is not the system-phase key")
    found = dict(sections(data)).get(".pcrsig")
    require(found is not None, "the image carries no PCR signatures")
    check_pcrsig(found, record, keys, run, tools)
    certificate_pem = read(secure_boot_cert, 65536)
    certificate = _run(run, [tools["openssl"], "x509", "-outform", "der"], "reading the Secure Boot certificate", input=certificate_pem)
    require(sha256(certificate) == record["signed"]["secure_boot_cert_sha256"], "the Secure Boot certificate given is not the one the record names")
    # sbverify takes paths. Give it private copies of the exact bytes checked above.
    with tempfile.TemporaryDirectory(prefix="uki-verify-") as work:
        image_copy = os.path.join(work, "image.efi")
        cert_copy = os.path.join(work, "secure-boot.crt")
        for path, content in ((image_copy, data), (cert_copy, certificate_pem)):
            with open(path, "xb") as stream:
                stream.write(content)
        _run(run, [tools["sbverify"], "--cert", cert_copy, image_copy], "checking the Secure Boot signature")
    # and the initrd it carries reviewed again, here, on the operator's machine (#198): the signatures say
    # the reviewed record was signed, this says the bytes still pass the same rules and start with the baked .cmdline
    prefix = cmdline_initrd_prefix(parts["cmdline"])
    require(parts["initrd"].startswith(prefix),
            "the image's initrd does not carry the baked command line (%s)" % CMDLINE_PATH)
    require(record["initrd_review"]["passed"] and review_initrd_data(parts["initrd"][len(prefix):], run, tools, inventory,
                                                                     record["initrd_review"]["clients"].get(UNLOCK_BINARIES[0]),
                                                                     record["initrd_review"]["root_key"]) == record["initrd_review"],
            "the image's initrd does not pass the review its record states")
    return dict(record["pcr11"])


MAX_CREDENTIALS = 32
MAX_CREDENTIAL_BYTES = 1024 * 1024


def credential_files(esp):
    """{file name: bytes} of a node's ESP credentials (<ESP>/loader/credentials), as the stub reads them:
    regular files only, no link (the stub would read the target; a reviewer reading the directory would
    not), bounded in number and size. Stricter than the stub on purpose: a subdirectory, which the stub
    would skip, is refused, so the directory holds exactly what is measured.
    The stub also measures PER-IMAGE credentials and addons (<ESP>/EFI/**/<image>.efi.extra.d/) and GLOBAL
    addons (<ESP>/loader/addons/) into PCR 12. A KMS host has none; any found is refused, because the PCR 12
    computed here would not be the one the host shows. No path component may be a link. Names are
    compared case-insensitively, as FAT and the stub compare them."""
    # The ESP is FAT: names are compared case-insensitively there, and by the stub. So is every check here.
    # The whole tree is walked once: no link anywhere (a link would measure files the installed ESP does
    # not hold), no per-image credentials or addons (*.efi.extra.d, wherever an image may sit), no global
    # addons (loader/addons), and no two names in one directory that FAT would take for one.
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        esp_fd = os.open(esp, directory_flags)
    except FileNotFoundError:
        raise Refused("%s has no loader/credentials directory: a KMS host's ESP holds its credentials there" % esp) from None
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused("%s is a link: give the ESP itself, as a directory" % esp) from None
        raise
    try:
        return _credential_files(esp, esp_fd)
    finally:
        os.close(esp_fd)


def _credential_files(esp, esp_fd):
    def scan_error(error):
        raise error

    credentials, extra, addons = None, [], []
    for top, dirs, files_here, directory in os.fwalk(".", dir_fd=esp_fd, onerror=scan_error):
        display = os.path.join(esp, top[2:]) if top != "." else esp
        for name in dirs + files_here:
            entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(not stat.S_ISLNK(entry.st_mode), "%s is a link: the ESP is read as it will be installed, with no link"
                    % os.path.join(display, name))
        folded = [n.casefold() for n in dirs + files_here]
        twins = sorted({n for n in folded if folded.count(n) > 1})
        require(not twins, "%s holds names FAT would take for one (%s)" % (display, ", ".join(twins)))
        where = os.path.normpath(top).casefold()
        extra += [os.path.normpath(os.path.join(top, d)) for d in dirs if d.casefold().endswith(".extra.d")]
        if where == "loader/addons":
            addons += files_here + dirs
        if where == "loader/credentials":
            credentials = _read_credentials(directory, display, dirs + files_here)
    require(not extra, "the ESP holds per-image credentials or addons (%s): systemd-stub measures them into PCR 12 too, and a KMS host has none"
            % ", ".join(sorted(extra)))
    require(not addons, "the ESP holds global addons (%s): systemd-stub measures them into PCR 12 too, and a KMS host has none" % ", ".join(sorted(addons)))
    require(credentials is not None, "%s has no loader/credentials directory: a KMS host's ESP holds its credentials there" % esp)
    return credentials


def _read_credentials(directory, display, names):
    require(len(names) <= MAX_CREDENTIALS, "%s holds %d files; a KMS host has a handful of credentials" % (display, len(names)))
    files = {}
    for name in sorted(names):
        path = os.path.join(display, name)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode), "%s is not a regular file: a credential directory holds files only" % path)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                files[name] = stream.read(MAX_CREDENTIAL_BYTES + 1)
            require(len(files[name]) <= MAX_CREDENTIAL_BYTES, "%s is larger than %d bytes" % (path, MAX_CREDENTIAL_BYTES))
        finally:
            os.close(fd)
    return files


def measurement_set(record, label, firmware, pcrs, credentials):
    """The measurement set of this image on one host (KERNEL-UPDATE.md step 1.4): that host's TPM firmware
    version and its own PCR values, with PCR 11 per phase from the record, and with `credentials` (the
    node's ESP credential files, {file name: bytes}) PCR 12 as systemd-stub will measure them
    (espcreds.pcr12). PCR 12 has one value for both phases: nothing extends it after the initrd (measured
    in the unlock boot test, #215). It is never given by hand: a set that should hold it is made from the
    files. It is REQUIRED: a set without it would leave PCR 12 unattested, the gap #66 closed, and after
    stage B2 a host with no credentials cannot be unlocked unattended anyway. The set also names the /usr the
    image runs, the record's usr_roothash (#61): load_record has checked it is the usrhash= of the measured
    command line, so it is the /usr the set's PCR 11 attests."""
    load_record(membership.canonical(record), signed=True)
    require(isinstance(pcrs, dict) and "11" not in pcrs, "the host's PCR values must not give PCR 11: it comes from the image's record, per phase")
    require("12" not in pcrs, "the host's PCR values must not give PCR 12: it is computed from the node's credential files (--credentials)")
    require(isinstance(credentials, dict), "the node's credential files are required: PCR 12 is attested, and comes from them")
    require(any(espcreds.measured(n) for n in credentials), "the credential directory holds no credential the stub measures: PCR 12 would "
            "be all zero, which is a host with no per-host configuration")
    pcrs = dict(pcrs, **{"12": espcreds.pcr12(credentials)})
    entry = {"label": label, "tpm_firmware_version": firmware, "pcrs": pcrs,
             "phases": {phase: {"11": record["pcr11"][phase]} for phase in attest.PHASES},
             # the keys the image is signed with, from its SIGNED record: what enrol may seal to (#190, #265)
             "signing": {"initrd": record["signed"]["pcr_signatures"]["initrd"]["pkfp"],
                         "system": record["signed"]["pcr_signatures"]["system"]["pkfp"],
                         "secure_boot_cert": record["signed"]["secure_boot_cert_sha256"]},
             attest.USR_KEY: record["usr_roothash"]}
    try:
        attest.validate_sets([entry], "set")
    except attest.Refused as refusal:
        raise Refused(str(refusal))
    return entry


# ---- the command ----

def _inputs(args):
    return {k: getattr(args, k) for k in INPUTS if getattr(args, k)}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m deploy.baremetal.uki", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    def input_args(c):
        for key in INPUTS:
            c.add_argument("--" + key.replace("_", "-"), required=key not in OPTIONAL_INPUTS)
        c.add_argument("--uname", required=True)

    c = sub.add_parser("build", help="build the unsigned image and its record")
    input_args(c)
    c.add_argument("--release", action="store_true", help="require the pinned microcode input for a release UKI")
    for role in bootpins.ROLES:
        c.add_argument("--%s-package" % role, help="verified source archive for the selected --%s payload" % role)
    c.add_argument("--name", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--initrd-inventory", default=None, help="the reviewed inventory the initrd must match (#198)")
    c.add_argument("--unlock-client", required=True, help="the unlock client this build compiled (from this commit's cmd/regalia-unlock): the initrd's must be it")
    c = sub.add_parser("sign", help="rebuild, sign PCR 11 per phase, sign for Secure Boot")
    input_args(c)
    c.add_argument("--record", required=True)
    c.add_argument("--second-record", required=True, help="the same image's record from another builder; it must be identical")
    c.add_argument("--out", required=True)
    for role in ("initrd", "system", "secure-boot"):
        c.add_argument("--%s-key" % role, help="a key file, or a PKCS#11 URI with --key-source engine:pkcs11")
        c.add_argument("--%s-key-fd" % role, type=int, metavar="N", help="the offline key (ADR-0002 D28) on descriptor N: a pipe or a "
                       "sealed memfd from offline-keys.py, never a file; all three keys this way, with --offline-session")
        c.add_argument("--%s-cert" % role, required=True, help="the key's X.509 certificate (PEM file)")
    c.add_argument("--key-source", default="file", choices=("file", "engine:pkcs11"))
    c.add_argument("--offline-session", metavar="ID", help="with the --*-key-fd options: the offline-keys session ID (32 hex), recorded")
    c.add_argument("--usr", metavar="FILE", help="a production build's usr.erofs, the one --usr-record names: with --usr-verity, also write "
                   "NAME.manifest.json, the production marker install-host.sh requires")
    c.add_argument("--usr-verity", metavar="FILE", help="its hash tree, usr.verity")
    c.add_argument("--initrd-inventory", default=None, help="the reviewed inventory the initrd must match (#198)")
    c = sub.add_parser("verify", help="check a signed image against its record")
    c.add_argument("--image", required=True)
    c.add_argument("--record", required=True)
    c.add_argument("--initrd-pub", required=True, help="the initrd-phase PCR key: public key or certificate (PEM)")
    c.add_argument("--system-pub", required=True, help="the system-phase PCR key: public key or certificate (PEM)")
    c.add_argument("--secure-boot-cert", required=True, help="the Secure Boot certificate the record names: it is what covers the stub")
    c.add_argument("--initrd-inventory", default=None, help="the reviewed inventory the initrd must match (#198)")
    c.add_argument("--print-record-sha256", action="store_true",
                   help="print the verified record's SHA-256 for enrolment (default inventory and enrolment's build-record size limit)")
    c = sub.add_parser("set", help="print the measurement set of this image for one host")
    c.add_argument("--record", required=True)
    c.add_argument("--label", required=True)
    c.add_argument("--tpm-firmware-version", required=True)
    c.add_argument("--pcrs", required=True, help='a JSON file: {"0": "<64 hex>", "7": ...}, the host\'s own values, without PCR 11 or 12')
    c.add_argument("--esp", metavar="ROOT", required=True, help="the node's ESP as it will be: PCR 12 is computed from ROOT/loader/credentials")
    c.add_argument("--credentials-record", metavar="OUT", help="write what PCR 12 was computed from (espcreds.record)")
    c = sub.add_parser("initrd-review", help="review an initrd as build does, and print the findings")
    c.add_argument("--initrd", required=True)
    c.add_argument("--unlock-client", required=True, help="the unlock client the build compiled")
    c.add_argument("--root-key", required=True, help="the membership root the build was given (#156)")
    c.add_argument("--initrd-inventory", default=None)
    c = sub.add_parser("initrd-inventory", help="print an initrd's inventory (every entry, classed), to read in a pull request")
    c.add_argument("--initrd", required=True)
    c.add_argument("--root", help="the root of the machine that built it, whose dpkg database names each file's package")
    c.add_argument("--reject-embedded-microcode", action="store_true", help="require microcode to be a separate pinned UKI input")
    sub.add_parser("provenance", help="this checkout's commit and the files build-initrd.sh records, with their SHA-256 (#266): "
                   "what a build record made here must name")
    args = parser.parse_args(argv)
    try:
        if args.command == "initrd-review":
            check_root_key({"root_key": args.root_key})
            review = review_initrd(args.initrd, inventory=args.initrd_inventory, client_sha256=sha256(read(args.unlock_client)),
                                   root_key_sha256=sha256(read(args.root_key, 65536)))
            print(json.dumps(review, indent=2, sort_keys=True))
            return 0 if review["passed"] else 1
        if args.command == "initrd-inventory":
            print("\n".join(initrd_inventory_lines(read(args.initrd), root=args.root,
                                                  reject_embedded_microcode=args.reject_embedded_microcode)))
            return 0
        if args.command == "provenance":
            checkout = Checkout()
            print(json.dumps({"commit": checkout.head(), "clean": checkout.clean(),
                              "repository_files": {path: checkout.sha256(path) for path in checkout.builder_files()}}, indent=1, sort_keys=True))
            return 0
        if args.command == "build":
            packages = {role: path for role in bootpins.ROLES if (path := getattr(args, role + "_package"))}
            record = build(_inputs(args), args.uname, args.name, args.out, inventory=args.initrd_inventory,
                           unlock_client=args.unlock_client, packages=packages, release=args.release)
            print("built %s: unsigned image %s" % (record["name"], record["unsigned_sha256"]))
        elif args.command == "sign":
            roles = (("initrd", "initrd"), ("system", "system"), ("secure_boot", "secure_boot"))
            given = {role: getattr(args, attr + "_key") for role, attr in roles}
            fds = {role: getattr(args, attr + "_key_fd") for role, attr in roles}
            certs = {role: getattr(args, attr + "_cert") for role, attr in roles}
            unsigned = load_record(read(args.record, 1024 * 1024), signed=False)
            second = load_record(read(args.second_record, 1024 * 1024), signed=False)
            require((args.usr is None) == (args.usr_verity is None), "give --usr and --usr-verity together: the production marker names both")
            usr_images = None if args.usr is None else (args.usr, args.usr_verity)
            if usr_images is None and STAGING_VARIANT_WORD not in unsigned["cmdline"].split():
                print("NOTE: no production marker will be written (--usr and --usr-verity are not given): install-host.sh installs no "
                      "production set without one", file=sys.stderr)
            if any(fd is not None for fd in fds.values()):
                # the offline keys (ADR-0002 D28): all three by descriptor, nothing of a file or a token beside them
                require(all(fd is not None for fd in fds.values()) and not any(given.values()) and args.key_source == "file",
                        "the offline keys come all three by descriptor (--initrd-key-fd, --system-key-fd, --secure-boot-key-fd), "
                        "with no --*-key and no --key-source")
                provenance = keyfd.session(args.offline_session)
                # read by sign() only after every check; each descriptor is closed by it, read or not
                record = sign(_inputs(args), unsigned, {role: (None, certs[role]) for role in fds}, "fd", args.out, second_record=second,
                              inventory=args.initrd_inventory, key_provenance=provenance, key_fds=fds, usr_images=usr_images)
            else:
                require(all(given.values()) and args.offline_session is None, "give --initrd-key, --system-key and --secure-boot-key "
                        "(files or PKCS#11 URIs), or the three --*-key-fd with --offline-session")
                keys = {role: (given[role], certs[role]) for role in given}
                record = sign(_inputs(args), unsigned, keys, args.key_source, args.out, second_record=second, inventory=args.initrd_inventory,
                              usr_images=usr_images)
            print("signed %s: image %s" % (record["name"], record["signed"]["image_sha256"]))
            if usr_images is not None:
                print("the set's production marker: %s" % os.path.join(args.out, record["name"] + ".manifest.json"))
        elif args.command == "verify":
            require(not (args.print_record_sha256 and args.initrd_inventory is not None),
                    "--print-record-sha256 requires the default initrd inventory used by enrol commit")
            raw_record = read(args.record, membership.MAX_BYTES if args.print_record_sha256 else 1024 * 1024)
            record = load_record(raw_record, signed=True)
            verify(args.image, record, {"initrd": read(args.initrd_pub, 65536), "system": read(args.system_pub, 65536)}, args.secure_boot_cert,
                   inventory=args.initrd_inventory)
            print("VERIFIED %s: the image is the record's, and both PCR signatures verify" % record["name"])
            if args.print_record_sha256:
                print("Verified build record SHA-256: %s" % sha256(raw_record))
        else:
            record = load_record(read(args.record, 1024 * 1024))
            files = credential_files(args.esp)
            entry = measurement_set(record, args.label, args.tpm_firmware_version, membership.load(read(args.pcrs, 65536)), files)
            if args.credentials_record:
                fd = os.open(args.credentials_record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
                with os.fdopen(fd, "w") as f:
                    f.write(json.dumps(espcreds.record(files), indent=2, sort_keys=True) + "\n")
            print(json.dumps(entry, indent=2, sort_keys=True))
            return 0
        for phase in attest.PHASES:
            print("  PCR 11, %-6s (%s): %s" % (phase, PHASE_PATHS[phase], record["pcr11"][phase]))
        return 0
    except (Refused, OSError) as refusal:
        print("REFUSED: %s" % refusal, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
