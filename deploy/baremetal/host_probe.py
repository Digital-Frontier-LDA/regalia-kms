#!/usr/bin/env python3
"""Measure a bare-metal KMS host's platform, TPM and OS controls from the host itself (ADR-0002 D21).

The KMS runs on dedicated bare metal with a discrete TPM 2.0 (regalia#46: HPE DL360 Gen9). This probe
reads the running host and reports each control with the reason for its verdict; with an evidence
file it also checks the SIGNED commissioning evidence (deploy/baremetal/evidence.py: schema,
signature, every attested firmware setting) and refuses one that disagrees with the host. The OS
probes (core dumps, hibernation, swap, an unprivileged service) are deploy/baremetal/os_probe.py's.
Token clients are checked by token_clients_root_only (below): on bare metal the host itself seals and
re-seals the PINs and so needs opensc-tool and pkcs11-tool.

    sudo python3 -Es deploy/baremetal/host_probe.py --import-key-sha256 HEX     # exit 1 unless every control is true
    sudo python3 -Es deploy/baremetal/host_probe.py --evidence E.json --signature E.json.sig \
        --evidence-key commissioning-p256.pem --evidence-key-sha256 HEX \
        --import-key-challenge KEEP.json --intake-ek-name HEX                 # the commissioning pass criterion

PLATFORM AND TPM, measured:
  uefi_boot                 booted through UEFI (/sys/firmware/efi): TPM 2.0 measured boot needs it
  secure_boot_enabled       the SecureBoot EFI variable is 1
  secure_boot_db_has_image_cert
                            the firmware's db holds the certificate the signed image's record names
                            (secure_boot_cert_sha256, the SHA-256 of its DER), as an X.509 entry. The
                            UKI is booted directly, with no shim, and carries OUR Secure Boot signature
                            (uki.py sign): a Gen9's factory db (HPE's and Microsoft's keys) refuses it
                            (kms#543). The certificate is appended in RBSU before the first seal, since
                            a db change moves PCR 7. Compared with the evidence's
                            host.secure_boot_cert_sha256, or without evidence --secure-boot-cert-sha256
                            (with evidence an argument must agree, else the run fails)
  tpm2_present              a TPM whose major version is 2, behind the kernel resource manager
                            (/dev/tpmrm0): seal-hsm-pin.sh refuses the raw /dev/tpm0
  tpm_sha256_bank           the TPM exposes an active SHA-256 PCR bank (/sys/class/tpm/tpm0/pcr-sha256)
  tpm_lockout_policy        the TPM's dictionary-attack settings are the commissioned ones (32 failed
                            tries, one forgiven every 600 s, lockout-hierarchy recovery 86400 s), its
                            lockout hierarchy has an authorization value, and it is not in lockout. A
                            power cut after the PIN was unsealed counts as a failed try (#57), so these
                            settings decide how many cuts in a row a host survives unattended
  root_disk_tpm_unlocked    a dm-crypt device is among the root filesystem's block-device ancestors
                            (lsblk -s: LUKS directly or under LVM), and its crypttab entry unlocks with
                            the TPM (a tpm2-device=<value> option, parsed exactly)
  root_disk_unlock_revocable
                            NO keyslot of a volume that holds this host's secrets is released by the
                            local TPM on a policy that cannot retire a boot image (#135). The volumes
                            judged are every dm-crypt device under "/", under the host key and under the
                            credstore (all members of a multi-device btrfs). A systemd-tpm2 token bound
                            to PCR values, or to a signed PCR policy, is such a policy: PCR 7 does not
                            change with the kernel, and a signed policy accepts every image its key ever
                            signed. An old signed image then unlocks the disk, reads the host key and
                            opens the HSM PIN. What passes, on EVERY judged volume: at least one
                            NV-backed systemd-tpm2 token (tpm2_pcrlock), and no token naming a keyslot
                            that is anything but such a token or the systemd-recovery token; each names
                            keyslots that exist; and /var/lib/systemd/pcrlock.json, the policy systemd
                            keeps for the NV index, binds PCR 7 and a PCR that tells boot images apart
                            (11 or 4), each with measured values (an all-zero value binds nothing); and
                            every keyslot of those volumes is named by exactly one such token. A token of any other type (clevis, an unknown name) fails: this
                            check cannot say what releases its keyslot. NOT measured: that the NV index
                            holds that file's policy, and that a retired image is in fact refused on this
                            host (#65 checklist, section D). THE SECOND PASSING SHAPE is peer-assisted
                            unlock (#67, deploy/baremetal/unlock.py): regalia-peer-unlock tokens and no
                            systemd-tpm2 token at all, judged by unlock.judge_tokens against --node-id
                            and --unlock-peer (this node, and exactly the peers that hold a path), each
                            path's local share sealed to the TPM alone under the binding RECORDED for the
                            PIN credentials (PCR 7, and the signed PCR 11 policy when the PINs have it).
                            Its crypttab entry names no key file (the unlock client answers the
                            password request, #70), carries tries=0 and only options known to leave
                            the unlock alone, and the kernel command line has no rd.luks.* setting. NOT
                            measured: the root volume is opened in the initrd, by the crypttab the
                            initrd was BUILT with; /etc/crypttab is what that was copied from, not
                            necessarily what it holds (an edit with no initrd rebuild is invisible here),
                            and dracut in host-only mode can put rd.luks.* settings in the initrd's own
                            /etc/cmdline.d, which /proc/cmdline does not show.
                            On the root volume only: the unlock client opens no other. A second volume
                            that holds a secret needs an NV-backed token of its own. root_disk_tpm_unlocked
                            accepts the same shape, with no tpm2-device in crypttab. A HOST ENROLLED WITH --tpm2-pcrs=7 FAILS THIS, BY
                            DESIGN: it is the known blocker for production, and there is no option to
                            skip it. Signed commissioning evidence records every measured control as
                            true, so no evidence can be signed for such a host either.
  root_disk_recovery_keyslot
                            the same LUKS2 header carries the per-host RECOVERY keyslot (#77): exactly
                            one systemd-recovery token, naming one keyslot that no other token names,
                            and no keyslot that no token names (a leftover installer passphrase). Read
                            from the header alone: the recovery key itself is never asked for or read.
                            It is a ceremony secret on paper and in the escrow, enrolled by
                            deploy/baremetal/recovery-key.sh; whether the paper copy OPENS that keyslot
                            is recovery-key.sh --check, a rehearsal step, not a probe
  ima_policy_loaded         the IMA policy has an executable-measurement rule (measure func=BPRM_CHECK,
                            or MMAP_CHECK with MAY_EXEC), AND the newest IMA log entry for the
                            regalia-kms binary carries the digest of the bytes at that path NOW (a
                            stale entry for a since-replaced binary fails). For attestation (quotes):
                            the PIN is not sealed to the IMA PCR (README, section 3)
  pin_import_key_present    the persistent key at the import handle (default 0x81000101) IS the one
                            recorded at --init-import-key: the sha256 of its DER public key starts with
                            the evidence's host.pin_import_key_sha256 (without evidence,
                            --import-key-sha256; with evidence an argument must agree), and it
                            is the template --init-import-key creates, EXACTLY (#671): an ECC NIST
                            P-256 storage key, name algorithm SHA-256, AES-128-CFB, scheme and KDF
                            null, attributes fixedtpm|fixedparent|sensitivedataorigin|userwithauth|
                            restricted|decrypt|noda
  (tpm_algorithms)          NOT a control, a report: which key types the TPM accepts (tpm2_testparms
                            rsa2048, rsa3072, ecc256, ecc384), in every run's output, so that what a
                            module can hold is known before commissioning and the ceremony (#671: an
                            SLB9665 has no RSA-3072). --tpm-algorithms prints only this and exits 0
                            when ecc256, the import key's type, is accepted
  pin_credentials_sealed_as_recorded
                            every /etc/credstore.encrypted/regalia-kms-*.pin is sealed to the TPM AND the
                            host key together (not the TPM alone, not the host key alone, not a null key:
                            #75, below), and its header carries exactly the
                            recorded binding: the PCRs bound directly, the PCRs bound through a signed
                            policy, and that policy's signing key (--credential-pcrs,
                            --credential-signed-pcrs, --credential-pcr-key-pkfp, or the evidence's
                            host.credential_tpm2_*), in the SHA-256 PCR bank. The header is authenticated
                            with the secret and names the PCRs systemd asks the TPM for, so it is the
                            binding the blob has. Each blob must also OPEN on this boot, under the name
                            the unit loads it by (systemd-creds decrypt, the secret to /dev/null). And the
                            host key (/var/lib/systemd/credential.secret) is root's, mode 0400, on a
                            filesystem with a dm-crypt device beneath it.
                            WHY NOT THE TPM ALONE: a signed PCR 11 policy has no counter, so every image
                            the PCR-signing key ever signed opens a TPM-only credential for ever. With
                            the host key in the seal, an image must also unlock the root disk
                            THE SIGNED PCR 11 POLICY IS REQUIRED (#198): a binding without it fails, even
                            sealed as recorded and opening. With it, a credential that opens is the TPM
                            saying this boot's PCR 11 carries a signature of the system-phase key, and
                            `uki sign` signs only an image whose initrd passed its review (the crypttab,
                            the command line, the unlock units, nothing from outside the image). So this
                            boot is an image whose initrd was reviewed: what /etc/crypttab and
                            /proc/cmdline cannot show about the initrd (root_disk_unlock_revocable). TWO
                            LIMITS: (1) it holds only if every system-phase signature comes from `uki
                            sign`; whoever holds that offline key could sign an unreviewed image by hand,
                            so the key's custody (the owner, #156) is part of this guarantee. (2) It shows
                            an image that passed the review WHEN IT WAS SIGNED, not the current one: a
                            retired image that once passed still opens until it is retired, which is
                            #135's (pcrlock retirement)
  hsm_token_attached        a Nitrokey HSM 2 (USB 20a0:4230) is on the bus (sysfs; no token client
                            needed); its USB path is reported so the evidence can pin the INTERNAL port
  firewall_default_deny     the table `inet regalia_kms` (deploy/baremetal/firewall.py) is loaded, with its
                            input, output and forward base chains all on policy drop. nftables runs every
                            base chain of a hook, and a drop in any one is final, so no other table's
                            accept can weaken it. What the table lets through is checked by behaviour:
                            network_probe.py from each zone (e2e/baremetal-firewall-netns.sh in the lab)
  token_clients_root_only   every token client tool on
                            PATH is root:root and not executable by group or others, so the KMS user
                            cannot run them, and every process connected to pcscd runs the KMS binary

ATTESTED, NOT MEASURED (what the OS cannot read; in the signed evidence, deploy/baremetal/evidence.py):
  ilo_isolated_or_disabled, ac_power_recovery, chassis_intrusion_armed, used_hardware_intake,
  runtime_credentials_excluded_from_backup; and the records the measurements are checked against:
  pin_import_key_sha256, hsm_usb_path, credential_tpm2_pcrs (never PCR 10, never PCR 11 directly),
  credential_tpm2_signed_pcrs and credential_tpm2_pcr_key_pkfp (the signed PCR 11 policy, #57),
  node_id and unlock_peers (what a root disk enrolled for peer-assisted unlock is judged against, #67).

The KMS unit's sandbox, capabilities and AppArmor confinement (#61) are os_probe.py's too, and so are the
kernel's sysctl baseline (kernel_sysctl_baseline) and the separate bootstrap and KMS users
(bootstrap_and_kms_users_separate), regalia-kms-r1s.5, and the absence of any SSH server (sshd_absent; q-20: ABSENT,
GA ruling under owner delegation 2026-11-25, regalia-kms-r1s.12). Every os_probe control is in MEASURED, so the signed
evidence must carry each one (evidence.validate holds its host section to MEASURED exactly).

NOT MEASURED YET: a signed PCR 11 policy on the ROOT DISK. root_disk_tpm_unlocked still requires a
LUKS2 token bound to PCR 7 exactly; the signed policy covers the PIN credentials only.

The host probes use the standard library, tpm2-tools and openssl. Evidence verification also needs
python3-cryptography.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)
import os_probe  # noqa: E402  (the Host and the OS-hardening probes)
from deploy.baremetal import evidence as evidence_mod, sitecfg  # noqa: E402

SECURE_BOOT_VAR = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
DB_VAR = "/sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
EFI_CERT_X509 = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")   # a5c059a1-94e4-4aa7-87b5-ab155c2bf072, as stored
DBX_VAR = "/sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
EFI_CERT_X509_SHA256 = bytes.fromhex("92a4d23bc0967940b420fcf98ef103ed")   # 3bd2a492-96c0-4079-b420-fcf98ef103ed, as stored
EFI_CERT_X509_SHA384 = bytes.fromhex("6e877670c280e64eaad228b349a6865b")   # 7076876e-80c2-4ee6-aad2-28b349a6865b, as stored
EFI_CERT_X509_SHA512 = bytes.fromhex("63bf6d440225da4cbcfa2465d2b0fe9d")   # 446dbf63-2502-4cda-bcfa-2465d2b0fe9d, as stored
# dbx revokes a certificate by the hash of its tbsCertificate under any of these (UEFI 2.10, 32.4.1; edk2
# ImageAuthentication.h): each entry is that hash, then an EFI_TIME of 16 bytes
TBS_HASHES = {EFI_CERT_X509_SHA256: ("SHA-256", hashlib.sha256), EFI_CERT_X509_SHA384: ("SHA-384", hashlib.sha384),
              EFI_CERT_X509_SHA512: ("SHA-512", hashlib.sha512)}
IMPORT_HANDLE = os.environ.get("REGALIA_PIN_IMPORT_HANDLE", "0x81000101")
IMA_LOG = "/sys/kernel/security/ima/ascii_runtime_measurements"
KMS_BINARY = os_probe.ALLOWED_TOKEN_CLIENT_EXES[0]
NITROKEY_HSM = ("20a0", "4230")
SYSTEM_BIN_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/opt/bin")
IMPORT_KEY_ATTRS = {"fixedtpm", "fixedparent", "sensitivedataorigin", "userwithauth", "restricted", "decrypt", "noda"}
# The rest of the import key's template (seal-hsm-pin.sh --init-import-key, #671), as tpm2_readpublic names it:
# an ECC P-256 storage key whose outer wrap is AES-128-CFB. Every field must match.
IMPORT_KEY_TEMPLATE = {"name-alg": "sha256", "type": "ecc", "curve-id": "NIST p256", "kdfa-alg": "null", "scheme": "null",
                       "sym-alg": "aes", "sym-mode": "cfb", "sym-keybits": "128"}
# What tpm2_testparms is asked (tpm_algorithms): the key types the PIN paths have used or might use.
TESTPARMS = ("rsa2048", "rsa3072", "ecc256", "ecc384")
IMPORT_KEY_ALGORITHM = "ecc256"
# The TPM's dictionary-attack settings, as deploy/baremetal/tpm-lockout.sh sets them (#57): 32 failed
# tries before lockout, one try forgiven every 600 s, and 86400 s before the lockout hierarchy can be
# used again after ITS authorization was got wrong.
LOCKOUT_POLICY = {"TPM2_PT_MAX_AUTH_FAIL": 32, "TPM2_PT_LOCKOUT_INTERVAL": 600, "TPM2_PT_LOCKOUT_RECOVERY": 86400}
CREDSTORE = "/etc/credstore.encrypted"
PIN_CREDENTIAL = re.compile(r"regalia-kms-[a-z0-9]+(-[a-z0-9]+)*\.pin")   # what seal-hsm-pin.sh installs
# The 16-byte key-type id that opens a systemd encrypted credential (measured, systemd 257, one blob of
# each type made against swtpm). Only the two host-key-AND-TPM types are a commissioned PIN (#75).
CRED_HOST_TPM2, CRED_HOST_TPM2_PK = "93a894094874449090caf2fc93cab553", "af4950a849134eb1a73846304ff30c05"
TPM_ALONE = "the TPM alone, with no host key: every image the PCR-signing key ever signed opens it without the " \
    "root disk (#75). Reseal it from the PIN card with seal-hsm-pin.sh --replace"
CRED_REFUSED = {"5a1c6a86df9d4096b1d5a65e0862f19a": "the host key alone (bench only)",
                "0c7cc07b117645919c4b0bea08bc20fe": TPM_ALONE,
                "faf7eb9341e3412ca1a436f95a29362f": TPM_ALONE,
                "058469daf6f54324800549da0f8ea2fb": "a null key (no protection at all)"}
HOST_KEY = "/var/lib/systemd/credential.secret"
TPM2_ALG_SHA256 = 0x000B
RSA_ALGORITHM = bytes.fromhex("300d06092a864886f70d0101010500")   # AlgorithmIdentifier: rsaEncryption, NULL
PLATFORM = ("uefi_boot", "secure_boot_enabled", "secure_boot_db_has_image_cert", "tpm2_present", "tpm_sha256_bank", "tpm_lockout_policy",
            "root_disk_tpm_unlocked", "root_disk_unlock_revocable", "root_disk_recovery_keyslot", "ima_policy_loaded",
            "pin_import_key_present",
            "pin_credentials_sealed_as_recorded", "hsm_token_attached",
            "token_clients_root_only", "firewall_default_deny")
MEASURED = PLATFORM + os_probe.MEASURED
UNMEASURED = evidence_mod.ATTESTED + evidence_mod.RECORDS


class Host(os_probe.Host):
    # efibootmgr, as deploy/baremetal/bootnext.py runs it, and the ESP checks' own readers (next_boot)
    boot_run = staticmethod(subprocess.run)
    boot_where = {}

    def read_bytes(self, path):
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError:
            return None

    def exists(self, path):
        return os.path.exists(path)

    def missing(self, path):
        """True only when the path is not there. os.path.exists is False for a path it may not stat (EACCES on a
        directory above it): that is not absence, and a check that passes on absence must not pass on it (CodeRabbit
        on kms#644)."""
        try:
            os.lstat(path)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return False

    def which_all(self, tool):
        """Every executable named tool on PATH or in the standard system directories, by real path."""
        dirs = os.environ.get("PATH", "").split(os.pathsep) + list(SYSTEM_BIN_DIRS)
        found = []
        for d in dirs:
            p = os.path.join(d, tool)
            if d and os.path.isfile(p) and os.access(p, os.X_OK):
                real = os.path.realpath(p)
                if real not in found:
                    found.append(real)
        return found

    def stat(self, path):
        try:
            st = os.stat(path)
            return st.st_uid, st.st_gid, st.st_mode
        except OSError:
            return None


def uefi_boot(host):
    return (True, "booted through UEFI") if host.exists("/sys/firmware/efi") else \
        (False, "no /sys/firmware/efi: booted in legacy BIOS mode; TPM 2.0 measured boot needs UEFI")


def secure_boot(host):
    raw = host.read_bytes(SECURE_BOOT_VAR)
    if not raw:
        return False, "the SecureBoot EFI variable is unreadable or absent"
    # efivarfs: 4 bytes of attributes, then the value byte
    return (True, "SecureBoot = 1") if raw[-1:] == b"\x01" else (False, "SecureBoot = %d" % raw[-1])


def signature_entries(data):
    """Each entry of an EFI_SIGNATURE_LIST sequence (UEFI 2.10, 32.4.1) as (list type, data after its owner GUID), in
    order. A list whose sizes do not add up is refused, never read past."""
    out, at = [], 0
    while at < len(data):
        if len(data) - at < 28:
            raise ValueError("a signature list header is cut short at byte %d" % at)
        kind = data[at:at + 16]
        size, header, entry = struct.unpack_from("<III", data, at + 16)
        if size > len(data) - at or entry < 16 or (size - 28 - header) < 0 or (size - 28 - header) % entry:
            raise ValueError("the signature list at byte %d has inconsistent sizes" % at)
        if kind == EFI_CERT_X509 and entry <= 16:
            raise ValueError("the certificate list at byte %d has entries with no room for a certificate" % at)
        if kind in TBS_HASHES and entry != 16 + TBS_HASHES[kind][1]().digest_size + 16:
            raise ValueError("the certificate-hash list at byte %d does not hold a %s and a time per entry" % (at, TBS_HASHES[kind][0]))
        for e in range(at + 28 + header, at + size, entry):
            out.append((kind, data[e + 16:e + entry]))
        at += size
    return out


def db_x509_sha256(data):
    """The SHA-256 of each X.509 certificate in an EFI_SIGNATURE_LIST sequence, in order. Lists of other types (hashes)
    are skipped."""
    return [hashlib.sha256(der).hexdigest() for kind, der in signature_entries(data) if kind == EFI_CERT_X509]


def tbs_certificate(der):
    """The DER of a certificate's tbsCertificate (its first element): what an EFI_CERT_X509_SHA256 entry hashes."""
    def tlv(at):
        if at + 2 > len(der):
            raise ValueError("the certificate is cut short")
        n, at = der[at + 1], at + 2
        if n & 0x80:
            k = n & 0x7f
            if not 1 <= k <= 4 or at + k > len(der):
                raise ValueError("the certificate has an unreadable length")
            n, at = int.from_bytes(der[at:at + k], "big"), at + k
        if at + n > len(der):
            raise ValueError("the certificate is cut short")
        return at, at + n
    if der[:1] != b"\x30":
        raise ValueError("the certificate is not a DER SEQUENCE")
    body, end = tlv(0)
    if end != len(der) or der[body:body + 1] != b"\x30":
        raise ValueError("the certificate does not start with a tbsCertificate SEQUENCE")
    _, tbs_end = tlv(body)
    return der[body:tbs_end]


def der_element(der, at, end=None):
    """The DER element at `at`, within der[:end]: (tag, start of its content, end of its content). One-octet tags, and
    definite lengths in up to four octets; anything else (an indefinite length, which DER forbids, a high tag number), or
    an element past `end`, is refused."""
    end = len(der) if end is None else end
    if at + 2 > end:
        raise ValueError("a DER element is cut short")
    tag, n, at = der[at], der[at + 1], at + 2
    if tag & 0x1f == 0x1f:
        raise ValueError("a DER element has a high tag number")
    if n & 0x80:
        k = n & 0x7f
        if not 1 <= k <= 4 or at + k > end:
            raise ValueError("a DER element has an indefinite or unreadable length")
        n, at = int.from_bytes(der[at:at + k], "big"), at + k
    if at + n > end:
        raise ValueError("a DER element is cut short")
    return tag, at, at + n


def der_children(der, start, end):
    """Each element directly inside der[start:end], as (tag, whole element's start, its content's start, its end)."""
    out, at = [], start
    while at < end:
        tag, body, stop = der_element(der, at, end)
        out.append((tag, at, body, stop))
        at = stop
    return out


def authenticode_signers(image):
    """For each Authenticode signature a PE image carries (every WIN_CERTIFICATE in its security directory), the SHA-256
    of each signer's certificate: the one of SignedData's `certificates` its SignerInfo names (by issuer and serial
    number, or by subject key identifier), or None when it carries no such certificate. Nothing is verified: the firmware
    does that; this names which certificate it will verify. [] for an image with no signature; a directory, an entry
    of another type or a signature that does not parse is refused."""
    try:
        return _authenticode_signers(image)
    except struct.error:
        raise ValueError("the image's PE headers are cut short")


def _authenticode_signers(image):
    if image[:2] != b"MZ" or len(image) < 0x40:
        raise ValueError("the image is not a PE file")
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    if image[pe:pe + 4] != b"PE\x00\x00":
        raise ValueError("the image has no PE header")
    optional = pe + 24
    magic = struct.unpack_from("<H", image, optional)[0]
    if magic not in (0x10b, 0x20b):
        raise ValueError("the image's optional header is neither PE32 nor PE32+")
    directories = optional + (96 if magic == 0x10b else 112)
    if struct.unpack_from("<I", image, directories - 4)[0] <= 4:
        return []
    at, size = struct.unpack_from("<II", image, directories + 4 * 8)   # IMAGE_DIRECTORY_ENTRY_SECURITY: a file offset
    if size == 0:
        return []
    if at + size > len(image):
        raise ValueError("the image's security directory runs past its end")
    out, end = [], at + size
    while at < end:
        if end - at < 8:
            raise ValueError("a WIN_CERTIFICATE header is cut short")
        length, _, kind = struct.unpack_from("<IHH", image, at)
        if length < 8 or at + length > end:
            raise ValueError("a WIN_CERTIFICATE has an inconsistent length")
        if kind != 0x0002:
            raise ValueError("a WIN_CERTIFICATE is of type %#06x, not PKCS signed data" % kind)
        out += signed_data_signers(image[at + 8:at + length])
        at += (length + 7) & ~7                             # each entry is 8-byte aligned
    return out


def _certificate_ids(der, at, end):
    """A certificate's (issuer DER + serialNumber DER, subject key identifier or None), from its tbsCertificate."""
    tag, body, stop = der_element(der, at, end)
    if tag != 0x30:
        raise ValueError("a carried certificate is not a SEQUENCE")
    tag, _, tbs, tbs_end = (der_children(der, body, stop) or [(None, 0, 0, 0)])[0]
    if tag != 0x30:
        raise ValueError("a carried certificate has no tbsCertificate")
    fields = der_children(der, tbs, tbs_end)
    if fields and fields[0][0] == 0xa0:                     # [0] EXPLICIT version
        fields = fields[1:]
    if len(fields) < 6 or [f[0] for f in fields[:6]] != [0x02, 0x30, 0x30, 0x30, 0x30, 0x30]:
        raise ValueError("a carried certificate's tbsCertificate is out of order")
    serial, issuer = fields[0], fields[2]
    ski = None
    for tag, _, body, stop in fields[6:]:
        if tag != 0xa3:                                     # [3] EXPLICIT extensions
            continue
        wrapped = der_children(der, body, stop)
        if len(wrapped) != 1 or wrapped[0][0] != 0x30:
            raise ValueError("a carried certificate's extensions are not a SEQUENCE")
        for _, _, e_body, e_end in der_children(der, wrapped[0][2], wrapped[0][3]):
            parts = der_children(der, e_body, e_end)
            if parts and parts[0][0] == 0x06 and der[parts[0][2]:parts[0][3]] == b"\x55\x1d\x0e" and parts[-1][0] == 0x04:
                inner = der_children(der, parts[-1][2], parts[-1][3])
                if len(inner) != 1 or inner[0][0] != 0x04:
                    raise ValueError("a carried certificate's subject key identifier is malformed")
                ski = der[inner[0][2]:inner[0][3]]
    return der[issuer[1]:issuer[3]] + der[serial[1]:serial[3]], ski


def signed_data_signers(blob):
    """For each SignerInfo of a DER PKCS#7 ContentInfo holding SignedData (RFC 5652, 5.1 and 5.3), the SHA-256 of the
    carried certificate its sid names, or None. Authenticode pads its entries, so bytes after the ContentInfo are
    ignored."""
    tag, body, end = der_element(blob, 0)
    if tag != 0x30:
        raise ValueError("a signature is not a DER SEQUENCE")
    tag, oid, oid_end = der_element(blob, body, end)
    if tag != 0x06 or blob[oid:oid_end] != bytes.fromhex("2a864886f70d010702"):
        raise ValueError("a signature is not PKCS#7 SignedData")
    tag, inner, inner_end = der_element(blob, oid_end, end)
    if tag != 0xa0:
        raise ValueError("a signature's SignedData is missing")
    tag, sd, sd_end = der_element(blob, inner, inner_end)
    if tag != 0x30:
        raise ValueError("a signature's SignedData is not a SEQUENCE")
    parts = der_children(blob, sd, sd_end)
    tags = [p[0] for p in parts]
    if tags[:3] != [0x02, 0x31, 0x30] or tags[-1:] != [0x31] or not set(tags[3:-1]) <= {0xa0, 0xa1} or len(tags) > 6:
        raise ValueError("a signature's SignedData is out of order")
    certs = []
    for tag, _, c_body, c_end in parts[3:-1]:
        if tag == 0xa0:                                     # certificates [0] IMPLICIT; other CertificateChoices skipped
            for c_tag, c_at, _, c_stop in der_children(blob, c_body, c_end):
                if c_tag == 0x30:
                    certs.append((hashlib.sha256(blob[c_at:c_stop]).hexdigest(), _certificate_ids(blob, c_at, c_stop)))
    signers = der_children(blob, parts[-1][2], parts[-1][3])
    if not signers:
        raise ValueError("a signature has no SignerInfo")
    out = []
    for s_tag, _, s_body, s_end in signers:
        fields = der_children(blob, s_body, s_end)
        layout = [f[0] for f in fields[2:]]                 # RFC 5652 5.3, after version and sid
        if layout[1:2] == [0xa0]:                           # signedAttrs [0], optional
            del layout[1]
        if layout[3:] == [0xa1]:                            # unsignedAttrs [1], optional
            del layout[3]
        # digestAlgorithm, signatureAlgorithm, signature, and nothing else
        if s_tag != 0x30 or layout != [0x30, 0x30, 0x04] or fields[0][0] != 0x02:
            raise ValueError("a SignerInfo is malformed")
        sid_tag, sid_at, sid_body, sid_end = fields[1]
        if sid_tag == 0x30:                                 # issuerAndSerialNumber
            named = der_children(blob, sid_body, sid_end)
            if [n[0] for n in named] != [0x30, 0x02]:
                raise ValueError("a SignerInfo's issuerAndSerialNumber is malformed")
            key = blob[named[0][1]:named[0][3]] + blob[named[1][1]:named[1][3]]
            found = [sha for sha, (ids, _) in certs if ids == key]
        elif sid_tag == 0x80:                               # [0] IMPLICIT SubjectKeyIdentifier
            key = blob[sid_body:sid_end]
            found = [sha for sha, (_, ski) in certs if ski == key]
        else:
            raise ValueError("a SignerInfo names its signer in a form this probe does not read")
        out.append(found[0] if len(set(found)) == 1 else None)
    return out


def secure_boot_db(host, expected=None):
    want = (expected or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        return False, "no recorded Secure Boot certificate to look for (pass --secure-boot-cert-sha256: the signed " \
            "image record's secure_boot_cert_sha256, 64 hex)"
    raw = host.read_bytes(DB_VAR)
    if not raw or len(raw) < 4:
        return False, "the db EFI variable is unreadable or absent"
    try:
        certs = db_x509_sha256(raw[4:])           # efivarfs: 4 bytes of attributes, then the variable
    except ValueError as error:
        return False, "the db EFI variable is malformed: %s" % error
    if want not in certs:
        return False, "db holds %d certificate(s) (%s), and none is the image's Secure Boot certificate (%s): this host " \
            "refuses the image under Secure Boot. Append it to db in RBSU, before the first seal (kms#543)" % (
                len(certs), ", ".join(c[:16] for c in certs) or "none", want[:16])
    # dbx overrides db: the firmware refuses a certificate it revokes, by the whole certificate or by the hash of its
    # tbsCertificate (regalia-3ts). The image's own Authenticode hash is not checked here: that needs the image.
    dbx = host.read_bytes(DBX_VAR)
    if dbx is None and not host.missing(DBX_VAR):
        return False, "the dbx EFI variable is unreadable, and not absent: a revocation cannot be ruled out"
    if dbx is None:
        return True, "db holds the image's Secure Boot certificate (%s), among %d; there is no dbx" % (want[:16], len(certs))
    try:
        if len(dbx) < 4:
            raise ValueError("it is shorter than its attributes")
        revoked = signature_entries(dbx[4:])
    except ValueError as error:
        return False, "the dbx EFI variable is malformed: %s" % error
    tbs = None
    if any(kind in TBS_HASHES for kind, _ in revoked):
        der = next(d for k, d in signature_entries(raw[4:]) if k == EFI_CERT_X509 and hashlib.sha256(d).hexdigest() == want)
        try:
            tbs = tbs_certificate(der)
        except ValueError as error:
            return False, "dbx revokes certificates by their tbsCertificate, and the one in db cannot be read: %s" % error
    for kind, entry in revoked:
        if kind == EFI_CERT_X509:
            how = "" if hashlib.sha256(entry).hexdigest() == want else None
        elif kind in TBS_HASHES:
            name, hasher = TBS_HASHES[kind]
            digest = hasher(tbs).digest()
            how = ", by the %s hash of its tbsCertificate" % name if entry[:len(digest)] == digest else None
        else:
            how = None                                  # an image hash (EFI_CERT_SHA256), or a type this probe does not read
        if how is not None:
            return False, "dbx revokes the image's Secure Boot certificate (%s)%s: the firmware refuses the image whatever db " \
                "holds. Sign the image with a certificate dbx does not list (kms#543)" % (want[:16], how)
    return True, "db holds the image's Secure Boot certificate (%s), among %d, and dbx (%d entries) does not revoke it" % (
        want[:16], len(certs), len(revoked))


def signed_by(data, label, expected):
    """regalia-xqx: the recorded Secure Boot certificate (the evidence's, or the argument's) is the one that signed the
    image `data` (a signer of one of its Authenticode signatures; a certificate merely carried is not). db is judged
    against the record; this ties the record to the image, so a digest left from the image before a rotation is found
    before the firmware refuses the new one."""
    want = (expected or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        return {"value": False, "why": "no recorded Secure Boot certificate to compare the image with"}
    if data is None:
        return {"value": False, "why": "the image %s is unreadable or absent" % label}
    try:
        signers = authenticode_signers(data)
    except ValueError as error:
        return {"value": False, "why": "the image %s is malformed: %s" % (label, error)}
    if not signers:
        return {"value": False, "why": "the image %s carries no Authenticode signature" % label}
    if want not in signers:
        return {"value": False, "why": "the image %s is signed by %s, and none is the recorded Secure Boot certificate (%s): "
                "the record is not this image's (a digest from before a rotation?)" % (
                    label, ", ".join(c[:16] if c else "a certificate it does not carry" for c in signers), want[:16])}
    return {"value": True, "why": "the image %s is signed by the recorded Secure Boot certificate (%s)" % (label, want[:16])}


def next_boot(host, esp):
    """regalia-t7g: (a label, the bytes) of the image the firmware boots next: BootNext's entry, else BootOrder's
    first, read by deploy/baremetal/bootnext.py as a rollout reads it (the entry must be on the partition BootCurrent's
    is on, `esp` must be that partition's vfat mount, the one systemd-stub was loaded from, and no component of the
    path is followed through a link). Anything it cannot establish raises ValueError."""
    try:
        from deploy.baremetal import bootnext
    except Exception as error:      # noqa: BLE001  without bootnext nothing names the image the firmware boots next
        raise ValueError("deploy/baremetal/bootnext.py cannot be loaded (%s: %s)" % (type(error).__name__, error))
    try:
        boot = bootnext.state(host.boot_run)
        entry = boot["next"] or (boot["order"] or [None])[0]
        if entry is None:
            raise ValueError("BootNext is unset and BootOrder is empty: the firmware names no image to boot")
        which = "BootNext" if boot["next"] else "first in BootOrder"
        # the firmware skips an inactive entry, and which one it boots then is not this probe's guess (regalia-c6, #647)
        if entry in boot["entries"] and not boot["entries"][entry]["active"]:
            raise ValueError("Boot%s (%s) is not active: the firmware would skip it" % (entry, which))
        data = bootnext.image(esp, entry, boot, **host.boot_where)
    except (bootnext.Refused, OSError) as error:
        raise ValueError(str(error))
    path = os.path.join(esp, *boot["entries"][entry]["path"].split("\\")[1:])
    return "%s (Boot%s, %s)" % (path, entry, which), data


def image_cert(host, esp, image, expected):
    """The image the firmware boots next (next_boot) must be signed by the recorded certificate (signed_by). An
    --image is the operator's word for which image that is: one that is not those same bytes fails."""
    try:
        label, data = next_boot(host, esp)
    except ValueError as error:
        return {"value": False, "why": "the image the firmware boots next cannot be read: %s" % error}
    if image is not None and host.read_bytes(image) != data:
        return {"value": False, "why": "--image %s is not the image the firmware boots next, %s: the image judged is the "
                "firmware's, and the two disagree" % (image, label)}
    return signed_by(data, label, expected)


def tpm2(host):
    major = (host.read("/sys/class/tpm/tpm0/tpm_version_major") or "").strip()
    if major != "2":
        return False, "no TPM 2.0 (tpm_version_major=%r)" % major
    if not host.exists("/dev/tpmrm0"):
        return False, "TPM 2.0 present but no /dev/tpmrm0 (kernel resource manager)"
    return True, "TPM 2.0 behind /dev/tpmrm0"


def sha256_bank(host):
    pcrs = host.listdir("/sys/class/tpm/tpm0/pcr-sha256")
    return (True, "SHA-256 PCR bank active (%d PCRs)" % len(pcrs)) if pcrs else \
        (False, "no /sys/class/tpm/tpm0/pcr-sha256: enable the SHA-256 bank in the firmware (RBSU)")


def root_crypt_devices(host):
    """The dm-crypt names under the root filesystem (LUKS directly, or LVM on LUKS), or (None, why)."""
    rc, out = host.run(["findmnt", "-n", "-o", "SOURCE", "/"])
    src = re.sub(r"\[.*\]$", "", out.strip())          # btrfs: /dev/mapper/x[/@]
    if rc != 0 or not src:
        return None, "cannot find the root filesystem's device"
    # The device and its ancestors (inverse tree): LUKS directly, or LVM on LUKS, both resolve here.
    rc, out = host.run(["lsblk", "-s", "-n", "-r", "-o", "NAME,TYPE", src])
    crypts = [f[0] for f in (l.split() for l in out.splitlines()) if len(f) == 2 and f[1] == "crypt"]
    if rc != 0 or not crypts:
        return None, "the root filesystem (%s) is not on dm-crypt" % src
    return crypts, ""


def luks_header(host, name):
    """(device, LUKS2 JSON metadata) of the volume under dm-crypt name, or (None, why)."""
    rc, status = host.run(["cryptsetup", "status", name])
    dev = next((l.split(":", 1)[1].strip() for l in status.splitlines() if l.strip().startswith("device:")), "")
    if rc != 0 or not dev:
        return None, "cannot find the LUKS device under %s (cryptsetup status)" % name
    rc, meta = host.run(["cryptsetup", "luksDump", "--dump-json-metadata", dev])
    try:
        parsed = json.loads(meta) if rc == 0 else None
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict):
        return None, "cannot read the LUKS2 header of %s (cryptsetup luksDump --dump-json-metadata)" % dev
    # Every check below walks tokens and keyslots as objects of objects. Anything else is not a header
    # cryptsetup wrote, and is refused here once instead of raising somewhere later.
    for part in ("tokens", "keyslots"):
        value = parsed.setdefault(part, {})
        if not isinstance(value, dict) or not all(isinstance(v, dict) for v in value.values()):
            return None, "the LUKS2 header of %s is malformed: %s is not an object of objects" % (dev, part)
    for token_id, token in parsed["tokens"].items():
        slots = token.get("keyslots", [])
        if not isinstance(slots, list) or not all(isinstance(slot, str) for slot in slots):
            return None, "the LUKS2 header of %s is malformed: token %s names keyslots %r, not a list of keyslot IDs" % (dev, token_id, slots)
    return dev, parsed


def token_keyslots(token, meta):
    """The keyslots a token names, as a list of IDs, if it is a list of strings that all exist in the
    header; None otherwise (a stale token naming a wiped keyslot unlocks nothing, whatever it claims)."""
    slots = token.get("keyslots")
    if not isinstance(slots, list) or not all(isinstance(s, str) for s in slots) or not set(slots) <= set(meta["keyslots"]):
        return None
    return slots


PEER_TOKEN = "regalia-peer-unlock"      # deploy/baremetal/unlock.py: one token per peer path
# The key-file field of a peer-shaped volume's crypttab entry: none (crypttab's "none" or "-"). The unlock
# client is a password agent (#70): it answers systemd-cryptsetup's request for the passphrase, beside the
# console, and a key file would be read instead of asking.
PEER_KEY_FILES = ("none", "-", "")      # "": the field left out, which crypttab takes as none
# The crypttab options a peer-shaped volume may carry: the ones known to leave WHAT opens the volume, and
# where its key goes, alone. An allowlist, because the other kind keeps growing: tpm2-device, fido2-device
# and pkcs11-uri open it another way; header= makes systemd-cryptsetup read keyslots and tokens from a
# detached header, not the one on the device that this probe judges; link-volume-key= (systemd 257) puts the
# volume key in a kernel keyring; plain, tcrypt, bitlk, swap and tmp are not LUKS at all; try-empty-password
# and noauto change whether and how it is opened. headless is left out on purpose too: with it, nothing is
# asked at the console, and the console is where the recovery key is typed after a total outage (#77).
# x-systemd.device-timeout only sets how long the partition is waited for (0: for as long as it takes, #70).
PEER_CRYPTTAB_OPTIONS = frozenset({
    "luks", "x-initrd.attach", "discard", "tries", "timeout", "token-timeout", "x-systemd.device-timeout",
    "no-read-workqueue", "no-write-workqueue", "same-cpu-crypt", "submit-from-crypt-cpus",
    "tpm2-measure-pcr", "tpm2-measure-bank"})      # the last two only measure the volume key into a PCR


def peer_paths(meta, where, unlock_record, binding=None):
    """Judge a volume that carries peer-path tokens (#67): (ok, why). unlock.judge_tokens decides whether
    the paths are well-formed, for this node, from the recorded peers, each with a keyslot of its own,
    with NO systemd-tpm2 token beside them; here the local share of each path must also be sealed to the
    TPM as the PIN credentials are RECORDED to be (`binding`: the same direct PCRs, signed PCRs and
    signing key, so the day the PINs get the signed PCR 11 policy the local share must have it too, with
    no second switch). With no recorded binding: PCR 7 exactly, with or without a signed PCR 11 policy.
    `unlock_record` is (this host's node ID, its unlock peers), from --node-id and --unlock-peer."""
    if unlock_record is None:
        return False, "%s carries %s tokens, and this run was not told which node this is: pass --node-id and one " \
            "--unlock-peer per peer (the tokens are judged against that record)" % (where, PEER_TOKEN)
    node, peers = unlock_record
    try:
        from deploy.baremetal import unlock
    except Exception as error:      # noqa: BLE001  without the judge the shape cannot be accepted
        return False, "%s carries %s tokens, but deploy/baremetal/unlock.py cannot be loaded (%s: %s)" % (
            where, PEER_TOKEN, type(error).__name__, error)
    ok, why, _slots = unlock.judge_tokens(meta, node, list(peers))
    if not ok:
        return False, "%s: %s" % (where, why)
    for token_id, token in sorted(meta["tokens"].items()):
        if token.get("type") != PEER_TOKEN:
            continue
        try:
            direct, signed, _pkfp = local_share_binding(token.get("local"))
        except ValueError as error:
            return False, "%s: the local share of token %s is %s" % (where, token_id, error)
        if binding is not None:
            want = (list(binding[0]), list(binding[1]), binding[2])
            if (direct, signed, _pkfp) != want:
                return False, "%s: the local share of token %s is sealed to %s; the recorded binding is %s" % (
                    where, token_id, binding_text(direct, signed, _pkfp), binding_text(*want))
        elif direct != [7] or signed not in ([], [11]):
            return False, "%s: the local share of token %s is sealed to %s, not to PCR 7 exactly (with or without a signed " \
                "PCR 11 policy)" % (where, token_id, binding_text(direct, signed, _pkfp))
    return True, why


def root_unlock(host, unlock_record=None, binding=None):
    crypts, why = root_crypt_devices(host)
    if crypts is None:
        return False, why
    entries, key_files = {}, {}
    for line in (host.read("/etc/crypttab") or "").splitlines():
        f = line.split()
        if f and not f[0].startswith("#"):
            entries[f[0]] = f[3] if len(f) > 3 else ""
            key_files[f[0]] = f[2] if len(f) > 2 else ""
    how = []
    for name in crypts:
        dev, meta = luks_header(host, name)
        if dev is None:
            return False, meta
        tokens = meta["tokens"]
        opts = dict((o.split("=", 1) + [""])[:2] for o in entries.get(name, "").split(",") if o)
        # The peer-assisted shape (#67): the TPM AND a peer, never the TPM alone. There is no systemd-tpm2
        # token, and systemd-cryptsetup takes the volume key from the unlock client's socket and from nowhere
        # else: the crypttab entry names that socket as its key file and asks for no other way in.
        if any(t.get("type") == PEER_TOKEN for t in tokens.values()):
            if name not in entries:
                return False, "%s (%s) carries %s tokens, but it is not listed in /etc/crypttab: nothing asks for its " \
                    "passphrase at boot for the unlock client to answer" % (name, dev, PEER_TOKEN)
            other = sorted(o for o in opts if o not in PEER_CRYPTTAB_OPTIONS)
            if other:
                return False, "%s (%s) carries %s tokens, but its crypttab entry has %s: not among the options known to leave " \
                    "what opens the volume, and where its key goes, alone (%s)" % (
                        name, dev, PEER_TOKEN, ", ".join("%s=%s" % (o, opts[o]) if opts[o] else o for o in other),
                        ", ".join(sorted(PEER_CRYPTTAB_OPTIONS)))
            # The root volume is opened in the INITRD, by the copy of crypttab the initrd was built with, or by
            # rd.luks.* on the kernel command line, never by this file. The second can be seen from here.
            cmdline = host.read("/proc/cmdline")
            if cmdline is None:
                return False, "%s (%s): cannot read /proc/cmdline to see whether the kernel command line configures the unlock" % (name, dev)
            on_cmdline = sorted({w.split("=", 1)[0] for w in cmdline.split() if w.startswith(("rd.luks", "luks."))})
            if on_cmdline:
                return False, "%s (%s) carries %s tokens, but the kernel command line configures LUKS (%s): the initrd did " \
                    "not open it as /etc/crypttab says" % (name, dev, PEER_TOKEN, ", ".join(on_cmdline))
            if key_files[name] not in PEER_KEY_FILES:
                return False, "%s (%s) carries %s tokens, but its crypttab entry names the key file %r: it would be read instead " \
                    "of asking, and the unlock client answers only the request (key file: none)" % (name, dev, PEER_TOKEN, key_files[name])
            # a mistyped recovery key must be asked again, never end the prompt (the default, 3, ends in emergency)
            if opts.get("tries") != "0":
                return False, "%s (%s) carries %s tokens, but its crypttab entry has tries=%s: a recovery key mistyped %s times would " \
                    "end the prompt in emergency, and so in a reboot (tries=0)" % (name, dev, PEER_TOKEN, opts.get("tries", "3 (the default)"),
                                                                                    opts.get("tries", "3"))
            ok, why = peer_paths(meta, "%s (%s)" % (name, dev), unlock_record, binding)
            if not ok:
                return False, why
            how.append("%s unlocks with the TPM and a peer (%s)" % (name, why))
            continue
        # The record says this host's root disk is opened with its peers: a disk without peer paths is not
        # the disk the record describes, however well it is enrolled otherwise.
        if unlock_record is not None and unlock_record[1]:
            return False, "%s (%s) carries no %s token, but the unlock record names the peers %s: the root disk is not " \
                "enrolled as recorded" % (name, dev, PEER_TOKEN, ", ".join(unlock_record[1]))
        if name not in entries:
            return False, "%s (under the root filesystem) is not listed in /etc/crypttab" % name
        if not opts.get("tpm2-device"):
            return False, "%s is in crypttab but not TPM-unlocked (options: %s)" % (name, entries[name] or "none")
        # crypttab only ASKS for the TPM; the LUKS2 header must actually carry a TPM2 token (what
        # systemd-cryptenroll --tpm2-device writes), or a passphrase-only volume would pass here.
        tpm = [t for t in tokens.values() if t.get("type") == "systemd-tpm2" and token_keyslots(t, meta)]
        if not tpm:
            return False, "%s (%s) has no systemd-tpm2 token in its LUKS2 header: enrol it with " \
                "systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7" % (name, dev)
        # The commissioning policy binds the disk to PCR 7 exactly (README, section 3): a token with no
        # PCRs, or other ones, would release the disk key whatever the Secure Boot state. The one other
        # shape is an NV-backed token (tpm2_pcrlock): it lists no PCRs, they are in the policy the NV
        # index holds, so that policy must be shown to cover PCR 7. Whether a token can RETIRE an image
        # is root_disk_unlock_revocable's.
        wrong = [t.get("tpm2-pcrs") for t in tpm if not nv_backed(t) and t.get("tpm2-pcrs") != [7]]
        if wrong:
            return False, "%s (%s) has a TPM2 token bound to PCRs %s, not exactly [7] and not NV-backed: re-enrol with " \
                "systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrs=7" % (name, dev, wrong)
        if any(nv_backed(t) for t in tpm):
            pcrs, why = pcrlock_pcrs(host)
            if pcrs is None or 7 not in pcrs:
                return False, "%s (%s) has an NV-backed TPM2 token, but %s: nothing shows that its policy binds PCR 7" % (
                    name, dev, why or "%s does not cover PCR 7 (it covers %s)" % (PCRLOCK_POLICY, sorted(pcrs)))
        how.append("%s unlocks with the TPM (%s; systemd-tpm2 token in the LUKS2 header)" % (name, entries[name]))
    return True, "; ".join(how)


def nv_backed(token):
    """A systemd-tpm2 token whose policy lives in a TPM NV index (systemd-cryptenroll --tpm2-pcrlock):
    exactly `"tpm2_pcrlock": true`, and no PCR list of its own."""
    return token.get("tpm2_pcrlock") is True and not token.get("tpm2-pcrs")


PCRLOCK_POLICY = "/var/lib/systemd/pcrlock.json"
# The PCRs that differ between two boot images: 11 (systemd-stub measures the UKI's sections into it) and 4
# (the firmware measures each EFI binary it starts: the boot loader, and the kernel WHEN it is started as an
# EFI image, as a UKI is; a kernel that GRUB loads itself is not in PCR 4). Not 12 (the command line and
# credentials), nor 9: the same image boots with either.
IMAGE_PCRS = frozenset({4, 11})


def pcrlock_pcrs(host):
    """The PCRs BOUND by the policy systemd keeps for its NV index (systemd-pcrlock make-policy writes
    it): (set of PCR numbers whose accepted values are all measured ones, never the all-zero value of a
    PCR nothing was extended into, ""), or (None, why). make-policy LEAVES OUT a PCR whose measurements it
    cannot match to components, and says so only in its log, so an NV-backed token says nothing by
    itself about WHICH PCRs bind the disk. The file is not authenticated here: whether the NV index
    holds this policy is not measured."""
    text = host.read(PCRLOCK_POLICY)
    if text is None:
        return None, "there is no %s (systemd-pcrlock make-policy writes it)" % PCRLOCK_POLICY
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    values = doc.get("pcrValues") if isinstance(doc, dict) else None
    if not isinstance(values, list) or not values or doc.get("pcrBank") != "sha256":
        return None, "%s is not a SHA-256 pcrlock policy with PCR values" % PCRLOCK_POLICY
    pcrs, listed = set(), set()
    for entry in values:
        good = isinstance(entry, dict) and type(entry.get("pcr")) is int and 0 <= entry["pcr"] <= 23 \
            and isinstance(entry.get("values"), list) and entry["values"] \
            and all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in entry["values"])
        if not good:
            return None, "%s has a PCR entry that is not {pcr, values: [64 hex, ...]}" % PCRLOCK_POLICY
        # A PCR nothing was measured into is all zeros, on every boot of every image: accepting that value
        # binds nothing. PCR 11 is extended only by systemd-stub (a UKI boot); on a GRUB + initramfs host it
        # stays zero, and a policy "covering" it is satisfied by every old kernel.
        # one entry per PCR: with two, a second one accepting zeros would hide behind a first that does not
        if entry["pcr"] in listed:
            return None, "%s lists PCR %d twice" % (PCRLOCK_POLICY, entry["pcr"])
        listed.add(entry["pcr"])
        if "0" * 64 not in entry["values"]:
            pcrs.add(entry["pcr"])
    return pcrs, ""


# Where this host's secrets are: the root filesystem, systemd's host key (the other half of every PIN
# credential) and the credentials themselves. A separate /var, or a second device of the root
# filesystem, is a volume an old image can open like any other.
# NOT resolved: a filesystem that spans devices without naming them as its source (an f2fs with several
# devices, an ext4 or xfs with an external journal) is judged as its one named device. Swap is not judged.
SECRET_PATHS = ("/", HOST_KEY, CREDSTORE)


def secret_volumes(host):
    """The dm-crypt names under every filesystem that holds a secret: {name: [the paths it is under]},
    or (None, why). A multi-device btrfs is resolved to ALL its members (findmnt names one)."""
    volumes = {}
    for path in SECRET_PATHS:
        rc, out = host.run(["findmnt", "-n", "-o", "SOURCE,FSTYPE,UUID", "-T", path])
        fields = out.split()
        if rc != 0 or len(fields) < 2:
            return None, "cannot find the filesystem that holds %s (findmnt)" % path
        sources, fstype = [re.sub(r"\[.*\]$", "", fields[0])], fields[1]
        if fstype == "btrfs":
            rc, listing = host.run(["lsblk", "-n", "-r", "-o", "PATH,UUID"])
            members = [f[0] for f in (line.split() for line in listing.splitlines()) if len(f) == 2 and len(fields) == 3 and f[1] == fields[2]]
            if rc != 0 or not members:
                return None, "cannot list the devices of the btrfs filesystem that holds %s (lsblk)" % path
            sources = members
        for src in sources:
            rc, out = host.run(["lsblk", "-s", "-n", "-r", "-o", "NAME,TYPE", src])
            crypts = [f[0] for f in (line.split() for line in out.splitlines()) if len(f) == 2 and f[1] == "crypt"]
            if rc != 0 or not crypts:
                return None, "%s is on %s, which is not on dm-crypt" % (path, src)
            for name in crypts:
                volumes.setdefault(name, [])
                if path not in volumes[name]:
                    volumes[name].append(path)
    return volumes, ""


NOT_REVOCABLE = (
    "%s (%s) is unlocked by the local TPM alone, under a policy that cannot retire a boot image (%s). An old signed "
    "kernel image unlocks this disk, reads the host key and opens the HSM PIN. BLOCKING FOR PRODUCTION (#135). "
    "What clears it: a peer's contribution to the unlock (#67: deploy/baremetal/unlock.py), or an NV-backed policy "
    "(systemd-cryptenroll --tpm2-pcrlock; measured on a software TPM only, e2e/pcrlock-luks-swtpm.sh). "
    "There is no option to skip this check")


def unlock_revocable(host, unlock_record=None, binding=None):
    volumes, why = secret_volumes(host)
    if volumes is None:
        return False, why
    any_nv, by_peer = False, []
    for name, paths in volumes.items():
        dev, meta = luks_header(host, name)
        if dev is None:
            return False, meta
        where = "%s (%s, under %s)" % (name, dev, ", ".join(paths)) if paths != ["/"] and set(paths) != set(SECRET_PATHS) else "%s (%s)" % (name, dev)
        # as root_unlock: a root volume recorded as opened with peers, and carrying no peer path, is not the
        # recorded disk, whatever else would release it
        if "/" in paths and unlock_record is not None and unlock_record[1] \
                and not any(t.get("type") == PEER_TOKEN for t in meta["tokens"].values()):
            return False, "%s carries no %s token, but the unlock record names the peers %s: the root disk is not enrolled " \
                "as recorded. BLOCKING FOR PRODUCTION (#135)" % (where, PEER_TOKEN, ", ".join(unlock_record[1]))
        nv, fixed, named, recovery = 0, [], {}, 0
        for token_id, token in sorted(meta["tokens"].items()):
            if token.get("keyslots") and token_keyslots(token, meta) is None:
                return False, "%s: token %s (%s) names keyslots %r, which are not all keyslots of this header: a stale or " \
                    "damaged token. BLOCKING FOR PRODUCTION (#135): what unlocks this volume cannot be judged" % (
                        where, token_id, token.get("type"), token.get("keyslots"))
            for slot in token.get("keyslots") or []:
                named.setdefault(slot, []).append(token_id)
        # A keyslot that no token names is opened by something this check cannot see: a passphrase, a key file
        # (on the ESP, say), or a TPM-sealed key from a tool that writes no token. On the root volume
        # root_disk_recovery_keyslot says the same; here it holds for EVERY volume with a secret on it.
        stray = sorted(set(meta["keyslots"]) - set(named), key=lambda slot: (len(slot), slot))
        if stray:
            return False, "%s: keyslot %s is named by no token: a passphrase, a key file or a sealed key this check cannot " \
                "judge. BLOCKING FOR PRODUCTION (#135): wipe it, or enrol what opens it as a token" % (where, ", ".join(stray))
        shared = sorted(slot for slot, ids in named.items() if len(ids) > 1)
        if shared:
            return False, "%s: keyslot %s is named by more than one token (%s): what releases it cannot be judged. BLOCKING FOR " \
                "PRODUCTION (#135)" % (where, ", ".join(shared), ", ".join("token " + i for i in named[shared[0]]))
        # The peer-assisted shape (#67): every TPM-held share needs a peer's contribution, and a peer gives it
        # only to an image its manifest accepts now. unlock.judge_tokens refuses it if ANY systemd-tpm2 token
        # sits beside the paths, NV-backed or not: a keyslot the local TPM opens by itself bypasses the peers.
        peer_shape = any(t.get("type") == PEER_TOKEN for t in meta["tokens"].values())
        if peer_shape:
            # The unlock client opens ONE volume per boot, the root one, and a peer keeps its contribution
            # per node, not per volume (unlock.py, v1). Peer paths on any other volume open at no boot.
            if "/" not in paths:
                return False, "%s carries %s tokens, but it is not the root volume: the unlock client opens the root volume " \
                    "only, so nothing can open this one through its peer paths. BLOCKING FOR PRODUCTION (#135)" % (where, PEER_TOKEN)
            ok, why = peer_paths(meta, where, unlock_record, binding)
            if not ok:
                return False, "%s. BLOCKING FOR PRODUCTION (#135)" % why
            by_peer.append("%s: %s" % (name, why))
        for token_id, token in sorted(meta["tokens"].items()):
            if not token.get("keyslots"):
                continue                       # a token that names no keyslot releases nothing
            kind = token.get("type")
            if peer_shape and kind == PEER_TOKEN:
                continue                       # judged above, with its local share
            if kind == "systemd-recovery":
                recovery += 1                  # the recovery key: root_disk_recovery_keyslot judges the root volume's
                continue
            if kind != "systemd-tpm2":
                return False, "%s: token %s of type %r names keyslot %s. This check knows what releases a systemd-tpm2 " \
                    "keyslot and the recovery key's, and nothing else: an unknown token may be a TPM-sealed key that no " \
                    "update retires. BLOCKING FOR PRODUCTION (#135)" % (where, token_id, kind, ", ".join(token["keyslots"]))
            if nv_backed(token):
                nv += 1
                continue
            how = "PCRs %s" % (token.get("tpm2-pcrs") or "none")
            if token.get("tpm2_pubkey") or token.get("tpm2_pubkey_pcrs"):
                how += ", and a signed policy on PCRs %s (every image its key ever signed)" % (token.get("tpm2_pubkey_pcrs") or "?")
            fixed.append(how)
        if fixed:
            return False, NOT_REVOCABLE % (name, dev, "; ".join(fixed))
        if recovery > 1:
            return False, "%s has %d systemd-recovery tokens: one volume has one recovery key (a second is a second secret " \
                "that opens it). BLOCKING FOR PRODUCTION (#135)" % (where, recovery)
        any_nv = any_nv or bool(nv)
        if not nv and not peer_shape:
            return False, "%s has no systemd-tpm2 token that names a keyslot: nothing to judge (root_disk_tpm_unlocked says " \
                "what is missing on the root volume; a volume opened by a key file cannot be judged here). BLOCKING FOR " \
                "PRODUCTION (#135)" % where
    said = []
    if any_nv:
        pcrs, why = pcrlock_pcrs(host)
        if pcrs is None:
            return False, "the TPM tokens are NV-backed, but %s: nothing shows what their policy binds. BLOCKING FOR PRODUCTION (#135)" % why
        if 7 not in pcrs or not pcrs & IMAGE_PCRS:
            return False, "the TPM tokens are NV-backed, but %s binds PCRs %s (with measured values): it must bind PCR 7 and a PCR " \
                "that tells boot images apart (11, or 4). systemd-pcrlock leaves out a PCR it cannot predict, a PCR nothing was " \
                "measured into is all zeros for every image, and a policy without the image is satisfied by every old one. " \
                "BLOCKING FOR PRODUCTION (#135)" % (PCRLOCK_POLICY, sorted(pcrs))
        said.append("NV-backed (tpm2_pcrlock) tokens, and %s covers PCRs %s. NOT measured: that the NV index holds this policy"
                    % (PCRLOCK_POLICY, ", ".join(str(n) for n in sorted(pcrs))))
    if by_peer:
        said.append("peer-assisted unlock (%s). NOT measured: that the peers refuse a retired image (they judge by the "
                    "manifest and measurements they hold)" % "; ".join(by_peer))
    return True, "%s: every token that names a keyslot is the recovery key or needs more than a fixed TPM policy: %s; nor that a " \
        "retired image is refused on this host" % (", ".join(volumes), "; ".join(said))


def recovery_keyslots(meta):
    """Judge one LUKS2 header (the JSON of cryptsetup luksDump --dump-json-metadata) for the recovery
    keyslot. Pure: it is given metadata, which holds no key, and returns (ok, why)."""
    keyslots = set(meta.get("keyslots") or {})
    tokens = [t for t in (meta.get("tokens") or {}).values() if isinstance(t, dict)]
    named = {}
    for token in tokens:
        for slot in token.get("keyslots") or []:
            named.setdefault(str(slot), []).append(token.get("type"))
    # A recovery token that names no keyslot is not a recovery key: cryptsetup unassigns a token when
    # its keyslot is destroyed and leaves the empty token behind. It opens nothing, so it is not
    # counted (recovery-key.sh --status reports it, and --enrol / --replace remove it).
    recovery = [t for t in tokens if t.get("type") == "systemd-recovery" and t.get("keyslots")]
    if not recovery:
        return False, "no recovery keyslot (no systemd-recovery token): enrol the host's recovery key with " \
            "deploy/baremetal/recovery-key.sh --enrol"
    if len(recovery) != 1 or len(recovery[0].get("keyslots") or []) != 1:
        return False, "%d systemd-recovery tokens naming %s keyslots: one host has ONE recovery key in one keyslot " \
            "(a second is a second secret to keep, and an old one that still opens the disk)" % (
                len(recovery), [len(t.get("keyslots") or []) for t in recovery])
    slot = str(recovery[0]["keyslots"][0])
    if slot not in keyslots:
        return False, "the systemd-recovery token names keyslot %s, which does not exist" % slot
    # A keyslot whose priority is "ignore" (0) is skipped whenever no keyslot is named, which is how a
    # boot prompt tries a passphrase: the key would pass --check by keyslot and fail at the console.
    if (meta.get("keyslots") or {}).get(slot, {}).get("priority") == 0:
        return False, "recovery keyslot %s has priority 'ignore': a boot prompt would not try it " \
            "(cryptsetup config --priority normal --key-slot %s)" % (slot, slot)
    # Its OWN keyslot: one that the TPM token (or any other) also names would be opened by that
    # credential too, and wiping either would take the other with it.
    if len(named[slot]) != 1:
        return False, "keyslot %s is named by %s: the recovery key must have a keyslot of its own" % (
            slot, " and ".join(sorted(str(t) for t in named[slot])))
    # A keyslot that no token names is a plain passphrase: the installer's, typically. Left in place it
    # is the weakest way into the disk, beside a TPM policy and a 256-bit recovery key.
    stray = sorted(keyslots - set(named), key=lambda s: (len(s), s))
    if stray:
        return False, "keyslot %s is named by no token (a leftover passphrase?): once the TPM and the recovery " \
            "key are proven, wipe it with systemd-cryptenroll --wipe-slot=password" % ", ".join(stray)
    return True, "recovery keyslot %s (systemd-recovery token), separate from %s" % (
        slot, ", ".join(sorted("%s in keyslot %s" % (kinds[0], s) for s, kinds in named.items() if s != slot)) or "nothing else")


def recovery_keyslot(host):
    crypts, why = root_crypt_devices(host)
    if crypts is None:
        return False, why
    found = []
    for name in crypts:
        dev, meta = luks_header(host, name)
        if dev is None:
            return False, meta
        ok, why = recovery_keyslots(meta)
        if not ok:
            return False, "%s (%s): %s" % (name, dev, why)
        found.append("%s (%s): %s" % (name, dev, why))
    return True, "; ".join(found)


def ima(host):
    policy = host.read("/sys/kernel/security/ima/policy")
    if policy is None:
        return False, "no IMA policy readable (securityfs, or IMA disabled)"
    exec_rules = []
    for line in policy.splitlines():
        f = line.split()
        if not f or f[0] != "measure":
            continue
        opts = dict(o.split("=", 1) for o in f[1:] if "=" in o)
        # BPRM_CHECK measures executables only with no mask or MAY_EXEC; MMAP_CHECK only with MAY_EXEC.
        executable = (opts.get("func") == "BPRM_CHECK" and opts.get("mask", "MAY_EXEC").lstrip("^") == "MAY_EXEC") \
            or (opts.get("func") == "MMAP_CHECK" and opts.get("mask", "").lstrip("^") == "MAY_EXEC")
        if executable and opts.get("pcr", "10") == "10":
            # PCR 10: the PCR that attestation quotes (README, section 3); a rule extending another PCR
            # would leave the quoted one silent about the binary.
            exec_rules.append("%s, PCR 10" % opts["func"])
    if not exec_rules:
        return False, "the IMA policy has no executable-measurement rule into PCR 10 (measure func=BPRM_CHECK)"
    # ascii_runtime_measurements: PCR, template hash, template (ima-ng / ima-sig / ima-ngv2), file
    # digest "[ima:]alg:hex", path. IMA appends a new entry when changed bytes are executed, so the
    # NEWEST entry for the path is the one that must match the file as it is now.
    newest = None
    for line in (host.read(IMA_LOG) or "").splitlines():
        f = line.split()
        if len(f) >= 5 and f[0] == "10" and f[2] in ("ima-ng", "ima-sig", "ima-ngv2", "ima-sigv2") and f[4] == KMS_BINARY:
            newest = f[3].split(":")
    if not newest:
        return False, "the IMA policy measures executables (%s) but %s is not in the measurement log: " \
            "start regalia-kms, then re-run" % (exec_rules[0], KMS_BINARY)
    alg, logged = newest[-2], newest[-1]
    current = host.read_bytes(KMS_BINARY)
    if current is None or alg not in hashlib.algorithms_available:
        return False, "cannot hash %s (%s) to compare with its IMA entry" % (KMS_BINARY, alg)
    now = hashlib.new(alg, current).hexdigest()
    if now != logged:
        return False, "the newest IMA entry for %s (%s:%s…) is not the binary there now (%s…): it was " \
            "replaced after it last ran; restart regalia-kms, then re-run" % (KMS_BINARY, alg, logged[:12], now[:12])
    return True, "executables measured (%s); the running %s is in the IMA log (%s:%s…)" % (
        exec_rules[0], KMS_BINARY, alg, now[:12])


def lockout_policy(host):
    if not host.which("tpm2_getcap"):
        return False, "tpm2_getcap is not installed"
    rc, out = host.run(["tpm2_getcap", "properties-variable"])
    if rc != 0:
        return False, "cannot read the TPM's variable properties (tpm2_getcap properties-variable)"
    found = {}
    for line in out.splitlines():
        key, sep, value = line.strip().partition(":")
        if sep and value.strip():
            try:
                found[key] = int(value.strip(), 0)
            except ValueError:
                pass
    names = ("lockoutAuthSet", "inLockout", "TPM2_PT_LOCKOUT_COUNTER") + tuple(LOCKOUT_POLICY)
    missing = [n for n in names if n not in found]
    if missing:
        return False, "tpm2_getcap did not report %s" % ", ".join(missing)
    drift = ["%s is %d, not %d" % (n, found[n], want) for n, want in LOCKOUT_POLICY.items() if found[n] != want]
    if drift:
        return False, "the TPM's dictionary-attack settings are not the commissioned ones: %s (deploy/baremetal/tpm-lockout.sh --set)" % "; ".join(drift)
    if found["lockoutAuthSet"] != 1:
        return False, "the TPM's lockout hierarchy has no authorization value: anyone on this host can change the " \
            "dictionary-attack settings or clear the counter (deploy/baremetal/tpm-lockout.sh --set)"
    if found["inLockout"] != 0:
        return False, "the TPM is in dictionary-attack lockout (%d failed tries of %d): it releases no PIN until a try " \
            "heals or the counter is cleared" % (found["TPM2_PT_LOCKOUT_COUNTER"], found["TPM2_PT_MAX_AUTH_FAIL"])
    return True, "lockout after %d failed tries, one forgiven every %d s, lockout-hierarchy recovery %d s; lockout " \
        "authorization set; %d failed tries counted now" % (
            found["TPM2_PT_MAX_AUTH_FAIL"], found["TPM2_PT_LOCKOUT_INTERVAL"], found["TPM2_PT_LOCKOUT_RECOVERY"],
            found["TPM2_PT_LOCKOUT_COUNTER"])


def import_key(host, expected=None):
    if not host.which("tpm2_readpublic"):
        return False, "tpm2_readpublic is not installed"
    rc, yaml = host.run(["tpm2_readpublic", "-c", IMPORT_HANDLE])
    if rc != 0:
        return False, "no key at %s: run seal-hsm-pin.sh --init-import-key" % IMPORT_HANDLE
    attrs = set((re.search(r"^attributes:\s*\n\s+value:\s*(\S+)", yaml, re.M) or [None, ""])[1].split("|")) - {""}

    def field(name):    # "name: v" on one line, or "name:" then "  value: v" (tpm2_readpublic's two shapes)
        m = re.search(r"^%s:[ \t]*(\S[^\n]*)?\n(?:[ \t]+value:[ \t]*([^\n]*)\n)?" % re.escape(name), yaml + "\n", re.M)
        return ((m.group(2) if m and m.group(2) is not None else m.group(1) if m else None) or "?").strip()
    got = {name: field(name) for name in IMPORT_KEY_TEMPLATE}
    wrong = ["%s %s (not %s)" % (n, got[n], want) for n, want in IMPORT_KEY_TEMPLATE.items() if got[n] != want]
    # --init-import-key sets no authPolicy; tpm2_readpublic prints this line only for a non-empty one
    policy = re.search(r"^authorization policy:[ \t]*(\S+)", yaml, re.M)
    if policy:
        wrong.append("authorization policy %s (not empty)" % policy.group(1)[:16])
    if wrong or attrs != IMPORT_KEY_ATTRS:
        if attrs != IMPORT_KEY_ATTRS:
            wrong.append("attributes %s (not %s)" % ("|".join(sorted(attrs)), "|".join(sorted(IMPORT_KEY_ATTRS))))
        return False, "the key at %s is not the import key's template (an ECC P-256 storage key, #671): %s" % (
            IMPORT_HANDLE, "; ".join(wrong))
    rc, pem = host.run(["tpm2_readpublic", "-Q", "-c", IMPORT_HANDLE, "-f", "pem", "-o", "/dev/stdout"])
    body = "".join(l for l in pem.splitlines() if l and not l.startswith("-----"))
    try:
        fp = hashlib.sha256(base64.b64decode(body, validate=True)).hexdigest() if rc == 0 and body else None
    except ValueError:
        fp = None
    if not fp:
        return False, "cannot export the public key at %s" % IMPORT_HANDLE
    want = re.sub(r"[\s:]", "", (expected or "")).lower()
    if not re.fullmatch(r"[0-9a-f]{16,64}", want):
        return False, "no recorded fingerprint to compare (pass --import-key-sha256, at least 16 hex): " \
            "the key at %s has sha256 %s" % (IMPORT_HANDLE, fp)
    if not fp.startswith(want):
        return False, "the key at %s (sha256 %s) is NOT the recorded import key (%s)" % (IMPORT_HANDLE, fp, want)
    return True, "the recorded import key is at %s (sha256 %s)" % (IMPORT_HANDLE, fp)


def tpm_algorithms(host):
    """{params: True (accepted), False (refused by the TPM), None (not asked: no tool, or the tool failed)} for
    each of TESTPARMS. Not a control: a report of what this module can hold (#671)."""
    if not host.which("tpm2_testparms"):
        return {p: None for p in TESTPARMS}
    out = {}
    for p in TESTPARMS:
        rc, _ = host.run(["tpm2_testparms", p])
        # 0: accepted. Any other exit: the TPM (or tpm2-tools for this module) does not take it. An exit of
        # 127 is the runner's own (the tool could not be started): not an answer.
        out[p] = None if rc == 127 else rc == 0
    return out


def der_item(data, at):
    """One DER TLV at offset `at`: (tag, content, offset after it). ValueError on anything malformed."""
    if at + 2 > len(data):
        raise ValueError("truncated DER")
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        n = length & 0x7F
        if not 1 <= n <= 4 or at + n > len(data):
            raise ValueError("bad DER length")
        length, at = int.from_bytes(data[at:at + n], "big"), at + n
    if at + length > len(data):
        raise ValueError("truncated DER")
    return tag, data[at:at + length], at + length


def rsa_pkfp(pem):
    """systemd's "pkfp" for an RSA public key in PEM (SubjectPublicKeyInfo): the SHA-256 of the PKCS#1
    RSAPublicKey DER inside it. This is the fingerprint seal-hsm-pin.sh prints and every PCR signature
    file carries. ValueError if it is not such a key."""
    text = pem.decode("ascii", "strict") if isinstance(pem, bytes) else pem
    body = re.fullmatch(r"\s*-----BEGIN PUBLIC KEY-----\s(.*?)-----END PUBLIC KEY-----\s*", text, re.S)
    if not body:
        raise ValueError("not a PEM public key")
    spki = base64.b64decode("".join(body.group(1).split()), validate=True)
    tag, seq, end = der_item(spki, 0)
    if tag != 0x30 or end != len(spki):
        raise ValueError("not a SubjectPublicKeyInfo")
    tag, algorithm, at = der_item(seq, 0)
    if seq[:at] != RSA_ALGORITHM:
        raise ValueError("not an RSA key")
    tag, bits, end = der_item(seq, at)
    if tag != 0x03 or end != len(seq) or bits[:1] != b"\x00":
        raise ValueError("not a SubjectPublicKeyInfo")
    return hashlib.sha256(bits[1:]).hexdigest()


def pcr_list(mask):
    return [i for i in range(64) if mask >> i & 1]


def _sealed_binding(raw, signed):
    """The binding in a systemd encrypted credential's header (the bytes after base64): (PCRs bound
    directly, PCRs bound through a signed policy, the signing key's pkfp or ""). `signed` says whether the
    key type carries a signed-policy header. ValueError with the reason.

    Layout (little-endian; measured on systemd 257): id[16], key size, block size, IV size, tag size
    (u32 each), the IV; then, aligned to 8: PCR mask u64, PCR bank u16, primary algorithm u16, blob
    size u32, policy hash size u32, the blob and the policy hash; then, for a signed policy, aligned
    to 8: PCR mask u64, key size u32, the PCR-signing public key as the PEM it was given."""
    try:
        tag_size = struct.unpack_from("<I", raw, 28)[0]
        at = (32 + struct.unpack_from("<I", raw, 24)[0] + 7) & ~7
        mask, bank, _alg, blob, policy = struct.unpack_from("<QHHII", raw, at)
        at = (at + 20 + blob + policy + 7) & ~7
        signed_mask, key = 0, b""
        if signed:
            signed_mask, size = struct.unpack_from("<QI", raw, at)
            key = raw[at + 12:at + 12 + size]
            if len(key) != size:
                raise ValueError("truncated")
            at = (at + 12 + size + 7) & ~7
    except struct.error:
        raise ValueError("truncated")
    # After the headers: the encrypted metadata (timestamp, not-after, name size: 20 bytes), the
    # secret, and the authentication tag. Less than that cannot be a whole credential; whether what
    # is there authenticates is for systemd to say (pin_credentials opens each blob).
    if len(raw) - at < 20 + tag_size:
        raise ValueError("truncated")
    # The PCRs named are PCRs of ONE bank. A blob bound to the SHA-1 bank's PCR 7 is not the recorded
    # binding, whatever its mask says: tpm_sha256_bank measures the bank the record means.
    if bank != TPM2_ALG_SHA256:
        raise ValueError("bound to PCR bank 0x%04x, not SHA-256 (0x000b)" % bank)
    if not signed:
        return pcr_list(mask), [], ""
    try:
        return pcr_list(mask), pcr_list(signed_mask), rsa_pkfp(key)
    except ValueError as error:
        raise ValueError("its PCR-signing key is unreadable (%s)" % error)


def _credential_bytes(text):
    try:
        raw = base64.b64decode("".join((text or "").split()), validate=True)
    except (ValueError, AttributeError):
        raise ValueError("not base64")
    if len(raw) < 32:
        raise ValueError("too short to be an encrypted credential")
    return raw


def credential_header(text):
    """What a PIN credential is sealed to, read from its header: (PCRs bound directly, PCRs bound through
    a signed policy, the signing key's pkfp or ""). ValueError, with the reason, for anything that is not
    sealed to the host key and the TPM together."""
    raw = _credential_bytes(text)
    kind = raw[:16].hex()
    if kind in CRED_REFUSED:
        raise ValueError("sealed with %s" % CRED_REFUSED[kind])
    if kind not in (CRED_HOST_TPM2, CRED_HOST_TPM2_PK):
        raise ValueError("an unknown credential type (id %s)" % kind)
    return _sealed_binding(raw, kind == CRED_HOST_TPM2_PK)


# The local share of a peer-assisted disk unlock (deploy/baremetal/unlock.py, #67) is the ONE credential
# sealed to the TPM alone: the host key is on the disk it helps to open. It opens nothing by itself (the
# keyslot needs the peer's contribution as well), which is why what credential_header refuses for a PIN
# is required here. This function is for that share and nothing else.
LOCAL_SHARE_TPM2, LOCAL_SHARE_TPM2_PK = "0c7cc07b117645919c4b0bea08bc20fe", "faf7eb9341e3412ca1a436f95a29362f"


def local_share_binding(text):
    """What a peer path's local share is sealed to: (PCRs bound directly, signed PCRs, pkfp or "").
    ValueError unless it is a credential sealed to the TPM alone."""
    raw = _credential_bytes(text)
    kind = raw[:16].hex()
    if kind not in (LOCAL_SHARE_TPM2, LOCAL_SHARE_TPM2_PK):
        raise ValueError("not sealed to the TPM alone (credential type id %s): it could not open before the root disk does" % kind)
    return _sealed_binding(raw, kind == LOCAL_SHARE_TPM2_PK)


def binding_text(direct, signed, pkfp):
    out = "PCRs %s" % ("+".join(map(str, direct)) or "none")
    return out + (", signed PCRs %s by key pkfp %s" % ("+".join(map(str, signed)), pkfp) if signed or pkfp else ", no signed policy")


def host_key_protected(host):
    """The other half of every PIN credential: systemd's host key. It must be root's alone and on a
    filesystem with a dm-crypt device beneath it. On a clear disk it is one more file an old image can
    read, and the credential is then worth no more than the TPM half alone."""
    # %f is the raw st_mode in hex: 8100 is a regular file (0100000) with mode 0400. Not %F, the file
    # type in words, which coreutils translates to the operator's language.
    rc, out = host.run(["stat", "-c", "%f|%u", HOST_KEY])
    if rc != 0:
        return False, "the host key %s cannot be read (stat): seal-hsm-pin.sh creates it" % HOST_KEY
    if out.strip() != "8100|0":
        return False, "the host key %s must be a regular file, root's, mode 0400 (stat says mode 0x%s, owner %s)" % (
            (HOST_KEY,) + tuple((out.strip().split("|") + ["?", "?"])[:2]))
    rc, out = host.run(["findmnt", "-n", "-o", "SOURCE", "-T", HOST_KEY])
    src = re.sub(r"\[.*\]$", "", out.strip())
    if rc != 0 or not src:
        return False, "cannot find the filesystem holding the host key %s" % HOST_KEY
    rc, out = host.run(["lsblk", "-s", "-n", "-r", "-o", "NAME,TYPE", src])
    crypts = [f[0] for f in (line.split() for line in out.splitlines()) if len(f) == 2 and f[1] == "crypt"]
    if rc != 0 or not crypts:
        return False, "the host key %s is on %s, which is not on dm-crypt: an image that boots without unlocking " \
            "the root disk can read it, and the PIN is then guarded by the TPM alone" % (HOST_KEY, src)
    return True, "the host key is root's, 0400, on %s" % ", ".join(crypts)


def pin_credentials(host, expected=None):
    """expected: (direct PCRs, signed PCRs, pkfp) as evidence.credential_binding returns it, or None."""
    names = sorted(n for n in host.listdir(CREDSTORE) if PIN_CREDENTIAL.fullmatch(n))
    if not names:
        return False, "no PIN credential (regalia-kms-<id>.pin) in %s: run seal-hsm-pin.sh" % CREDSTORE
    found = {}
    for name in names:
        try:
            found[name] = credential_header(host.read("%s/%s" % (CREDSTORE, name)))
        except ValueError as error:
            return False, "%s/%s is %s" % (CREDSTORE, name, error)
    if expected is None:
        return False, "no recorded binding to compare (pass --credential-pcrs, and --credential-signed-pcrs with " \
            "--credential-pcr-key-pkfp for a signed policy): " + "; ".join(
                "%s is sealed to %s" % (n, binding_text(*b)) for n, b in found.items())
    expected = (list(expected[0]), list(expected[1]), expected[2])
    wrong = ["%s is sealed to %s" % (n, binding_text(*b)) for n, b in found.items() if tuple(b) != expected]
    if wrong:
        return False, "%s; the record says %s" % ("; ".join(wrong), binding_text(*expected))
    # The header says what a blob is bound to, not that the blob is whole or that this boot can open it.
    # systemd says that: it authenticates and decrypts each one, as the service start will, under the
    # name the unit loads it by (<id>.pin; a blob named otherwise dies with 243/CREDENTIALS). The
    # secret goes to /dev/null and never enters this process.
    for name in names:
        rc, _ = host.run(["systemd-creds", "decrypt", "--name=" + name[len("regalia-kms-"):],
                          "%s/%s" % (CREDSTORE, name), "/dev/null"])
        if rc != 0:
            return False, "%s/%s is sealed as recorded but does NOT open on this boot (systemd-creds decrypt): it is cut or " \
                "altered, sealed by another TPM or under another name, or this boot's PCRs or PCR signature do " \
                "not satisfy its policy. regalia-kms cannot load it" % (CREDSTORE, name)
    ok, detail = host_key_protected(host)
    if not ok:
        return False, detail
    # #198: the boot is an image whose initrd passed review only if the TPM checked this boot's PCR 11
    # against a signature of the system-phase key, so a binding without the signed PCR 11 policy fails
    if 11 not in expected[1]:
        return False, "the PIN credentials open, but under %s: with no signed PCR 11 policy nothing ties this boot to an " \
            "image `uki sign` signed, so nothing shows its initrd was reviewed (#198). Reseal them with seal-hsm-pin.sh " \
            "under the signed PCR 11 policy, and record credential_tpm2_signed_pcrs 11 and its key" % binding_text(*expected)
    return True, "%d PIN credential(s) open on this boot, sealed to the host key and the TPM under %s, as recorded (%s); %s" % (
        len(names), binding_text(*expected), ", ".join(names), detail)


def hsm_ports(host):
    """The sysfs USB paths of every Nitrokey HSM 2 on the bus."""
    base = "/sys/bus/usb/devices"
    return sorted(d for d in host.listdir(base)
                  if ((host.read("%s/%s/idVendor" % (base, d)) or "").strip(),
                      (host.read("%s/%s/idProduct" % (base, d)) or "").strip()) == NITROKEY_HSM)


def hsm_token(host):
    ports = hsm_ports(host)
    if not ports:
        return False, "no Nitrokey HSM (USB %s:%s) on the bus" % NITROKEY_HSM
    return True, "Nitrokey HSM attached at USB %s" % ", ".join(ports)


def token_clients_root_only(host):
    loose = []
    # Every copy, not only the first on PATH: a root-only wrapper must not hide a runnable one.
    for path in (p for tool in os_probe.TOKEN_CLIENTS for p in host.which_all(tool)):
        st = host.stat(path)
        if st is None:
            loose.append("%s (cannot stat)" % path)
        elif st[0] != 0 or st[1] != 0 or st[2] & 0o077:
            # no group or other bit at all: a writable root-owned client is code root runs later
            loose.append("%s (uid %d, gid %d, mode %o)" % (path, st[0], st[1], st[2] & 0o7777))
    if loose:
        return False, "token client tools others can run or change: %s (chown root:root, chmod 0700)" % ", ".join(loose)
    ok, why = os_probe.pcscd_clients(host)
    return ok, ("token client tools root-only; %s" % why if ok else why)


def firewall(host):
    rc, out = host.run(["nft", "-j", "list", "table", "inet", "regalia_kms"])
    if rc != 0:
        return False, "the table inet regalia_kms is not loaded (nft -f the firewall.py output)"
    try:
        items = json.loads(out).get("nftables", [])
        all_chains = [c["chain"] for c in items if isinstance(c, dict) and isinstance(c.get("chain"), dict)]
        flags = [t["table"].get("flags") for t in items if isinstance(t, dict) and isinstance(t.get("table"), dict)]
    except (ValueError, AttributeError):
        return False, "cannot parse nft -j output"
    # A dormant table still lists its chains, but they are detached from the hooks and filter nothing.
    if any(f and "dormant" in (f if isinstance(f, list) else [f]) for f in flags):
        return False, "inet regalia_kms is loaded but DORMANT: its chains filter nothing (nft add table inet regalia_kms '{ flags ; }')"
    # Identify base chains by their HOOK (type filter hook <h>), not by literal chain name.
    bad = []
    for h in ("input", "output", "forward"):
        h_chains = [c for c in all_chains if c.get("hook") == h]
        if not h_chains or any(c.get("policy") != "drop" for c in h_chains):
            bad.append(h)
    if bad:
        return False, "inet regalia_kms is loaded, but %s %s not on policy drop" % (", ".join(bad), "is" if len(bad) == 1 else "are")
    output_chains = {c.get("name") for c in all_chains if c.get("hook") == "output" and c.get("name")}
    # q-20 (#791 independent review, MUST 5): a host enrolled before q-20 keeps its old "ssh: admin only" rule, in the
    # kernel and in the fragment on /var that every boot reloads, until the fragment is re-rendered. Neither may admit
    # inbound TCP :22 (output-hook chains are checked against site.json egress policy below, so an explicitly declared
    # outbound TCP 22 destination passes).
    live = [r["rule"] for r in items if isinstance(r, dict) and isinstance(r.get("rule"), dict)
            and r["rule"].get("chain") not in output_chains and _admits_ssh(r["rule"])]
    if live:
        return False, "the loaded inet regalia_kms still admits TCP :%d (%s): re-render, load and persist the fragment (q-20 rollout, README)" % (
            SSH_PORT, "; ".join("%s chain, handle %s%s" % (r.get("chain"), r.get("handle"), ", %r" % r["comment"] if r.get("comment") else "")
                               for r in live))
    persisted = host.read(PERSISTED_FIREWALL)
    if persisted is None:
        return False, "the persisted ruleset %s cannot be read: the next boot's firewall is unknown" % PERSISTED_FIREWALL
    parsed = _parse_persisted_ruleset(persisted)
    lacking = _persisted_default_deny(parsed)
    if lacking:
        return False, ("the persisted ruleset %s does not keep the next boot default-deny: %s (every boot flushes the "
                       "ruleset and loads this file; re-render it from firewall.py)" % (PERSISTED_FIREWALL, lacking))
    stale = [rule for rule in _persisted_non_output_rules(parsed) if _text_admits_ssh(rule)]
    if stale:
        return False, "the persisted ruleset %s still admits TCP :%d (%s): the next boot would load it back (q-20 rollout, README)" % (
            PERSISTED_FIREWALL, SSH_PORT, "; ".join(stale))
    # q-20 rescope (C4 & C5, regalia-kms-r1s.12): egress is limited to the rendered site.json outbound entries
    # (plus time.nts, loopback, established/related, path MTU ICMP, and service_mesh if configured), checked
    # semantically against both every loaded output-hook chain and the persisted output-hook chains, including
    # rule placement relative to the interface and IPv6 drops.
    policy, err = _egress_policy(host)
    if policy is None:
        return False, err
    bad_live_egress = _loaded_egress_violations(items, output_chains, policy)
    if bad_live_egress:
        return False, "the loaded inet regalia_kms output chain admits egress outside %s (%s)" % (
            SITE_CONFIG, "; ".join("handle %s%s" % (r.get("handle"), ", %r" % r["comment"] if r.get("comment") else "")
                                   for r in bad_live_egress))
    bad_persisted_egress = _persisted_egress_violations(parsed, policy)
    if bad_persisted_egress:
        return False, "the persisted ruleset %s output chain admits egress outside %s (%s)" % (
            PERSISTED_FIREWALL, SITE_CONFIG, "; ".join(bad_persisted_egress))
    return True, ("inet regalia_kms loaded; input, output and forward default to drop; TCP :%d admitted neither by the loaded "
                  "rules nor by the persisted %s, and egress is limited to %s" % (SSH_PORT, PERSISTED_FIREWALL, SITE_CONFIG))


# The per-host fragment every boot loads (README "Host firewall"; /etc/nftables.d/regalia-kms.nft links here on a verity host)
PERSISTED_FIREWALL = "/var/lib/regalia-etc/nftables.d/regalia-kms.nft"
SITE_CONFIG = "/etc/regalia/site.json"
SSH_PORT = 22
PMTU_ICMP_TYPES = frozenset({"destination-unreachable", "time-exceeded"})
# a TCP destination-port match in nft's text form, "tcp dport" or the transport-header "th dport" (which matches TCP too):
# its operator (none is ==) and its operand (a port, a set, a range, or a name)
TCP_DPORT = re.compile(r"(?<![\w.-])(?:tcp|th) dport\s+(?:(==|!=|<=|>=|<|>|eq|ne|le|ge|lt|gt)\s*)?(\{[^}]*\}|[^\s;]+)")
TEXT_OPS = {"eq": "==", "ne": "!=", "le": "<=", "ge": ">=", "lt": "<", "gt": ">"}


def _logical_rules(text):
    """nft's text form as whole rules: a backslash at the end of a line continues the rule on the next, and a ";"
    outside a quoted string ends one (nft(8)), so two rules on one line are judged apart and a continued rule whole
    (#791 council: a "udp dport 53 accept; ip saddr X accept" line must not pass as one UDP rule). A "#" outside a
    quoted string starts a comment that runs to the end of its line, so nothing after it is read (#791 CodeRabbit:
    "tcp dport 22 accept # udp dport 53" accepts :22, and a commented-out rule is no rule)."""
    out, pending = [], ""
    for raw in text.splitlines():
        line = pending + _strip_comment(raw).strip()
        pending = ""
        if line.endswith("\\"):
            pending = line[:-1] + " "
            continue
        out.extend(_split_statements(line))
    if pending:
        out.extend(_split_statements(pending.strip()))
    return out


def _strip_comment(line):
    """One line of nft's text form up to its first "#" outside a double-quoted string (nft's scanner reads the rest of
    the line as a comment; its strings hold no escapes and never span lines)."""
    quoted = False
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif char == "#" and not quoted:
            return line[:index]
    return line


def _split_statements(line):
    """One line of nft's text form cut at each ";" that is not inside a double-quoted string."""
    parts, current, quoted = [], [], False
    for char in line:
        if char == '"':
            quoted = not quoted
        if char == ";" and not quoted:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    parts.append("".join(current).strip())
    return [p for p in parts if p] or [""]


def _strip_comments_and_join(text):
    """Strip nft '#' comments outside double-quoted strings and join trailing-backslash continuations."""
    out, pending = [], ""
    for raw in text.splitlines():
        line = pending + _strip_comment(raw)
        pending = ""
        if line.rstrip().endswith("\\"):
            pending = line.rstrip()[:-1] + " "
            continue
        out.append(line)
    if pending:
        out.append(pending)
    return "\n".join(out)


def _top_level_statements(clean_text):
    """Split comment-stripped nft text into top-level statements, keeping '{ ... }' blocks intact."""
    stmts, cur, depth, quoted = [], [], 0, False
    for ch in clean_text:
        if quoted:
            cur.append(ch)
            if ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
            cur.append(ch)
        elif ch == "{":
            depth += 1
            cur.append(ch)
        elif ch == "}":
            depth -= 1
            cur.append(ch)
            if depth < 0:
                raise ValueError("unmatched '}'")
        elif depth == 0 and ch in ("\n", ";"):
            s = "".join(cur).strip()
            if s:
                stmts.append(s)
            cur = []
        else:
            cur.append(ch)
    if depth != 0:
        raise ValueError("unclosed '{'")
    s = "".join(cur).strip()
    if s:
        stmts.append(s)
    return stmts


def _parse_chain_block(body, chain):
    """Merge statements from a 'chain <name> { ... }' body into a chain dict."""
    for stmt in _logical_rules(body):
        s = stmt.strip()
        if not s:
            continue
        m_hook = re.match(r"^type\s+(\S+)\s+hook\s+(\S+)\b", s)
        if m_hook:
            chain["type"] = m_hook.group(1)
            chain["hook"] = m_hook.group(2)
            m_pol = re.search(r"\bpolicy\s+(drop|accept)\b", s)
            if m_pol:
                chain["policy"] = m_pol.group(1)
            continue
        m_pol = re.fullmatch(r"policy\s+(drop|accept)", s)
        if m_pol:
            chain["policy"] = m_pol.group(1)
            continue
        chain["rules"].append(s)


def _parse_table_body(body, state):
    """Parse statements inside 'table inet regalia_kms { ... }' into state."""
    queue = list(_top_level_statements(body))
    while queue:
        stmt = queue.pop(0)
        if re.search(r"\bflags\b.*\bdormant\b", stmt):
            state["dormant"] = True
            continue
        m_chain = re.match(r"^(?:add\s+)?chain\s+([^\s{]+)\s*\{", stmt)
        if m_chain:
            end = _brace_end(stmt, m_chain.end() - 1)
            if end is None:
                state["error"] = "unclosed chain block"
                return
            name = m_chain.group(1)
            chain = state["chains"].setdefault(name, {"type": None, "hook": None, "policy": None, "rules": []})
            _parse_chain_block(stmt[m_chain.end():end - 1], chain)
            rest = stmt[end:].strip()
            if rest:
                queue.insert(0, rest)


def _parse_persisted_ruleset(text):
    """Sequentially parse the persisted nftables fragment, tracking table/chain hooks, rules added outside
    chain blocks (add/insert/replace rule), and later flush/delete statements."""
    state = {
        "error": None,
        "table_exists": False,
        "dormant": False,
        "chains": {},
        "flushed_after": [],
        "outside_rules": [],
    }
    clean = _strip_comments_and_join(text)
    try:
        queue = list(_top_level_statements(clean))
    except ValueError as err:
        state["error"] = str(err)
        return state
    while queue:
        stmt = queue.pop(0)
        if re.fullmatch(r"flush\s+ruleset", stmt):
            state["table_exists"] = False
            state["dormant"] = False
            state["chains"].clear()
            state["flushed_after"].clear()
            continue
        if re.fullmatch(r"(?:delete|destroy)\s+table\s+inet\s+regalia_kms", stmt):
            state["table_exists"] = False
            state["dormant"] = False
            state["chains"].clear()
            state["flushed_after"].clear()
            continue
        if re.fullmatch(r"flush\s+table\s+inet\s+regalia_kms", stmt):
            for c in state["chains"].values():
                c["rules"].clear()
            if state["table_exists"]:
                state["flushed_after"].append("table inet regalia_kms")
            continue
        m_del_chain = re.fullmatch(r"(?:delete|destroy)\s+chain\s+inet\s+regalia_kms\s+(\S+)", stmt)
        if m_del_chain:
            state["chains"].pop(m_del_chain.group(1), None)
            continue
        m_flush_chain = re.fullmatch(r"flush\s+chain\s+inet\s+regalia_kms\s+(\S+)", stmt)
        if m_flush_chain:
            cname = m_flush_chain.group(1)
            if cname in state["chains"]:
                state["chains"][cname]["rules"].clear()
            if state["table_exists"]:
                state["flushed_after"].append("chain " + cname)
            continue
        m_table = re.match(r"^(?:add\s+)?table\s+inet\s+regalia_kms\s*\{", stmt)
        if m_table:
            end = _brace_end(stmt, m_table.end() - 1)
            if end is None:
                state["error"] = "unclosed table block"
                return state
            state["table_exists"] = True
            _parse_table_body(stmt[m_table.end():end - 1], state)
            if state["error"]:
                return state
            rest = stmt[end:].strip()
            if rest:
                queue.insert(0, rest)
            continue
        if re.fullmatch(r"(?:add\s+)?table\s+inet\s+regalia_kms", stmt):
            state["table_exists"] = True
            continue
        m_chain = re.match(r"^(?:add\s+)?chain\s+inet\s+regalia_kms\s+([^\s{]+)\s*\{", stmt)
        if m_chain:
            end = _brace_end(stmt, m_chain.end() - 1)
            if end is None:
                state["error"] = "unclosed chain block"
                return state
            cname = m_chain.group(1)
            chain = state["chains"].setdefault(cname, {"type": None, "hook": None, "policy": None, "rules": []})
            _parse_chain_block(stmt[m_chain.end():end - 1], chain)
            rest = stmt[end:].strip()
            if rest:
                queue.insert(0, rest)
            continue
        m_rule = re.match(r"^(?:(add|insert|replace)\s+)?rule\s+inet\s+regalia_kms\s+(\S+)\s+(.+)$", stmt)
        if m_rule:
            verb, cname, rule_text = m_rule.group(1) or "add", m_rule.group(2), m_rule.group(3).strip()
            rule_text = re.sub(r"^(?:handle|position|index)\s+\d+\s+", "", rule_text)
            if cname in state["chains"]:
                if verb == "insert":
                    state["chains"][cname]["rules"].insert(0, rule_text)
                else:
                    state["chains"][cname]["rules"].append(rule_text)
            else:
                state["outside_rules"].append(rule_text)
            continue
        m_other_rule = re.match(r"^(?:add|insert|replace)\s+rule\s+\S+\s+\S+\s+\S+\s+(.+)$", stmt)
        if m_other_rule:
            state["outside_rules"].append(m_other_rule.group(1).strip())
    return state


def _persisted_default_deny(parsed):
    """Why the fragment every boot loads does not keep table inet regalia_kms with input, output and forward
    hook chains on policy drop, or None (#791 CodeRabbit & q-20 review)."""
    if parsed["error"]:
        return "its table inet regalia_kms block is not closed: the next boot cannot load it"
    if not parsed["table_exists"] or not parsed["chains"]:
        return "it declares no table inet regalia_kms with chains: the next boot's flush would leave no filter"
    if parsed["dormant"]:
        return "its table inet regalia_kms is marked dormant: its chains would filter nothing"
    if parsed["flushed_after"]:
        return "it flushes %s after declaring it" % ", ".join(parsed["flushed_after"])
    missing = []
    for h in ("input", "output", "forward"):
        h_chains = [c for c in parsed["chains"].values() if c["type"] == "filter" and c["hook"] == h]
        if not h_chains or any(c["policy"] != "drop" for c in h_chains):
            missing.append(h)
    if missing:
        return "its table inet regalia_kms leaves %s off policy drop" % ", ".join(missing)
    return None


def _persisted_non_output_rules(parsed):
    """All rules in non-output chains (input, forward, subchains) plus any rules targeting unknown chains."""
    rules = list(parsed["outside_rules"])
    for chain in parsed["chains"].values():
        if chain["hook"] != "output":
            rules.extend(chain["rules"])
    return rules


def _brace_end(text, start):
    """text[start] is '{': the index just past its matching '}', counting braces outside double-quoted strings (nft's
    strings hold no escapes and never span lines, nft(8)), or None when the block is not closed."""
    depth, quoted, i = 0, False, start
    while i < len(text):
        c = text[i]
        if quoted:
            if c == '"':
                quoted = False
        elif c == '"':
            quoted = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _text_operand(text):
    """A text operand as nft -j would give it: an int, {"range": [low, high]}, {"set": [...]}, or the text itself (a
    named set, a service name, a variable: not a port this can compare)."""
    def one(item):
        item = item.strip()
        low, dash, high = item.partition("-")
        if low.isdigit() and not dash:
            return int(low)
        if low.isdigit() and high.isdigit():
            return {"range": [int(low), int(high)]}
        return item
    if text.startswith("{"):
        return {"set": [one(i) for i in text.strip("{} ").split(",") if i.strip()]}
    return one(text)


def _holds(right, port):
    """Whether the operand holds port: True, False, or None when it names something this cannot read (fail closed)."""
    if isinstance(right, bool):
        return None
    if isinstance(right, int):
        return right == port
    if isinstance(right, dict) and "range" in right:
        low, high = (right["range"] + [None, None])[:2]
        return low <= port <= high if isinstance(low, int) and isinstance(high, int) else None
    items = right.get("set") if isinstance(right, dict) else right if isinstance(right, list) else None
    if items is None:
        return None
    held = [_holds(item, port) for item in items]
    return True if True in held else None if None in held else False


def _match_admits(op, right, port):
    """Whether a tcp dport match lets port through, by its operator (#791 CodeRabbit): == and in hold it, != leaves out
    what it holds, < <= > >= compare. An operand or an operator this cannot read admits it: unknown is not closed."""
    op = TEXT_OPS.get(op, op) or "=="
    if op in ("==", "in"):
        held = _holds(right, port)
        return True if held is None else held
    if op == "!=":
        held = _holds(right, port)
        return True if held is None else not held
    if op in ("<", "<=", ">", ">=") and isinstance(right, int) and not isinstance(right, bool):
        return {"<": port < right, "<=": port <= right, ">": port > right, ">=": port >= right}[op]
    return True


# The verdicts that can let a packet through: accept, and a jump or goto, whose target chain this check does not read, so
# it counts as an admission (#791 delta review: a "tcp dport 22 jump admin" was passed as closed). Fail closed.
ADMITTING_VERDICTS = ("accept", "jump", "goto")


# A rule that lets a packet through admits TCP :22 UNLESS it provably excludes it (#791 CodeRabbit, council ACs; fail
# closed). nft ANDs a rule's matches, so ONE excluding match is enough: a tcp/th dport match that does not hold 22
# (above), or one POSITIVE equality match (==, in, or none written; never != or another comparison) that no new TCP
# connection to :22 can satisfy:
#   * the loopback interface only (iif/oif "lo", iifname/oifname "lo");
#   * ct state established and/or related only (what reaches it is not a new connection);
#   * L4 pinned to a known non-TCP protocol: an icmp/icmpv6 type header match; a udp dport/sport match on a port or
#     a set of ports (not a range); meta l4proto, ip protocol or ip6 nexthdr equal to udp, icmp or ipv6-icmp, or a set
#     of only those. The rendered ruleset's typed-ICMP and WireGuard rules (firewall.py) are of this kind.
# Anything else admits it: an address-only accept, ct state new, another interface, a negation, a range, a set holding
# tcp or anything else, a th match (th covers TCP), an operand this cannot read (a name, a variable), a verdict map.
SAFE_CT_STATES = {"established", "related"}
NON_TCP_L4 = ("udp", "icmp", "ipv6-icmp")
# The nft -j expressions that are not a verdict and send no packet anywhere; any other one (a verdict map, a queue, a
# kind nft adds later) counts as a verdict that may admit (council: vmap and unknown verdict expressions fail closed).
INERT_EXPRS = ("match", "counter", "log", "limit", "drop", "reject", "return", "continue")
# A double-quoted string is data, never a match: a comment, a log prefix, a set element's or a helper's name. Its text
# is put out of the way before a match is read (#791 CodeRabbit: 'log prefix "audit ct state established " accept'
# accepts :22). A string that is one bare word (an interface name such as "lo") cannot hold a match and is kept, so
# iifname "lo" reads.
TEXT_STRING = re.compile(r'"([^"]*)"')
TEXT_BARE_WORD = re.compile(r"[\w.*-]*")
# the text verdicts that may admit: the three above, a verdict map and a queue (both decided outside this rule)
TEXT_MAY_ADMIT = re.compile(r"(^|\s)(accept|jump|goto|vmap|queue)(\s|;|$)")
# The same exclusions in nft's text form: each a positive equality (no operator, == or eq) on a literal or a set of
# literals, ending at white space, ";" or the end and never followed by a comma (a list going on, as in
# "ct state established ,new"); a negation, a range, a name or a variable never matches.
_EQ = r'(?:==\s*|eq\s+)?'
_L4 = r'(?:ipv6-icmp|udp|icmp)'
TEXT_EXCLUDES = re.compile(
    r'(^|\s)(?:(?:iif|oif|iifname|oifname)\s+' + _EQ + r'"?lo"?'
    r'|ct\s+state\s+' + _EQ + r'(?:\{\s*)?(?:established|related)(?:\s*,\s*(?:established|related))*(?:\s*\})?'
    r'|(?:icmp|icmpv6)\s+type\s+' + _EQ + r'(?!(?:ne|eq|lt|gt|le|ge)\s)(?:[a-z][\w-]*|\d+|\{\s*[\w-]+(?:\s*,\s*[\w-]+)*\s*\})'
    r'|udp\s+(?:dport|sport)\s+' + _EQ + r'(?:\d+|\{\s*\d+(?:\s*,\s*\d+)*\s*\})'
    r'|(?:meta\s+l4proto|ip\s+protocol|ip6\s+nexthdr)\s+' + _EQ + r'(?:' + _L4 + r'|\{\s*' + _L4 + r'(?:\s*,\s*' + _L4 + r')*\s*\})'
    r')(?!\s*,)(?=\s|;|$)')


def _text_admits_ssh(rule):
    """A whole rule of nft's text form that may let TCP to port 22 through: it accepts, jumps, goes to a chain, or
    decides by a verdict map or a queue, and it does not provably exclude :22 (one excluding match, above; or tcp/th
    dport matches that all leave 22 out); or it carries the pre-q-20 rule's comment."""
    body = TEXT_STRING.sub(lambda s: s.group(0) if TEXT_BARE_WORD.fullmatch(s.group(1)) else '"_"', rule)
    if not TEXT_MAY_ADMIT.search(body):
        return False
    if 'comment "ssh' in rule:
        return True
    if TEXT_EXCLUDES.search(body):
        return False
    ports = list(TCP_DPORT.finditer(body))
    return not ports or any(_match_admits(m.group(1), _text_operand(m.group(2)), SSH_PORT) for m in ports)


def _literals(right, kind):
    """The values of a match's operand when it is a literal of kind or a set (or list) of only such literals; None for
    anything else (a range, a name of another kind, a variable): this cannot read it as a pin."""
    items = right.get("set") if isinstance(right, dict) and "set" in right else right if isinstance(right, list) else [right]
    if not isinstance(items, list) or not items:
        return None
    if all(isinstance(v, kind) and not isinstance(v, bool) for v in items):
        return items
    return None


def _excludes_new_tcp_22(match):
    """Whether one nft -j match keeps every new TCP connection to :22 out: a positive equality (== or in) on the
    loopback interface, ct state established/related only, or L4 pinned to a known non-TCP protocol."""
    left, op, right = match.get("left") or {}, match.get("op") or "==", match.get("right")
    meta, ct, payload = left.get("meta") or {}, left.get("ct") or {}, left.get("payload") or {}
    if op not in ("==", "in"):
        return False
    if meta.get("key") in ("iif", "oif", "iifname", "oifname"):
        return right == "lo"
    if ct.get("key") == "state":
        states = _literals(right, str)
        return states is not None and set(states) <= SAFE_CT_STATES
    if meta.get("key") == "l4proto" or (payload.get("protocol"), payload.get("field")) in (("ip", "protocol"), ("ip6", "nexthdr")):
        protocols = _literals(right, str)
        return protocols is not None and all(p in NON_TCP_L4 for p in protocols)
    if payload.get("protocol") in ("icmp", "icmpv6") and payload.get("field") == "type":
        return _literals(right, (str, int)) is not None
    if payload.get("protocol") == "udp" and payload.get("field") in ("dport", "sport"):
        return _literals(right, int) is not None
    return False


def _admits_ssh(rule):
    """A rule of nft -j that may let TCP to port 22 through: it accepts, jumps or goes to a chain, or carries a verdict
    expression this does not know (a verdict map, a queue), and it does not provably exclude :22 (one excluding match,
    above; or tcp/th dport matches that all leave 22 out); or it carries the old rule's comment."""
    exprs = [e for e in rule.get("expr") or [] if isinstance(e, dict)]
    accepts = any(any(v in e for v in ADMITTING_VERDICTS) or not set(e) <= set(INERT_EXPRS) for e in exprs)
    if not accepts:
        return False
    if str(rule.get("comment", "")).lower().startswith("ssh"):
        return True
    matches = [e["match"] for e in exprs if isinstance(e.get("match"), dict)]
    if any(_excludes_new_tcp_22(m) for m in matches):
        return False
    dports = [m for m in matches if (m.get("left") or {}).get("payload", {}).get("field") == "dport"
              and (m.get("left") or {}).get("payload", {}).get("protocol") in ("tcp", "th")]
    return not dports or any(_match_admits(m.get("op"), m.get("right"), SSH_PORT) for m in dports)


def _egress_policy(host):
    """Order-independent allowed egress policy derived from /etc/regalia/site.json (C4 & C5)."""
    text = host.read(SITE_CONFIG)
    if text is None:
        return None, "%s cannot be read: allowed egress is unknown" % SITE_CONFIG
    try:
        cfg = sitecfg.validate(json.loads(text))
    except (ValueError, sitecfg.InvalidSite) as error:
        return None, "%s is invalid: %s" % (SITE_CONFIG, error)
    destinations = {}
    for entry in cfg["outbound"]:
        destinations.setdefault((entry["proto"], entry["port"]), []).append(
            ipaddress.ip_network(entry["cidr"], strict=False))
    for server in cfg["time"]["nts"]:
        for proto, port in sitecfg.NTS_PORTS:
            for cidr in server["cidrs"]:
                destinations.setdefault((proto, port), []).append(
                    ipaddress.ip_network(cidr, strict=False))
    service_mesh = None
    if cfg["service_mesh"]:
        svc = cfg["service_mesh"]
        service_mesh = {
            "interface": svc["interface"],
            "prefix": ipaddress.ip_network(sitecfg.SERVICE_PREFIX),
            "sync_port": svc["sync_port"],
        }
        for peer in (cfg["boot_mesh"] or {}).get("peers", []):
            destinations.setdefault(("udp", svc["listen_port"]), []).append(
                ipaddress.ip_network(peer["underlay"] + "/32", strict=False))
    return {"destinations": destinations, "service_mesh": service_mesh}, None


def _nft_networks(right, version=4):
    """Parse an nft -j address/prefix/set operand into a list of IPv4Network/IPv6Network, or None."""
    items = right.get("set") if isinstance(right, dict) and "set" in right else right if isinstance(right, list) else [right]
    if not isinstance(items, list) or not items:
        return None
    nets = []
    for item in items:
        try:
            if isinstance(item, str):
                net = ipaddress.ip_network(item, strict=False)
            elif isinstance(item, dict) and isinstance(item.get("prefix"), dict):
                p = item["prefix"]
                if not isinstance(p.get("addr"), str) or not isinstance(p.get("len"), int) or isinstance(p.get("len"), bool):
                    return None
                net = ipaddress.ip_network("%s/%d" % (p["addr"], p["len"]), strict=False)
            else:
                return None
        except ValueError:
            return None
        if net.version != version:
            return None
        nets.append(net)
    return nets


def _networks_allowed(nets, proto, ports, policy):
    for port in ports:
        allowed = policy["destinations"].get((proto, port), ())
        if not allowed:
            return False
        for net in nets:
            if not any(net.subnet_of(a) for a in allowed):
                return False
    return True


def _is_loaded_svc_drop(rule, svc):
    """Whether one nft -j rule is an unconditional 'oifname "<svc_if>" drop'."""
    if not svc:
        return False
    exprs = [e for e in rule.get("expr") or [] if isinstance(e, dict)]
    if not any("drop" in e for e in exprs) or any(not set(e) <= set(INERT_EXPRS) for e in exprs):
        return False
    matches = [e["match"] for e in exprs if isinstance(e.get("match"), dict)]
    if len(matches) != 1:
        return False
    m = matches[0]
    return ((m.get("op") or "==") in ("==", "in")
            and (m.get("left") or {}).get("meta", {}).get("key") == "oifname"
            and m.get("right") == svc["interface"])


def _is_loaded_ipv6_drop(rule):
    """Whether one nft -j rule is an unconditional 'meta nfproto ipv6 drop'."""
    exprs = [e for e in rule.get("expr") or [] if isinstance(e, dict)]
    if not any("drop" in e for e in exprs) or any(not set(e) <= set(INERT_EXPRS) for e in exprs):
        return False
    matches = [e["match"] for e in exprs if isinstance(e.get("match"), dict)]
    if len(matches) != 1:
        return False
    m = matches[0]
    return ((m.get("op") or "==") in ("==", "in")
            and (m.get("left") or {}).get("meta", {}).get("key") == "nfproto"
            and m.get("right") == "ipv6")


def _loaded_egress_allowed(rule, policy, seen_svc_drop=False, seen_ipv6_drop=False):
    """Whether one nft -j rule in an output-hook chain is permitted by site.json egress policy and sits in the
    same position relative to the interface and IPv6 drops as firewall.render() emits (C4, fail closed)."""
    exprs = [e for e in rule.get("expr") or [] if isinstance(e, dict)]
    admits = any(any(v in e for v in ADMITTING_VERDICTS) or not set(e) <= set(INERT_EXPRS) for e in exprs)
    if not admits:
        return True
    # Only plain accept is allowed in output; jump, goto, vmap, queue fail closed.
    if any(not set(e) <= set(INERT_EXPRS) | {"accept"} for e in exprs):
        return False
    matches = [e["match"] for e in exprs if isinstance(e.get("match"), dict)]
    pos = [m for m in matches if (m.get("op") or "==") in ("==", "in")]
    svc = policy["service_mesh"]
    # 1. loopback: before interface drop (if service_mesh) and before IPv6 drop
    if any((m.get("left") or {}).get("meta", {}).get("key") in ("oif", "oifname") and m.get("right") == "lo" for m in pos):
        return not seen_svc_drop and not seen_ipv6_drop
    # 2. established / related: after IPv6 drop and (when service_mesh is configured) after interface drop
    for m in pos:
        if (m.get("left") or {}).get("ct", {}).get("key") == "state":
            states = _literals(m.get("right"), str)
            if states is not None and set(states) <= SAFE_CT_STATES:
                if seen_ipv6_drop and (not svc or seen_svc_drop):
                    return True
    # 3. path MTU discovery ICMP: after IPv6 drop and (when service_mesh is configured) after interface drop
    for m in pos:
        p = (m.get("left") or {}).get("payload") or {}
        if p.get("protocol") == "icmp" and p.get("field") == "type":
            types = _literals(m.get("right"), str)
            if types is not None and set(types) <= PMTU_ICMP_TYPES:
                return seen_ipv6_drop and (not svc or seen_svc_drop)
    # 4. service mesh IPv6 sync (when configured): before interface and IPv6 drops;
    #    tcp dport == sync_port OR (tcp sport == sync_port AND ct state == established only)
    if svc and not seen_svc_drop and not seen_ipv6_drop:
        has_oif = any((m.get("left") or {}).get("meta", {}).get("key") == "oifname" and m.get("right") == svc["interface"]
                      for m in pos)
        s6 = [_nft_networks(m.get("right"), 6) for m in pos
              if ((m.get("left") or {}).get("payload") or {}) == {"protocol": "ip6", "field": "saddr"}]
        d6 = [_nft_networks(m.get("right"), 6) for m in pos
              if ((m.get("left") or {}).get("payload") or {}) == {"protocol": "ip6", "field": "daddr"}]
        dports_mesh = [_literals(m.get("right"), int) for m in pos
                       if (m.get("left") or {}).get("payload") == {"protocol": "tcp", "field": "dport"}]
        sports_mesh = [_literals(m.get("right"), int) for m in pos
                       if (m.get("left") or {}).get("payload") == {"protocol": "tcp", "field": "sport"}]
        ct_est_only = any((m.get("left") or {}).get("ct", {}).get("key") == "state"
                          and _literals(m.get("right"), str) == ["established"]
                          for m in pos)
        port_ok = (any(ps == [svc["sync_port"]] for ps in dports_mesh)
                   or (ct_est_only and any(ps == [svc["sync_port"]] for ps in sports_mesh)))
        if (has_oif and any(ns and all(n.subnet_of(svc["prefix"]) for n in ns) for ns in s6)
                and any(ns and all(n.subnet_of(svc["prefix"]) for n in ns) for ns in d6)
                and port_ok):
            return True
    # 5. site.json outbound / time.nts / service_mesh WireGuard
    if svc and not seen_svc_drop:
        return False
    daddrs = [_nft_networks(m.get("right"), 4) for m in pos
              if ((m.get("left") or {}).get("payload") or {}) == {"protocol": "ip", "field": "daddr"}]
    dports = [((m.get("left") or {}).get("payload", {}).get("protocol"), _literals(m.get("right"), int))
              for m in pos
              if (m.get("left") or {}).get("payload", {}).get("protocol") in ("tcp", "udp")
              and (m.get("left") or {}).get("payload", {}).get("field") == "dport"]
    for nets in daddrs:
        if not nets:
            continue
        for proto, ports in dports:
            if ports and _networks_allowed(nets, proto, ports, policy):
                return True
    return False


def _loaded_egress_violations(items, output_chains, policy):
    """Any admitting rule across all loaded output-hook chains that violates site.json egress or drop placement."""
    svc = policy["service_mesh"]
    by_chain = {name: [] for name in output_chains}
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("rule"), dict):
            cname = item["rule"].get("chain")
            if cname in by_chain:
                by_chain[cname].append(item["rule"])
    violations = []
    for cname in sorted(by_chain):
        seen_svc_drop = False
        seen_ipv6_drop = False
        for rule in by_chain[cname]:
            if _is_loaded_svc_drop(rule, svc):
                seen_svc_drop = True
                continue
            if _is_loaded_ipv6_drop(rule):
                seen_ipv6_drop = True
                continue
            if not _loaded_egress_allowed(rule, policy, seen_svc_drop, seen_ipv6_drop):
                violations.append(rule)
    return violations


TEXT_OIF_LO = re.compile(r'(^|\s)(?:oif|oifname)\s+' + _EQ + r'"?lo"?(?=\s|;|$)')
TEXT_CT_SAFE = re.compile(
    r'(^|\s)ct\s+state\s+' + _EQ + r'(?:\{\s*)?(?:established|related)(?:\s*,\s*(?:established|related))*(?:\s*\})?(?!\s*,)(?=\s|;|$)')
TEXT_CT_ESTABLISHED_ONLY = re.compile(
    r'(^|\s)ct\s+state\s+' + _EQ + r'(?:\{\s*)?established(?:\s*\})?(?!\s*,)(?=\s|;|$)')
TEXT_PMTU_ICMP = re.compile(
    r'(^|\s)icmp\s+type\s+' + _EQ + r'(?:\{\s*)?(?:destination-unreachable|time-exceeded)'
    r'(?:\s*,\s*(?:destination-unreachable|time-exceeded))*(?:\s*\})?(?!\s*,)(?=\s|;|$)')
TEXT_IP_DADDR = re.compile(r'(^|\s)ip\s+daddr\s+' + _EQ + r'(\{[^}]*\}|[^\s;]+)')
TEXT_L4_DPORT = re.compile(r'(^|\s)(tcp|udp)\s+dport\s+' + _EQ + r'(\{[^}]*\}|\d+)(?!\s*,)(?=\s|;|$)')
TEXT_NON_ACCEPT = re.compile(r'(^|\s)(jump|goto|vmap|queue)(\s|;|$)')


def _strip_rule_decorations(body):
    """Strip optional trailing 'comment "..."' and 'counter' tokens for exact drop-rule matching."""
    s = re.sub(r'\s+comment\s+"[^"]*"\s*$', "", body.strip())
    s = re.sub(r"\bcounter\b", "", s)
    return " ".join(s.split())


def _is_persisted_svc_drop(body, svc):
    if not svc:
        return False
    core = _strip_rule_decorations(body)
    return bool(re.fullmatch(r'oifname\s+' + _EQ + r'"?' + re.escape(svc["interface"]) + r'"?\s+drop', core))


def _is_persisted_ipv6_drop(body):
    core = _strip_rule_decorations(body)
    return bool(re.fullmatch(r'meta\s+nfproto\s+' + _EQ + r'ipv6\s+drop', core))


def _parse_text_networks(operand, version=4):
    raw_items = operand.strip("{} ").split(",") if operand.startswith("{") else [operand]
    nets = []
    for item in raw_items:
        item = item.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            return None
        if net.version != version:
            return None
        nets.append(net)
    return nets if nets else None


def _parse_text_ports(operand):
    raw_items = operand.strip("{} ").split(",") if operand.startswith("{") else [operand]
    ports = []
    for item in raw_items:
        item = item.strip()
        if not item:
            continue
        if not item.isdigit():
            return None
        ports.append(int(item))
    return ports if ports else None


def _persisted_output_allowed(rule, policy, seen_svc_drop=False, seen_ipv6_drop=False):
    body = TEXT_STRING.sub(lambda s: s.group(0) if TEXT_BARE_WORD.fullmatch(s.group(1)) else '"_"', rule)
    if not TEXT_MAY_ADMIT.search(body):
        return True
    if TEXT_NON_ACCEPT.search(body):
        return False
    svc = policy["service_mesh"]
    # 1. loopback: before interface drop (if service_mesh) and before IPv6 drop
    if TEXT_OIF_LO.search(body):
        return not seen_svc_drop and not seen_ipv6_drop
    # 2. established / related: after IPv6 drop and (when service_mesh is configured) after interface drop
    if TEXT_CT_SAFE.search(body) and seen_ipv6_drop and (not svc or seen_svc_drop):
        return True
    # 3. path MTU discovery ICMP: after IPv6 drop and (when service_mesh is configured) after interface drop
    if TEXT_PMTU_ICMP.search(body):
        return seen_ipv6_drop and (not svc or seen_svc_drop)
    # 4. service mesh IPv6 sync: before interface and IPv6 drops;
    #    tcp dport == sync_port OR (tcp sport == sync_port AND ct state established only)
    if svc and not seen_svc_drop and not seen_ipv6_drop:
        prefix_s = str(svc["prefix"])
        has_mesh_base = (
            re.search(r'(^|\s)oifname\s+' + _EQ + r'"?' + re.escape(svc["interface"]) + r'"?(?=\s|;|$)', body)
            and re.search(r'(^|\s)ip6\s+saddr\s+' + _EQ + re.escape(prefix_s) + r'(?=\s|;|$)', body)
            and re.search(r'(^|\s)ip6\s+daddr\s+' + _EQ + re.escape(prefix_s) + r'(?=\s|;|$)', body)
        )
        if has_mesh_base:
            has_dport = re.search(r'(^|\s)tcp\s+dport\s+' + _EQ + str(svc["sync_port"]) + r'(?=\s|;|$)', body)
            has_sport = re.search(r'(^|\s)tcp\s+sport\s+' + _EQ + str(svc["sync_port"]) + r'(?=\s|;|$)', body)
            if has_dport or (has_sport and TEXT_CT_ESTABLISHED_ONLY.search(body)):
                return True
    # 5. site.json outbound / time.nts / service_mesh WireGuard
    if svc and not seen_svc_drop:
        return False
    daddr_m = TEXT_IP_DADDR.search(body)
    dport_m = TEXT_L4_DPORT.search(body)
    if daddr_m and dport_m:
        nets = _parse_text_networks(daddr_m.group(2), 4)
        ports = _parse_text_ports(dport_m.group(3))
        if nets and ports and _networks_allowed(nets, dport_m.group(2), ports, policy):
            return True
    return False


def _persisted_egress_violations(parsed, policy):
    """Any admitting rule across all persisted output-hook chains that violates site.json egress or drop placement."""
    svc = policy["service_mesh"]
    violations = []
    for cname, chain in sorted(parsed["chains"].items()):
        if chain["hook"] != "output":
            continue
        seen_svc_drop = False
        seen_ipv6_drop = False
        for rule in chain["rules"]:
            body = TEXT_STRING.sub(lambda s: s.group(0) if TEXT_BARE_WORD.fullmatch(s.group(1)) else '"_"', rule)
            if _is_persisted_svc_drop(body, svc):
                seen_svc_drop = True
                continue
            if _is_persisted_ipv6_drop(body):
                seen_ipv6_drop = True
                continue
            if not _persisted_output_allowed(rule, policy, seen_svc_drop, seen_ipv6_drop):
                violations.append(rule)
    return violations


PROBES = dict(os_probe.PROBES, uefi_boot=uefi_boot, secure_boot_enabled=secure_boot, secure_boot_db_has_image_cert=secure_boot_db,
              tpm2_present=tpm2, tpm_sha256_bank=sha256_bank, tpm_lockout_policy=lockout_policy, root_disk_tpm_unlocked=root_unlock,
              root_disk_unlock_revocable=unlock_revocable, root_disk_recovery_keyslot=recovery_keyslot, ima_policy_loaded=ima,
              pin_import_key_present=import_key, pin_credentials_sealed_as_recorded=pin_credentials,
              hsm_token_attached=hsm_token, token_clients_root_only=token_clients_root_only, firewall_default_deny=firewall)


def measure(host, import_key_sha256=None, credential_binding=None, unlock_record=None, secure_boot_cert_sha256=None):
    def run(name):
        if name == "pin_import_key_present":
            return import_key(host, import_key_sha256)
        if name == "secure_boot_db_has_image_cert":
            return secure_boot_db(host, secure_boot_cert_sha256)
        if name == "pin_credentials_sealed_as_recorded":
            return pin_credentials(host, credential_binding)
        if name in ("root_disk_tpm_unlocked", "root_disk_unlock_revocable"):
            return PROBES[name](host, unlock_record, credential_binding)
        return PROBES[name](host)

    def judged(name):
        try:
            return run(name)
        except Exception as error:      # noqa: BLE001  a probe that cannot run has not measured its control
            return False, "the probe raised %s: %s (not measured: counted as failing)" % (type(error).__name__, error)
    return {name: dict(zip(("value", "why"), judged(name))) for name in MEASURED}


def compare(measured, host, ports=()):
    """Every measured control the evidence records must agree with the host, both ways; and the token
    must be on the USB port the evidence pins (the INTERNAL one)."""
    out = ["evidence records %s=%s, the host measures %s: %s" % (n, host.get(n), measured[n]["value"], measured[n]["why"])
           for n in MEASURED if host.get(n) is not measured[n]["value"]]
    if host.get("hsm_usb_path") not in ports:
        out.append("evidence pins the Nitrokey HSM to USB %s, the host has it at %s" % (
            host.get("hsm_usb_path"), ", ".join(ports) or "no port"))
    return out


def main(argv=None, host=None, run=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--evidence", help="the signed commissioning evidence (deploy/baremetal/evidence.py)")
    ap.add_argument("--signature", help="its detached signature (openssl dgst -sha256 -sign)")
    ap.add_argument("--evidence-key", help="the commissioning evidence public key (P-256 PEM)")
    ap.add_argument("--evidence-key-sha256", help="that key's recorded SHA-256 (DER), from the commissioning record")
    ap.add_argument("--import-key-challenge", help="the verifier's independently kept KEEP.json for this commissioning attempt")
    ap.add_argument("--intake-ek-name", help="the EK Name from the independent hardware intake record (68 lowercase hex)")
    ap.add_argument("--import-key-sha256", help="the import key fingerprint written down at --init-import-key (at "
                    "least 16 hex); with evidence it comes from host.pin_import_key_sha256, and an argument must agree with it")
    ap.add_argument("--secure-boot-cert-sha256", help="the signed image record's secure_boot_cert_sha256 (uki.py sign), "
                    "which db must hold; with evidence it comes from host.secure_boot_cert_sha256, and an argument must agree with it")
    ap.add_argument("--esp", default="/efi", help="where the ESP this host booted from is mounted (default %(default)s). "
                    "With --evidence, the image the firmware boots next (BootNext, else BootOrder's first) is read from it, "
                    "and the Secure Boot certificate that signed it must be the recorded one, so a digest left over from the "
                    "previous image fails here and not at the next boot (regalia-xqx, regalia-t7g)")
    ap.add_argument("--image", help="optional: the image you expect the firmware to boot next, as a file. It must be those "
                    "same bytes; the image judged is always the firmware's")
    ap.add_argument("--credential-pcrs", help="without evidence: the PCRs the PIN credentials are bound to directly, "
                    "as given to seal-hsm-pin.sh --pcrs (e.g. 7)")
    ap.add_argument("--credential-signed-pcrs", default="", help="without evidence: 11 if the PINs were sealed with "
                    "--tpm2-public-key-pcrs 11")
    ap.add_argument("--credential-pcr-key-pkfp", default="", help="without evidence: the PCR-signing key's pkfp, "
                    "from seal-hsm-pin.sh's record")
    ap.add_argument("--node-id", help="without evidence: this host's node ID in the membership manifest, needed to judge "
                    "a root disk enrolled for peer-assisted unlock (deploy/baremetal/unlock.py); with evidence it comes "
                    "from host.node_id, and an argument must agree with it")
    ap.add_argument("--unlock-peer", action="append", default=[], metavar="NODE_ID",
                    help="a peer that holds an unlock path for this host; repeat for each. With --node-id")
    ap.add_argument("--tpm-algorithms", action="store_true", help="print only the key types the TPM accepts "
                    "(tpm2_testparms %s) and exit 0 when %s, the PIN import key's, is one of them: run it before "
                    "commissioning and before the ceremony (#671)" % (", ".join(TESTPARMS), IMPORT_KEY_ALGORITHM))
    args = ap.parse_args(argv)
    host = host or Host()
    if args.tpm_algorithms:
        if args.evidence:
            ap.error("--tpm-algorithms cannot be combined with --evidence")
        algorithms = tpm_algorithms(host)
        print(json.dumps({"tpm_algorithms": algorithms, "import_key_algorithm": IMPORT_KEY_ALGORITHM}, indent=2))
        return 0 if algorithms[IMPORT_KEY_ALGORITHM] is True else 1
    report = {"attested_not_measured": list(UNMEASURED)}
    problems, want, binding, sb_cert = [], args.import_key_sha256, None, args.secure_boot_cert_sha256
    if args.unlock_peer and not args.node_id:
        ap.error("--unlock-peer needs --node-id")
    unlock_record = None
    if args.node_id:
        try:
            unlock_record = evidence_mod.unlock_record(args.node_id, list(args.unlock_peer), label="--")
        except evidence_mod.InvalidEvidence as error:
            ap.error(str(error))
    if args.credential_pcrs is not None and not args.evidence:
        try:
            binding = evidence_mod.credential_binding(args.credential_pcrs, args.credential_signed_pcrs,
                                                      args.credential_pcr_key_pkfp, label="--")
        except evidence_mod.InvalidEvidence as error:
            ap.error(str(error))
    if args.evidence:
        if not (args.signature and args.evidence_key and args.evidence_key_sha256):
            ap.error("--evidence needs --signature, --evidence-key and --evidence-key-sha256")
        if not (args.import_key_challenge and args.intake_ek_name):
            ap.error("--evidence needs --import-key-challenge and --intake-ek-name from the verifier and intake records")
        report["import_key_certification_verified"] = False
        try:
            # One snapshot of all three inputs: the bytes validated are the bytes verified.
            with evidence_mod.Snapshot(evidence=args.evidence, signature=args.signature, key=args.evidence_key) as snap:
                ev_host = evidence_mod.validate(evidence_mod.load(snap.data["evidence"]), MEASURED)
                evidence_mod.verify_signature(snap.paths["evidence"], snap.paths["signature"], snap.paths["key"],
                                              args.evidence_key_sha256, **({"run": run} if run else {}))
                evidence_mod.verify_import_key(ev_host, args.import_key_challenge, args.intake_ek_name,
                                               **({"run": run} if run else {}))
            report["import_key_certification_verified"] = True
            want, sb_cert = ev_host["pin_import_key_sha256"], ev_host["secure_boot_cert_sha256"]
            # Arguments may repeat the record; one that disagrees is an operator holding the wrong record, refused
            # rather than silently outvoted (kms#639, regalia-t2h). The host is still measured against the evidence.
            given = re.sub(r"[\s:]", "", args.import_key_sha256 or "").lower()
            if given and not re.fullmatch(r"[0-9a-f]{16,64}", given):
                problems.append("--import-key-sha256 %r is not a fingerprint (at least 16 hex): it agrees with nothing" % given)
            elif given and not want.startswith(given):
                problems.append("--import-key-sha256 %s is not the evidence's pin_import_key_sha256 %s: they disagree, and the "
                                "import key is judged against the evidence" % (given, want))
            given = (args.secure_boot_cert_sha256 or "").lower()
            if given and given != sb_cert:
                problems.append("--secure-boot-cert-sha256 %s is not the evidence's secure_boot_cert_sha256 %s: they disagree, "
                                "and db is judged against the evidence" % (given, sb_cert))
            binding = evidence_mod.credential_binding(ev_host["credential_tpm2_pcrs"], ev_host["credential_tpm2_signed_pcrs"],
                                                      ev_host["credential_tpm2_pcr_key_pkfp"])
            # The root disk is judged against the SIGNED record of which node this is and who its peers are
            # (the signature was verified just above). Arguments may repeat it; they never replace it. When
            # the evidence is refused, the disk is judged against the arguments, and the run still fails on
            # "evidence REFUSED": the disk controls in the report may pass while the run does not.
            recorded = evidence_mod.unlock_record(ev_host["node_id"], ev_host["unlock_peers"])
            if unlock_record is not None and (unlock_record[0], sorted(unlock_record[1])) != (recorded[0], sorted(recorded[1])):
                problems.append("the arguments say node %s with unlock peers %s, the evidence node %s with %s: they disagree, "
                                "and the root disk is judged against the evidence" % (
                                    unlock_record[0], ", ".join(unlock_record[1]) or "none", recorded[0], ", ".join(recorded[1]) or "none"))
            unlock_record = recorded
        except (OSError, evidence_mod.InvalidEvidence) as error:
            problems.append("evidence REFUSED: %s" % error)
            ev_host = None
    measured = measure(host, want, binding, unlock_record, sb_cert)
    report["measured"] = measured
    report["tpm_algorithms"] = tpm_algorithms(host)
    if args.evidence or args.image:
        report["image_signed_by_recorded_cert"] = image_cert(host, args.esp, args.image, sb_cert)
    if args.evidence:
        if ev_host is not None:
            problems += compare(measured, ev_host, hsm_ports(host))
        report["evidence_problems"] = problems
    print(json.dumps(report, indent=2))
    # Evidence never lowers the bar: every measured control must be true, AND, when given, the evidence
    # must be well-formed, signed by the recorded key, attest every firmware setting, and agree.
    ok = all(v["value"] for v in measured.values()) and not problems and report.get("image_signed_by_recorded_cert", {"value": True})["value"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
