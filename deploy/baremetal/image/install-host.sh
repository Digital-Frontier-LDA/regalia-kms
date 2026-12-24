#!/usr/bin/env bash
# install-host.sh — put the KMS host image on THIS host's disk: the verity /usr (A/B), and /var on this host's own LUKS2
# volume key (#61: the installer slice, then the dm-verity design of 2026-10-05, its second slice).
#
#   sudo deploy/baremetal/image/install-host.sh --disk /dev/sdX --usr usr.erofs --usr-verity usr.verity \
#        --rootfs-record rootfs-build.json --uki NAME.efi --uki-record NAME.signed.json \
#        --manifest SET-manifest.json --out DIR [--wipe] [--no-efi-entry] [--staging]
#
# The set's manifest is its marker: what the set is, said positively by the set itself. The staging build's set
# (build-staging-artifacts.sh) says "test_only": true and names the TEST certificates' subjects, and it installs
# only with --staging, the staging run's explicit word on this command line; a production set's marker says
# "test_only": false. A marker that is missing, unreadable or malformed is refused, never read as production:
# the TEST set is the one thing a production install must not take (regalia-kms-kk0p).
#
# Run as root from a live medium ON the host (a Debian 13 live USB, the iLO's virtual media). The reproducible
# artifacts are usr.erofs and usr.verity (build-rootfs.sh: /usr as erofs and its dm-verity hash tree, the root hash
# and its PARTUUIDs in rootfs-build.json's "usr") and the signed UKI (uki.py sign). /var is made here, per host,
# because its volume key must be: a pre-encrypted image would give every host one volume key (#61).
#
# THE LAYOUT (#61 comment 18, "the disk layout"; the type GUIDs are the discoverable-partitions spec's, as
# `systemd-id128 show` lists them):
#   1 esp            EFI System (C12A7328-…)          FAT32, 1 GiB: the UKI, nothing else
#   2 usr-a          Linux /usr x86-64 (8484680C-…)    usr.erofs; PARTUUID = the root hash's first 128 bits
#   3 usr-a-verity   /usr verity x86-64 (77FF5F63-…)   usr.verity; PARTUUID = the root hash's last 128 bits
#   4 usr-b          Linux /usr x86-64                 reserved for the updater's next image: its superblock area zeroed
#   5 usr-b-verity   /usr verity x86-64                reserved, the same
#   6 regalia-root   Linux /var (4D21B016-…)           LUKS2 (argon2id), ext4 inside (label regalia-var): /var, EMPTY
# usr-a and usr-b are USR_SIZE each, the verity partitions USR_VERITY_SIZE each (below), so the updater writes B into
# the same space A has. The four usr partitions carry the spec's read-only flag (GPT attribute 60). The PARTUUIDs of
# usr-a and usr-a-verity are what systemd-veritysetup-generator derives from `usrhash=` (the UKI's command line), so
# the UKI finds its own /usr pair with no fstab; usr-b's are random until the updater writes B and sets B's.
# The LUKS2 label regalia-root is what the initrd opens before genesis; after it, only the LUKS2 UUID (README.md).
#
# In order, refusing at the first failure, nothing written before step 3:
#   1. the inputs: the set's marker (its manifest, --manifest) says positively what the set is — test_only true
#      (the TEST set) installs only with --staging, and a missing, unreadable or malformed marker is refused,
#      never read as production; a marker that says production but names a TEST certificate, or says the set is
#      not the production variant, contradicts itself and is refused; the set's five install inputs are then held
#      to the sha256 digests the marker lists, and a production install (no --staging) takes no set whose rootfs
#      record is not the production variant or whose UKI's signed command line carries regalia.staging=1;
#      then the UKI's sha256 is its record's signed.image_sha256; rootfs-build.json's "usr" is read whole (the
#      root hash, the two PARTUUIDs, which must BE its halves, the sizes, the sha256s, the verity parameters);
#      usr.erofs and usr.verity have those sizes and sha256s; then `veritysetup verify` reads every block of
#      usr.erofs against usr.verity and the root hash. The UKI's signed record must name THIS root hash: its
#      usr_roothash, and the one usrhash= of its measured command line (uki.py, #61 K61V-3), so the UKI written to the
#      ESP opens the /usr written beside it and no other. Each image must fit its partition
#   2. the disk: the operator types its serial (lsblk), which must be --disk's; it must hold the layout and a /var of
#      VAR_MIN at least; a disk holding data (partitions, or any signature wipefs finds on the whole device) needs
#      --wipe and the serial typed again; an install record for this serial already in DIR is refused (move it away).
#      DIR is made only after these checks
#   3. GPT, as above; each new partition's signatures wiped, and the first MiB of usr-b and usr-b-verity zeroed, so
#      no earlier install's image is left looking like one
#   4. usr.erofs to usr-a and usr.verity to usr-a-verity, then read back FROM THE PARTITIONS: each one's PARTUUID is
#      the record's, its first <size> bytes have the image's sha256, and `veritysetup verify` passes on the two
#      partitions with the root hash (what was checked in step 1 is what was written)
#   5. LUKS2 (argon2id) on regalia-root, its volume key made HERE; the installer passphrase typed twice at the
#      console. It is the slot the README's steps replace: recovery-key.sh --enrol, the peer path, then
#      systemd-cryptenroll --wipe-slot=password. ext4 inside it, labelled regalia-var, left empty: rootfs.tar is not
#      extracted (the image's /var is made at boot by tmpfiles, the dm-verity design)
#   6. the ESP: the UKI at \EFI\Linux\<name>.efi and at the removable-media path \EFI\BOOT\BOOTX64.EFI, nothing else
#      (the per-host loader credentials and the membership chain come from enrolment, #66 B3)
#   7. a firmware entry for \EFI\Linux\<name>.efi, first in BootOrder, through bootnext.py, carrying NO options
#      (95 on #61: with Secure Boot off, systemd-stub takes a loader's command line over the UKI's, so an entry's
#      options could name another usrhash=; bootnext reads the entry back and refuses one with optional data).
#      Not with --no-efi-entry
#   8. DIR/install-<serial>.json (regalia.install/v3): the set's word (TEST or production, as the marker said it),
#      the inputs' digests, the root hash, the disk, every
#      partition's PARTUUID, the LUKS UUID, the sizes, the time. Nothing secret
#
# THE TEST MODE: with REGALIA_INSTALL_TEST=1, and only when --disk is a /dev/loopN backed by a regular file, the serial is not asked (a loop
# device has none), the passphrase comes from standard input (one line), and no firmware entry is made. On any other
# disk the variable is refused.
#
# CURRENT LIMITATIONS (stated, not hidden; the cross-cutting list is LIMITATIONS.md):
#   * SHOWN BOOTING IN QEMU ONLY (#61 K61V-4): e2e/unlock-boot-qemu.sh lays its guest's disk out with this script's
#     test mode and boots it (OnQemuVerity): /usr from usr-a under dm-verity, /var from the LUKS2 volume mounted by the
#     initrd, the firmware entry bootnext makes, a tampered block, a wrong usrhash and the A/B slots. Not on a DL360,
#     and the image has no kernel modules yet (build-rootfs.sh's limitations): a host installed by it does not yet boot
#     to the KMS by itself.
#   * NO RELEASE CHECK YET: the inputs are checked against their own build records, which nothing signs, and the
#     set's marker (--manifest) is read but signed by nothing: the set says what it is (test_only, or not), the
#     marker holds the five install inputs to their sha256 digests, a production install refuses a set whose files
#     say staging (a non-production variant, or regalia.staging=1 on the UKI's signed command line), and a TEST
#     set installs only with --staging (regalia-kms-kk0p). Each build writes its own marker: the staging build its
#     TEST-manifest.json (build-staging-artifacts.sh), a production build NAME.manifest.json, from the files it was
#     given and signed (uki.py sign --usr --usr-verity, which refuses a TEST key; regalia-kms-3nct). A marker shows
#     that the five files belong together, not who made them: which root-committed document names both the /usr
#     image and the UKI is #61's open question 1, and until it lands the operator compares the printed root hash
#     and UKI digest with the ceremony's.
#   * /var IS CONFIDENTIAL, NOT INTEGRITY-PROTECTED: LUKS2 keeps it secret, not unaltered (the design's limitation).
#   * /var's PARTUUID is random: systemd-gpt-auto-generator mounts a var-type partition only if its UUID is derived
#     from the machine ID, so it is opened by the initrd's own unit (regalia-cryptsetup-generator) and mounted by the UKI's command line,
#     never by its type alone.
#   * usr-b IS RESERVED, NOT CLEARED: only its first MiB (where erofs and verity keep their superblocks) is zeroed.
#   * A MIRROR (--disk twice, #544) IS REFUSED: the verity layout on two disks would put the same PARTUUIDs on both,
#     and usrhash= names ONE partition pair; how a mirror holds the A/B /usr is #544's to decide.
#   * The TPM is not touched: no clear, no owner authorization; enrolment does that.
#   * Not run on a DL360 yet.
set -euo pipefail
umask 077
export LC_ALL=C TZ=UTC PATH="/usr/sbin:/usr/bin:/sbin:/bin"
REPO="$(cd "$(dirname "$0")/../../.." && pwd -P)"     # the checkout this runs from: its bootnext.py makes the firmware entry
die(){ echo "install-host: $*" >&2; exit 2; }
say(){ echo "install-host: $*"; }
# the discoverable-partitions spec's type GUIDs (systemd 257's `systemd-id128 show esp usr-x86-64 usr-x86-64-verity var`)
ESP_TYPE=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
USR_TYPE=8484680C-9521-48C6-9C11-B0720656F69E         # Linux /usr (x86-64)
USR_VERITY_TYPE=77FF5F63-E7B6-4633-ACF4-1565B864C0E6  # Linux /usr verity (x86-64)
VAR_TYPE=4D21B016-B534-45C2-A9FB-5C16E091FD2D         # Linux /var
READ_ONLY="GUID:60"                                   # the spec's read-only flag, on the four usr partitions
MIB=$((1024 * 1024))
ESP_SIZE=$((1024 * MIB))
# Each usr slot. 4 GiB holds a /usr several times today's, so the updater's next image fits where A's did; the verity
# partition holds the hash tree of a WHOLE 4 GiB data partition (sha256, 4096-byte blocks: 32.3 MiB) with room for a
# wider hash. Changing either changes the layout every installed host has: the updater reads them from the GPT.
USR_SIZE=$((4096 * MIB))
USR_VERITY_SIZE=$((128 * MIB))
VAR_MIN=$((4096 * MIB))
DISKS=() USR="" USR_VERITY="" ROOTFS_RECORD="" UKI="" UKI_RECORD="" MANIFEST="" OUT="" WIPE=0 EFI_ENTRY=1 STAGING=0
while [ $# -gt 0 ]; do
  case "$1" in
    --disk) DISKS+=("${2:-}"); shift 2 ;;
    --usr) USR="${2:-}"; shift 2 ;;
    --usr-verity) USR_VERITY="${2:-}"; shift 2 ;;
    --rootfs-record) ROOTFS_RECORD="${2:-}"; shift 2 ;;
    --uki) UKI="${2:-}"; shift 2 ;;
    --uki-record) UKI_RECORD="${2:-}"; shift 2 ;;
    --manifest) MANIFEST="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --wipe) WIPE=1; shift ;;
    --staging) STAGING=1; shift ;;
    --no-efi-entry) EFI_ENTRY=0; shift ;;
    --rootfs) die "--rootfs: rootfs.tar is no longer installed; /usr is the verity image (--usr usr.erofs --usr-verity usr.verity, #61)" ;;
    *) die "unknown argument $1 (see the header)" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run as root"
[ "${#DISKS[@]}" -ge 1 ] || die "--disk is required"
[ "${#DISKS[@]}" = 1 ] || die "--disk is given once: a mirror (#544) of the verity layout is refused (the same PARTUUIDs on two disks; the header's limitations). Nothing was written"
for v in USR USR_VERITY ROOTFS_RECORD UKI UKI_RECORD MANIFEST OUT; do [ -n "${!v}" ] || die "--$(tr '[:upper:]_' '[:lower:]-' <<< "$v") is required"; done
for t in sfdisk wipefs losetup blockdev cryptsetup veritysetup mkfs.ext4 mkfs.vfat dd python3 lsblk blkid udevadm; do command -v "$t" >/dev/null || die "$t is required"; done
DISK="${DISKS[0]}"
[ -b "$DISK" ] || die "$DISK is not a block device"
TEST=0
if [ "${REGALIA_INSTALL_TEST:-}" = 1 ]; then
  [[ "$DISK" =~ ^/dev/loop[0-9]+$ ]] || die "REGALIA_INSTALL_TEST is for a /dev/loopN only, never a host's disk"
  # ... and one backed by a FILE: a loop device over a real disk (losetup /dev/loopN /dev/sda) is that disk
  BACK="$(losetup -nO BACK-FILE "$DISK" 2>/dev/null | sed 's/[[:space:]]*$//')"
  [ -f "$BACK" ] && [ ! -L "$BACK" ] || die "REGALIA_INSTALL_TEST is for a loop device backed by a regular file; $DISK is backed by '${BACK:-nothing}'"
  TEST=1; EFI_ENTRY=0
fi
NAME="$(basename "$UKI" .efi)"
[[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "the UKI's name '$NAME' is not a plain file name"
for f in "$USR" "$USR_VERITY" "$ROOTFS_RECORD" "$UKI" "$UKI_RECORD" "$MANIFEST"; do [ -f "$f" ] || die "$f is not a file"; done

# Snapshot the six input files once into a private directory before any check, write or readback so a concurrent
# writer cannot swap an input between validation and installation (regalia-kms-kk0p).
# INPUT-SNAPSHOT-BEGIN
SNAP="$(mktemp -d "${TMPDIR:-/tmp}/regalia-install-inputs.XXXXXX")"
chmod 0700 "$SNAP"
W=""
MAPPED="regalia-install-$$"
cleanup(){
  if [ -n "$W" ]; then
    for m in "$W/esp" "$W/var"; do mountpoint -q "$m" 2>/dev/null && umount "$m"; done
  fi
  [ -e "/dev/mapper/$MAPPED" ] && cryptsetup close "$MAPPED"
  [ -n "$W" ] && rm -rf --one-file-system -- "$W"
  [ -n "$SNAP" ] && rm -rf --one-file-system -- "$SNAP"
  unset PASSPHRASE
}
trap cleanup EXIT
USR_ORIG="$USR" USR_VERITY_ORIG="$USR_VERITY" ROOTFS_RECORD_ORIG="$ROOTFS_RECORD" UKI_ORIG="$UKI" UKI_RECORD_ORIG="$UKI_RECORD"
cp -- "$USR" "$SNAP/usr.erofs"
cp -- "$USR_VERITY" "$SNAP/usr.verity"
cp -- "$ROOTFS_RECORD" "$SNAP/rootfs-build.json"
cp -- "$UKI" "$SNAP/uki.efi"
cp -- "$UKI_RECORD" "$SNAP/uki.signed.json"
cp -- "$MANIFEST" "$SNAP/manifest.json"
USR="$SNAP/usr.erofs"
USR_VERITY="$SNAP/usr.verity"
ROOTFS_RECORD="$SNAP/rootfs-build.json"
UKI="$SNAP/uki.efi"
UKI_RECORD="$SNAP/uki.signed.json"
MANIFEST="$SNAP/manifest.json"
# INPUT-SNAPSHOT-END

# 1. the set's marker, judged first of the inputs, before anything else is read or written (regalia-kms-kk0p): what
# the set is, said positively by the set itself. The staging build's manifest says "test_only": true and names the
# TEST certificates' subjects (a TEST certificate is one with a CN that says TEST — any CN of the subject,
# whatever its case, the same judgement uki.py's says_test makes); such a set installs only with
# --staging, the staging run's explicit word. A production set's marker says "test_only": false, and a marker that
# says production beside a TEST certificate, or beside a variant that is not production, contradicts itself and is
# refused. A marker that is missing, unreadable or malformed (a test_certificates not a map of strings) is never read
# as production: the TEST set is the one thing a production install must not take. The files' names say nothing —
# the marker's content decides ($1 the manifest, $2 the --staging flag as 0 or 1); the files themselves are held
# to the marker's digests by set_bind, below
set_marker(){
# SET-MARKER-BEGIN
  python3 -I - "$1" "$2" <<'PY'
import json, re, sys

def cns_of(subject):
    # every CN attribute of the subject (RFC 2253), as its values, whatever position each holds and whatever its
    # case; the same judgement uki.py's says_test and build-staging-artifacts.sh's manifest make of the same subjects
    # (keep the three in step). Split on ',' or '+' only when preceded by an even number of backslashes.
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

def says_test(subject):
    # any CN that is TEST as a word: TEST, TEST-… or TEST …, whatever the case. TESTNET is not TEST; TEST in
    # another attribute (an O=) is not the certificate's word
    return any(re.match(r"test(?![0-9a-z])", cn.casefold()) is not None for cn in cns_of(subject))

try:
    with open(sys.argv[1], "rb") as f:
        manifest = json.load(f)
except Exception as e:
    sys.exit("the set's marker cannot be read (%s: %s): a set that says nothing about itself is never read as production" % (sys.argv[1], type(e).__name__))
if not isinstance(manifest, dict):
    sys.exit("the set's marker is not a JSON object: a set that says nothing about itself is never read as production")
test_only = manifest.get("test_only")
if type(test_only) is not bool:
    sys.exit("the set's marker says no positive word of what the set is (test_only is %r, not true or false): a missing, unreadable or malformed marker is never read as production" % (test_only,))
if test_only and sys.argv[2] != "1":
    sys.exit("the set's marker says test_only (the TEST set, the staging build's): it installs only with --staging, the staging run's explicit word; this install has none, and nothing was written")
if not test_only and sys.argv[2] == "1":
    sys.exit("the set's marker says production (test_only is false), but this install says staging (--staging): they must agree, and nothing was written")
named = manifest.get("test_certificates")
if named is not None and not (isinstance(named, dict) and all(isinstance(s, str) for s in named.values())):
    sys.exit("the set's marker is malformed: its test_certificates is not a map whose values are all strings, so whether it names TEST certificates cannot be judged; a malformed marker is never read as production, and nothing was written")
if test_only and not (named and all(says_test(s) for s in named.values())):
    sys.exit("the set's marker says test_only but does not name its TEST certificates (test_certificates must be a non-empty map whose subjects all say TEST in their CN): the marker is malformed, and nothing was written")
if not test_only:
    if named and any(says_test(s) for s in named.values()):
        sys.exit("the set's marker says production (test_only is false) but names a TEST certificate (its CN says TEST): it contradicts itself, and nothing was written")
    variant = manifest.get("variant")
    if variant is not None and variant != "production":
        sys.exit("the set's marker says production (test_only is false) but says the set is the %s variant: it contradicts itself, and nothing was written" % (variant,))
print("marker: the set says %s (test_only %s), as its manifest says" % ("a TEST" if test_only else "production", test_only))
PY
# SET-MARKER-END
}
set_marker "$MANIFEST" "$STAGING" || die "the set's marker is refused (above): nothing was written"

# RECORD-CHECKS-BEGIN
# the inputs, against their records, before anything is written
UKI_SHA="$(sha256sum < "$UKI" | cut -d' ' -f1)"
UKI_WANT="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["signed"]["image_sha256"])' "$UKI_RECORD" 2>/dev/null)" || UKI_WANT=""
[ "$UKI_SHA" = "$UKI_WANT" ] || die "the UKI is not the file its signed record names (sha256 $UKI_SHA)"
# the /usr the UKI names (#61 K61V-3): its signed record's usr_roothash, and the one usrhash= of the command line the
# record says it measured. Printed as one checked line; compared with rootfs-build.json's root hash below
UKI_USRHASH="$(python3 -I - "$UKI_RECORD" <<'PY'
import json, re, sys
try:
    record = json.load(open(sys.argv[1]))
    named, cmdline = record["usr_roothash"], record["cmdline"]
except Exception as e:
    sys.exit("the UKI's record names no /usr (%s): built before usrhash= (#61 K61V-3)?" % type(e).__name__)
words = [w for w in cmdline.split() if w.split("=", 1)[0].casefold().replace("-", "_").removeprefix("rd.") == "usrhash"] if isinstance(cmdline, str) else []
if not (isinstance(named, str) and re.fullmatch(r"[0-9a-f]{64}", named)):
    sys.exit("the UKI's record's usr_roothash is not 64 lowercase hex")
if words != ["usrhash=" + named]:
    sys.exit("the UKI's command line does not carry exactly usrhash=%s, its record's usr_roothash (it carries %s)" % (named, " ".join(words) or "none"))
print(named)
PY
)" || die "the UKI's record is refused (above): nothing was written"
# the record's "usr", read whole and judged in one place; its values come out as KEY=value lines of checked text only
USR_FIELDS="$(python3 -I - "$ROOTFS_RECORD" <<'PY'
import json, re, sys
try:
    record = json.load(open(sys.argv[1]))
    usr = record["usr"]
except Exception as e:
    sys.exit("rootfs-build.json has no readable \"usr\" (%s): built before the /usr image (#61)?" % type(e).__name__)
HEX64, COMMIT = re.compile(r"[0-9a-f]{64}"), re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
def need(ok, why):
    if not ok:
        sys.exit("rootfs-build.json's usr: " + why)
roothash = usr.get("roothash")
need(isinstance(roothash, str) and HEX64.fullmatch(roothash), "roothash is not 64 lowercase hex")
def uuid(h): return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:32])
# systemd's convention: the data partition is the root hash's first 128 bits, the hash partition its last 128
need(usr.get("usr_partuuid") == uuid(roothash[:32]), "usr_partuuid %r is not the root hash's first 128 bits" % (usr.get("usr_partuuid"),))
need(usr.get("usr_verity_partuuid") == uuid(roothash[32:]), "usr_verity_partuuid %r is not the root hash's last 128 bits" % (usr.get("usr_verity_partuuid"),))
for k in ("erofs_sha256", "verity_sha256"):
    need(isinstance(usr.get(k), str) and HEX64.fullmatch(usr[k]), "%s is not 64 lowercase hex" % k)
for k in ("erofs_size", "verity_size"):
    need(type(usr.get(k)) is int and usr[k] > 0 and usr[k] % 4096 == 0, "%s is not a positive multiple of 4096" % k)
need((usr.get("verity_format"), usr.get("verity_hash"), usr.get("verity_data_block_size"), usr.get("verity_hash_block_size"))
     == (1, "sha256", 4096, 4096), "the verity parameters are not format 1, sha256, 4096/4096")
need(isinstance(record.get("commit"), str) and COMMIT.fullmatch(record["commit"]), "the record names no commit")
for k, v in (("ROOTHASH", roothash), ("USR_PARTUUID", usr["usr_partuuid"]), ("USR_VERITY_PARTUUID", usr["usr_verity_partuuid"]),
             ("EROFS_SHA", usr["erofs_sha256"]), ("VERITY_SHA", usr["verity_sha256"]), ("EROFS_SIZE", usr["erofs_size"]),
             ("VERITY_SIZE", usr["verity_size"]), ("COMMIT", record["commit"])):
    print("%s=%s" % (k, v))
PY
)" || die "the /usr image's record is refused (above): nothing was written"
field(){ sed -n "s/^$1=//p" <<< "$USR_FIELDS"; }
ROOTHASH="$(field ROOTHASH)" USR_PARTUUID="$(field USR_PARTUUID)" USR_VERITY_PARTUUID="$(field USR_VERITY_PARTUUID)"
EROFS_SHA="$(field EROFS_SHA)" VERITY_SHA="$(field VERITY_SHA)" EROFS_SIZE="$(field EROFS_SIZE)" VERITY_SIZE="$(field VERITY_SIZE)"
COMMIT="$(field COMMIT)"
[ "$(stat -Lc %s "$USR")" = "$EROFS_SIZE" ] && [ "$(sha256sum < "$USR" | cut -d' ' -f1)" = "$EROFS_SHA" ] \
  || die "usr.erofs is not the image its record names (size $(stat -Lc %s "$USR"), sha256 $(sha256sum < "$USR" | cut -d' ' -f1))"
[ "$(stat -Lc %s "$USR_VERITY")" = "$VERITY_SIZE" ] && [ "$(sha256sum < "$USR_VERITY" | cut -d' ' -f1)" = "$VERITY_SHA" ] \
  || die "usr.verity is not the hash tree its record names (size $(stat -Lc %s "$USR_VERITY"), sha256 $(sha256sum < "$USR_VERITY" | cut -d' ' -f1))"
# every block of the image against the hash tree and the root hash (userspace: no device-mapper, nothing opened)
veritysetup verify "$USR" "$USR_VERITY" "$ROOTHASH" >/dev/null 2>&1 \
  || die "veritysetup verify refuses usr.erofs and usr.verity under the root hash $ROOTHASH: nothing was written"
[ "$UKI_USRHASH" = "$ROOTHASH" ] \
  || die "the UKI opens the /usr with root hash $UKI_USRHASH (its usrhash=), not this one ($ROOTHASH): it would boot no /usr from this disk. Nothing was written"
[ "$EROFS_SIZE" -le "$USR_SIZE" ] || die "usr.erofs ($EROFS_SIZE bytes) is larger than a usr partition ($USR_SIZE)"
[ "$VERITY_SIZE" -le "$USR_VERITY_SIZE" ] || die "usr.verity ($VERITY_SIZE bytes) is larger than a usr verity partition ($USR_VERITY_SIZE)"
# RECORD-CHECKS-END

# the marker's word on the files, before anything is written (regalia-kms-kk0p): the marker is the set's own word
# on its five install inputs — their sha256 digests, in its files map — so a marker that is not this set's (another
# set's, or a one-line production word beside the TEST set's files) installs nothing. And the files say what they
# are, whatever the marker says: a production install (no --staging) takes no set whose rootfs record is not the
# production variant or whose UKI's signed command line carries regalia.staging=1 ($1 the manifest, $2 the staging
# flag as 0 or 1, then the five inputs: the UKI, its signed record, the rootfs record, usr.erofs, usr.verity)
set_bind(){
# SET-BIND-BEGIN
  python3 -I - "$@" <<'PY'
import hashlib, json, re, sys
if len(sys.argv) not in (8, 13):
    sys.exit("set_bind expects 7 or 12 arguments")
manifest_path, staging = sys.argv[1:3]
copy_paths = sys.argv[3:8]
orig_paths = sys.argv[8:13] if len(sys.argv) == 13 else copy_paths
uki, uki_record, rootfs_record, usr, usr_verity = copy_paths
uki_orig, uki_record_orig, rootfs_record_orig, usr_orig, usr_verity_orig = orig_paths
try:
    with open(manifest_path, "rb") as f:
        manifest = json.load(f)
except Exception as e:
    sys.exit("the set's marker cannot be read (%s: %s): the set's files are held to its digests, and a set that says nothing about itself is never read as production" % (manifest_path, type(e).__name__))
files = manifest.get("files") if isinstance(manifest, dict) else None
if not (isinstance(files, dict) and files and all(isinstance(k, str) and k and isinstance(v, str) for k, v in files.items())):
    sys.exit("the set's marker lists no digests (its files is not a map of paths to sha256): it holds the set's files to nothing, and nothing was written")
def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
bound = {}
for field, label, path, orig in (
    ("MARKER_EROFS_SHA", "usr.erofs (--usr)", usr, usr_orig),
    ("MARKER_VERITY_SHA", "usr.verity (--usr-verity)", usr_verity, usr_verity_orig),
    (None, "the rootfs record (--rootfs-record)", rootfs_record, rootfs_record_orig),
    ("MARKER_UKI_SHA", "the UKI (--uki)", uki, uki_orig),
    (None, "the UKI's signed record (--uki-record)", uki_record, uki_record_orig),
):
    listed = [v for k, v in files.items() if orig == k or orig.endswith("/" + k)]
    if not listed:
        sys.exit("the set's marker does not list %s by a sha256 digest: it is not this set's marker, and nothing was written" % label)
    listed = [v for v in listed if re.fullmatch(r"[0-9a-f]{64}", v)]
    if not listed or len(set(listed)) != 1:
        sys.exit("the set's marker names no single sha256 digest for %s: nothing was written" % label)
    want = listed[0]
    got = digest(path)
    if want != got:
        sys.exit("the set's marker names a different sha256 for %s (the marker says %s, the file is %s): the file is not the one the marker describes, and nothing was written" % (label, want, got))
    if field is not None:
        bound[field] = want
if staging != "1":
    # the files say what they are: without --staging, only a set that says production installs
    try:
        record = json.load(open(rootfs_record))
    except Exception as e:
        sys.exit("the rootfs record cannot be read (%s: %s): without --staging only a record that says production installs, and nothing was written" % (rootfs_record, type(e).__name__))
    variant = record.get("variant") if isinstance(record, dict) else None
    if not isinstance(variant, str) or not variant:
        sys.exit("the rootfs record names no variant: without --staging only a record that says production installs, and nothing was written")
    if variant != "production":
        sys.exit("the rootfs record says the %s variant: without --staging only the production variant installs, and nothing was written" % variant)
    try:
        record = json.load(open(uki_record))
    except Exception as e:
        sys.exit("the UKI's signed record cannot be read (%s: %s): without --staging only a set whose files say production installs, and nothing was written" % (uki_record, type(e).__name__))
    cmdline = record.get("cmdline") if isinstance(record, dict) else None
    words = cmdline.split() if isinstance(cmdline, str) else []
    if "regalia.staging=1" in words:
        sys.exit("the UKI's signed command line carries regalia.staging=1: the set says staging, and this install has no --staging, so nothing was written")
for field in ("MARKER_EROFS_SHA", "MARKER_VERITY_SHA", "MARKER_UKI_SHA"):
    print("%s=%s" % (field, bound[field]))
print("binding: the set's five install inputs are the files its marker's digests name" + ("" if staging == "1" else ", and the files say production"))
PY
# SET-BIND-END
}
BIND_FIELDS="$(set_bind "$MANIFEST" "$STAGING" "$UKI" "$UKI_RECORD" "$ROOTFS_RECORD" "$USR" "$USR_VERITY" \
  "$UKI_ORIG" "$UKI_RECORD_ORIG" "$ROOTFS_RECORD_ORIG" "$USR_ORIG" "$USR_VERITY_ORIG")" \
  || die "the set's files are refused (above): nothing was written"
bind_field(){ sed -n "s/^$1=//p" <<< "$BIND_FIELDS"; }
MARKER_EROFS_SHA="$(bind_field MARKER_EROFS_SHA)"
MARKER_VERITY_SHA="$(bind_field MARKER_VERITY_SHA)"
MARKER_UKI_SHA="$(bind_field MARKER_UKI_SHA)"
[ -n "$MARKER_EROFS_SHA" ] && [ "$MARKER_EROFS_SHA" = "$EROFS_SHA" ] \
  || die "the marker's usr.erofs digest does not match the record's: nothing was written"
[ -n "$MARKER_VERITY_SHA" ] && [ "$MARKER_VERITY_SHA" = "$VERITY_SHA" ] \
  || die "the marker's usr.verity digest does not match the record's: nothing was written"
[ -n "$MARKER_UKI_SHA" ] && [ "$MARKER_UKI_SHA" = "$UKI_SHA" ] \
  || die "the marker's UKI digest does not match the record's: nothing was written"
sed -n '/^binding: /p' <<< "$BIND_FIELDS"
say "inputs: /usr usrhash=$ROOTHASH (usr.erofs $EROFS_SHA), commit $COMMIT; UKI $NAME $UKI_SHA"
say "the UKI's usrhash= is this /usr's root hash"
say "COMPARE the root hash and the UKI digest with the ceremony's before going on (no release check yet: the header's limitations)"

# 2. the disk, by its serial typed at the console
ask(){ local prompt="$1" answer; read -r -p "$prompt" answer < /dev/tty; printf '%s' "$answer"; }
if [ "$TEST" = 0 ]; then
  SERIAL="$(lsblk -dno SERIAL "$DISK" 2>/dev/null | tr -d ' ')"
  [ -n "$SERIAL" ] || die "$DISK reports no serial: refused (an installer writes only to a disk it can name)"
  # the serial names the install record's file: plain characters only (it is the firmware's text)
  [[ "$SERIAL" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "$DISK's serial is not plain text ([A-Za-z0-9._-]): refused"
  [ "$(ask "Type the serial of the disk to install on ($DISK, $(lsblk -dno SIZE,MODEL "$DISK" | tr -s ' ')): ")" = "$SERIAL" ] \
    || die "the serial typed is not $DISK's: nothing was written"
else
  SERIAL="test-$(basename "$DISK")"
fi
# the layout and a /var of VAR_MIN, plus 1 MiB at each end for the GPT and its backup
NEED=$((ESP_SIZE + 2 * (USR_SIZE + USR_VERITY_SIZE) + VAR_MIN + 2 * MIB))
HAVE="$(blockdev --getsize64 "$DISK")"
[ "$HAVE" -ge "$NEED" ] || die "$DISK is $HAVE bytes; the layout needs $NEED (ESP, two usr slots, a /var of $VAR_MIN): nothing was written"
# data is a partition OR any signature on the whole device (a filesystem, a LUKS header, an LVM PV, an md member,
# a partition table with no partitions): either needs --wipe. A device whose signatures cannot be read is refused
SIGS="$(wipefs --noheadings "$DISK")" || die "cannot read $DISK's signatures (wipefs): refused"
if [ -n "$(lsblk -no NAME "$DISK" | tail -n +2)" ] || [ -n "$SIGS" ]; then
  [ "$WIPE" = 1 ] || die "$DISK holds data (partitions or signatures): refused without --wipe"
  if [ "$TEST" = 0 ]; then
    [ "$(ask "$DISK holds data. Type its serial AGAIN to wipe it: ")" = "$SERIAL" ] || die "not confirmed: nothing was written"
  fi
fi
# the record is made last: one that exists would fail the install at its very end, the disk written and unrecorded
RECORD="$OUT/install-$SERIAL.json"
[ ! -e "$RECORD" ] && [ ! -L "$RECORD" ] || die "$RECORD exists: move it away first (it is the previous install's evidence)"
mkdir -p "$OUT"

# the firmware entry needs a UEFI-booted live medium: said before anything is written, not at step 7 (regalia-kms-ed)
[ "$EFI_ENTRY" = 0 ] || [ -d /sys/firmware/efi ] \
  || die "this live medium was not booted in UEFI mode: boot it in UEFI mode (or give --no-efi-entry and make the entry later). Nothing was written"

# the passphrase, before the disk is touched (typed twice, or one line on stdin in the test mode)
if [ "$TEST" = 1 ]; then
  IFS= read -r PASSPHRASE || die "the test mode reads the installer passphrase from standard input"
else
  IFS= read -r -s -p "Installer passphrase for the /var volume (replaced by the recovery key, then wiped): " PASSPHRASE < /dev/tty; echo
  IFS= read -r -s -p "Again: " again < /dev/tty; echo
  [ "$PASSPHRASE" = "$again" ] || die "the two passphrases differ: nothing was written"
  unset again
fi
[ "${#PASSPHRASE}" -ge 12 ] || die "the installer passphrase is shorter than 12 characters"

W="$(mktemp -d /run/regalia-install.XXXXXX)"

# 3. GPT
say "partitioning $DISK (GPT: esp, usr-a, usr-a-verity, usr-b, usr-b-verity, regalia-root)"
wipefs -aq "$DISK"
sfdisk -q "$DISK" <<EOF
label: gpt
size=$((ESP_SIZE / MIB))MiB, type=$ESP_TYPE, name="esp"
size=$((USR_SIZE / MIB))MiB, type=$USR_TYPE, uuid=$USR_PARTUUID, name="usr-a", attrs="$READ_ONLY"
size=$((USR_VERITY_SIZE / MIB))MiB, type=$USR_VERITY_TYPE, uuid=$USR_VERITY_PARTUUID, name="usr-a-verity", attrs="$READ_ONLY"
size=$((USR_SIZE / MIB))MiB, type=$USR_TYPE, name="usr-b", attrs="$READ_ONLY"
size=$((USR_VERITY_SIZE / MIB))MiB, type=$USR_VERITY_TYPE, name="usr-b-verity", attrs="$READ_ONLY"
type=$VAR_TYPE, name="regalia-root"
EOF
udevadm settle
part(){ local p; p="$(lsblk -lnpo NAME "$DISK" | sed -n "$((1 + $1))p")"; [ -b "$p" ] || die "partition $1 of $DISK did not appear"; printf '%s' "$p"; }
ESP_DEV="$(part 1)" USR_A="$(part 2)" USR_A_VERITY="$(part 3)" USR_B="$(part 4)" USR_B_VERITY="$(part 5)" VAR_DEV="$(part 6)"
# nothing an earlier layout left at the same offsets may read as a filesystem, a LUKS header or a verity superblock
for p in "$ESP_DEV" "$USR_A" "$USR_A_VERITY" "$USR_B" "$USR_B_VERITY" "$VAR_DEV"; do wipefs -aq "$p"; done
for p in "$USR_B" "$USR_B_VERITY"; do dd if=/dev/zero of="$p" bs=1M count=1 conv=fsync status=none; done

# 4. the /usr image into slot A, then read back from the partitions themselves
say "writing usr.erofs to $USR_A and usr.verity to $USR_A_VERITY"
dd if="$USR" of="$USR_A" bs=4M iflag=fullblock conv=fsync status=none
dd if="$USR_VERITY" of="$USR_A_VERITY" bs=4M iflag=fullblock conv=fsync status=none
udevadm settle
for pv in "$USR_A $USR_PARTUUID $EROFS_SIZE $MARKER_EROFS_SHA" "$USR_A_VERITY $USR_VERITY_PARTUUID $VERITY_SIZE $MARKER_VERITY_SHA"; do
  read -r p uuid size sha <<< "$pv"
  [ "$(blkid -p -s PART_ENTRY_UUID -o value "$p" | tr '[:upper:]' '[:lower:]')" = "$uuid" ] || die "$p's PARTUUID is not $uuid after partitioning"
  [ "$(head -c "$size" "$p" | sha256sum | cut -d' ' -f1)" = "$sha" ] || die "$p does not read back as the image written to it"
done
veritysetup verify "$USR_A" "$USR_A_VERITY" "$ROOTHASH" >/dev/null 2>&1 || die "veritysetup verify refuses $USR_A and $USR_A_VERITY after writing"

# 5. /var: LUKS2, the volume key made here, and an empty ext4 inside
say "LUKS2 on $VAR_DEV (argon2id), its volume key from this host; ext4 regalia-var inside, empty"
# The initrd refuses any other shape (cmd/regalia-unlock/rootheader.go; a test there holds these flags to it), so none is
# left to cryptsetup, which would choose the sector size and the offset by the disk. 512: the hosts' disks are not on
# record, 4096 needs a partition that is a whole number of 4096-byte sectors, and on a disk that writes 512 bytes at a
# time a power cut inside a 4096-byte encryption sector would garble all of it.
# --offset is in 512-byte sectors: 16 MiB.
printf '%s' "$PASSPHRASE" | cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 --sector-size 512 --offset 32768 \
  --pbkdf argon2id --batch-mode --label regalia-root --key-file - "$VAR_DEV"
printf '%s' "$PASSPHRASE" | cryptsetup open --key-file - "$VAR_DEV" "$MAPPED"
mkfs.ext4 -q -L regalia-var "/dev/mapper/$MAPPED"
LUKS_UUID="$(cryptsetup luksUUID "$VAR_DEV" | tr '[:upper:]' '[:lower:]')"
[[ "$LUKS_UUID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || die "unexpected LUKS2 UUID: $LUKS_UUID"
cryptsetup close "$MAPPED"

# 6. the ESP: the UKI at its own place and at the removable-media fallback, nothing else, read back against its digest
mkfs.vfat -F 32 -n ESP "$ESP_DEV" >/dev/null
mkdir -p "$W/esp"
mount -o umask=0077 "$ESP_DEV" "$W/esp"
mkdir -p "$W/esp/EFI/Linux" "$W/esp/EFI/BOOT"
cp "$UKI" "$W/esp/EFI/Linux/$NAME.efi"
cp "$UKI" "$W/esp/EFI/BOOT/BOOTX64.EFI"
sync
for f in "EFI/Linux/$NAME.efi" EFI/BOOT/BOOTX64.EFI; do
  [ "$(sha256sum < "$W/esp/$f" | cut -d' ' -f1)" = "$MARKER_UKI_SHA" ] || die "the ESP's $f is not the UKI after writing"
done
umount "$W/esp"

uuid_of(){ blkid -p -s PART_ENTRY_UUID -o value "$1" | tr '[:upper:]' '[:lower:]'; }
ESP_UUID="$(uuid_of "$ESP_DEV")" USR_B_UUID="$(uuid_of "$USR_B")" USR_B_VERITY_UUID="$(uuid_of "$USR_B_VERITY")" VAR_UUID="$(uuid_of "$VAR_DEV")"

# 7. the firmware entry, with no options (bootnext refuses an entry that reads back carrying any)
if [ "$EFI_ENTRY" = 1 ]; then
  [ -d /sys/firmware/efi ] || die "this system was not booted by UEFI: no firmware entry can be made (--no-efi-entry to skip)"
  # through bootnext.py, the one place that writes the firmware's boot variables (its guard test): created only if no
  # entry has the label, and read back active, loading the UKI, with no optional data, first in BootOrder
  ( cd "$REPO" && python3 -Es -m deploy.baremetal.bootnext install-entry --disk "$DISK" --part 1 --partuuid "$ESP_UUID" --label "regalia $NAME" \
      --loader "\\EFI\\Linux\\$NAME.efi" ) \
    || die "the firmware entry was not made (above; the disk IS installed): an old 'regalia $NAME' entry from a previous install is removed first, then rerun the entry by hand (KERNEL-UPDATE 3.1)"
fi

# 8. the install record
# (values as arguments, never pasted into the code: a disk's serial is the firmware's text)
python3 -I - "$RECORD" "$SERIAL" "$NAME" "$MARKER_UKI_SHA" "$STAGING" "$EFI_ENTRY" "$COMMIT" "$ROOTHASH" "$MARKER_EROFS_SHA" "$MARKER_VERITY_SHA" \
  "$ESP_UUID" "$USR_PARTUUID" "$USR_VERITY_PARTUUID" "$USR_B_UUID" "$USR_B_VERITY_UUID" "$VAR_UUID" "$LUKS_UUID" \
  "$USR_SIZE" "$USR_VERITY_SIZE" <<'PY'
import json, sys, time
(path, serial, name, uki, staging, entry, commit, roothash, erofs, verity,
 esp, usr_a, usr_a_verity, usr_b, usr_b_verity, var, luks, usr_size, verity_size) = sys.argv[1:]
record = {"schema": "regalia.install/v3", "layout": "verity-ab", "disk_serial": serial, "uki": name, "uki_sha256": uki,
          "test_only": staging == "1", "efi_entry": entry == "1", "rootfs_commit": commit,
          "usr": {"slot": "a", "roothash": roothash, "erofs_sha256": erofs, "verity_sha256": verity},
          "partuuids": {"esp": esp, "usr_a": usr_a, "usr_a_verity": usr_a_verity, "usr_b": usr_b, "usr_b_verity": usr_b_verity,
                        "var": var},
          "usr_partition_size": int(usr_size), "usr_verity_partition_size": int(verity_size), "luks_uuid": luks,
          "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
with open(path, "x") as f:
    json.dump(record, f, indent=1, sort_keys=True)
    f.write("\n")
PY
say "installed on $DISK ($SERIAL): usr-a usrhash=$ROOTHASH, /var LUKS $LUKS_UUID on $VAR_UUID. Record: $RECORD"
say "next, on the booted host: recovery-key.sh --enrol, the enrolment, then wipe the installer passphrase (README)"
