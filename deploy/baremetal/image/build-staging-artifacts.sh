#!/usr/bin/env bash
# build-staging-artifacts.sh — the TEST host artifacts for the staging DL360, from a recorded main commit
# (regalia-kms-dx7.15, acceptance 1): usr.erofs, usr.verity and the rootfs record, the initrd and its record,
# and a signed UKI whose usrhash= is the rootfs record's root hash. Every build step is the existing builder
# (build-rootfs.sh as e2e/rootfs-reproducible.sh invokes it; build-initrd.sh and uki.py as e2e/unlock-boot-qemu.sh
# invokes them): nothing here builds, signs or hashes an image itself.
#
#   sudo deploy/baremetal/image/build-staging-artifacts.sh --snapshot 20261023T210712Z --root-key FILE --out DIR
#                                                          [--go GO] [--keyring FILE] [--name staging]
#
# NOT A PRODUCTION ARTIFACT, AND NOT NAMED LIKE ONE: every artifact carries TEST- in its file name (--name gives only what
# follows it; Debian's pinned linux.deb and stub.deb, what is unpacked from them, and the logs keep their names). The
# manifest says "test_only": true and names the TEST certificates' subjects. The image is always the staging variant,
# with regalia.staging=1 on its measured command line: there is no option for another, since a production image signed
# with TEST keys is the one thing that could be taken for the real one.
#
# THE BUILDERS (this script adds no build logic):
#   the /usr image + rootfs record   deploy/baremetal/image/build-rootfs.sh (its --variant staging, its header)
#   the initrd + client + record     deploy/baremetal/initrd/build-initrd.sh, the production initrd (no --e2e)
#   the kernel and the stub          deploy/baremetal/bootpins.py fetch/unpack, the pinned packages of boot-inputs.json
#   the UKI                          python3 -BEs -m deploy.baremetal.uki build, twice, then sign, with the TEST keys
#                                    this script makes the way e2e/unlock-boot-qemu.sh:352-356 makes its own
#
# THE KEYS ARE TEST KEYS, NAMED AS SUCH: one RSA-2048 key per role (initrd, system, secure-boot), self-signed
# 30-day certificates, "not for production". The Secure Boot certificate is the one the operator appends to db
# on the staging host; its sha256 is in the signed record and in the manifest.
#
# OUT must not exist or be an empty directory (it is made when missing), and it must not live in the checkout:
# the builders refuse a dirty checkout (repo_git_clean), and the set must not be written into the tree it is built
# from. The script says so, and refuses such a directory before anything is built (out_check below).
#
# OUT (the manifest and the checksums are written only when the usrhash check passes):
#   OUT/rootfs/TEST-*           build-rootfs.sh's OUT, each file renamed with the prefix as soon as it is built (rootfs.tar,
#                               rootfs-listing.txt, usr.erofs, usr.verity, rootfs-build.json)
#   OUT/initrd/TEST-*           build-initrd.sh's OUT, renamed the same way (initrd.img, regalia-unlock,
#                               initrd-listing.txt, initrd-build.json)
#   OUT/uki/TEST-NAME.efi       the signed UKI; OUT/uki/TEST-NAME.signed.json its signed record
#   OUT/keys/TEST-*             the TEST keys, public keys and certificates
#   OUT/TEST-manifest.json      test_only, the TEST certificates' subjects, the commit, the snapshot, the variant, the
#                               usrhash, and the sha256 of each file it lists
#   OUT/TEST-checksums.txt      sha256sum -c lines for the install inputs (what install-host.sh reads)
#
# THE USRHASH CHECK, before the manifest: the signed record's usr_roothash, and the one usrhash= of its measured
# command line, must be the rootfs record's usr.roothash (the same judgement install-host.sh:264-329 makes of the
# same two files). A mismatch refuses the set: the UKI would open no /usr from the disk, and no manifest is written.
#
# THE KERNEL COMMAND LINE: uki-build.sh:121's base (a physical host: no serial console word), plus
# regalia.staging=1, always, which the staging variant's own units require
# (image/staging/regalia-staging-sshd.service:6, image/staging/networkd.conf). root=tmpfs, usrhash=,
# panic-on-corruption and the /var mount are uki.py's own words; a command line that gives any of them is refused
# by uki.py (e2e/uki-build.sh section 1).
#
# LIMITATIONS: as the builders' (their headers): network at the pinned snapshot, an unsigned build record, checked
# once and used later. The staging variant is a STAGING-ONLY image (deploy/baremetal/imagevariant.py refuses a
# production build that holds any of it); never install this set on a production host: install-host.sh reads the
# set's marker (its manifest) and refuses the TEST set without --staging (regalia-kms-kk0p; STAGING-RUN.md,
# "Not a production artifact", says what does refuse it).

set -euo pipefail
umask 022
CALLER_GO="$(command -v go || true)"               # the caller's go, taken before the PATH reset (build-rootfs.sh's rule, :84)
export LC_ALL=C TZ=UTC PATH="/usr/sbin:/usr/bin:/sbin:/bin"
REPO="$(cd "$(dirname "$0")/../../.." && pwd -P)"     # the checkout this runs from, as the builders do
cd "$REPO"
SCRIPT="deploy/baremetal/image/build-staging-artifacts.sh"
die(){ echo "$SCRIPT: $*" >&2; exit 2; }
say(){ echo "$SCRIPT: $*"; }

# the --out directory, judged before anything is built (tests/test_baremetal_staging_artifacts.py extracts it and
# runs it on made-up paths): it must not exist or be empty (a missing one is made), and it must not live in the
# checkout (the builders refuse a dirty tree, repo_git_clean, and the set would be written into it)
out_check(){  # $1 the --out directory, $2 the checkout
# OUT-CHECK-BEGIN
  python3 -I - "$1" "$2" <<'PY'
import os, sys
out, repo = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
if out == repo or out.startswith(repo.rstrip("/") + "/"):
    sys.exit("%s is inside the checkout %s: the builders refuse a dirty checkout (repo_git_clean), and the set must not be written into it" % (sys.argv[1], repo))
if os.path.exists(sys.argv[1]):
    if not os.path.isdir(sys.argv[1]) or os.listdir(sys.argv[1]):
        sys.exit("%s is not an empty directory: --out must not exist, or be empty (the builders' own --out dirs must be empty too)" % sys.argv[1])
PY
# OUT-CHECK-END
}

# the UKI's name: TEST- and the --name given, always. A plain file name only, so no path can leave the prefix on a
# directory; 43 characters at most, since uki.py takes a name of 48 (the test runs this block alone)
test_name(){  # $1 the --name
# NAME-BEGIN
  if [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,42}$ ]]; then printf 'TEST-%s\n' "$1"
  else echo "the name '$1' is not a plain file name of at most 43 characters" >&2; false; fi
# NAME-END
}

# a builder's output files, renamed with the prefix: the builders name them as a production build's
mark_test(){  # $1 a builder's --out directory
# MARK-BEGIN
  for f in "$1"/*; do mv -- "$f" "$1/TEST-${f##*/}" || exit 2; done
# MARK-END
}

SNAPSHOT="" ROOT_KEY="" OUT="" GO="" KEYRING="" NAME="staging"
while [ $# -gt 0 ]; do
  case "$1" in
    --snapshot) SNAPSHOT="${2:-}"; shift 2 ;;
    --root-key) ROOT_KEY="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --go) GO="${2:-}"; shift 2 ;;
    --keyring) KEYRING="${2:-}"; shift 2 ;;
    --name) NAME="${2:-}"; shift 2 ;;
    *) die "unknown argument $1 (--snapshot TIME --root-key FILE --out DIR [--go GO] [--keyring FILE] [--name NAME])" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run as root (the builders chroot into the trees they make)"
for t in openssl python3 tar sha256sum; do command -v "$t" >/dev/null || die "$t is required"; done
[[ "$SNAPSHOT" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "--snapshot must be a snapshot.debian.org time, e.g. 20261023T210712Z"
[ -n "$ROOT_KEY" ] && [ -f "$ROOT_KEY" ] && [ -r "$ROOT_KEY" ] || die "--root-key FILE is required: the membership root the initrd trusts (build-initrd.sh's --root-key)"
[ -n "$OUT" ] || die "--out DIR is required"
out_check "$OUT" "$REPO" || die "the --out directory is refused (above): it must not exist or be empty, and must not be inside the checkout $REPO"
NAME="$(test_name "$NAME")" || die "--name is refused (above)"
[ -n "$GO" ] && [ -x "$GO" ] || GO="$CALLER_GO"
[ -n "$GO" ] || die "no go to launch the pinned toolchain with (put go on your PATH, or --go FILE)"

# the commit, clean, read as its owner: the builders each re-check (build-rootfs.sh:130-136, build-initrd.sh:
# repo_git_check and repo_git_clean), and uki.py re-checks the initrd record's provenance against this checkout
# (#266). Checked once here, in both the configuration and the tree, so a dirty checkout refuses before the hour
# of building (an untracked file in the checkout — a root key, a previous --out — is a refusal).
# shellcheck source=deploy/baremetal/initrd/repo-git.sh
. "$REPO/deploy/baremetal/initrd/repo-git.sh"
repo_git_check || die "the checkout is refused (above): record a clean commit first"
COMMIT="$(repo_git rev-parse --verify HEAD)" || die "$REPO is not a git checkout"
repo_git_clean || die "the checkout is not exactly commit $COMMIT (above): the builders would refuse it; nothing is built"
say "building from commit $COMMIT (snapshot $SNAPSHOT, the staging variant, TEST keys)"

mkdir -p "$OUT"

# 1. the /usr image and the rootfs record (build-rootfs.sh's OUT; its --variant staging adds the staging-only
#    sshd, networkd and persistent journal, judged by deploy/baremetal/imagevariant.py before anything is written)
say "### the /usr image and the rootfs record (build-rootfs.sh, the staging variant)"
BROOTFS=(deploy/baremetal/image/build-rootfs.sh --snapshot "$SNAPSHOT" --out "$OUT/rootfs" --variant staging --go "$GO")
[ -n "$KEYRING" ] && BROOTFS+=(--keyring "$KEYRING")
"${BROOTFS[@]}" || die "build-rootfs.sh refused (above): nothing after this is built"
mark_test "$OUT/rootfs"

# 2. the production initrd, its client and its record (build-initrd.sh's OUT; the QEMU job's --e2e recorder is
#    NEVER a host's, so it is not given here)
say "### the initrd, its client and its record (build-initrd.sh, no --e2e)"
BINRD=(deploy/baremetal/initrd/build-initrd.sh --snapshot "$SNAPSHOT" --root-key "$ROOT_KEY" --out "$OUT/initrd" --go "$GO")
[ -n "$KEYRING" ] && BINRD+=(--keyring "$KEYRING")
"${BINRD[@]}" || die "build-initrd.sh refused (above): nothing after this is built"
mark_test "$OUT/initrd"

# 3. the kernel and the stub, pinned by boot-inputs.json (bootpins.py:112-119), as e2e/unlock-boot-qemu.sh:208-210 fetches them
say "### the pinned kernel and stub (bootpins)"
KVER="$(python3 -BEs -m deploy.baremetal.bootpins kernel-release)"
python3 -BEs -m deploy.baremetal.bootpins fetch linux "$OUT/linux.deb"
python3 -BEs -m deploy.baremetal.bootpins unpack linux "$OUT/linux.deb" "$OUT/linux"
python3 -BEs -m deploy.baremetal.bootpins fetch stub "$OUT/stub.deb"
python3 -BEs -m deploy.baremetal.bootpins unpack stub "$OUT/stub.deb" "$OUT/stub"

# 4. the TEST keys: one RSA-2048 key per role, self-signed, their certificates' subjects saying TEST, not for
#    production (uki.py sign takes these subjects only for the staging variant: this build is it, and the e2e
#    jobs' stand-ins for the production signing keys say stand-in in theirs, not TEST)
mkdir -p "$OUT/keys"
for k in initrd system secure-boot; do
  openssl genrsa -out "$OUT/keys/TEST-$k.key" 2048 2>/dev/null
  openssl rsa -in "$OUT/keys/TEST-$k.key" -pubout -out "$OUT/keys/TEST-$k.pub" 2>/dev/null
  openssl req -new -x509 -key "$OUT/keys/TEST-$k.key" -out "$OUT/keys/TEST-$k.crt" \
    -subj "/CN=TEST $k key, not for production/" -days 30 2>/dev/null
done

# 5. the command line: uki-build.sh:121's base (no serial console word: a physical host), plus regalia.staging=1,
#    always (the test holds it to one unconditional line); os-release is the host tree's own, from build-rootfs.sh's rootfs.tar
BASE="quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0"
CMDLINE="$BASE regalia.staging=1"
printf '%s\n' "$CMDLINE" > "$OUT/TEST-cmdline"
tar -xOf "$OUT/rootfs/TEST-rootfs.tar" ./usr/lib/os-release > "$OUT/TEST-os-release" || die "TEST-rootfs.tar holds no usr/lib/os-release"

# 6. the UKI: built twice (the signer requires two builders' identical records), then signed, with the inputs the
#    QEMU job gives uki.py (e2e/unlock-boot-qemu.sh's uki_image, the committed initrd inventory for a production initrd)
say "### the UKI $NAME (uki.py build x2, then sign, TEST keys)"
# the inputs BOTH build and sign take: uki.py's sign parser has no --linux-package, --stub-package or
# --unlock-client (they are build-only: the verified package archives, the client build compiled into the
# initrd), and a sign given them is refused by argparse before it signs
UKI_IN=(--linux "$OUT/linux" --initrd "$OUT/initrd/TEST-initrd.img" --cmdline "$OUT/TEST-cmdline" --os-release "$OUT/TEST-os-release"
  --uname "$KVER" --stub "$OUT/stub" --pcrpkey "$OUT/keys/TEST-system.pub" --initrd-build "$OUT/initrd/TEST-initrd-build.json"
  --root-key "$ROOT_KEY" --usr-record "$OUT/rootfs/TEST-rootfs-build.json" --initrd-inventory deploy/baremetal/initrd/initrd-inventory.txt)
# the build-only inputs, added by build alone (uki.py's build takes them; sign has none of them)
UKI_BUILD_ONLY=(--linux-package "$OUT/linux.deb" --stub-package "$OUT/stub.deb" --unlock-client "$OUT/initrd/TEST-regalia-unlock")
UKI_KEYS=(--initrd-key "$OUT/keys/TEST-initrd.key" --initrd-cert "$OUT/keys/TEST-initrd.crt"
  --system-key "$OUT/keys/TEST-system.key" --system-cert "$OUT/keys/TEST-system.crt"
  --secure-boot-key "$OUT/keys/TEST-secure-boot.key" --secure-boot-cert "$OUT/keys/TEST-secure-boot.crt")
python3 -BEs -m deploy.baremetal.uki build "${UKI_IN[@]}" "${UKI_BUILD_ONLY[@]}" --name "$NAME" --out "$OUT/uki" > "$OUT/uki-build.log" 2>&1 \
  || { tail -20 "$OUT/uki-build.log"; die "uki.py build refused (above)"; }
python3 -BEs -m deploy.baremetal.uki build "${UKI_IN[@]}" "${UKI_BUILD_ONLY[@]}" --name "$NAME" --out "$OUT/uki-second" > "$OUT/uki-build-2.log" 2>&1 \
  || { tail -20 "$OUT/uki-build-2.log"; die "the second uki.py build refused (above)"; }
python3 -BEs -m deploy.baremetal.uki sign "${UKI_IN[@]}" --record "$OUT/uki/$NAME.record.json" \
  --second-record "$OUT/uki-second/$NAME.record.json" --out "$OUT/uki" "${UKI_KEYS[@]}" > "$OUT/uki-sign.log" 2>&1 \
  || { tail -20 "$OUT/uki-sign.log"; die "uki.py sign refused (above)"; }

# 7. the usrhash check, before anything is declared a set (the same judgement install-host.sh:264-329 makes).
# The check takes its two records as $1 and $2, so it can be run on made-up records without a build
# (tests/test_baremetal_staging_artifacts.py extracts it between the markers).
usrhash_check(){  # $1 the signed UKI record, $2 the rootfs record
# USRHASH-CHECK-BEGIN
  python3 -I - "$1" "$2" <<'PY'
import json, re, sys
try:
    uki = json.load(open(sys.argv[1]))
    rootfs = json.load(open(sys.argv[2]))
except Exception as e:
    sys.exit("the records cannot be read (%s)" % type(e).__name__)
want = rootfs.get("usr", {}).get("roothash") if isinstance(rootfs.get("usr"), dict) else None
named = uki.get("usr_roothash")
cmdline = uki.get("cmdline")
words = [w for w in cmdline.split() if w.split("=", 1)[0] == "usrhash"] if isinstance(cmdline, str) else []
for what, got in (("the rootfs record's usr.roothash", want), ("the UKI record's usr_roothash", named)):
    if not (isinstance(got, str) and re.fullmatch(r"[0-9a-f]{64}", got)):
        sys.exit("%s is not 64 lowercase hex: %r" % (what, got))
if named != want:
    sys.exit("REFUSED: the UKI's usrhash %s does not match the rootfs's %s: this is no installable set" % (named, want))
if words != ["usrhash=" + want]:
    sys.exit("REFUSED: the UKI's command line does not carry exactly usrhash=%s (it carries %s)" % (want, " ".join(words) or "none"))
print("usrhash check: the UKI's usrhash= is the rootfs's root hash %s" % want)
PY
# USRHASH-CHECK-END
}
if ! usrhash_check "$OUT/uki/$NAME.signed.json" "$OUT/rootfs/TEST-rootfs-build.json"; then
  die "the usrhash check refused the set (above): the UKI's usrhash is not the rootfs's root hash, and no manifest is written"
fi

# 8. the manifest: the marker (test_only, and the subjects read from the certificates themselves — a TEST
# certificate by its CN, the attribute, at whatever position in the subject and whatever its case), the commit,
# the snapshot, the variant, the usrhash, and the sha256 of the files it lists. A set whose rootfs is not the
# staging variant, or with a certificate that does not say TEST, gets no manifest.
# As the check, it takes its inputs as $1 and $2 (tests/test_baremetal_staging_artifacts.py runs it on a made-up OUT).
write_manifest(){  # $1 OUT, $2 NAME (with its TEST- prefix)
# MANIFEST-BEGIN
  python3 -I - "$1" "$2" <<'PY'
import hashlib, json, os, re, subprocess, sys
out, name = sys.argv[1], sys.argv[2]

def cn_of(subject):
    # the subject's CN attribute (RFC 2253) as its value, whatever position it holds and whatever its case;
    # the same judgement uki.py's says_test and install-host.sh's marker make of the same subjects (keep the
    # three in step). Split on ',' or '+' only when preceded by an even number of backslashes.
    if not isinstance(subject, str):
        return None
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
    for part in parts:
        name, sep, value = part.strip().partition("=")
        if sep and name.strip().casefold() == "cn":
            return value.strip()
    return None

def says_test(subject):
    cn = cn_of(subject)
    return cn is not None and re.match(r"test(?![0-9a-z])", cn.casefold()) is not None

rootfs = json.load(open(os.path.join(out, "rootfs", "TEST-rootfs-build.json")))
if rootfs["variant"] != "staging":
    sys.exit("the rootfs is the %s variant, not the staging variant: no TEST manifest is written for it" % rootfs["variant"])
subjects = {}
for rel in ("keys/TEST-initrd.crt", "keys/TEST-system.crt", "keys/TEST-secure-boot.crt"):
    shown = subprocess.run(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", os.path.join(out, rel)],
                           check=True, stdout=subprocess.PIPE, text=True).stdout
    subjects[rel] = shown.strip().removeprefix("subject=").strip()
    if not says_test(subjects[rel]):
        sys.exit("%s is not a TEST certificate (its subject is %s, and its CN does not say TEST): no manifest is written" % (rel, subjects[rel]))
files = [
    "rootfs/TEST-rootfs.tar", "rootfs/TEST-rootfs-listing.txt", "rootfs/TEST-usr.erofs", "rootfs/TEST-usr.verity",
    "rootfs/TEST-rootfs-build.json",
    "initrd/TEST-initrd.img", "initrd/TEST-regalia-unlock", "initrd/TEST-initrd-build.json",
    "uki/%s.efi" % name, "uki/%s.signed.json" % name,
    "keys/TEST-initrd.key", "keys/TEST-initrd.pub", "keys/TEST-initrd.crt",
    "keys/TEST-system.key", "keys/TEST-system.pub", "keys/TEST-system.crt",
    "keys/TEST-secure-boot.key", "keys/TEST-secure-boot.pub", "keys/TEST-secure-boot.crt",
    "linux.deb", "stub.deb", "TEST-cmdline", "TEST-os-release",
]
def digest(rel):
    h = hashlib.sha256()
    with open(os.path.join(out, rel), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
manifest = {
    "schema": "regalia.staging-artifacts/v1",
    "test_only": True,
    "test_certificates": subjects,
    "commit": rootfs["commit"],
    "snapshot": rootfs["snapshot"],
    "variant": rootfs["variant"],
    "name": name,
    "usrhash": rootfs["usr"]["roothash"],
    "files": {rel: digest(rel) for rel in files},
}
with open(os.path.join(out, "TEST-manifest.json"), "w") as f:
    json.dump(manifest, f, indent=1, sort_keys=True)
    f.write("\n")
# what install-host.sh reads: the lines sha256sum -c runs on the copied set
install_inputs = ["rootfs/TEST-usr.erofs", "rootfs/TEST-usr.verity", "rootfs/TEST-rootfs-build.json",
                  "uki/%s.efi" % name, "uki/%s.signed.json" % name, "keys/TEST-secure-boot.crt"]
with open(os.path.join(out, "TEST-checksums.txt"), "w") as f:
    for rel in install_inputs:
        f.write("%s  %s\n" % (manifest["files"][rel], rel))
print("manifest: %s (usrhash %s, commit %s, %d files)" % (os.path.join(out, "TEST-manifest.json"),
      manifest["usrhash"], manifest["commit"], len(files)))
PY
# MANIFEST-END
}
if ! write_manifest "$OUT" "$NAME"; then
  die "the manifest could not be written (above)"
fi

UKI_SHA="$(sha256sum < "$OUT/uki/$NAME.efi" | cut -d' ' -f1)"
say "done: OUT=$OUT"
say "  usrhash   $(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["usr"]["roothash"])' "$OUT/rootfs/TEST-rootfs-build.json")"
say "  UKI       $NAME.efi $UKI_SHA"
SB_SHA=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["signed"]["secure_boot_cert_sha256"])' "$OUT/uki/$NAME.signed.json")
say "  SB cert   sha256 $SB_SHA (the record's; the operator appends the certificate itself to db)"
say "  manifest  $OUT/TEST-manifest.json; install inputs check with: cd $OUT && sha256sum -c TEST-checksums.txt"
say "next, on the staging host: deploy/baremetal/image/install-host.sh --staging --manifest $OUT/TEST-manifest.json (STAGING-RUN.md, day 1)"
