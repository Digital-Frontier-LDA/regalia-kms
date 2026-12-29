#!/usr/bin/env bash
# build-initrd.sh — build the KMS host initrd REPRODUCIBLY, from pinned inputs (regalia-kms#248).
#
#   sudo deploy/baremetal/initrd/build-initrd.sh --snapshot 20261003T121500Z --root-key ROOT-KEY.json --out DIR
#                                               [--go GO] [--epoch N] [--keyring FILE] [--e2e]
#
# Every builder runs this itself, on its own machine, from its own clone of the repository at the agreed
# commit, and never copies another builder's initrd, client or script: the image's build record carries the
# initrd's sha256, and `uki.py sign` requires the two builders' records to be identical (#224), so two
# independent builds that agree are what make the initrd checked by more than one machine
# (KERNEL-UPDATE.md, step 1.0).
#
# THE INPUTS, all pinned, all named in the build record it writes:
#   the commit        this repository's HEAD, which must be clean (no change, and no untracked file, not even one an
#                     ignore rule hides, nor Python bytecode: repo_git_clean, #404): the client's
#                     source, its units, the boot mesh script, the dracut module, and this script itself
#   the Go toolchain  the exact release go.mod names (its toolchain line, else its go line), fetched and
#                     checksum-verified by Go itself (GOTOOLCHAIN): `--go` (default: the `go` on PATH) only
#                     launches it. The client is built HERE, CGO_ENABLED=0 -trimpath -buildvcs=false
#   --snapshot TIME   one snapshot.debian.org timestamp: Debian 13's main suite, its updates and its
#                     security suite, as they were at that time (so every builder gets the same versions)
#   --epoch N         SOURCE_DATE_EPOCH, every timestamp in the image (default: the snapshot's time)
#   --root-key FILE   the membership root the initrd trusts (#156), as the ceremony record gives it: canonical
#                     JSON (membership.canonical), one key, or a list for a root rotation's overlap
#                     (membership.root_entries). Refused when it is not already canonical: nothing rewrites it,
#                     so the image's /usr/lib/regalia/root-key.json is the record's bytes
#   boot-inputs.json  the exact kernel package and image that dracut uses, held to their SHA-256
#   PACKAGES below    the other packages in the root tree dracut runs in
#
# THE ENVIRONMENT is not an input: the caller's locale, time zone, umask and variables never reach the
# build (umask 022; mmdebstrap, go and everything in the root tree run under `env -i` with a fixed PATH,
# LC_ALL=C and TZ=UTC). Only a proxy setting (GOPROXY, HTTPS_PROXY) passes to `go`: it decides where a module
# is fetched from, never what it holds (go.sum and the checksum database do).
#
# --keyring FILE: the Debian archive keyring the archive is verified with. It must be the pinned one
# (deploy/baremetal/debverify.py KEYRING_SHA256), never the system's, which may predate trixie's keys or hold
# others; without --keyring the builder fetches the pinned one itself (e2e/lib/debian-keyring.sh, by hash).
#
# OUT, written last and all together: DIR/initrd.img, DIR/regalia-unlock (the client it compiled, which
# `uki.py build --unlock-client` takes), DIR/initrd-listing.txt (one line per entry: path,
# type, mode, uid, gid, size, links, sha256, link target) and DIR/initrd-build.json (regalia.initrd-build/v2: the inputs
# and the result, and verified_packages: every package file of the initrd checked against its .deb along
# Debian's signed chain by deploy/baremetal/debverify.py, #246), the record moved in last. A failed check can
# leave text diagnostics.
# Measured on two runners and a Debian 13 container, in two directories and in a hostile environment
# (e2e/initrd-reproducible.sh): byte-identical.
#
# --e2e: the boot test's initrd (e2e/unlock-boot-qemu.sh), NEVER a host's: the same build with one test-only dracut
# module more (e2e/lib/boot-initrd), held to the committed inventory plus exactly that module's entries, which is also
# written to OUT as initrd-inventory.e2e.txt. Every step it adds is under `if [ "$E2E" = yes ]`; without the option none
# runs, and the build is the production one. Its build record names the TEST inventory's hash (verified_packages), so
# uki.py, which holds an image to the committed inventory, neither builds nor signs one with this initrd unless it is
# given the test inventory by name (--initrd-inventory).
#
# THE CHECKOUT is read with git as its owner, never as root on someone else's clone, and a clone whose own git
# configuration could run a command is refused (deploy/baremetal/initrd/repo-git.sh, #382, #390).
#
# CURRENT LIMITATIONS (stated, not hidden; the cross-cutting list is LIMITATIONS.md):
#   * NETWORK. A build needs snapshot.debian.org (the archive at --snapshot) and the Go module proxy and checksum
#     database (the toolchain go.mod names). There is no offline build: the air-gapped ceremony laptop does not run
#     this; the builders do, and the laptop signs what two of them agree on. debverify tries a package fetch that
#     failed TRANSIENTLY (a dropped connection, TLS cut off, a timeout, HTTP 5xx) again, 4 attempts in all with
#     backoff (#425); a 404 and every hash or signature mismatch still refuse at once. mmdebstrap's own downloads are
#     not retried by this script.
#   * TRUST ROOTS it does not check further: Debian's archive keyring (pinned by hash), snapshot.debian.org serving
#     the archive as it was, and Go's checksum database (sum.golang.org) for the toolchain.
#   * MEASURED ONLY WHERE STATED: byte-identical on GitHub's runners and a Debian 13 container, for snapshot
#     20261003T121500Z, on two days (#248). Not yet on the builders that will build the production image, nor on
#     the DL360s' own hardware; another snapshot is another build, to be measured again.
#   * THE BUILD RECORD IS UNSIGNED. Its provenance is checked at signing time against the signer's own clean clone
#     at the record's commit (uki.py check_provenance, #266), and two builders' records must be identical; nothing
#     authenticates who produced a record.
#   * A ROOT READ OF A ROOT-OWNED CHECKOUT (top and .git both root's) is checked by repo_git_root_safe, but that
#     path is exercised only with a stubbed filesystem (root-owned fixtures need sudo): CI's checkouts are the
#     runner's, read as the runner.
#   * CHECKED ONCE, USED LATER. "Clean at HEAD" is checked before the build; the checkout's owner (when not root) can
#     still change a file between that check and its use (go build, the checkout's Python run as root). The files
#     REPO_FILES names are hashed into the record, and the signer re-checks those against its own clone; every other
#     file is not. Build from a clone no one else can write while the build runs.
set -euo pipefail
umask 022
CALLER_GO="$(command -v go || true)"
CALLER_GOPROXY="${GOPROXY:-}" CALLER_HTTPS_PROXY="${HTTPS_PROXY:-${https_proxy:-}}"
export LC_ALL=C TZ=UTC PATH="/usr/sbin:/usr/bin:/sbin:/bin"
REPO="$(cd "$(dirname "$0")/../../.." && pwd -P)"     # the real path: what is checked is what is read (#390)
HERE="$REPO"          # the repository root: the module path deploy.baremetal is imported from
cd "$REPO"
SCRIPT="deploy/baremetal/initrd/build-initrd.sh"
SCHEMA="regalia.initrd-build/v2"
SUITE=trixie
PACKAGES="systemd-sysv,udev,kmod,dracut,systemd-cryptsetup,cryptsetup-bin,wireguard-tools,nftables,iproute2,e2fsprogs,tpm2-tools,libtss2-tcti-device0t64"
REPO_FILES=("$SCRIPT" deploy/baremetal/initrd/repo-git.sh deploy/baremetal/initrd/tree-retry.sh deploy/baremetal/initrd/inventory-check.sh deploy/baremetal/elfclosure.py deploy/baremetal/debverify.py e2e/lib/debian-keyring.sh deploy/baremetal/uki.py go.mod go.sum deploy/baremetal/initrd/wg-boot deploy/baremetal/initrd/regalia-unlock.service
            deploy/baremetal/boot-inputs.json deploy/baremetal/bootpins.py
            deploy/baremetal/initrd/regalia-boot-render.service
            deploy/baremetal/initrd/regalia-wg-boot.service deploy/baremetal/initrd/dracut/90regalia-unlock/module-setup.sh
            deploy/baremetal/initrd/dracut/90regalia-unlock/crypttab)
die(){ echo "build-initrd: $*" >&2; exit 2; }
SNAPSHOT="" EPOCH="" OUT="" GO="$CALLER_GO" KEYRING="" ROOT_KEY="" E2E=""
while [ $# -gt 0 ]; do
  case "$1" in
    --snapshot) SNAPSHOT="${2:-}"; shift 2 ;;
    --epoch) EPOCH="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --go) GO="${2:-}"; shift 2 ;;
    --keyring) KEYRING="${2:-}"; shift 2 ;;
    --root-key) ROOT_KEY="${2:-}"; shift 2 ;;
    --e2e) E2E=yes; shift ;;
    *) die "unknown argument $1 (--snapshot TIME --root-key FILE --out DIR [--go GO] [--epoch N] [--keyring FILE] [--e2e])" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run as root (the root tree is built and chrooted into)"
[[ "$SNAPSHOT" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "--snapshot must be a snapshot.debian.org time, e.g. 20261003T121500Z"
SNAPSHOT_EPOCH="$(date -u -d "${SNAPSHOT:0:4}-${SNAPSHOT:4:2}-${SNAPSHOT:6:2}T${SNAPSHOT:9:2}:${SNAPSHOT:11:2}:${SNAPSHOT:13:2}Z" +%s)" \
  || die "--snapshot $SNAPSHOT is not a time"
EPOCH="${EPOCH:-$SNAPSHOT_EPOCH}"
[[ "$EPOCH" =~ ^[0-9]{1,11}$ ]] || die "--epoch must be seconds since 1970"
[ -n "$OUT" ] || die "--out DIR is required"
[ -n "$ROOT_KEY" ] && [ -f "$ROOT_KEY" ] && [ -r "$ROOT_KEY" ] || die "--root-key FILE is required: the membership root the initrd trusts (#156)"
[ -n "$GO" ] && [ -x "$GO" ] || die "no go to launch the pinned toolchain with (put go on PATH, or --go FILE)"
for t in mmdebstrap git python3 gpgv curl dpkg-deb; do command -v "$t" >/dev/null || die "$t is required"; done
python3 -I -c 'import cryptography' 2>/dev/null || die "python3-cryptography is required (the inventory and its check, deploy/baremetal/uki.py)"
[ -z "$KEYRING" ] || [ -r "$KEYRING" ] || die "--keyring $KEYRING cannot be read"

# the commit, clean: what this builder compiles and installs is exactly what the commit holds. The checkout is
# read as its OWNER, never as root, and one whose own git configuration could run a command is refused first
# (#382, repo-git.sh); git reads without taking the index lock, so nothing under .git becomes root's. The
# checkout's Python runs below with -B: it never writes bytecode into the checkout (as root), so a second build
# from the same clone is still clean
# shellcheck source=deploy/baremetal/initrd/repo-git.sh
. "$REPO/deploy/baremetal/initrd/repo-git.sh"
# shellcheck source=deploy/baremetal/initrd/tree-retry.sh
. "$REPO/deploy/baremetal/initrd/tree-retry.sh"
close_inherited_fds
# shellcheck source=deploy/baremetal/initrd/inventory-check.sh
. "$REPO/deploy/baremetal/initrd/inventory-check.sh"
repo_git_check || die "the checkout is refused (above)"
echo "build-initrd: the checkout is read as uid $(repo_git_uid) (top $(stat -c %u "$REPO"), .git $(stat -c %u "$REPO/.git"))"
COMMIT="$(repo_git rev-parse --verify HEAD)" || die "$REPO is not a git checkout"
repo_git_clean || die "the checkout is not exactly commit $COMMIT (above)"
# the test module's files are not in REPO_FILES, which are the production build's: "clean at $COMMIT" holds them
if [ "$E2E" = yes ]; then
  echo "build-initrd: --e2e: a TEST initrd, with the boot test's dracut module: never for a host"
  # shellcheck source=e2e/lib/boot-initrd/e2e-initrd.sh
  . "$REPO/e2e/lib/boot-initrd/e2e-initrd.sh"
fi
KVER="$(python3 -BEs -m deploy.baremetal.bootpins kernel-release)"
# the root, as the client will read it (membership.LoadRoot): well-formed, and canonical as given. Checked only
# NOW, with the checkout's own Python: as root, nothing of the working tree runs before it is the clean commit
env -i PATH="$PATH" LC_ALL=C TZ=UTC PYTHONPATH="$HERE" python3 -BPs - "$ROOT_KEY" <<'PY' || die "--root-key $ROOT_KEY is not a membership root in canonical form"
import sys
from deploy.baremetal import membership
raw = open(sys.argv[1], "rb").read(65537)
value = membership.load(raw, 65536)
entries = membership.root_entries(value, "--root-key")
if membership.canonical(value) != raw:
    raise SystemExit("--root-key is not canonical JSON (sorted keys, no whitespace, no newline); nothing rewrites it")
print("build-initrd: the membership root: " + ", ".join("%s %s" % (alg, key[:16]) for alg, key in entries))
PY
GO_VERSION="$(sed -n 's/^toolchain \(go[0-9][0-9.]*\)$/\1/p' go.mod)"
[ -n "$GO_VERSION" ] || GO_VERSION="$(sed -n 's/^go \([0-9][0-9.]*\)$/go\1/p' go.mod)"
[[ "$GO_VERSION" =~ ^go1\.[0-9]+\.[0-9]+$ ]] || die "go.mod must name an exact Go release (go 1.X.Y or toolchain go1.X.Y), not '$GO_VERSION'"
if [ -e "$OUT" ] || [ -L "$OUT" ]; then
  [ -d "$OUT" ] && [ -z "$(ls -A "$OUT")" ] || die "--out $OUT must be empty"
fi

W="$(mktemp -d /var/tmp/regalia-initrd.XXXXXX)"
TREE_RETRY_BASE="$W"                     # every tree retry_tree removes lies inside it (tree-retry.sh)
MOUNTED=()
cleanup(){
  for m in "${MOUNTED[@]:-}"; do [ -n "$m" ] && umount -R "$m" 2>/dev/null; done
  if grep -q " $W" /proc/mounts; then echo "build-initrd: something is still mounted under $W: it is NOT removed" >&2
  else rm -rf --one-file-system -- "$W"; fi
}
trap cleanup EXIT

# Give apt the checked package itself. The hook makes local .debs visible to dpkg inside the tree.
python3 -BEs -m deploy.baremetal.bootpins fetch linux "$W/kernel.deb"
python3 -BEs -m deploy.baremetal.bootpins unpack linux "$W/kernel.deb" "$W/vmlinuz" > "$W/kernel-pin.json"

# the keyring the archive is trusted by: the pinned one, by hash, before anything is fetched with it (#246)
[ -n "$KEYRING" ] || KEYRING="$(e2e/lib/debian-keyring.sh "$W/keyring")" || die "the pinned Debian archive keyring could not be fetched"
KEYRING="$(readlink -f "$KEYRING")"
PINNED_KEYRING="$(sed -n 's/^KEYRING_SHA256 = "\([0-9a-f]\{64\}\)"$/\1/p' deploy/baremetal/debverify.py)"
[ -n "$PINNED_KEYRING" ] || die "deploy/baremetal/debverify.py names no KEYRING_SHA256"
[ "$(sha256sum < "$KEYRING" | cut -d' ' -f1)" = "$PINNED_KEYRING" ] \
  || die "$KEYRING is not the pinned Debian archive keyring (sha256 $PINNED_KEYRING, deploy/baremetal/debverify.py)"

echo "### the unlock client, by $GO_VERSION, from commit $COMMIT"
mkdir -p "$W/go/home" "$W/go/path" "$W/go/cache" "$W/go/mod" "$W/stage"
env -i PATH="$(dirname "$GO"):$PATH" LC_ALL=C TZ=UTC HOME="$W/go/home" GOPATH="$W/go/path" GOCACHE="$W/go/cache" GOMODCACHE="$W/go/mod" \
  GOTOOLCHAIN="$GO_VERSION" CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly \
  ${CALLER_GOPROXY:+GOPROXY="$CALLER_GOPROXY"} ${CALLER_HTTPS_PROXY:+HTTPS_PROXY="$CALLER_HTTPS_PROXY"} \
  "$GO" build -trimpath -buildvcs=false -o "$W/regalia-unlock" ./cmd/regalia-unlock >"$W/go.log" 2>&1 \
  || { tail -20 "$W/go.log"; die "the client did not build"; }
BUILT_BY="$("$GO" version "$W/regalia-unlock" | sed 's/^.*: //')"
[ "$BUILT_BY" = "$GO_VERSION" ] || die "the client was built by $BUILT_BY, not $GO_VERSION (go.mod's)"

ROOT="$W/root"
MAIN="https://snapshot.debian.org/archive/debian/$SNAPSHOT"
SECURITY="https://snapshot.debian.org/archive/debian-security/$SNAPSHOT"
SOURCES=("deb [signed-by=$KEYRING] $MAIN $SUITE main" "deb [signed-by=$KEYRING] $MAIN $SUITE-updates main"
         "deb [signed-by=$KEYRING] $SECURITY $SUITE-security main")
echo "### the root tree: Debian $SUITE (main, updates, security) as of $SNAPSHOT"
# a snapshot's Release file is past its Valid-Until, which only a snapshot may be
# a fetch that fails (a TLS reset apt does not retry, #503) is tried again into a new tree: tree-retry.sh
retry_tree "$W/mmdebstrap.log" "$ROOT" env -i PATH="$PATH" LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH="$EPOCH" mmdebstrap --variant=minbase \
  --aptopt='Acquire::Check-Valid-Until "false"' --aptopt='Acquire::Retries "5"' --aptopt='Acquire::Retries::Delay "true"' \
  --hook-dir=/usr/share/mmdebstrap/hooks/file-mirror-automount --include="$PACKAGES" --include="$W/kernel.deb" \
  "$SUITE" "$ROOT" "${SOURCES[@]}" || { tail -40 "$W/mmdebstrap.log"; die "mmdebstrap failed"; }
cmp -s "$W/vmlinuz" "$ROOT/boot/vmlinuz-$KVER" || die "the installed kernel differs from the verified package payload"
[ -d "$ROOT/lib/modules/$KVER" ] || die "the root tree holds no modules for the pinned kernel $KVER"

install -D -m 0755 "$W/regalia-unlock" "$ROOT/usr/bin/regalia-unlock"
install -D -m 0755 deploy/baremetal/initrd/wg-boot "$ROOT/usr/lib/regalia/wg-boot"
install -D -m 0644 "$ROOT_KEY" "$ROOT/usr/lib/regalia/root-key.json"      # the module installs it (#156)
install -m 0644 deploy/baremetal/initrd/regalia-boot-render.service deploy/baremetal/initrd/regalia-unlock.service \
  deploy/baremetal/initrd/regalia-wg-boot.service "$ROOT/usr/lib/systemd/system/"
install -D -m 0755 deploy/baremetal/initrd/dracut/90regalia-unlock/module-setup.sh "$ROOT/usr/lib/dracut/modules.d/90regalia-unlock/module-setup.sh"
install -m 0644 deploy/baremetal/initrd/dracut/90regalia-unlock/crypttab "$ROOT/usr/lib/dracut/modules.d/90regalia-unlock/crypttab"
# what this repository adds gets the fixed time too, as a package's files have theirs
find "$ROOT/usr/bin/regalia-unlock" "$ROOT/usr/lib/regalia" "$ROOT/usr/lib/dracut/modules.d/90regalia-unlock" \
  "$ROOT"/usr/lib/systemd/system/regalia-* -exec touch -h -d "@$EPOCH" {} +
if [ "$E2E" = yes ]; then
  e2e_module "$ROOT" "$EPOCH" || die "the boot test's dracut module could not be installed"
fi

for fs in proc sys dev; do mount --bind "/$fs" "$ROOT/$fs"; MOUNTED+=("$ROOT/$fs"); done
# DRACUT_NO_MKNOD=1 on every builder: dracut sets it by itself inside a container (systemd-detect-virt -c) and
# then leaves out /dev/null, kmsg, console, random and urandom, so the archive depended on the build host
# (measured, #248). Without them the image boots the same: the kernel's built-in initramfs holds /dev/console,
# and systemd mounts devtmpfs on /dev before anything else.
inroot(){ chroot "$ROOT" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C TZ=UTC HOME=/root SOURCE_DATE_EPOCH="$EPOCH" DRACUT_NO_MKNOD=1 "$@"; }
echo "### dracut --reproducible, kernel $KVER, SOURCE_DATE_EPOCH=$EPOCH"
# --nohardlink: dracut otherwise runs util-linux `hardlink` over its tree BEFORE it clamps the mtimes, and hardlink
# links two identical files only when their mtimes are equal (measured, util-linux 2.41). Two identical files
# written during the build then become one hard-linked entry or two, as their writes fall in one second or two:
# the same files, another archive (#248, run 37145757537: 58682888 vs 58683049 bytes).
# --add-drivers "dm-verity erofs" (#61): the /usr the initrd opens is erofs under dm-verity. Both come today with
# 90dm's =drivers/md and 90kernel-modules' =fs (--no-hostonly), and stated here they still do if `filesystems=` is
# ever set (which turns =fs off) or 90dm narrows: a missing module is a failed build, not a host without /usr.
inroot dracut --force --reproducible --nohardlink --no-hostonly --no-hostonly-cmdline --add regalia-unlock --add-drivers "dm-verity erofs" --kver "$KVER" /tmp/initrd.img \
  >"$W/dracut.log" 2>&1 || { tail -40 "$W/dracut.log"; die "dracut failed"; }
cp "$ROOT/tmp/initrd.img" "$W/stage/initrd.img"
INVENTORY=deploy/baremetal/initrd/initrd-inventory.txt
python3 -BEs -m deploy.baremetal.uki initrd-inventory --initrd "$W/stage/initrd.img" --root "$ROOT" --reject-embedded-microcode > "$W/inventory.txt" \
  || die "the initrd's inventory could not be written"
mkdir -p "$OUT"

keep_dracut_log(){ cp -- "$W/dracut.log" "$OUT/initrd-dracut.log"; }
keep_dependency_diagnostics(){
  # A full filesystem must not mask the original failure.
  keep_dracut_log || echo "could not save dracut's log" >&2
  cp -- "$W/inventory.txt" "$OUT/initrd-inventory.built.txt" || echo "could not save the archive inventory" >&2
  cp -- "$W/unpack.stderr" "$OUT/initrd-unpack.stderr" || echo "could not save unpack stderr" >&2
  { df -Pk "$W"; df -Pi "$W"; } > "$OUT/initrd-space.txt" || echo "could not save filesystem usage" >&2
}
unpack_initrd(){
  mkdir "$ROOT/tmp/unpacked" && inroot sh -c 'cd /tmp/unpacked && lsinitrd --unpack /tmp/initrd.img'
} >/dev/null 2>"$W/unpack.stderr"

# Dracut can report successful dependency resolution without installing the libraries.
# On refusal, unpack once for diagnostics only. Its result cannot override the archive check.
archive_dependencies "$W/inventory.txt" || {
  unpack_initrd || echo "the diagnostic unpack also failed" >&2
  keep_dependency_diagnostics
  die "dracut exited 0 but the initrd archive failed the /usr/bin/cat dependency check (above). Diagnostics in $OUT"
}
unpack_initrd || { keep_dependency_diagnostics; die "dracut exited 0 but the initrd could not be unpacked. Diagnostics in $OUT"; }

# (no mtime: the unpacked copy carries the time it was unpacked; the archive's own times are covered by its sha256.
# The link count IS listed: cpio restores hard links, and a file stored once or twice is another archive, #248)
(cd "$ROOT/tmp/unpacked" && find . -mindepth 1 -printf '%P\t%y\t%m\t%U\t%G\t%s\t%n\t%l\n' | sort | while IFS=$'\t' read -r p y m u g s n l; do
   h=""; [ "$y" = f ] && h="$(sha256sum < "$p" | cut -d' ' -f1)"
   printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$p" "$y" "$m" "$u" "$g" "$s" "$n" "$h" "$l"
 done) > "$W/stage/initrd-listing.txt"
# Run 40636249776 (#620) built an initrd with no libc and no loader. Check every dynamic program
# and its transitive dependencies so failures name what is missing before the inventory comparison.
python3 -BEs -m deploy.baremetal.elfclosure --root "$ROOT/tmp/unpacked" \
  || { keep_dependency_diagnostics; die "dracut exited 0 but the unpacked initrd failed ELF closure (above). Diagnostics in $OUT"; }
# Dracut's hard linking depended on build timing (#248). Check only regular files because
# a directory's link count is its number of subdirectories plus two.
linked="$(awk -F'\t' '$2 == "f" && $7 > 1 {print $1 " (" $7 " links)"}' "$W/stage/initrd-listing.txt" | head -5)"
[ -z "$linked" ] || die "the initrd holds hard-linked files, which make the archive depend on the build's timing (#248): $(tr '\n' ' ' <<< "$linked")"
inroot dpkg-query -W -f '${Package}=${Version}\n' | sort > "$W/packages.txt"
# #246: every file the initrd holds that a package owns, checked against that package's .deb along Debian's signed
# chain (InRelease by the pinned keyring, Packages by its hash, the .deb by its hash), on this builder, by this
# builder. What is checked is the COMMITTED inventory, the reviewed one: this initrd's inventory, classed against
# this root tree, must first equal it line for line, CLASS and ORIGIN included, so no line is verified under one
# class and reviewed under another.
echo "### every package file of the initrd, against its .deb (#246)"
if [ "$E2E" = yes ]; then
  # the reviewed inventory plus the test module's entries takes the committed one's place in both checks below
  e2e_inventory "$INVENTORY" "$ROOT/tmp/unpacked" "$W/stage/initrd-inventory.e2e.txt" \
    || { keep_dracut_log; die "the test initrd is not the production one plus the boot test's module (above)"; }
  INVENTORY="$W/stage/initrd-inventory.e2e.txt"
fi
# on a mismatch, both inventories and their whole difference are kept in --out, and the difference's size is said
# first (inventory-check.sh): only this text leaves a failed build, never the initrd
inventory_check "$INVENTORY" "$W/inventory.txt" "$W" "$OUT" \
  || { keep_dracut_log; die "this initrd's inventory is not $INVENTORY (the lines above: < committed, > built)"; }
python3 -BEs -m deploy.baremetal.debverify --inventory "$INVENTORY" --keyring "$KEYRING" --cache "$W/debs" --out "$W/verified.json" \
  --source "$MAIN" "$SUITE" --source "$MAIN" "$SUITE-updates" --source "$SECURITY" "$SUITE-security" >"$W/debverify.log" 2>&1 \
  || { tail -40 "$W/debverify.log"; die "a package file of the initrd is not what its .deb holds"; }
tail -1 "$W/debverify.log"
rm -rf "$W/debs"
DRACUT_VERSION="$(inroot dpkg-query -W -f '${Version}' dracut)"
for fs in dev sys proc; do umount -R "$ROOT/$fs"; done; MOUNTED=()

# the build record: what went in and what came out
{
  echo "schema=$SCHEMA"; echo "commit=$COMMIT"; echo "go=$GO_VERSION"; echo "snapshot=$SNAPSHOT"; echo "source_date_epoch=$EPOCH"
  echo "suite=$SUITE"; echo "kernel=$KVER"; echo "dracut=$DRACUT_VERSION"; echo "packages_requested=$PACKAGES"
  echo "client_sha256=$(sha256sum < "$W/regalia-unlock" | cut -d' ' -f1)"
  echo "root_key_sha256=$(sha256sum < "$ROOT_KEY" | cut -d' ' -f1)"
  for f in "${REPO_FILES[@]}"; do echo "file=$f $(sha256sum < "$f" | cut -d' ' -f1)"; done
  echo "packages_sha256=$(sha256sum < "$W/packages.txt" | cut -d' ' -f1)"
  echo "initrd_sha256=$(sha256sum < "$W/stage/initrd.img" | cut -d' ' -f1)"
  echo "initrd_size=$(stat -c %s "$W/stage/initrd.img")"
  echo "initrd_entries=$(wc -l < "$W/stage/initrd-listing.txt")"
} > "$W/record.txt"
python3 -I - "$W/record.txt" "$W/packages.txt" "$W/stage/initrd-build.json" "$W/verified.json" "$W/kernel-pin.json" <<'PY'
import json, sys
record, files = {}, {}
for line in open(sys.argv[1]):
    key, _, value = line.rstrip("\n").partition("=")
    if key == "file":
        path, digest = value.split(" ")
        files[path] = digest
    else:
        record[key] = int(value) if key in ("source_date_epoch", "initrd_size", "initrd_entries") else value
record["packages_requested"] = record["packages_requested"].split(",")
with open(sys.argv[5]) as f:
    record["kernel_input"] = json.load(f)
record["packages_requested"].append("linux-image-%s=%s" % (record["kernel"], record["kernel_input"]["version"]))
record["repository_files"] = files
record["packages"] = [l.strip() for l in open(sys.argv[2]) if l.strip()]
record["verified_packages"] = json.load(open(sys.argv[4]))
with open(sys.argv[3], "w") as f:
    json.dump(record, f, indent=1, sort_keys=True)
    f.write("\n")
PY
# Publish only after all checks pass, with the record last.
cp "$W/regalia-unlock" "$W/stage/regalia-unlock"
if [ "$E2E" = yes ]; then
  mv "$INVENTORY" "$OUT/initrd-inventory.e2e.txt"
fi
for f in initrd.img regalia-unlock initrd-listing.txt initrd-build.json; do mv "$W/stage/$f" "$OUT/$f"; done
echo "build-initrd: $(python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); print(r["initrd_sha256"], r["initrd_size"], "bytes,", r["initrd_entries"], "entries, commit", r["commit"][:12], r["go"], "dracut", r["dracut"], "kernel", r["kernel"])' "$OUT/initrd-build.json")"
