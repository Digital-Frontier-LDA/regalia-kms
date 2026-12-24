#!/usr/bin/env bash
# uki-build.sh — the boot image of a KMS host, built, signed and replayed on a software TPM.
# regalia-kms#57. The tools are real (ukify, systemd-measure, sbsign, OpenSSL's pkcs11 engine, systemd-creds,
# swtpm); the keys are named TEST as the files they are, their certificates not saying so (uki.py sign refuses a
# TEST certificate — one whose subject says so — on a build that is not the staging variant); nothing is booted.
#
#   e2e/uki-build.sh
#
#   1  the build is reproducible: two builds give the same image and the same record, and the record's
#      PCR 11 values are systemd-measure's
#   2  the image is signed twice over PCR 11 (one key per boot phase) and once for Secure Boot, with the
#      keys in files and with the same keys inside a PKCS#11 token (SoftHSM): the PCR signatures are the
#      same either way, and the signed image verifies against its record
#   3  refusals: a changed input, a PIN in a key URI, one key for two roles, a tampered image
#   4  THE POINT. A software TPM measures the image's sections as systemd-stub would, then the phases.
#      Its PCR 11 is the record's value for the initrd phase, then for the booted phase. A secret sealed
#      to the initrd-phase key opens in the initrd with the image's own signature and not once booted;
#      a secret sealed to the system-phase key opens once booted and not in the initrd; neither opens
#      on another image
#   5  the measurement set printed for a host is one the measurement document accepts, and names the /usr
#   6  THE /usr IT RUNS (#61 K61V-3): the command line carries usrhash=<the /usr record's root hash>, root=tmpfs and
#      panic-on-corruption; an image whose /usr root hash differs by ONE hex digit has another PCR 11 in BOTH phases
#      (on the software TPM), and the approved image's own signatures open nothing on it
#
# NOT HERE: a boot. That the firmware and systemd-stub of a real machine measure these sections in this
# order is systemd's documented behaviour and this script's assumption; the first boot of such an image
# is the unlock test's (#66) and then a DL360 (#65). No hardware token is used: SoftHSM stands for it.
# The initrd is whatever INITRD names (with UNLOCK_CLIENT, the client it holds), or a stand-in: the real one is
# built by #66's dracut module.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
pass=0; fail=0
P(){ printf '  \033[32mPASS\033[0m %s\n' "$1"; pass=$((pass+1)); }
F(){ printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=$((fail+1)); }
hdr(){ printf '\n\033[1m### %s\033[0m\n' "$1"; }
MEASURE="$(command -v systemd-measure || echo /usr/lib/systemd/systemd-measure)"
STUB="${STUB:-/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
ENGINE="${ENGINE:-$(ls /usr/lib/x86_64-linux-gnu/engines-3/pkcs11.so 2>/dev/null)}"
# SoftHSM only, from its fixed install paths: no variable may point this script at another module (#225)
SOFTHSM=""
for module in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so; do
  if [ -f "$module" ]; then SOFTHSM="$module"; break; fi
done
for t in ukify sbsign sbverify openssl softhsm2-util swtpm tpm2_pcrextend tpm2_pcrread systemd-creds "$MEASURE" python3; do
  command -v "$t" >/dev/null || { echo "uki-build: $t is required (systemd-ukify, sbsigntool, softhsm2, swtpm, tpm2-tools, systemd)"; exit 2; }
done
[ -f "$STUB" ] && [ -f "$ENGINE" ] && [ -f "$SOFTHSM" ] || { echo "uki-build: needs systemd-boot-efi (the stub), libengine-pkcs11-openssl and softhsm2"; exit 2; }
SUDO=""; [ "$(id -u)" = 0 ] || { sudo -n true 2>/dev/null || { echo "uki-build: needs root or sudo (systemd-creds with a TPM)"; exit 2; }; SUDO="sudo"; }
UNAME="$(cd "$HERE" && python3 -BEs -m deploy.baremetal.bootpins kernel-release)" || exit 2
LINUX="${LINUX:-/boot/vmlinuz-$UNAME}"
[ -r "$LINUX" ] || { echo "uki-build: no kernel image (set LINUX)"; exit 2; }
LINUX_PACKAGE="${LINUX_PACKAGE:?set LINUX_PACKAGE to the pinned kernel package}"
STUB_PACKAGE="${STUB_PACKAGE:?set STUB_PACKAGE to the pinned stub package}"
echo "uki-build: $(ukify --version), $("$MEASURE" --version | head -1), sbsign $(sbsign --version 2>&1 | grep -oE '[0-9]+\.[0-9.]+' | head -1), kernel $LINUX"
W="$(mktemp -d)"; cd "$HERE" || exit 2
stop(){ [ -f "$W/tpm.pid" ] || return 0; TPM2TOOLS_TCTI="$D" tpm2_shutdown -c >/dev/null 2>&1; kill "$(cat "$W/tpm.pid")" 2>/dev/null; rm -f "$W/tpm.pid"; }
cleanup(){ local status=$?; set +e; stop; $SUDO rm -rf "$W"; exit "$status"; }
trap cleanup EXIT
D="swtpm:path=$W/tpm.sock"
# build, sign and verify review the initrd against an inventory (#198): here, the stand-in's own (written
# below), since the reviewed image's inventory is e2e/unlock-boot-qemu.sh's to check
uki(){ case "$1" in build) python3 -Es -m deploy.baremetal.uki "$@" --initrd-inventory "$W/initrd-inventory.txt" --unlock-client "${UNLOCK_CLIENT:-$W/ird/usr/bin/regalia-unlock}" \
                      --linux-package "$LINUX_PACKAGE" --stub-package "$STUB_PACKAGE" ;;
                    sign|verify) python3 -Es -m deploy.baremetal.uki "$@" --initrd-inventory "$W/initrd-inventory.txt" ;;
                    *) python3 -Es -m deploy.baremetal.uki "$@" ;; esac; }
field(){ python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[k]
print(v)' "$1" "$2"; }

# ---- inputs and TEST keys ------------------------------------------------------------------------------
# the membership root the initrd trusts (#156): the TEST root of tests/vectors/highwater-v1.json, canonical
python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))["root_public"]; open(sys.argv[2],"wb").write(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())' \
  tests/vectors/highwater-v1.json "$W/root-key.json"
if [ -n "${INITRD:-}" ]; then cp "$INITRD" "$W/initrd"; else
  # a stand-in that passes uki.py's initrd review (#198): the module's crypttab, this repository's unlock
  # units and script, a stand-in client, and its generator and enable links. Nothing in it boots.
  I="$W/ird"; U="$I/usr/lib/systemd/system"; E="$I/etc/systemd/system"
  mkdir -p "$U" "$I/usr/lib/systemd/system-generators" "$E/cryptsetup.target.wants" "$I/usr/bin" "$I/usr/lib/regalia" "$I/etc"
  printf '#!/bin/sh\n' > "$I/init"; printf 'stand-in\n' | tee "$I/usr/bin/regalia-unlock" > "$I/usr/bin/sh"; chmod 0755 "$I/init" "$I/usr/bin/regalia-unlock" "$I/usr/bin/sh"
  ln -s usr/bin "$I/bin"; ln -s usr/lib "$I/lib"
  ln -s /usr/bin/regalia-unlock "$I/usr/lib/systemd/system-generators/regalia-cryptsetup-generator"
  cp deploy/baremetal/initrd/dracut/90regalia-unlock/crypttab "$I/etc/crypttab"
  cp deploy/baremetal/initrd/regalia-boot-render.service deploy/baremetal/initrd/regalia-unlock.service deploy/baremetal/initrd/regalia-wg-boot.service "$U/"
  install -m 0755 deploy/baremetal/initrd/wg-boot "$I/usr/lib/regalia/wg-boot"
  install -m 0644 "$W/root-key.json" "$I/usr/lib/regalia/root-key.json"
  ln -s /usr/lib/systemd/system/regalia-unlock.service "$E/cryptsetup.target.wants/regalia-unlock.service"
  # Both preload files pinned by uki.py (r1s.15, r1s.19); this stand-in does not boot.
  python3 -IB - "$PWD" "$I" <<'PYLOAD'
import os, sys
sys.path.append(sys.argv[1])
from deploy.baremetal.uki import FIREWALL_MODULES_LOAD, FILESYSTEM_MODULES_LOAD
for name, body in (FIREWALL_MODULES_LOAD, FILESYSTEM_MODULES_LOAD):
    path = os.path.join(sys.argv[2], name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(body)
PYLOAD
  (cd "$I" && find . -mindepth 1 | LC_ALL=C sort | cpio --quiet -o -H newc 2>/dev/null) > "$W/initrd"; fi
python3 -Es -m deploy.baremetal.uki initrd-inventory --initrd "$W/initrd" > "$W/initrd-inventory.txt"
# the initrd's build record (#248), as deploy/baremetal/initrd/build-initrd.sh writes one: here a stand-in that
# names this initrd and this client, and this checkout's commit and the files build-initrd.sh records, as uki.py
# holds it to (#266: `uki provenance` reads them from this checkout; the real record is e2e/unlock-boot-qemu.sh's)
python3 -Es -m deploy.baremetal.uki provenance > "$W/provenance.json"
PINNED_KEYRING="$(sed -n 's/^KEYRING_SHA256 = "\([0-9a-f]\{64\}\)"$/\1/p' deploy/baremetal/debverify.py)"
# the client is built with go.mod's Go release (its toolchain line, else its go line), and uki.py refuses
# a record that names another: ask uki.py, so the two cannot read go.mod differently
GO_RELEASE="$(python3 -IB -c 'import sys; sys.path.append(sys.argv.pop(1)); from deploy.baremetal.uki import Checkout; print(Checkout().go_release())' "$PWD")"
python3 -BEs -m deploy.baremetal.bootpins unpack linux "$LINUX_PACKAGE" "$W/vmlinuz" > "$W/kernel-pin.json" || exit 2
python3 -I - "$W/initrd" "${UNLOCK_CLIENT:-$W/ird/usr/bin/regalia-unlock}" "$W/initrd-build.json" "$W/initrd-inventory.txt" "$PINNED_KEYRING" "$W/provenance.json" "$W/root-key.json" "$GO_RELEASE" "$UNAME" "$W/kernel-pin.json" <<'PY'
import hashlib, json, sys
digest = lambda path: hashlib.sha256(open(path, "rb").read()).hexdigest()
provenance = json.load(open(sys.argv[6]))
json.dump({"schema": "regalia.initrd-build/v2", "commit": provenance["commit"], "go": sys.argv[8], "snapshot": "20261023T210712Z",
           "source_date_epoch": 1791029700, "suite": "trixie", "kernel": sys.argv[9],
           "kernel_input": json.load(open(sys.argv[10])), "dracut": "stand-in", "packages_requested": [],
           "client_sha256": digest(sys.argv[2]), "root_key_sha256": digest(sys.argv[7]), "repository_files": provenance["repository_files"], "packages_sha256": "0" * 64, "packages": [],
           "initrd_sha256": digest(sys.argv[1]), "initrd_size": 0, "initrd_entries": 0,
           # the stand-in's inventory names no package: the builder verified none of it, with the pinned keyring (#246)
           "verified_packages": {"schema": "regalia.initrd-packages/v1", "packages": {}, "releases": {},
                                 "keyring_sha256": sys.argv[5], "inventory_sha256": digest(sys.argv[4]),
                                 "entries": 0, "dracut_over": 0}}, open(sys.argv[3], "w"))
PY
BASE="quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot rootflags=x-systemd.device-timeout=0"
printf '%s\n' "$BASE" > "$W/cmdline"
# the /usr image's record (build-rootfs.sh's rootfs-build.json, #61): a TEST root hash, its PARTUUIDs its two halves.
# usr_record OUT HASH; OTHER_USRHASH is USRHASH with its last hex digit changed (one digit, section 6)
usr_record(){ python3 -I -c 'import json,sys; h=sys.argv[2]; u=lambda x: "-".join((x[:8],x[8:12],x[12:16],x[16:20],x[20:]))
json.dump({"schema": "regalia.rootfs-build/v1", "usr": {"roothash": h, "usr_partuuid": u(h[:32]), "usr_verity_partuuid": u(h[32:])}}, open(sys.argv[1], "w"))' "$1" "$2"; }
USRHASH="$(printf 'TEST /usr image' | sha256sum | cut -d' ' -f1)"
OTHER_USRHASH="${USRHASH:0:63}$( [ "${USRHASH:63}" = 0 ] && echo 1 || echo 0)"
usr_record "$W/rootfs-build.json" "$USRHASH"; usr_record "$W/rootfs-build-other.json" "$OTHER_USRHASH"
# ... and /var, mounted by the initrd from the LUKS2 volume (#61 K61V-4: uki.py's VAR_MOUNT, added by it, never by --cmdline)
VAR_MOUNT="systemd.mount-extra=/dev/mapper/root:/var:ext4:x-initrd.mount,x-systemd.device-timeout=0,nodev,nosuid,noexec"
FULL="$BASE root=tmpfs usrhash=$USRHASH systemd.verity_usr_options=panic-on-corruption $VAR_MOUNT"
printf 'ID=debian\nVERSION_ID=13\nPRETTY_NAME="Regalia KMS host (TEST image)"\n' > "$W/os-release"
for k in initrd system secure-boot other; do
  openssl genrsa -out "$W/TEST-$k.key" 2048 2>/dev/null
  openssl rsa -in "$W/TEST-$k.key" -pubout -out "$W/TEST-$k.pub" 2>/dev/null
  # this image is a production build, and uki.py sign refuses a certificate that says TEST on one (regalia-kms-kk0p):
  # the stand-ins for the production signing keys say stand-in in their subject — not production, and not TEST;
  # their files are named TEST as the files they are
  openssl req -new -x509 -key "$W/TEST-$k.key" -out "$W/TEST-$k.crt" -subj "/CN=e2e stand-in for the $k key/" -days 30 2>/dev/null
done
IN=(--linux "$LINUX" --initrd "$W/initrd" --cmdline "$W/cmdline" --os-release "$W/os-release" --uname "$UNAME" --stub "$STUB" --pcrpkey "$W/TEST-system.pub"
    --initrd-build "$W/initrd-build.json" --root-key "$W/root-key.json" --usr-record "$W/rootfs-build.json")
FILEKEYS=(--initrd-key "$W/TEST-initrd.key" --initrd-cert "$W/TEST-initrd.crt" --system-key "$W/TEST-system.key" --system-cert "$W/TEST-system.crt"
          --secure-boot-key "$W/TEST-secure-boot.key" --secure-boot-cert "$W/TEST-secure-boot.crt")

hdr "1  the build is reproducible, and its PCR 11 is systemd-measure's"
rc=0
out="$(uki build "${IN[@]}" --name test-image --out "$W/a" 2>&1)" || rc=$?
[ "$rc" = 0 ] && [ -s "$W/a/test-image.unsigned.efi" ] && P "built: $(sed -n 1p <<< "$out")" || F "build failed (exit $rc): $out"
uki build "${IN[@]}" --name test-image --out "$W/b" >/dev/null 2>&1
cmp -s "$W/a/test-image.unsigned.efi" "$W/b/test-image.unsigned.efi" && cmp -s "$W/a/test-image.record.json" "$W/b/test-image.record.json" \
  && P "a second build gives the same image and the same record, byte for byte" || F "two builds differ"
REC="$W/a/test-image.record.json"
if [ -n "${MICROCODE:-}" ]; then
  rc=0
  out="$(uki build "${IN[@]}" --release --microcode "$MICROCODE" --microcode-package "${MICROCODE_PACKAGE:?set MICROCODE_PACKAGE}" --name test-ucode --out "$W/ucode" 2>&1)" || rc=$?
  [ "$rc" = 0 ] && [ -s "$W/ucode/test-ucode.unsigned.efi" ] \
    && P "the pinned microcode builds into an unsigned release UKI" || F "pinned microcode build (exit $rc): $out"
fi
[ "$(sha256sum "$W/a/test-image.unsigned.efi" | cut -d' ' -f1)" = "$(field "$REC" unsigned_sha256)" ] && P "the record names the image by its SHA-256" || F "the record's hash is not the image's"
i11="$(field "$REC" pcr11.initrd)"; s11="$(field "$REC" pcr11.system)"
[ "${#i11}" = 64 ] && [ "${#s11}" = 64 ] && [ "$i11" != "$s11" ] && P "one image, two PCR 11 values: initrd ${i11:0:16}…, system ${s11:0:16}…" || F "the record's PCR 11 values: '$i11' '$s11'"
# the same prediction, asked of ukify itself (its --measure runs systemd-measure over the image it builds, for every phase)
PYTHONPATH="$HERE" python3 -Ps -c 'import sys; from deploy.baremetal import uki; open(sys.argv[3], "wb").write(uki.cmdline_initrd_prefix(sys.argv[1].encode("ascii")) + open(sys.argv[2], "rb").read())' "$FULL" "$W/initrd" "$W/initrd-with-cmdline"
theirs="$(ukify build --config /dev/null --linux "$LINUX" --initrd "$W/initrd-with-cmdline" --cmdline "$FULL" --os-release "@$W/os-release" \
  --uname "$UNAME" --stub "$STUB" --pcrpkey "$W/TEST-system.pub" --tools "$(dirname "$MEASURE")" --measure --output "$W/ukify-own.efi" 2>/dev/null | sed -n 's/^11:sha256=//p')"
grep -qx "$i11" <<< "$theirs" && grep -qx "$s11" <<< "$theirs" && P "ukify --measure predicts both values for the image it builds from the same inputs" \
  || F "ukify --measure says '$(tr '\n' ' ' <<< "$theirs")', the record $i11 and $s11"
printf '%s rd.luks.uuid=0\n' "$BASE" > "$W/cmdline-bad"
rc=0
out="$(uki build "${IN[@]:0:4}" --cmdline "$W/cmdline-bad" "${IN[@]:6}" --name x --out "$W/x" 2>&1)" || rc=$?
[ "$rc" = 1 ] && grep -q "holds 'rd.luks.uuid=0'" <<< "$out" && [ ! -e "$W/x/x.unsigned.efi" ] && P "a command line that unlocks a disk by itself is refused, nothing built" || F "bad command line: exit $rc: $out"
[ "$(field "$REC" cmdline)" = "$FULL" ] && [ "$(field "$REC" usr_roothash)" = "$USRHASH" ] \
  && P "the image's command line is --cmdline's, then root=tmpfs usrhash=<the /usr record's root hash> systemd.verity_usr_options=panic-on-corruption and the initrd's /var mount; the record names the root hash" \
  || F "the record's command line is '$(field "$REC" cmdline)', its usr_roothash '$(field "$REC" usr_roothash)'"
printf '%s usrhash=%s\n' "$BASE" "$OTHER_USRHASH" > "$W/cmdline-own"
rc=0
out="$(uki build "${IN[@]:0:4}" --cmdline "$W/cmdline-own" "${IN[@]:6}" --name x --out "$W/x2" 2>&1)" || rc=$?
[ "$rc" = 1 ] && grep -q "come from the /usr record" <<< "$out" && [ ! -e "$W/x2/x.unsigned.efi" ] && P "a --cmdline that names a /usr itself is refused, nothing built" || F "own usrhash=: exit $rc: $out"
printf '%s systemd.verity=no\n' "$BASE" > "$W/cmdline-noverity"
rc=0
out="$(uki build "${IN[@]:0:4}" --cmdline "$W/cmdline-noverity" "${IN[@]:6}" --name x --out "$W/x3" 2>&1)" || rc=$?
[ "$rc" = 1 ] && grep -q "holds 'systemd.verity=no'" <<< "$out" && [ ! -e "$W/x3/x.unsigned.efi" ] && P "a command line that turns the verity generator off is refused, nothing built" || F "systemd.verity=no: exit $rc: $out"

hdr "2  two PCR signatures and a Secure Boot signature; keys in files, then in a PKCS#11 token"
rc=0
out="$(uki sign "${IN[@]}" --record "$REC" --second-record "$W/b/test-image.record.json" --out "$W/a" "${FILEKEYS[@]}" 2>&1)" || rc=$?
[ "$rc" = 0 ] && [ -s "$W/a/test-image.efi" ] && P "signed with file keys" || F "sign failed (exit $rc): $out"
SIGNED="$W/a/test-image.signed.json"
rc=0
out="$(uki verify --image "$W/a/test-image.efi" --record "$SIGNED" --initrd-pub "$W/TEST-initrd.crt" --system-pub "$W/TEST-system.pub" --secure-boot-cert "$W/TEST-secure-boot.crt" 2>&1)" || rc=$?
[ "$rc" = 0 ] && grep -q '^VERIFIED test-image' <<< "$out" && P "the signed image verifies against its record (sections, both PCR signatures, Secure Boot)" || F "verify (exit $rc): $out"
sbverify --cert "$W/TEST-secure-boot.crt" "$W/a/test-image.efi" >/dev/null 2>&1 && P "sbverify accepts the Secure Boot signature" || F "sbverify refuses the image"
[ "$(field "$SIGNED" signed.pcr_signatures.initrd.pkfp)" != "$(field "$SIGNED" signed.pcr_signatures.system.pkfp)" ] && P "the two PCR signatures are by two keys" || F "one key signed both phases"
# the token: SoftHSM, the same three keys imported, used through OpenSSL's pkcs11 engine. The PIN is in the
# engine's configuration file here because nobody is at a terminal; with a real token the engine asks for it.
export SOFTHSM2_CONF="$W/softhsm2.conf"; mkdir "$W/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n' "$W/tokens" > "$SOFTHSM2_CONF"
TESTPIN="648219"
softhsm2-util --init-token --free --label TEST-IMAGE --so-pin 12345678 --pin "$TESTPIN" >/dev/null
n=10; for k in initrd system secure-boot; do n=$((n+1)); openssl pkcs8 -topk8 -nocrypt -in "$W/TEST-$k.key" -out "$W/TEST-$k.p8" 2>/dev/null
  softhsm2-util --import "$W/TEST-$k.p8" --token TEST-IMAGE --label "$k" --id "$n" --pin "$TESTPIN" >/dev/null; done
cat > "$W/engine.cnf" <<EOF
openssl_conf = openssl_init
[openssl_init]
engines = engine_sect
[engine_sect]
pkcs11 = pkcs11_sect
[pkcs11_sect]
engine_id = pkcs11
dynamic_path = $ENGINE
MODULE_PATH = $SOFTHSM
PIN = $TESTPIN
init = 0
EOF
TOKSERIAL="$(softhsm2-util --show-slots | awk '/Serial number:/{s=$3} /Label:[[:space:]]*TEST-IMAGE/{print s; exit}')"
[ -n "$TOKSERIAL" ] || { echo "uki-build: cannot read the test token's serial"; exit 2; }
uri(){ printf 'pkcs11:serial=%s;token=TEST-IMAGE;object=%s;type=private' "$TOKSERIAL" "$1"; }
TOKENKEYS=(--key-source engine:pkcs11 --initrd-key "$(uri initrd)" --initrd-cert "$W/TEST-initrd.crt" --system-key "$(uri system)" --system-cert "$W/TEST-system.crt"
           --secure-boot-key "$(uri secure-boot)" --secure-boot-cert "$W/TEST-secure-boot.crt")
rc=0
out="$(OPENSSL_CONF="$W/engine.cnf" uki sign "${IN[@]}" --record "$REC" --second-record "$W/b/test-image.record.json" --out "$W/t" "${TOKENKEYS[@]}" 2>&1)" || rc=$?
[ "$rc" = 0 ] && [ -s "$W/t/test-image.efi" ] && P "signed with the keys inside a PKCS#11 token (pkcs11 engine)" || F "token sign failed (exit $rc): $out"
if [ -s "$W/t/test-image.signed.json" ]; then
  [ "$(field "$SIGNED" signed.pcr_signatures)" = "$(field "$W/t/test-image.signed.json" signed.pcr_signatures)" ] && P "the token's PCR signatures are for the same keys and policies as the files'" || F "token and file signatures differ"
  uki verify --image "$W/t/test-image.efi" --record "$W/t/test-image.signed.json" --initrd-pub "$W/TEST-initrd.pub" --system-pub "$W/TEST-system.pub" \
    --secure-boot-cert "$W/TEST-secure-boot.crt" >/dev/null 2>&1 && P "the token-signed image verifies" || F "the token-signed image does not verify"
else F "no token-signed record"; F "no token-signed image to verify"; fi

hdr "3  refusals"
no(){ local what="$1" msg="$2" out rc=0; shift 2; out="$("$@" 2>&1)" || rc=$?
  [ "$rc" = 1 ] && grep -q -- "$msg" <<< "$out" && P "$what" || F "$what: exit $rc: $out"; }
cp "$W/initrd" "$W/initrd-2"; printf 'x' >> "$W/initrd-2"
no "an input that is not the record's is refused" "the input --initrd is not the one the record was built from" \
  uki sign "${IN[@]:0:2}" --initrd "$W/initrd-2" "${IN[@]:4}" --record "$REC" --second-record "$W/b/test-image.record.json" --out "$W/r1" "${FILEKEYS[@]}"
no "a PIN in a key URI is refused" "names .pin-value., which is not one of" \
  uki sign "${IN[@]}" --record "$REC" --second-record "$W/b/test-image.record.json" --out "$W/r2" --key-source engine:pkcs11 --initrd-key "$(uri initrd);pin-value=$TESTPIN" "${TOKENKEYS[@]:4}"
no "one key for both phases is refused" "must be three different keys" \
  uki sign "${IN[@]}" --record "$REC" --second-record "$W/b/test-image.record.json" --out "$W/r3" --initrd-key "$W/TEST-system.key" --initrd-cert "$W/TEST-system.crt" "${FILEKEYS[@]:4}"
no "a system key that is not the image's is refused" "is not for the key the image carries" \
  uki sign "${IN[@]}" --record "$REC" --second-record "$W/b/test-image.record.json" --out "$W/r4" "${FILEKEYS[@]:0:4}" --system-key "$W/TEST-other.key" --system-cert "$W/TEST-other.crt" "${FILEKEYS[@]:8}"
[ ! -e "$W/r1/test-image.efi" ] && [ ! -e "$W/r2/test-image.efi" ] && [ ! -e "$W/r3/test-image.efi" ] && [ ! -e "$W/r4/test-image.efi" ] \
  && P "no refused signing left an image behind" || F "a refused signing wrote an image"
cp "$W/a/test-image.efi" "$W/tampered.efi"; printf 'x' >> "$W/tampered.efi"
no "a changed file is not the image the record names" "the image is not the file the record names" \
  uki verify --image "$W/tampered.efi" --record "$SIGNED" --initrd-pub "$W/TEST-initrd.pub" --system-pub "$W/TEST-system.pub" --secure-boot-cert "$W/TEST-secure-boot.crt"
no "the unsigned image does not pass for the signed one" "the image is not the file the record names" \
  uki verify --image "$W/a/test-image.unsigned.efi" --record "$SIGNED" --initrd-pub "$W/TEST-initrd.pub" --system-pub "$W/TEST-system.pub" --secure-boot-cert "$W/TEST-secure-boot.crt"
no "other keys than the record's are refused" "is not the one the record names" \
  uki verify --image "$W/a/test-image.efi" --record "$SIGNED" --initrd-pub "$W/TEST-other.pub" --system-pub "$W/TEST-system.pub" --secure-boot-cert "$W/TEST-secure-boot.crt"

hdr "4  a software TPM measures the image; its own signatures open a secret in the right phase only"
export TPM2TOOLS_TCTI="$D"
# The sections as systemd-stub measures them, from the SIGNED image: "name-digest content-digest" per section.
python3 -IB - "$HERE" "$W/a/test-image.efi" > "$W/extends" <<'EOF'
import sys; sys.path.append(sys.argv.pop(1))
import hashlib, sys
from deploy.baremetal import uki
for name, content in uki.measured(uki.read(sys.argv[1])).items():
    print(hashlib.sha256(b"." + name.encode() + b"\0").hexdigest(), hashlib.sha256(content).hexdigest())
EOF
python3 -IB - "$HERE" "$W/a/test-image.efi" > "$W/pcrsig.json" <<'EOF'
import sys; sys.path.append(sys.argv.pop(1))
import sys
from deploy.baremetal import uki
sys.stdout.write(dict(uki.sections(uki.read(sys.argv[1])))[".pcrsig"].rstrip(b"\0").decode())
EOF
test -s "$W/extends"
test -s "$W/pcrsig.json"
ext(){ tpm2_pcrextend "$1:sha256=$2" >/dev/null; }
pcr11(){ tpm2_pcrread sha256:11 | awk '/11 *:/{print tolower(substr($NF,3))}'; }
# boot [mangle]: a fresh TPM, PCR 7 a Secure Boot stand-in, PCR 11 the image's sections, then enter-initrd
boot(){ local a b
  stop; mkdir -p "$W/state"
  swtpm socket --tpm2 --tpmstate "dir=$W/state" --server "type=unixio,path=$W/tpm.sock" --ctrl "type=unixio,path=$W/tpm.sock.ctrl" \
    --flags not-need-init,startup-clear --daemon --pid "file=$W/tpm.pid"
  for _ in $(seq 1 30); do tpm2_pcrread sha256:7 >/dev/null 2>&1 && break; sleep 0.3; done
  ext 7 "$(printf 'secure-boot-state' | sha256sum | cut -d' ' -f1)"
  while read -r a b; do ext 11 "$a"; ext 11 "$b"; done < "$W/extends"
  [ -z "${1:-}" ] || ext 11 "$(printf '%s' "$1" | sha256sum | cut -d' ' -f1)"
  ext 11 "$(printf 'enter-initrd' | sha256sum | cut -d' ' -f1)"; }
up(){ local p; for p in leave-initrd sysinit ready; do ext 11 "$(printf '%s' "$p" | sha256sum | cut -d' ' -f1)"; done; }
seal(){ printf 'the %s secret' "$1" | $SUDO systemd-creds encrypt --with-key=tpm2-with-public-key --tpm2-device="$D" --tpm2-pcrs=7 \
  --tpm2-public-key="$W/TEST-$1.pub" --tpm2-public-key-pcrs=11 --name="$1" - "$W/$1.cred" 2>"$W/seal.err"; }
opens(){ [ "$($SUDO systemd-creds decrypt --tpm2-device="$D" --tpm2-signature="$W/pcrsig.json" --name="$1" "$W/$1.cred" - 2>/dev/null)" = "the $1 secret" ]; }
lockouts(){ tpm2_getcap properties-variable | awk '/TPM2_PT_LOCKOUT_COUNTER/{print $2}'; }

boot
[ "$(pcr11)" = "$i11" ] && P "in the initrd the TPM's PCR 11 is the record's initrd value" || F "PCR 11 is $(pcr11), the record says $i11"
seal initrd && seal system && P "two secrets sealed: one to the initrd-phase key, one to the system-phase key (PCR 7 direct, PCR 11 signed)" || F "sealing failed: $(cat "$W/seal.err")"
opens initrd && P "initrd phase: the initrd-phase secret opens with the image's own signature" || F "initrd phase: the initrd-phase secret does not open"
opens system && F "initrd phase: the system-phase secret opened" || P "initrd phase: the system-phase secret does not open"
up
[ "$(pcr11)" = "$s11" ] && P "once booted the TPM's PCR 11 is the record's system value" || F "PCR 11 is $(pcr11), the record says $s11"
opens system && P "booted: the system-phase secret opens with the image's own signature" || F "booted: the system-phase secret does not open"
opens initrd && F "booted: the initrd-phase secret opened" || P "booted: the initrd-phase secret does not open any more"
boot; up
opens system && P "after a reboot into the same image the same blob opens again, with no re-sealing" || F "after a reboot the secret does not open"
boot "another image"
[ "$(pcr11)" != "$i11" ] && ! opens initrd && P "another image, initrd phase: nothing opens" || F "another image opened the initrd-phase secret"
up
opens system && F "another image opened the system-phase secret" || P "another image, booted: nothing opens"
[ "$(lockouts)" = "0x0" ] && P "none of those refusals counted as a failed authorization (lockout counter 0)" || F "lockout counter is $(lockouts)"

hdr "5  the measurement set of this image for a host"
printf '{"0": "%s", "7": "%s"}' "$(printf '00%.0s' $(seq 32))" "$(printf '77%.0s' $(seq 32))" > "$W/pcrs.json"
mkdir -p "$W/esp/loader/credentials"; printf 'test-node\n' > "$W/esp/loader/credentials/regalia.node-id.cred"
uki set --record "$SIGNED" --label test-image --tpm-firmware-version 2019102300163636 --pcrs "$W/pcrs.json" --esp "$W/esp" > "$W/set.json" 2>"$W/set.err"
python3 -IB - "$HERE" "$W/set.json" "$i11" "$s11" "$USRHASH" <<'EOF' && P "the set gives PCR 11 per phase from the record and names the /usr root hash, and a measurement document accepts it" || F "the set: $(cat "$W/set.err" "$W/set.json")"
import sys; sys.path.append(sys.argv.pop(1))
import json, sys
from deploy.baremetal import measurements
entry = json.load(open(sys.argv[1]))
assert entry["phases"] == {"initrd": {"11": sys.argv[2]}, "system": {"11": sys.argv[3]}}, entry
assert entry["usr_roothash"] == sys.argv[4], entry
measurements.version({"schema": measurements.SCHEMA, "name": "v1", "nodes": {n: {"accepted": [entry]} for n in "abc"}})
EOF
# signed addons on the ESP would add command-line words (PCR 12, not 11): another usrhash= among them. Refused
mkdir -p "$W/esp/loader/addons"; printf 'stand-in\n' > "$W/esp/loader/addons/usr.addon.efi"
no "an ESP that holds an addon has no measurement set" "the ESP holds global addons" \
  uki set --record "$SIGNED" --label test-image --tpm-firmware-version 2019102300163636 --pcrs "$W/pcrs.json" --esp "$W/esp"
rm -r "$W/esp/loader/addons"

hdr "6  the /usr it runs: one hex digit of usrhash= is another PCR 11, in both phases"
# the same inputs, with the /usr record of a root hash one hex digit away
rc=0
out="$(uki build "${IN[@]:0:$((${#IN[@]} - 2))}" --usr-record "$W/rootfs-build-other.json" --name test-image --out "$W/o" 2>&1)" || rc=$?
OREC="$W/o/test-image.record.json"
if [ "$rc" = 0 ] && [ -s "$OREC" ]; then
  oi11="$(field "$OREC" pcr11.initrd)"; os11="$(field "$OREC" pcr11.system)"
  [ "$(field "$OREC" usr_roothash)" = "$OTHER_USRHASH" ] && [ "$oi11" != "$i11" ] && [ "$os11" != "$s11" ] \
    && P "usrhash=…${OTHER_USRHASH:56} for …${USRHASH:56}: the record predicts another PCR 11 in both phases (initrd ${oi11:0:16}…, system ${os11:0:16}…)" \
    || F "one digit of usrhash=: initrd $oi11 vs $i11, system $os11 vs $s11"
  python3 -IB - "$HERE" "$W/o/test-image.unsigned.efi" > "$W/extends" <<'EOF'
import sys; sys.path.append(sys.argv.pop(1))
import hashlib, sys
from deploy.baremetal import uki
for name, content in uki.measured(uki.read(sys.argv[1])).items():
    print(hashlib.sha256(b"." + name.encode() + b"\0").hexdigest(), hashlib.sha256(content).hexdigest())
EOF
  boot
  got="$(pcr11)"
  [ "$got" = "$oi11" ] && [ "$got" != "$i11" ] && P "the software TPM, initrd phase: PCR 11 is the other image's, not the approved one's" || F "initrd phase: PCR 11 $got, other $oi11, approved $i11"
  opens initrd && F "the approved image's signature opened the initrd-phase secret on a /usr one digit away" || P "initrd phase: the approved image's signature opens nothing on it"
  up
  got="$(pcr11)"
  [ "$got" = "$os11" ] && [ "$got" != "$s11" ] && P "the software TPM, booted: PCR 11 is the other image's, not the approved one's" || F "booted: PCR 11 $got, other $os11, approved $s11"
  opens system && F "the approved image's signature opened the system-phase secret on a /usr one digit away" || P "booted: the approved image's signature opens nothing on it"
else
  F "the image with the other /usr did not build (exit $rc): $out"; F "(not measured)"; F "(not measured)"; F "(not measured)"; F "(not measured)"
fi

echo
echo "uki-build: image $(field "$SIGNED" signed.image_sha256) (unsigned $(field "$REC" unsigned_sha256)), kernel $UNAME"
echo "uki-build: $pass passed, $fail failed"
expected=42
if [ -n "${MICROCODE:-}" ]; then expected=43; fi
test "$pass" = "${EXPECTED_ASSERTIONS:-$expected}" && test "$fail" = 0
