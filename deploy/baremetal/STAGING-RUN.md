# Staging run: the first boot of the staging DL360 (regalia-kms-dx7.15)

This is the run sheet for the first staging run: install the TEST staging image on the staging DL360 Gen9
and prove the evidence path — boot, verity, AppArmor, per-host /etc, the persistent journal read back offline,
and the drivers after switch-root. **TEST keys and bench tokens only, never production.** The owner runs every
step at the machine; nothing here is run remotely, and nothing in this file is a secret. Host-specific identity
data (serials, addresses, PCRs, EK certificates) is recorded in the private run record only, never in this
repository.

The install set is prepared in advance by `deploy/baremetal/image/build-staging-artifacts.sh` (section 1). Every
command below is from the repository's existing scripts, cited by file and line; a step whose command does not
exist on main is marked **[NOT ON MAIN]** with what stands in for it.

Each step gives the command, the expected output, a duration estimate and its STOP condition. A STOP means: stop
the run, record the exact output in the private run record, and do not continue past it.

## 0. The set you bring to the machine

From section 1, one directory (the script's `--out`), checked by its own `checksums.txt`:

| File | What it is |
|---|---|
| `manifest.json` | the commit, the snapshot, the variant, the usrhash, the sha256 of every file of the set |
| `checksums.txt` | `sha256sum -c` lines for the install inputs |
| `rootfs/usr.erofs`, `rootfs/usr.verity`, `rootfs/rootfs-build.json` | the /usr image, its hash tree, its record |
| `uki/staging.efi`, `uki/staging.signed.json` | the signed UKI and its signed record |
| `keys/TEST-secure-boot.crt` | the TEST Secure Boot certificate appended to db (section 2.1) |

Plus the per-host TEST inputs of section 1.4 (host key pair, authorized_keys line, TEST site.json and rendered
ruleset, TEST config.json and its PKI files, audit-ship TEST inputs, the networkd and sshd drop-in files).

## 1. Before the day (on a build machine)

**1.1 Record the main commit.** Check out `origin/main` and record, in the run record, the full SHA and the
date: `git rev-parse HEAD`. The builders each refuse a checkout that is not exactly that clean commit
(`deploy/baremetal/image/build-rootfs.sh:130-135`, `repo_git_check`), and the UKI signer re-checks the initrd
record's provenance against the same checkout (`deploy/baremetal/uki.py`, #266). The pinned archive snapshot is
`20261023T210712Z` (the kernel and stub of `deploy/baremetal/boot-inputs.json`; the CI build's snapshot,
`e2e/rootfs-reproducible.sh:20`).
*Expected:* a 40-hex SHA. *Duration:* 2 min. *STOP:* the checkout is not clean at the recorded commit — the
builders will refuse; record and fix before building.

**1.2 The build machine.** Run as root, with network access to snapshot.debian.org and the Go module proxy.
What the builders require: `mmdebstrap git python3 gpgv curl tar` (`build-rootfs.sh:121`), `mmdebstrap git
python3 gpgv curl dpkg-deb` plus `python3-cryptography` (`build-initrd.sh:119-120`), a `go` that launches the
toolchain `go.mod` pins (`build-rootfs.sh:122`), and for the UKI itself `ukify`, `sbsign`, `sbverify`,
`openssl`, `python3` and `python3-cryptography` (the tool loop of `e2e/uki-build.sh:34-38`).
*Duration:* 15 min to provision. *STOP:* a required tool is missing.

**1.3 The TEST root key.** The initrd trusts a membership root (`build-initrd.sh`'s `--root-key`, its header).
For a TEST build, derive one the way the QEMU job does (`e2e/unlock-boot-qemu.sh:174-175`):

```sh
python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))["root_public"]; open(sys.argv[2],"wb").write(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())' \
  tests/vectors/highwater-v1.json root-key.json
```

or take the staging TEST root from the private run record. Record only its SHA-256.
*Duration:* 2 min. *STOP:* none (a file either is canonical or the builder refuses it).

**1.4 Build the set.** From the clean checkout at the recorded commit:

```sh
sudo deploy/baremetal/image/build-staging-artifacts.sh --snapshot 20261023T210712Z \
    --root-key root-key.json --out staging-artifacts
```

(`build-staging-artifacts.sh:9-10`; `--name staging` and `--variant staging` are the defaults.) The script runs
the existing builders in order — `build-rootfs.sh --variant staging` (the staging variant adds the key-only
operator sshd, systemd-networkd and a persistent journal, `deploy/baremetal/image/staging/`), `build-initrd.sh`
without `--e2e`, `bootpins.py` for the pinned kernel and stub, the TEST keys, and `uki.py build` twice then
`sign` — then refuses the set if the UKI's usrhash is not the rootfs record's root hash, and writes
`manifest.json` only if the check passes.
*Expected:* the final lines name the usrhash, the UKI's SHA-256 and the Secure Boot certificate's SHA-256, and
`manifest.json`. *Duration:* 30-60 min. *STOP:* any builder's refusal, or `REFUSED: the UKI's usrhash … does
not match the rootfs's …`.

**1.5 Record the checksums.** Record in the run record: the SHA-256 of `manifest.json`; the usrhash, the UKI
digest and the Secure Boot certificate's SHA-256 (the script's final lines; the certificate's digest is also
`signed.secure_boot_cert_sha256` in `staging.signed.json`, and is what section 2.1 records as
`host.secure_boot_cert_sha256`, README section 2 "Our certificate in db"). On the build machine, the set
checks itself: `cd staging-artifacts && sha256sum -c checksums.txt`.
*Expected:* every line `OK`. *Duration:* 2 min. *STOP:* any line that is not OK — the set is not what was
built; rebuild.

**1.6 The per-host TEST inputs (off-box, on the build machine or the owner's laptop).** These are per-host
files the image gates on (`deploy/baremetal/image/etc-inventory.txt` [per-host], `deploy/baremetal/image/units-enabled.txt`
[per-host]), staged onto /var in section 2.5. None of them is written by a repository command: **[NOT ON MAIN]**
there is no staging per-host installer on main (the units' comments refer to one, "stage-perhost",
`deploy/baremetal/image/staging/sshd-hostkey-check.sh`), so each file is made off-box and carried to the host.

- **The staging SSH host key**, made once off-box, per node, so the operator pins its fingerprint and no
  connection ever trusts a key on first use (`image/staging/sshd-hostkey-check.sh`: sshd never makes one):
  `ssh-keygen -t ed25519 -f ssh_host_ed25519_key` **[standard tool, not a repository command]**, then check the
  pair the way the host will: `ssh-keygen -y -P "" -f ssh_host_ed25519_key` equals `ssh_host_ed25519_key.pub`'s
  algorithm and blob. Record the fingerprint privately.
- **The operator's SSH public key** for `/var/lib/regalia-staging/authorized_keys` (the unit's
  `ConditionPathExists`, `image/staging/regalia-staging-sshd.service`).
- **The sshd drop-in** `/var/lib/regalia-staging/sshd_config.d/10-staging.conf`: `ListenAddress` (this host's
  static staging address) and `AllowUsers` (the staging management net) and nothing else — any other keyword, a
  `Match` block included, refuses the start (`image/staging/sshd-dropins-check.sh`). **[content is per-host]**
- **The networkd file** `/var/lib/regalia-staging/network/10-regalia-staging.network`: this host's static
  staging address (the image links `/etc/systemd/network/10-regalia-staging.network` there,
  `image/staging/regalia-staging.tmpfiles.conf`). **[content is per-host, not in the repository]**
- **The TEST site.json**, a single-site host: `"boot_mesh": null` and `"service_mesh": null` (README, "Host
  firewall", the `site.example.json` shape), declaring this host's staging address and the networks the TEST
  firewall admits. Then render the ruleset, the way the README does it (README:416-425, the `D=…` block read
  with the render line first): `python3 -Es deploy/baremetal/firewall.py site.json > regalia-kms.nft`, and
  validate it before carrying it: `nft -c -f regalia-kms.nft` **[nft is a standard tool]**.
- **The TEST config.json** for the daemon (`deploy/systemd/regalia-kms.service:11` starts it with
  `-config /etc/regalia-kms/config.json`, which on this host is a link to
  `/var/lib/regalia-etc/regalia-kms/config.json`, `etc-inventory.txt`). Compose it from
  `config/daemon.example.json` with `"runtime_admission": "disabled-for-lab"` and the TEST paths, as the e2e
  does (`e2e/kms-hardened-serve.sh:147-155`): the TEST registry/rbac/policy files, the TEST TLS server
  certificate and key, the TEST client CA, the pkcs11 module path, and `pin_paths` only if a bench token and
  its sealed TEST PIN are staged (section 2.9). Validate it off-box before the day: build the daemon
  (`go build -tags piv -trimpath ./cmd/regalia-kms`, README "Runtime admission") and
  `./regalia-kms -config config.json -check-config` (the e2e's own check, `kms-hardened-serve.sh:179`).
  **[NOT ON MAIN: no repository command writes a TEST config]** Also carry `deploy/opensc/ignore-yubikey.conf`
  as `/var/lib/regalia-etc/regalia-kms/opensc.conf` (README, "OpenSC leaves the YubiKey to the PIV backend":
  install it on an HSM-only host too; the unit sets `OPENSC_CONF` to it).
- **The audit-ship TEST inputs** for the prune and ship instances (section 3.3):
  `/var/lib/regalia-etc/regalia/audit-ship.env` (the units' `EnvironmentFile=`,
  `units/regalia-audit-prune@.service`) and `/var/lib/regalia-etc/regalia/audit-ship/` (the TEST client
  certificate and key, the collector CA, the receipt keys; `etc-inventory.txt`). **[content is per-host]**
*Duration:* 30 min. *STOP:* the TEST config fails `-check-config` — fix it off-box; do not carry a config the
daemon would refuse.

## 2. Day 1 (at the machine)

**2.1 Firmware, Secure Boot, TPM 2.0 (console and iLO).** Do the README's two commissioning halves in their
staging form, README sections 1-2: intake of the used server (update the System ROM and iLO, RBSU restore
defaults and clear the TPM, replace or erase the disks, section 1); then the firmware table (section 2): boot
mode UEFI, Secure Boot **Enabled**, the factory db kept and **the TEST Secure Boot certificate appended**
(RBSU, from a file on iLO virtual media; the iLO's Redfish SecureBoot resource only resets or clears keys, so
this is a console step — README "Our certificate in db"), TPM 2.0 visible and enabled with the SHA-256 PCR
bank, AC power recovery "always on", iLO on an isolated network or disabled. Record in the private run record:
the server serial, the firmware versions, and `host.secure_boot_cert_sha256` = the signed record's
`signed.secure_boot_cert_sha256` (the script printed it; section 1.5). Keep the order the README gives
(README:70): **install, then db, then reboot** — a db change moves PCR 7, which the TEST seals would bind to.
*Expected:* the menu states above; the db enrol names the certificate. *Duration:* 30-60 min.
*STOP:* no TPM 2.0 visible or no SHA-256 bank; the certificate cannot be appended to db; Secure Boot cannot be
enabled.

**2.2 Boot the live ISO in UEFI (owner).** Boot the live medium over iLO virtual media, in UEFI mode, and
check, on the live system:

```sh
ls /sys/firmware/efi                # must exist: install-host.sh:234-236 refuses a non-UEFI live medium
for t in sfdisk wipefs losetup blockdev cryptsetup veritysetup mkfs.ext4 mkfs.vfat dd python3 lsblk blkid udevadm; do command -v "$t" >/dev/null || echo "MISSING: $t"; done
lsblk -o NAME,SERIAL,SIZE,MODEL
```

The second line is the installer's own tool check (`install-host.sh:118`). Known gap: a live ISO may lack
`mkfs.vfat` (dosfstools) — if it is missing, STOP here and either install dosfstools into the live system's
RAM from the pinned snapshot (verifying the .deb against the signed index, as the 2026-11-18 run did) or use a
live ISO that carries it. If the host's clock is far off, set the live system's clock to the current UTC
**in RAM only** (`date -u -s "…"`; never `hwclock` on the bench host) — a wrong clock makes the live system's
apt refuse the archive and the installed host boot with a wrong time. Record the install target disk **by
serial**, privately, before anything is written to it.
*Duration:* 15 min. *STOP:* no `/sys/firmware/efi`; a required tool missing with no fix; the target disk not
nameable by serial (`install-host.sh` refuses a disk that reports none).

**2.3 Copy the set; verify it.** Bring the section-1 directory over the owner's transfer path, and in it:
`sha256sum -c checksums.txt`, then `sha256sum manifest.json` against the recorded value (section 1.5).
*Expected:* every line OK. *Duration:* 5 min. *STOP:* any mismatch — do not install from an unverified set.

**2.4 Install the image (owner-typed passphrase).** In the set's directory:

```sh
sudo deploy/baremetal/image/install-host.sh --disk /dev/sdX \
    --usr rootfs/usr.erofs --usr-verity rootfs/usr.verity --rootfs-record rootfs/rootfs-build.json \
    --uki uki/staging.efi --uki-record uki/staging.signed.json --out install --wipe
```

(the usage, `install-host.sh:5-6`; `/dev/sdX` the target by the recorded serial). The script checks the inputs
against their records first — the UKI's digest against its signed record, the images against
`rootfs-build.json`, every verity block, and the UKI's `usrhash=` against the root hash
(`install-host.sh:110-197`) — then asks, at the console: the disk serial (twice, because `--wipe`), and the
**installer passphrase for the /var volume, typed twice by the owner, at least 12 characters**
(`install-host.sh:242-245`). It is the slot the recovery key later replaces (README section 3, "The recovery
key"). The owner alone types it; no one else sees or records it.
*Expected:* `inputs: /usr usrhash=… (…); commit …`, then `installed on /dev/sdX (SERIAL): usr-a usrhash=…, /var
LUKS … on …. Record: install/install-SERIAL.json` (the script's final lines). *Duration:* 5-10 min.
*STOP:* any refusal line — in particular `the UKI opens the /usr with root hash …, not this one`
(`install-host.sh:197`), which cannot happen after section 1.4 and means the set and the manifest disagree.

**2.5 Stage the per-host files onto /var, before the first boot (on the live ISO).** The installer leaves /var
an empty LUKS2 volume (`install-host.sh`, header step 5), and the booted host has no console login (section
2.6) and no sshd until its files are on /var (`image/staging/regalia-staging-sshd.service`). So the per-host
files of section 1.6 are written onto the fresh volume now, from the live ISO. **[NOT ON MAIN: no
`stage-perhost` script exists; these are standard `cryptsetup`/`mount`/`install` runs on the live ISO]:**

```sh
cryptsetup open /dev/sdX6 regalia-var        # the regalia-root partition (lsblk: the last one); the owner types the passphrase
mount /dev/mapper/regalia-var /mnt           # ext4, label regalia-var (install-host.sh, header step 5)
```

then write, under `/mnt/lib/`, the files of section 1.6 at their /var names:
`regalia-staging/authorized_keys` (0600), `regalia-staging/ssh/ssh_host_ed25519_key{,.pub}` (0600/0644, root's,
the modes `image/staging/sshd-hostkey-check.sh` refuses without), `regalia-staging/sshd_config.d/10-staging.conf`
(0600), `regalia-staging/network/10-regalia-staging.network` (0644), `regalia-etc/regalia-kms/config.json`
(0640 root:regalia-kms, as the e2e installs it, `kms-hardened-serve.sh:157-158`), `regalia-etc/regalia-kms/opensc.conf`
(0644), `regalia-etc/nftables.d/regalia-kms.nft` (0644, the section-1.6 render), `regalia-etc/regalia/audit-ship.env`
and `regalia-etc/regalia/audit-ship/` (the TEST audit inputs). Then: `umount /mnt && cryptsetup close regalia-var`.
*Expected:* `find /mnt/lib -type f | sort` lists exactly the staged files, each root's with the named mode.
*Duration:* 15 min. *STOP:* the LUKS volume will not open with the passphrase (wrong disk or wrong volume —
stop; do not retry passphrases at the console).

**2.6 First boot; the console on tty1.** Boot the installed disk: the installer made the firmware entry
"regalia staging", first in BootOrder, through `bootnext.py` (`install-host.sh:326-328`); select it in the
firmware boot menu if the host does not take it by itself. The initrd cannot yet unlock the disk unattended
(no enrolment, no peer), so **the console asks for the LUKS passphrase and the owner types it** (the manual
path, README section 3 "the initrd": "with no credential on the ESP the client gives nothing, the console
asks"). Then systemd boots; the image enables a getty on the operator's console
(`deploy/baremetal/image/units-enabled.txt:33`, `getty@tty1.service`).
*What the console can and cannot do:* the getty is the console the image enables, but **no account can
authenticate at it** — the image's `/etc/shadow` has no password set: every account is locked or nologin
(`etc-inventory.txt`). **[NOT ON MAIN: there is no console-login credential path in the image];** tty1 is
therefore a read-only console (boot messages, prompts, systemd status lines), and the interactive shell of the
staging host is the staging-only sshd of section 2.7.
*Expected:* the passphrase prompt, then the boot; on tty1 a login prompt with no usable account.
*Duration:* 5-15 min (first boot runs the factory /etc copy, sysusers, AppArmor, the preset pass).
*STOP:* the console asks for the **recovery key** (the unlock client failed: read the cause it names on the
console and in its journal lines before the prompt — the disk or image is not what the records name); a kernel
panic (the image's `systemd.verity_usr_options=panic-on-corruption` — `uki.py` adds it; a corrupted /usr);
no getty and no ssh after the boot.

**2.7 Staging sshd access; first-boot unit state.** From the staging management net, with the operator's key:
`ssh root@<staging address>` — the host key's fingerprint must be the one pinned from the off-box pair
(section 1.6), never trusted on first use. The unit is refused unless the signed kernel command line carries
`regalia.staging=1` (the build's, `build-staging-artifacts.sh` step 5) and
`/var/lib/regalia-staging/authorized_keys` exists (section 2.5); a refused host key or drop-in fails it
deterministically, five starts in two minutes (`image/staging/regalia-staging-sshd.service`). Then, on the
host:

```sh
systemctl is-active nftables systemd-networkd regalia-staging-sshd apparmor systemd-journald
systemctl list-units --state=failed --no-pager
```

*Expected:* nftables **active** (its ruleset was staged, so its `ConditionPathExists` gate passes,
`units/nftables.service.d/regalia.conf`), systemd-networkd active (the .network file staged), the sshd active,
apparmor active (it loaded the profiles from the factory /etc, enforce mode, README "AppArmor"), journald
active with the staging variant's `Storage=persistent` (`image/staging/journald.conf`). `regalia-kms` here is
active only if the section-1.6 TEST config satisfied the daemon; if it failed, its journal names the assert —
that is expected until section 2.8. *Duration:* 5 min.
*STOP:* nftables not active (`journalctl -u nftables --no-pager` names the ruleset's fault); the sshd unit
failed (`journalctl -u regalia-staging-sshd --no-pager` names the refused key or drop-in — fix the staged
file, reboot, do not weaken the check).

**2.8 The TEST config and the firewall, then the KMS.** If section 2.5 did not already stage
`/var/lib/regalia-etc/regalia-kms/config.json`, `opensc.conf` and
`/var/lib/regalia-etc/nftables.d/regalia-kms.nft`, write them now, at their /var names (the /etc names are
links the image makes at every boot, `etc-inventory.txt`: write the /var name, never the /etc name — an mv
onto the link would replace it with a file the next boot does not have, README "Host firewall"). If the
ruleset is being rendered on the host rather than carried from section 1.6, do it the way the README does it
(README:416-440): render to a temporary name in `/var/lib/regalia-etc/nftables.d`, `nft -c -f` it, and only
then `nft -f` it and move it over `regalia-kms.nft` — a failed render leaves the previous working ruleset in
place. Then start what the boot skipped or the host now has files for:

```sh
sudo systemctl start nftables.service regalia-kms.service
```

(README:442-443, "Loaded now, without a reboot").
*Expected:* both active; `systemctl show regalia-kms -p ExecStart --value` names
`-config /etc/regalia-kms/config.json` (`deploy/systemd/regalia-kms.service:11`); the daemon's ready endpoint
answers from the staging net (the TEST config's `listen_address`, over the TEST firewall's admitted net).
*Duration:* 10 min. *STOP:* `regalia-kms` fails to start — `journalctl -u regalia-kms --no-pager -n 40` names
the cause: the ruleset assert (`units/regalia-kms.service.d/firewall.conf`, `AssertPathExists=` and the
`ExecStartPre` that lists the table), the apparmor assert (`units/regalia-kms.service.d/apparmor.conf`), or
the configuration itself. Fix the staged file; do not weaken the unit.

**2.9 The complain-mode exercise, then restore enforcement.** The image loads the daemon's profile in
**enforce** mode at every boot (`apparmor.service`, README "AppArmor"); a live reload covers the complain
exercise — no separate complain image or second usrhash is needed (README:232-240, the GROOM ruling of
2026-12-11). The profile file the host loads is the factory copy's, in `/etc/apparmor.d` (the profile itself,
`deploy/baremetal/apparmor/usr.sbin.regalia-kms`, whose header carries this sequence):

```sh
sudo apparmor_parser -r -C /etc/apparmor.d/usr.sbin.regalia-kms   # complain: logs, refuses nothing
sudo systemctl restart regalia-kms
```

Exercise the daemon while it is in complain (the ready endpoint; a sign operation if a bench token and its
sealed TEST PIN are staged — the PIN path is `deploy/seal-hsm-pin.sh`, PIN-CUSTODY.md:69,213), then collect
the events:

```sh
sudo journalctl -k -g 'apparmor=.*profile="regalia-kms"'
```

Every line is a refused-but-logged violation; correct the profile for every legitimate allowed line in the
repository (not on the host: the profile lives in the verity /usr). **Only then restore enforcement**, the
same file without `-C` (the header's sequence, and README:237-240):

```sh
sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.regalia-kms
sudo systemctl restart regalia-kms
```

and confirm the mode: `aa-status` lists `regalia-kms` in enforce mode **[standard tool]**; the measured
control is `kms_apparmor_enforced`, enforce mode only (README "AppArmor", `host_probe.py`).
*Expected:* no new DENY lines after the restore; the daemon active; `aa-status` in enforce.
*Duration:* 10-15 min. *STOP:* the daemon does not come back after either restart (`systemctl status
regalia-kms` plus its journal) — restore enforce first if the host must stay up, then record; never leave the
host in complain and walk away.

**2.10 Read the persistent journal offline from the live ISO.** This is the evidence path the production
image does not have: the staging variant keeps the journal on /var (`image/staging/journald.conf`,
`Storage=persistent`; the production image keeps journald's volatile default), so a boot's units are readable
after the next boot, or offline. Boot the live ISO again. On it:

```sh
lsblk                                   # the regalia-root partition, as in section 2.5
cryptsetup open /dev/sdX6 regalia-var   # the owner types the passphrase
mount /dev/mapper/regalia-var /mnt
cat /mnt/var/lib/dbus/machine-id        # the persistent machine ID (etc-inventory.txt [boot]: kept on /var)
journalctl --directory=/mnt/var/log/journal/$(cat /mnt/var/lib/dbus/machine-id) --no-pager
```

(`journalctl --directory` is a standard systemd command, **[not a repository script]**.) Confirm, in the
offline read, every piece of evidence section 3 collects: the verity lines, the AppArmor loads (the boot's
enforce, the complain reload and its events, the enforce restore), the `regalia-kms` unit's states, the
per-host /etc links, the nftables load, and the prune instances of section 3.3. Then
`umount /mnt && cryptsetup close regalia-var`.
*Expected:* the boots' journals, complete to their power-off. *Duration:* 10 min.
*STOP:* the journal directory missing or empty (journald was not persistent: wrong variant, or /var was not
the volume the host booted) — the evidence path failed, which is the point of this section.

## 3. Acceptance evidence to collect

Collect each item at the console (tty1) and/or over the staging sshd, and keep every host-specific value in
the private run record.

**3.1 Verity active, with the built root hash.**

```sh
findmnt -no SOURCE / /usr /var
mount | grep -E ' /(/usr|/var) '
journalctl -b -g 'verity' --no-pager
```

*[findmnt/mount are standard tools.]* Expected: `/` from `tmpfs`, `/usr` from `/dev/mapper/usr` (the verity
mapping the QEMU boots hold to, `tests/test_baremetal_unlock_boot.py:683`), `/var` from `/dev/mapper/root`;
the journald/veritysetup lines name the root hash, and it equals the set's usrhash (section 1.5).
*Duration:* 2 min. *STOP:* `/usr` is not a dm-verity mapping, or the hash differs from the manifest — the
host is not running the built /usr.

**3.2 Unit state.** `systemctl list-units --state=failed --no-pager` (expect none; a failed unit is recorded
with its journal), and `systemctl is-active` for every `[enabled]` unit of `units-enabled.txt` (apparmor,
systemd-pstore, regalia-kms, chrony, prometheus-node-exporter, pcscd.socket, getty@tty1) and for each
`[per-host]` unit whose /var file was staged. The per-host units start at every boot once their file is there,
and are skipped before (`units-enabled.txt` [per-host]). *Duration:* 5 min. *STOP:* `regalia-kms` not active
after section 2.8 — the KMS is not the evidence of this run.

**3.3 The audit prune instances, once each.** The image enables one prune instance per audit trail, gated on
the audit-ship file (`units-enabled.txt` [per-host]; the instances' directories,
`deploy/baremetal/units/regalia-audit-prune@{admission,enrol,esp-advances,reanchor,recount,recovery-key,recovery-reconcile,survivor,sync,time,update}.service.d`
— eleven of them). Run each instance once, by its full unit name, and record the result of each:

```sh
for n in admission enrol esp-advances reanchor recount recovery-key recovery-reconcile survivor sync time update; do
  sudo systemctl start "regalia-audit-prune@$n.service"
  systemctl status "regalia-audit-prune@$n.service" --no-pager
  sudo journalctl -u "regalia-audit-prune@$n.service" --no-pager -n 50
done
```

(the unit is a oneshot, `units/regalia-audit-prune@.service`; it needs the staged `audit-ship.env`, its
`EnvironmentFile=`, and the TEST audit-ship files, section 1.6 — without them the instance fails, which is
recorded as such, not papered over). *Expected:* each instance exits and `status` shows its one-shot
result; the journal names the trail it pruned (or that it skipped: "it may write only the trail directories
(the ones a host has; the others are skipped)", the unit's header). *Duration:* 5 min.
*STOP:* any instance **failed** — except **sync and admission, which are expected to fail on main today**
(bead regalia-kms-facm, being fixed): record their failure as the expected result until that fix is in the
image, and once it is, they must pass like the other nine.

**3.4 Per-host /etc.** For every `[per-host]` row of `etc-inventory.txt`, the /etc name is a link to its /var
name and the file it names is the one staged:

```sh
readlink /etc/regalia-kms /etc/nftables.d/regalia-kms.nft /etc/regalia/audit-ship.env
find /var/lib/regalia-etc -type f -exec sha256sum {} + | sort
ls -la /etc/systemd/system
```

Record the /var listing and digests privately (they are this host's). Expected: every readlink points into
`/var/lib/regalia-etc/`, and `/etc/systemd/system` is empty — nothing an operator enables under /etc survives
a boot, so none may be there (`units-enabled.txt` header). *Duration:* 5 min. *STOP:* a per-host file present
only under /etc (it will be gone at the next boot), or a staged file missing from /var.

**3.5 AppArmor.** The mode at boot (enforce, from `apparmor.service`; the boot's journal lines), the
complain exercise's event list (section 2.9), and the final mode after the restore (`aa-status`, enforce).
The measured control for commissioning is `kms_apparmor_enforced`, enforce only (README "AppArmor").
*Duration:* 3 min. *STOP:* the final mode is complain (section 2.9's restore did not happen).

**3.6 Storage and NIC drivers, after switch-root.** The /usr image carries **no kernel module tree**
(`build-rootfs.sh`, header limitations: "NO KERNEL OR MODULE TREE IN /usr"); everything the booted host runs
was loaded by the UKI's initrd, whose module payload is pinned in
`deploy/baremetal/initrd/initrd-inventory.txt` — for this hardware among them `hpsa.ko.xz`, `tg3.ko.xz`,
`bnx2x.ko.xz`, `ixgbe.ko.xz`, the `ahci`/`libahci` and `mpt3mr` storage modules. On the booted host:

```sh
lspci -nnk
lsmod | grep -E 'hpsa|tg3|bnx2x|ixgbe|ahci|libahci|mpt'
lsblk
ip -br link
```

*[lspci, lsmod, ip are standard tools.]* Expected: the storage controller and every NIC in use each name a
loaded module that the initrd inventory holds; `lsblk` shows the installed layout (esp, the usr slots,
regalia-root) and the staging NIC is up with its static address (networkd, section 2.5). Record **any gap** —
a device with no driver, or a driver the inventory does not hold — as an open item to resolve **before
hardware acceptance** (this run records the gap; it does not fix it). *Duration:* 5 min.
*STOP:* no storage driver loaded after switch-root (it cannot be — the initrd loaded it to reach /var — but
if so, record exactly what lsmod and the inventory each say).

**3.7 PCRs.** `tpm2_pcrread sha256:11` **[the tpm2 tools, as the repository's own TPM runs use them,
`e2e/uki-build.sh:267-271`]** and compare with the signed record's `pcr11.system` (`staging.signed.json`; the
QEMU boots hold the running PCR 11 to the build record's value, `e2e/unlock-boot-qemu.sh` boot 1). Record the
values privately. *Duration:* 2 min. *STOP:* PCR 11 differs from the record — the host is not booting the
signed UKI as built.

## 4. What the owner must bring or do — and what this run cannot prove

**The owner brings, or does by hand (nothing here is automated, and no secret passes through any tool or
record but the private run record):**

- **Physical access:** the console (serial or iLO console), the iLO with virtual-media and power control,
  and RBSU at the keyboard. The iLO's automation account has no virtual-media or power privilege on the
  staging host (the 2026-11-18 run found it); every virtual-media and power action is a console action.
- **The set:** the section-1 directory with `manifest.json` and `checksums.txt`, and `keys/TEST-secure-boot.crt`
  for the db enrol (section 2.1).
- **Their own credentials, typed by them, at the console or the token prompt, never read by any tool, log or
  record:** the throwaway LUKS installer passphrase (twice at the install, `install-host.sh:242-245`, and at
  every later console unlock, sections 2.6 and 2.10); the operator's SSH private key (the staging sshd); any
  bench token's PIN (section 2.9). The passphrase is throwaway: it is replaced by the recovery key and wiped
  (README section 3) once the host has a peer path — on single-node staging the replacement is the exit of
  this run, not a step in it.
- **The per-host TEST inputs of section 1.6**, made off-box: the staging SSH host key pair (with the
  fingerprint pinned from it), the operator's `authorized_keys` line, the TEST site.json and the rendered
  `regalia-kms.nft`, the TEST config.json with its PKI and policy files (validated by `-check-config`),
  `opensc.conf`, the audit-ship TEST inputs, the networkd file and the sshd drop-in.
- **The build inputs:** the recorded main commit, the pinned snapshot, and the TEST root key (section 1.3).

**What the owner does, at the machine, in order:** the firmware and db (2.1), the live-ISO preflight (2.2),
the copy and verify (2.3), the install (2.4, passphrase typed), the /var staging (2.5), the first boot
(2.6, passphrase typed), the evidence of sections 2.7-2.10 and 3, and the private recording of every
host-specific value (serials, addresses, PCRs, the machine ID, the digests of section 3.4).

**What this run cannot prove without the real machine — and, with it, what stays out of scope:**

- **The firmware's own Secure Boot verification.** The firmware verifies the UKI's signature at boot; the
  run only observes that the boot happened with the TEST certificate in db (README section 2: "This checks
  the signer's identity only; the firmware verifies the signature at boot"). A refusal would be a failed
  boot, not a reading.
- **Unattended unlock.** Single-node staging has no peer: the disk opens by the passphrase typed at the
  console (section 2.6). The TPM-plus-peer unattended path, the peers' refusal of a retired image, and the
  recovery-key ceremony are proven on QEMU with a software TPM (`e2e/unlock-boot-qemu.sh`) and on production
  commissioning (README section 3), not here.
- **Production sshd.** The staging sshd is a staging-only deviation, recorded as such (the variant is
  refused out of the production image by `deploy/baremetal/imagevariant.py`; `image/staging/packages.txt`).
  Whether a KMS host ever runs sshd, and if so WireGuard-only, remains the open owner question q-20
  (`deploy/baremetal/SSH.md`); nothing here answers it.
- **Commissioning evidence.** `host_probe.py --evidence` (README section 5) needs the attested firmware
  evidence and the signed seals of a ceremony; this run exercises the paths it measures (AppArmor enforce,
  the ruleset loaded, the per-host /etc) without signing evidence, and the import-key certification
  (README section 4, `deploy/seal-hsm-pin.sh --init-import-key`, PIN-CUSTODY.md:213) is a separate staging
  item (regalia-kms-dx7.14), optional in this run.
- **Drivers on other hosts.** Section 3.6 proves the modules the initrd carries cover this host's storage
  and NICs after switch-root; a gap found is recorded for resolution before hardware acceptance, and other
  Gen9 hosts' inventories are not established by one host.
- **Behaviour the run does not exercise:** power-cut and TPM lockout behaviour (README section 4, #57),
  kernel updates on the A/B slots (KERNEL-UPDATE.md), and the audit collector's receipts (the prune
  instances judge against staged TEST inputs, section 3.3).

**Commands this run sheet names that are not on main** (each marked **[NOT ON MAIN]** above): the staging
per-host installer (the /var staging of 2.5 — "stage-perhost" is referenced by the staging units' comments,
absent from main); the TEST config.json writer (1.6: composed from `config/daemon.example.json` and the e2e's
configuration, validated by the daemon's `-check-config`); a console-login credential for tty1 (2.6: the
image's accounts are all locked, `etc-inventory.txt`, so tty1 is read-only and the staging sshd is the
interactive path); the per-host content of the networkd file and the sshd drop-in (1.6: per-host, not in the
repository); and the standard-tool steps, which are the operating system's, not this repository's:
`journalctl --directory` (2.10), `nft` (1.6), `ssh-keygen` (1.6), `lspci`/`lsmod`/`ip` (3.6), `aa-status`
(2.9), `tpm2_pcrread` (3.7), `date -u -s` (2.2).
