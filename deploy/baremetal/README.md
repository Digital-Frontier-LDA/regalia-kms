# Bare-metal KMS host commissioning (HPE ProLiant DL360 Gen9)

ADR-0002 D21: the KMS runs on **dedicated bare metal with a discrete TPM 2.0**, not as a Proxmox
guest. Three DL360 Gen9 with the HPE TPM 2.0 module, one per site, all three active (D32), at three
sites (regalia#46).

Commissioning has two halves:
- **Firmware and hardware** (below): BIOS/RBSU and iLO settings the operating system cannot read.
  They are done at the console and **attested** in the signed evidence.
- **The running host:** `host_probe.py` **measures** the platform, TPM and OS controls, and checks
  the signed evidence (`deploy/baremetal/evidence.py`: exact schema, every firmware setting attested,
  signed by the commissioning evidence key, which is trusted only by its recorded SHA-256). It exits 1
  unless every measured control is true AND the evidence is valid and agrees (section 5).

> **Every Python command in this document is written `python3 -Es …`, and is meant to be typed that
> way.** `-E` ignores the `PYTHON*` variables of the shell it is typed in and `-s` ignores the user's
> own site-packages, so nothing left in root's environment or under `~/.local` runs inside a tool that
> signs commissioning evidence or renders the firewall. Run them from the checkout's top directory.

## 1. Intake of a used server (before trusting it)

1. Update the **System ROM** and **iLO 4** firmware from HPE's signed packages (the Service Pack for
   ProLiant, or the individual signed components). TPM 2.0 on Gen9 needs a System ROM that supports
   it, and the updates carry the Spectre-class microcode fixes.
2. In RBSU (F9): **Restore Default System Settings**, then **clear the TPM**.
3. Replace the disks, or securely erase them.
4. Record them in the evidence: the server serial (`host_serial`), `system_rom_version`,
   `ilo_firmware_version`, `tpm_ek_certificate_present` (`tpm2_getekcertificate`), and
   `used_hardware_intake: true` once steps 1-3 are done.
5. Verify the EK certificates against the pinned Infineon roots, for this server on its own:
   `python3 -Es -m deploy.baremetal.ekchain verify --server server-<n> --rsa EK-RSA.der CA-RSA.der
   --ecc EK-ECC.der CA-ECC.der --ek-public ek.pub --out deploy/baremetal/ekroots/servers/server-<n>.json`
   (the CAs are the ones each certificate's AIA names; `ek.pub` is `tpm2_createek -G rsa -u`'s output).
   Exit 0 writes the record into `server-<n>.json` under `"intake"`, in server-1.json's shape, sets the
   file's `"status": "verified"`, and keeps its other fields (`host`); the record carries the ek_name
   enrolment will meet. Exit 1 is a refusal: `server-<n>.json` is not touched, and the refused record (no
   ek_name) goes to stdout with its findings on stderr. A `server-<n>.json` that is already verified is
   never overwritten, by a refusal or a pass: a re-intake removes it in a reviewed commit first. A CA
   whose key `ekroots/PINS` does not name is refused until it is pinned from public sources
   (`ekroots/SOURCES.md`).

## 2. Firmware settings (RBSU / iLO)

| Setting | Value | Evidence field |
|---|---|---|
| Boot mode | **UEFI** (TPM 2.0 needs it; not Legacy BIOS) | measured: `uefi_boot` |
| Secure Boot | **Enabled** | measured: `secure_boot_enabled` |
| Secure Boot db | the factory keys **kept**, and **our** Secure Boot certificate **appended** (below) | measured: `secure_boot_db_has_image_cert`, against `host.secure_boot_cert_sha256`; it also fails when `dbx` revokes that certificate, whole or by its tbsCertificate's SHA-256, SHA-384 or SHA-512 hash (a `dbx` that is unreadable, or that cannot even be looked at, fails too: only a missing one passes; the image's own Authenticode hash in `dbx` is not checked). With `--evidence`, the image the firmware boots next (BootNext, else BootOrder's first, on the ESP it booted from) must be SIGNED by that certificate, named by a SignerInfo of one of its Authenticode signatures, not merely carried in one (`image_signed_by_recorded_cert`), so a digest left from before an image rotation fails the probe, not the next boot. This checks the signer's identity only; the firmware verifies the signature at boot |
| TPM | **TPM 2.0 visible and enabled**; SHA-256 PCR bank active | measured: `tpm2_present`, `tpm_sha256_bank` |
| TPM module | **never moved**: the HPE module is bound to its system board | — |
| AC power recovery ("Automatic Power-On") | **Restore last state / always on** | attested: `ac_power_recovery` |
| Power supplies | both fitted, on **A and B feeds** where the datacenter offers them | attested: `redundant_power_supplies` |
| Chassis intrusion | the detection kit **fitted and armed** (it is optional on Gen9: check) | attested: `chassis_intrusion_armed` |
| iLO 4 | default password changed; **enabled**, on a **dedicated out-of-band network**, never the service network (2a, below) | attested: `ilo_isolated_or_disabled`, which still accepts a disabled iLO: that the iLO is enabled is checked by hand |
| Internal USB port | the **Nitrokey HSM 2** goes here, inside the chassis | measured: `hsm_token_attached` (USB 20a0:4230 in sysfs; path pinned in the evidence) |

**Our certificate in db (kms#543).** Nothing boots through a shim: `install-host.sh` makes the firmware
entry for the signed UKI itself, and the UKI carries OUR Secure Boot signature (`uki.py sign`, the third
key). A Gen9's factory db holds HPE's and Microsoft's keys only, and refuses it under Secure Boot (shown
under OVMF in kms#543: the same image boots once its certificate is in db, and a foreign-signed one is
still refused). So:

- **Keep the factory keys.** The P440ar and the NICs' option ROMs are signed through Microsoft's UEFI
  CA: a db without it does not load them under Secure Boot.
- **Append our certificate in RBSU,** from a file on iLO virtual media (Secure Boot configuration,
  db, enrol a signature; the menu path is HPE's documentation and has NOT yet been walked on a host).
  iLO 4's Redfish SecureBoot resource only resets or clears keys, so this is a console step, once per host.
- **Before the first seal:** a db change moves PCR 7, which the PINs and the disk paths are bound to
  (section 4). The order is install-host (its set: section 10), then db, then reboot, then the evidence and the seals.
- **Record it** as `host.secure_boot_cert_sha256`: the signed image record's
  `signed.secure_boot_cert_sha256` (the SHA-256 of the certificate's DER). The probe reads db
  (efivarfs) and fails unless an X.509 entry has that digest; a db that does not parse fails too.

Rotating the Secure Boot signing key is then a console visit per host. Owning PK and KEK too would make it
an authenticated update from the OS, at the cost of a key ceremony; it is not part of this step.

## 2a. Break-glass: the console, on site or through the iLO

Break-glass is an operator working on a host by hand because the normal paths do not work: a recovery
key at the disk prompt, a membership recovery, a re-anchor. A production host runs **no sshd**, so it
has two ways in, and both are its console:

| Way in | What it needs | Available when |
|---|---|---|
| **Physical console** | a person at the server, with a screen and a keyboard | always |
| **iLO virtual serial console** | the out-of-band network and the iLO credentials, which the owner holds | the iLO is reachable |

The rules (the owner decided):

- **An enabled iLO is mandatory at every production site.** A site whose iLO is disabled or unreachable has
  on-site-only break-glass: nobody can work on that host, or reset it (KERNEL-UPDATE.md, step 3.6), without
  travelling to it. That is a fault to repair, not a posture to choose.
- **The iLO is on a dedicated out-of-band network only**, never the service network: whoever holds its
  console holds the host's. Its address and firewall rules are in
  [THREE-SITE-THREAT-MODEL.md](../../THREE-SITE-THREAT-MODEL.md#break-glass-access).
- **The console's shell needs the same strong local authentication as the disk unlock**: the owner's card, or
  an equivalent. Never a password-only root login, over the virtual serial console above all.
- **The owner holds the production iLO credentials**, encrypted with SOPS, never on a host. No automated agent
  holds or uses them.
- **Every console and iLO session is logged to the audit collector**, the iLO's by forwarding its event log.
- **Break-glass is the one exception to "no manual change in production".** It is used only when the automated
  path cannot do the work, and every change it made is brought back into the infrastructure code by a pull
  request within a stated time (still to be set).

What holds this today, and what does not (what is not built is tracked in regalia-kms-fvg):

- **Enforced:** a production image with an sshd is refused at build (`imagevariant.py`, run by
  `image/build-rootfs.sh` and in CI), and CI refuses a production runbook or tool that names SSH as a way
  in (`tools/no_ssh_guard.py`; its allow-list holds the exceptions, the staging-only drill runner first of all).
- **Enforced:** the host firewall admits SSH from no zone (`firewall.py`; `network_probe.py` checks it from each zone).
- **Measured:** the running host has no remote-shell server (`os_probe.py`, `sshd_absent`; section 3 has its limits).
- **The older administrator-SSH design is kept as a record only:** [`SSH.md`](SSH.md), `ssh_trust.py` and
  `sshd-regalia-kms.conf.example`. It is deployed on no production host.
- **Enforced:** the image starts a login prompt on the physical console (`getty@tty1.service`,
  `image/units-enabled.txt`).
- **Attested only:** the iLO's isolation, its firmware version and its changed default password. Nothing on
  the host can read them.
- **Not built: a console login.** The image sets no password, so every account is locked
  (`image/etc-inventory.txt`) and the prompt on tty1 admits nobody yet.
- **Not built: the strong authentication** that login must have.
- **Not built: the serial console.** The image enables no getty on a serial line, and nothing under
  `deploy/` sets the `console=` kernel argument that would make systemd start one. Until that is built and
  shown on the hardware, the iLO path gives the firmware's screens and not a shell.
- **Not built: the session audit.** Neither console sessions nor the iLO's event log reach the audit collector.
- **Not built: a check that a break-glass change was brought back** into the infrastructure code.

A login at each console, and its session at the audit collector, are part of the hardware acceptance
(docs/design/single-node.md, slice dx7.13).

## 3. Operating system (Debian 13)

- **Full-disk encryption** (LUKS2), opened in the initrd by the host's TPM **and** one peer (#67): one
  keyslot per peer path, each opened by a half sealed to this TPM (PCR 7 and the image's signed PCR 11
  policy) and a half the peer gives only to an image its current, root-signed manifest still lists. A
  retired image gets only the TPM's half, so the disk stays locked (#135). QEMU proves this with
  test keys and a software TPM (`e2e/unlock-boot-qemu.sh`, boots 2c and 2d). The physical drill
  remains open (#65, sections B and C).
  The pieces: the enrolment in `deploy/baremetal/unlock.py` (run by `regalia-node enrol commit`, #190,
  not built yet), the initrd module `deploy/baremetal/initrd/dracut/90regalia-unlock` and the boot-time
  client `cmd/regalia-unlock`. Measured: `root_disk_unlock_revocable`, `root_disk_tpm_unlocked`.
  - **Never enrol the TPM alone** (`systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7`). A signed PCR
    policy has no counter and PCR 7 does not change with the kernel, so every image ever signed would
    unlock the disk, read the host key and open the HSM PIN. Such a disk FAILS `root_disk_unlock_revocable`,
    `host_probe.py` exits 1, and there is no option to skip it. The probe passes for `regalia-peer-unlock`
    tokens and no `systemd-tpm2` token, judged with `--node-id <this node> --unlock-peer <peer>` for each
    peer that holds a path, and a crypttab entry with no key file (`none`: systemd-cryptsetup asks, and the
    unlock client answers that request), `tries=0`, and only options known to leave the unlock alone (`luks`,
    `x-initrd.attach`, `discard`, `timeout=`, `x-systemd.device-timeout=`, …: no `header=`, no `headless`, no
    other token device) and no `rd.luks.*` on the
    kernel command line. The probe reads `/etc/crypttab`, which is what the initrd was built from, not necessarily
    what the initrd holds; what the initrd holds is reviewed when the image is built (#198). It also passes for an
    NV-backed policy (`systemd-cryptenroll --tpm2-pcrlock`: it does retire an image on a software TPM,
    `e2e/pcrlock-luks-swtpm.sh`, and is unproven on a real boot). Signed evidence (section 5) records every
    measured control as true, so no evidence can be signed for a host that fails it: with `--evidence` the run
    says the evidence is refused; run it without, to see the one control.
  - The probe judges every dm-crypt volume under `/`, under the host key and under the credstore, and
    every token that names a keyslot on them: a second volume, a `clevis` token or a stale token fails
    it, and so does a keyslot that no token names (a passphrase, or a key file) on any of them. For an
    NV-backed token it also requires `/var/lib/systemd/pcrlock.json` to bind PCR 7 and a PCR that tells
    boot images apart, with measured values: `systemd-pcrlock` leaves out a PCR it cannot predict, and a
    PCR nothing was measured into is all zeros for every image. PCR 11 qualifies on a UKI boot
    (systemd-stub measures the image into it); PCR 4 qualifies when the kernel is started as an EFI
    image, as a UKI is, and not when GRUB loads the kernel itself. The probe reads the policy file.
    Verifying the policy in the NV index and testing refusal of a retired image require separate
    checks on production hardware.
- **The recovery key**: a second keyslot, independent of the TPM and of every peer, that opens this
  host's disk by itself after a total outage (#77; PIN-CUSTODY.md, "The disk recovery key"). It is a
  ceremony secret, one per host, written on the KMS host recovery card and carried in every escrow;
  it is never stored on a host. In this order:
  1. `sudo deploy/baremetal/recovery-key.sh --enrol <root partition>`: asks for the installer's
     passphrase, then for the recovery key twice. Then `--check`, with the key read from the **card**.
  2. Enrol the peer paths (above) and reboot once to see the disk unlock unattended.
  3. Only then wipe the installer's passphrase: `systemd-cryptenroll --wipe-slot=password <root partition>`.

  The key is 8 groups of 8 lower-case letters with a dash between groups. **The dashes are part of
  the key**; typed without them, or in capitals, it does not open the disk. Measured:
  `root_disk_recovery_keyslot` (exactly one recovery keyslot, of its own, and no keyslot left that no
  token names, such as the installer's passphrase). The probe reads the LUKS2 header only and never
  asks for the key. After **any** use of the key, a rehearsal included: `recovery-key.sh --replace`
  with a new key printed by the ceremony disc's `pin-escrow.sh --new-recovery-key` (never invented by hand); escrow it only after `--replace` and `--check` have succeeded.
  Every mode prints the header's state last (`STATE: clean`, `no-recovery`, `orphan-keyslot`,
  `added-unproven`, `orphan-token` or `unknown`, each with its one way forward). A run that stops
  anywhere, killed included, is finished by the same command with the same keys; `unknown` is left
  to the custodian (`recovery-reconcile.py`, RECOVERY-RECONCILIATION.md). The key is always the
  ceremony's (#175): there is no host-generated mode.
  Every --enrol, --check and --replace is on the audit trail /var/log/regalia/recovery-key.jsonl (#278):
  the request before a key is asked for (no trail, no run), then its outcome (ALLOW, DENY, INCOMPLETE) with
  the header's state. Never a key.
- **IMA** policy measuring executables (`measure func=BPRM_CHECK mask=MAY_EXEC`, as in `ima_policy=tcb`).
  This is for **attestation**: TPM quotes over PCR 10 and the IMA log let another host or an
  appraiser (Keylime) check that the running regalia-kms is the expected binary. Measured:
  `ima_policy_loaded`, which also requires the newest IMA entry for `/usr/sbin/regalia-kms` to
  carry the digest of the binary there now (start the service first).
- **The PIN, and the TPM's half of each disk path, are sealed to PCR 7** (Secure Boot state and the keys
  it trusts). A kernel or KMS update does not change PCR 7, so nothing is stranded; turning Secure Boot
  off, or enrolling other keys, does change it. Retiring an image is the peers' decision, not the TPM's.
  - **The PIN is sealed to the host key as well** (`/var/lib/systemd/credential.secret`, on the
    encrypted root disk): key type `host+tpm2-with-public-key` with the signed PCR 11 policy.
    The signed PCR policy alone cannot retire an image. Opening the PIN also requires the unlocked
    root disk (PIN-CUSTODY.md, "Why the host key is in the seal"). If the disk is lost, reseal from
    the PIN card. You can also use a retained TPM import blob if the original import key is still
    present in the same TPM at the configured handle.
  - **Not PCR 10 (IMA).** systemd decrypts `LoadCredentialEncrypted` before it executes regalia-kms, so
    a policy expecting that binary's measurement could never unseal at an unattended start; PCR 10
    also depends on the order everything else ran in.
  - **Not PCR 11 directly.** It measures the kernel image, which changes at every update, so
    `seal-hsm-pin.sh` refuses `--pcrs` with 10 or 11. PCR 11 is bound only through a *signed* PCR
    policy: `seal-hsm-pin.sh --pcrs 7 --tpm2-public-key FILE --tpm2-public-key-pcrs 11`
    (PIN-CUSTODY.md, "Binding the kernel as well"). The sealing path (#84) and PCR 11 signatures
    embedded by `uki.py sign` are proven with a software TPM. Production commissioning requires
    the signed policy. Verify on production hardware that the PIN opens across an approved update
    without resealing and a peer unlocks the disk unattended. Then boot the retired signed UKI and
    confirm the peers refuse unattended unlock, the disk stays locked, and the PIN remains
    inaccessible. Boot the current UKI again to confirm service resumes
    ([#65, sections B and C](https://github.com/Digital-Frontier-LDA/regalia-kms/issues/65#issuecomment-5952688896)).
    The evidence records the two bindings separately (#92):
    `credential_tpm2_pcrs` (bound directly) and `credential_tpm2_signed_pcrs` with
    `credential_tpm2_pcr_key_pkfp` (the signed policy and its key). The schema can represent a
    credential without a signed policy, but `pin_credentials_sealed_as_recorded` requires one.
    It also records `node_id` and `unlock_peers` (#67): which node of the membership manifest this
    host is and which peers hold an unlock path for its root disk (`[]` when none). The probe judges a
    peer-enrolled root disk against that signed record; `--node-id`/`--unlock-peer` given beside the
    evidence must agree with it.
  The binary itself is covered by IMA attestation (above) and by the package signature.
- The regalia-kms host role (unprivileged service, no core dumps, no hibernation, swap off or
  encrypted): measured by `deploy/baremetal/os_probe.py`.
- **The service's sandbox.** The image ships `deploy/baremetal/regalia-kms-hardening.conf.example` as
  `/usr/lib/systemd/system/regalia-kms.service.d/hardening.conf` (build-rootfs.sh): nothing to install, and nothing
  under `/etc/systemd/system`, which a verity host empties at every boot (regalia-kms-r1s.8). Measured, with the service running:
  `kms_service_sandboxed` (ProtectSystem=strict, ProtectHome, PrivateTmp, ProtectKernelTunables/
  Modules/Logs, ProtectControlGroups, RestrictSUIDSGID, LockPersonality), `kms_capabilities_minimal`
  (no capability in the unit's bounding or ambient set, nor in the running process's) and
  `kms_apparmor_enforced` (the running process is confined by a profile in enforce mode; the
  profile and how to load it are under **AppArmor** below). All three are required in the evidence.
- **Kernel settings** (regalia-kms-r1s.5). The image ships `deploy/baremetal/regalia-kms.sysctl.conf` as
  `/usr/lib/sysctl.d/90-regalia-kms.conf`, with the reason for each value: kernel pointers and the kernel log hidden,
  no kexec, no unprivileged eBPF, perf or userfaultfd, ptrace for CAP_SYS_PTRACE only, no SysRq, the protected-file
  settings, and a host that forwards nothing, filters by reverse path and ignores redirects and source routes. The
  per-interface settings are written with `*`, so they reach every interface, including one that existed before the
  file was applied, and are measured on each one the kernel lists.
  Under `/usr`, so dm-verity covers it. Measured: `kernel_sysctl_baseline`, read from `/proc/sys` on the running
  kernel, not from the file. A value that differs or cannot be read fails it, and the failure names every one.
  `fs.suid_dumpable` is `core_dumps_disabled`'s, as before.
- **The bootstrap and the KMS run as separate users** (#61, regalia-kms-r1s.5). The bootstrap process is
  `regalia-sync`. It serves booting peers their half of the disk credential (`unlock.serve`), and runs heartbeats
  and leases. It runs as `regalia-sync` (`units/regalia.sysusers.conf`). The daemon runs as `regalia-kms`
  (`deploy/systemd/regalia-kms.sysusers.conf`). Each has its own group, and neither user is a member of the other's
  group. Measured: `bootstrap_and_kms_users_separate`, from the units, from `getent` and from the kernel for each
  running main process. It needs two users, neither root, with different uids and different primary groups. Each
  process's uids must be its own user's, and neither process may hold the other's primary group.
- **No SSH** (q-20: ABSENT, ruled under owner delegation 2026-11-25; regalia-kms-r1s.12). A production KMS
  host runs no sshd: the image ships none (`image/packages.txt`), a build that has one is refused
  (`imagevariant.py`), the host firewall admits SSH from no zone, and administration goes through the console or
  the iLO (2a) and the owner-run flows (`SSH.md`). Measured: `sshd_absent`.
  It fails on a remote-shell server binary at a known path or on `PATH`, on a remote-shell server package in the
  package database, on a `/usr` that is not the verity-verified one — the one mount there, of the whole filesystem,
  read-only, on the device number device-mapper's own `usr` carries (the `dev` file of the one `/sys/class/block/dm-*/`
  whose `dm/name` is `usr` and whose `dm/uuid` starts with `CRYPT-VERITY-`, failing closed on none, on several, on an
  unreadable file, on another mount at `/sys`, or on any mount below `/sys` but under `/sys/kernel/`, `/sys/fs/` and
  `/sys/firmware/`, the kernel filesystems' places; not `/dev/mapper/usr`'s number, which root can repoint) — on anything
  mounted under it, on any other mount that is not `noexec` (read-only or not, the `/run/lock` tmpfs — Debian 13's own
  `run-lock.mount` already mounts it `noexec` with a 5 MiB size, so the image ships nothing for it — and a `hugetlbfs`
  mount included: the
  image masks systemd's `dev-hugepages.mount`, which would mount one without `noexec`; the kernel's pseudo-filesystems
  aside), and on any TCP or UDP listener outside the allowlist in the host's own tables, or any listener at all in a
  second network namespace (read through `/proc/<pid>/net` too). It does not read unit files: a unit with no binary behind it is not caught by
  this probe (regalia-kms-nsvv). `noexec` has three limits (`SSH.md`): an interpreter runs a script from such a mount
  all the same, a mount namespace cloned before the boot's remount keeps its executable mounts (and another
  process's private mount namespace, created at any time, is not read), and an executable in a memfd is on no listed
  mount at all. The listener check is bounded to TCP and UDP by protocol and port — it does not reach an SCTP, raw or
  packet socket, a connected UDP socket, an outbound connection, or a listener on an allowlisted port whose own service
  is not running (the firewall comparison is a separate control that limits several of these). The staging image
  variant's operator sshd (`image/staging/`) fails it by design, and its reason says so.
- **Token clients root-only.** This host seals and re-seals its own PINs, so
  `seal-hsm-pin.sh` needs `opensc-tool` and `pkcs11-tool` here. They must be `root:root`, mode `0700`
  (`chown root:root … && chmod 0700 …`), so the KMS user cannot run them, and every process
  connected to pcscd must be the KMS binary. Measured: `token_clients_root_only`. A KMS user that
  brings its own client is caught by the pcscd check only while it is connected.
- **pcscd admits the KMS user and root, and nobody else.** The image carries
  `deploy/polkit/50-regalia-kms-pcscd.rules` as `/usr/share/polkit-1/rules.d/50-regalia-kms-pcscd.rules`
  (`image/build-rootfs.sh`, under the verity `/usr`, the same on every host; regalia-kms-r1s.9), byte for
  byte, `root:root`, mode `0644` (polkitd reads it as its own user: a file only root can read is silently
  not loaded). The operator installs nothing, and puts no rules file under `/etc/polkit-1/rules.d`: `/etc`
  is a tmpfs, and a file there of the same name would shadow the image's (the control refuses any).
  **It is required, not an extra:** Debian's pcscd asks polkit, and its
  policy lets in only a user with an active local session. The daemon's user has none, so without the
  rule pcscd refuses it and the daemon reaches neither the HSM nor the YubiKey: it starts, is never
  ready, and every key is unavailable (measured with pcscd 2.3.3 under the shipped unit,
  `e2e/kms-two-token-systemd.sh`). The same rule is written to refuse every other user, an operator
  at the console included, because whoever can talk to pcscd can present PINs and spend retry
  counters; that refusal follows from the rule and from no other rules file deciding first, and has
  been observed only for users without a session. polkit runs every rules file in one shared
  JavaScript context, in name order, and the first answer wins: any other rules file could grant
  first or rewrite polkit under the KMS rule. **So a KMS host carries no polkit rules file but the
  distribution's own and this one.** Measured: `kms_pcscd_access_rule` (the file is the shipped one
  byte for byte, root's, readable by polkitd; every other rules file in the four polkit directories
  is one of the distribution's, by path and sha256 as measured on Debian 13, and each of those
  directories that exists, and its parent, is root's alone to change; and `pkcheck` says polkit admits the running daemon to both of pcscd's actions). A
  distribution update that changes one of those files fails the control until its digest is renewed
  in `os_probe.KNOWN_RULES_FILES`.
- **AppArmor.** The unit asks for the profile by name (`AppArmorProfile=regalia-kms` in
  `regalia-kms-hardening.conf.example`) and does not start without it. The image binds it itself
  (`units/regalia-kms.service.d/apparmor.conf`, under `/usr`): the profile with no `-`, `AssertSecurity=apparmor`
  (with AppArmor off, systemd would skip the profile and run the daemon unconfined), and `Requires=apparmor.service`,
  which itself requires a successful `/etc` copy, so a failed copy stops the KMS instead of running it unconfined
  (#723 review). In the image `apparmor.service` loads the profile in enforce mode at every boot. Deny by default: no
  capability, no execution, no datagram socket, so `audit_sink_url` must be an IP address or a name
  in `/etc/hosts`. The profile is parser-checked only, so load it in complain mode first, correct it
  from the kernel log, and only then enforce (the full sequence is in the file's header):
  ```sh
  sudo install -m 0644 deploy/baremetal/apparmor/usr.sbin.regalia-kms /etc/apparmor.d/
  sudo apparmor_parser -r -C /etc/apparmor.d/usr.sbin.regalia-kms   # complain: logs, refuses nothing
  sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.regalia-kms      # enforce, once the log is clean
  ```
  Restart regalia-kms after each load. Measured: `kms_apparmor_enforced` (enforce mode only).
- **Runtime admission.** A production configuration states `"runtime_admission": "required"` with
  `runtime_admission_path`, `runtime_admission_owner`, `node_id` and `boot_session_path`
  (`config/daemon.example.json`); with a token configured the daemon refuses to start if the setting is
  left out, and `"disabled-for-lab"` is for lab and CI hosts only. The daemon then serves key operations
  only while the lease service (`deploy/baremetal/admission.py`) reports that this node holds a runtime
  lease: without one, `/v1/health/ready` is 503 and every key operation is a 503
  `DEPENDENCY_UNAVAILABLE`, audited as `not-admitted`. The lease service runs as its own user,
  `regalia-admission`, not root (#191); `runtime_admission_owner` names it, it is resolved when the
  daemon starts, and a name that does not resolve stops the daemon (there is no default, and no
  fallback to root). The admission file (`/run/regalia/admission/admission.json`) and its directory
  must be that user's or root's, with no group or other write, and nothing above them may let anyone
  else swap them; the boot session (`/run/regalia/boot-session`) must be root's, in root's
  `/run/regalia` (0755).
  **The tokens are the manifest's (#72).** The admission file also carries this node's `hsm_serials` from
  the manifest the lease was checked under. Where runtime admission is required (every production
  configuration, above), the daemon serves a key from a token only if that token's serial is listed. It
  checks this on every operation, after the token has proved its identity and before any PIN. So
  `hsm_serials` lists **every** hardware token the node serves from, its YubiKey as much as its HSM, at most
  16 of them. Each serial is recorded **exactly as the token reports it** (the PKCS#11 token serial
  number, or the YubiKey's decimal serial), read from the card at enrolment and never typed from a label.
  The match is exact and case-sensitive, so a padded or mistyped serial fails closed without a word: that
  token is simply never served. A root-signed manifest that drops a stolen or retired token's serial
  takes it out of service at the lease service's next step, with no change to the daemon's
  configuration.
  **A pull nobody saw is seen too (#72, G2).** The daemon watches every PC/SC reader for as long as it runs.
  A Nitrokey HSM 2, a Pico HSM and a YubiKey are each a USB reader with its card, so pulling one takes
  the reader away and replugging makes a new one. A token whose reader moved between two operations is
  treated as having been away, though no operation saw it go, and waits for a fresh lease like any
  returned token. Where admission is required, a token on a removable slot is served only while its
  reader is watched, and a daemon that has lost pcscd refuses them until it reconnects (then they
  wait for a fresh lease). The watcher is in the `-tags piv` build, so **the production daemon is the
  piv build** (`go build -tags piv -trimpath ./cmd/regalia-kms`, which needs libpcsclite). A daemon built
  without it refuses to START where admission is required and a token is configured, and says why. A warm card reset with no removal
  is deliberately not an absence: the sealed PIN is presented on every operation under the current
  lease, so the card's own login state never authorized anything. SoftHSM slots are not removable and
  are not watched.
  `python3 -Es -m deploy.baremetal.admission` shows what the daemon currently reads. The call from the
  lease service to a peer is not shipped yet (#80). Where admission is required, a token that was
  absent (removed and returned, or the daemon restarted) serves again only once the node holds a lease
  it asked for after the token was back (after the daemon's own start, for a restart): until then that
  binding is unavailable and the daemon is not ready. The lease service sees the daemon's start and asks
  at once; a token's return it does not see, and that waits for the next scheduled renewal. A token
  pulled while an operation is in flight is seen too (it stops answering for its identity); a request the
  token merely refuses, or one whose caller hung up, is not an absence. A token pulled during the PIN
  login also leaves the PIN latch set: after its return it needs the fresh lease **and** an operator's
  PIN-block reset, as any failed login does. This holds for every key the daemon serves: the HSM's, a
  YubiKey's PIV slots and its OpenPGP applet; the daemon refuses to start with a provider that cannot
  wait. Measured: `kms_runtime_admission_required`, on the configuration the running `regalia-kms` loaded; it fails
  while the service is stopped. The daemon's command line must be exactly `/usr/sbin/regalia-kms -config P`, the unit's
  `ExecStart=` that program with those words, and `P` a plain absolute path that leads to itself or to this host's own
  file for it on `/var`. That file must be older, by mtime and ctime, than the start systemd recorded for the process:
  after any change, restart the service. It says `"required"`; `"disabled-for-lab"` fails it; and
  `regalia-admission.service` runs as the user it names, not root, with `NoNewPrivileges=yes` and no capability, as the
  kernel reports for its process. **Not seen:** file times or mounts root forged, a clock stepped back since the start,
  quoting in `ExecStart=`, which systemd's print drops, and a directory on the path renamed into place after the start (root only; regalia-kms-7n7r). A clock stepped back between the file's last change and the
  start fails a sound host until the service is restarted at a later time than the file's.
- **Authenticated time (`authtime.py`; the unit is NOT BUILT yet, #80).** Every expiry here (a
  heartbeat's, a lease's) is judged against the clock, so the clock itself must be vouched for. It counts
  as authenticated only while chrony is synchronised to **NTS** sources, **at least two of which agree**
  (declare servers of independent operators, so that no single operator can move the clock; with
  exactly two, one operator's outage stops the nodes, so declare **three**), with no source that was not
  declared or is not NTS, an update within the last hour, and no correction pending. The servers are the
  site config's `time.nts` (#303): each by the name its certificate carries and the networks (/24 or
  narrower) it answers from, at least two, three recommended. From that one list `enrol commit` writes
  node.json's `time_servers` (what authtime judges) and `/etc/chrony/regalia.conf` (`authtime.conf()`,
  the **whole** configuration: every server with NTS, `authselectmode require`, `minsources 2`, no
  `pool`, no `sourcedir` (the distribution's default takes servers from DHCP that way), no `refclock`;
  the clock stepped only during the first three updates, and after them chronyd **exits** on an offset
  over a second, `maxchange 1 3 0`, which only two sources agreeing on a jump can cause: it stays down,
  time stops being authenticated and the node stops serving until an operator looks. NOTHING STARTS IT
  AGAIN BY ITSELF: a fresh chronyd steps during its first updates and would take the jumped time. So any
  unclean stop of chronyd (that exit, a crash, a kill) leaves a LATCH, `/var/lib/regalia-time/chrony-latch`
  (root's 0700 directory, made by `regalia.tmpfiles.conf`, never chrony's), written by the drop-in's
  `ExecStopPost`, and its `ExecStartPre` refuses to start chronyd while it is there: the package upgrade's
  restart, a manual start and a reboot all leave it stopped. `regalia-authtime` is ordered `After=`
  chrony and never `Wants=` it. The signal: the node goes unready (the KMS readiness alert), the time trail
  records `time-unauthenticated` with the reason (below), and chrony's journal says "Adjustment of … seconds
  exceeds the allowed maximum". The operator compares the declared servers with an independent clock
  (another site's, a GNSS receiver), runs `python3 -Es -m deploy.baremetal.node time-clear --reason TEXT`
  as root (recorded in the time trail FIRST, with what the latch held and chrony's line), then
  `systemctl start chrony`. The systemd e2e kills chronyd and checks: the latch is written; restarting
  `regalia-authtime`, an upgrade-style restart and a boot-style start leave chronyd down; the clear is
  recorded; then it starts. A backward jump is refused where expiries are judged anyway
  (`heartbeat.authenticated_now`: the last reading plus the TPM time since, a floor kept across reboots);
  what no node can refuse is two declared servers agreeing on a wrong time at the first boot, which is why
  they must belong to independent operators. The package's other ways of running chronyd,
  `chronyd-restricted.service` and `chrony-dnssrv@.timer`, are masked by the image (links to `/dev/null` under
  `/usr`: `image/units-enabled.txt`, `[masked]`); there is nothing to mask at install. Leap seconds come from the
  `right/UTC` zone (`leapsectz`): **on Debian 13 install `tzdata-legacy`**, where `right/` now lives (a host
  without it is refused by `regalia-authtime`, which publishes "…/right/UTC is missing: chronyd has no
  leap-second data (install tzdata-legacy)" and records it in the time trail, so the node goes unready
  visibly instead of chronyd quietly ignoring the directive; `leapseclist` with tzdata's
  `leap-seconds.list` needs chrony 4.6, and the units are also run under 4.5), and the
  firewall
  opens NTS-KE (TCP 4460) and NTP (UDP 123) to those networks and nowhere else; an `outbound` entry for
  either port is refused, so there is no plain-NTP fallback. `units/chrony.service.d/regalia.conf`
  (the image's, in `/usr/lib/systemd/system/chrony.service.d/`) starts chronyd with `-f /etc/chrony/regalia.conf`
  (Debian's own `chrony.conf`, a package conffile, is never touched; `/etc/chrony` is where the
  distribution's AppArmor profile lets chronyd read) and conflicts with systemd-timesyncd: chronyd must be
  the only thing on the host that sets the clock. NTS cookies stay in chrony's own state directory
  (`/var/lib/chrony`, 0750, `_chrony`'s). DNS for the servers' names is the site's `outbound` entry named `dns`
  (`udp` port 53, one address), with a `tcp` port 53 entry to the same address beside it (`dns-tcp` in
  `site.example.json`: a truncated reply is retried over TCP). The resolver is this host's file: on the verity image
  `/etc/resolv.conf` is a link to `/var/lib/regalia-etc/resolv.conf` (the image has none: regalia-kms-r1s.6), and
  `enrol commit` writes it there, one `nameserver` line rendered from that entry (`sitecfg.resolv_conf`, as
  `firewall.py` renders the ruleset; regalia-kms-r1s.14). The operator writes nothing. A site that names an NTS
  server by host name and has no `dns` entry, or no `tcp` port 53 entry to its server, is refused by name at
  `enrol commit` (nothing of the configuration is written) and by `regalia-site-check` (below): such a host would
  never resolve the names, never authenticate time, and serve nothing. An NTS-KE server that hands out an NTP address outside its declared networks is dropped by the
  firewall and refused by authtime, so declare every network an operator uses. A host whose RTC is far off never authenticates, because
  NTS checks certificates against the clock: set the RTC by hand; `nocerttimecheck` is not used. A small root
  service asks chrony every 15 s and publishes the answer in `/run/regalia/authtime.json`; the other
  services believe it for 60 s. Each change of that answer (and the first after the service starts) is
  appended to the **time trail** (`/var/log/regalia-time/time.jsonl`, `trails.py`, shipped by
  `regalia-audit-ship@time`) before it is published, as `time-authenticated` or `time-unauthenticated`
  with the reason; a transition that cannot be recorded is published as not authenticated.
  **If time is not authenticated, nothing is served:** peers authorize no unlock and issue no lease, a
  node's own lease is not renewed, and within the lease bound (30 s, ADR-0002 D32) the KMS daemon stops. That is
  intended. So NTS must get out of each site: TCP 4460 to each server for the key exchange and UDP 123
  for the time itself; an outage of the NTS servers, or of that path, longer than those bounds stops the
  nodes. Proven against live chrony daemons in `e2e/authtime-chrony-nts.py`.

### OpenSC leaves the YubiKey to the PIV backend

A host whose daemon serves both an HSM (PKCS#11, through OpenSC) and YubiKey PIV keys needs OpenSC
told to ignore the YubiKey's reader. The PIV backend opens the card for itself alone, and OpenSC
keeps a connection to every card it is not told to ignore: with OpenSC's defaults the daemon's own
PKCS#11 module locks its PIV backend out (measured, regalia#541).

- Install `deploy/opensc/ignore-yubikey.conf` as `/etc/regalia-kms/opensc.conf` (`root:root`, `0644`).
  The shipped unit starts the daemon with `OPENSC_CONF` naming that path, and the AppArmor profile
  already allows reading it.
- **The daemon then reads that file and not `/etc/opensc/opensc.conf`.** Anything a host had put in
  the system file for the daemon (a `card_atr` block for the OpenPGP applet, a slot limit) must move
  to `/etc/regalia-kms/opensc.conf`, or it stops applying when the new unit is installed.
- On an HSM-only host install the same file: ignoring a reader that is not there changes nothing.
  If the file is missing, OpenSC uses its defaults (measured): the HSM is served as before, and a
  host that also has PIV cards is refused at startup as described next.
- **The daemon checks the effect at startup.** After its module has looked at the readers, every
  configured PIV card must still open. A card that cannot be opened **while another connection
  holds a YubiKey's reader** stops the daemon, with a message naming this setting: that is this
  misconfiguration, or another process using the card, and neither heals by waiting. (The HSM's
  reader does not count: the module holds it by design.) A card that is simply **not attached**
  is a warning and the daemon starts, as it does with an HSM unplugged: the HSM's keys must not
  go down for a missing YubiKey.
- **What the startup check cannot see** is a YubiKey attached later to a daemon that started
  without the setting. Its requests then fail, and the daemon logs the cause (an error, once a
  minute at most, naming every configured card that is missing: a held reader cannot be asked
  which card is in it) instead of leaving a bare "unavailable"; it does not stop. The host probe
  below is what catches that host before the card is ever attached.
- One host's YubiKeys then serve PIV only, not the OpenPGP applet through OpenSC
  (`deploy/opensc/yubikey-openpgp.conf` asks OpenSC to drive the card; this asks it not to).

Measured: `kms_opensc_leaves_piv_cards`, on the same configuration as `kms_runtime_admission_required`, read with the
same checks and the same limits (so it too fails while `regalia-kms` is stopped, and after a change to the file until
the service is restarted):
when that file names both a PKCS#11 module and YubiKey PIV devices, the unit's `Environment=` carries `OPENSC_CONF`, and
in that file the block `opensc-pkcs11.so` reads, `app opensc-pkcs11` if there is one and else
`app default`, has an `ignored_readers` entry naming a YubiKey's reader. The block and the statement
are chosen as OpenSC chooses them, and a file that is not well formed (braces that do not balance,
a list not ended by `;`) fails the control rather than being guessed at. An `EnvironmentFile=` on
the unit fails it too: what it sets is not seen.

### Host firewall (default deny, both directions)

The site config (`site.example.json`, validated by `sitecfg.py`; `"boot_mesh": null` and `"service_mesh": null` for a single-site
host, section 7 otherwise) declares the host's address, the
KMS port and the zones allowed to reach it, the SSH port that no zone may reach (q-20: no sshd; the admin zone may
only ping), and the only destinations the host may reach
(the audit and NTP sinks at least). From it:

```sh
# On the verity-/usr image /etc is a tmpfs: /etc/nftables.d/regalia-kms.nft is a link to this host's file on /var
# (units/00-regalia-etc.tmpfiles.conf). Write the /var name: a mv onto the link would replace it with a file the next
# boot does not have (#61, image/etc-inventory.txt).
D=/var/lib/regalia-etc/nftables.d
install -d -m 0755 "$D"
# Render to a name the *.nft include never matches, validate, load, and only then replace the fragment:
# a bad config or a failed render leaves the previous, working ruleset in place at the next boot.
tmp="$(mktemp "$D/.regalia-kms.XXXXXX")"
if python3 -Es deploy/baremetal/firewall.py site.json > "$tmp" && nft -c -f "$tmp" && nft -f "$tmp"; then
  chmod 0644 "$tmp" && mv -f "$tmp" "$D/regalia-kms.nft"
else
  rm -f "$tmp"; echo "firewall NOT installed: the previous ruleset stays" >&2
fi
```

**A host enrolled before q-20 (no SSH, #791) must re-render this fragment at its image update.** Its fragment on `/var`
still holds the old `ssh: admin only` rule, and every boot loads it back: the new image runs no sshd, but its firewall
would keep admitting TCP :22 from the admin zone. Run the block above on each such host, from the new image's
`firewall.py`, in the same maintenance window as the update, then check that neither the kernel nor `/var` admits :22:

```sh
nft list table inet regalia_kms | grep -nE 'dport (22|\{[^}]*\b22\b)|comment "ssh' && echo "LOADED RULES STILL ADMIT SSH" >&2
grep -nE 'dport (22|\{[^}]*\b22\b)|comment "ssh' /var/lib/regalia-etc/nftables.d/regalia-kms.nft && echo "PERSISTED RULES STILL ADMIT SSH" >&2
# then re-measure the host as at commissioning (host_probe.py): firewall_default_deny reads both, and fails while either admits :22
```

`host_probe.py`'s `firewall_default_deny` fails on such a host until both are clean, so its commissioning or
re-commissioning evidence cannot pass with the old rule in place. It accepts one ruleset only: the one `firewall.py` renders
from this host's `/etc/regalia/site.json`. It has nft load that ruleset, and the persisted fragment (after `nft -c -f`), each
in a network namespace of its own, and compares their `nft -j` listings with the loaded table's. Handles, comments, the order
of a set's elements and the order of neighbouring accept rules do not count; any other difference fails, and is named.

It must also survive a reboot, and the KMS must never start without it. **The image does both; the file above is the
only thing the operator writes** (regalia-kms-r1s.8: on a verity host `/etc` is made from the image at every boot, so
an edited `/etc/nftables.conf`, a `systemctl enable` or a drop-in under `/etc/systemd/system` would be gone at the
next boot):
- **Loaded at boot:** the image's `/etc/nftables.conf` is `flush ruleset` and `include "/etc/nftables.d/regalia-kms.nft"`
  (build-rootfs.sh), and `nftables.service` is enabled under `/usr` (`image/units-enabled.txt`, `[per-host]`), gated
  on this host's ruleset (`units/nftables.service.d/regalia.conf`: `ConditionPathExists=/etc/nftables.d/regalia-kms.nft`).
  Before the ruleset is written (a host not enrolled yet) it is skipped.
- **The KMS refuses to start without it** (`units/regalia-kms.service.d/firewall.conf`, the image's): `Requires=` and
  `After=nftables.service`, so a ruleset that fails to load fails the KMS; `AssertPathExists=` on the ruleset, so a
  host with none (nftables.service skipped, which `Requires=` alone counts as success) fails the start by name; and
  `ExecStartPre=+nft list table inet regalia_kms`, so the table must be loaded in the kernel when it starts. The QEMU
  boots show both ways (`tests/test_baremetal_unlock_boot.py`, OnQemuVerity: the ruleset there, nftables active and
  the KMS started; the ruleset gone, nftables skipped and the KMS not started).
- **Loaded now, without a reboot:** the render above loads it (`nft -f`); `systemctl start nftables.service
  regalia-kms.service` then starts what the boot skipped.
- **Check again after the reboot** (section 5): `firewall_default_deny` is measured on the running
  host, so a ruleset that loaded once but not at boot fails commissioning.

Measured: `firewall_default_deny` (the table is loaded, with input, output and forward on policy
drop). Checked by behaviour from each zone after commissioning:

```sh
python3 -Es deploy/baremetal/network_probe.py site.json --role client --source-ip <a client address>
```

(`monitoring`, `admin`, `unauthorized` likewise). `e2e/baremetal-firewall-netns.sh` runs the whole
matrix in network namespaces in CI. Never load the ruleset on a workstation: it is default-deny.

## 4. TPM provisioning

0. **Lockout settings, first:** `sudo deploy/baremetal/tpm-lockout.sh --set`. It sets the TPM's
   dictionary-attack policy (32 failed tries before lockout, one try forgiven every 600 s, 86400 s of
   lockout-hierarchy recovery) and the **lockout authorization**, a ceremony secret typed from the
   escrow (16-32 characters) and never stored on the host. Why it matters here: a power cut after
   the PIN was unsealed counts as one failed try, and at the limit the TPM releases no PIN, so the
   KMS would not come back unattended. With this policy a host survives 31 cuts in a row and forgets
   one every 10 minutes. A **wrong** lockout authorization blocks the lockout hierarchy for a day:
   read it from the escrow, never guess. Measured: `tpm_lockout_policy` (the three settings, an
   authorization set, not in lockout; the tries counted are reported). Proven on software TPMs only
   (`e2e/tpm-lockout-swtpm.sh`); the DL360's own behaviour under real power cuts is a PoC still to
   run (#57).
1. **PIN import key:** after `enrol init` (the EK and noDA AK: #702), the verifier makes a credential to them
   with no TPM (`python3 -Es -m deploy.baremetal.importkey challenge --ek-public EK.pub --ak-public AK.pub
   --credential CRED.bin --keep KEEP.json`; `importkey host-publics` exports the two public areas), then
   `sudo deploy/seal-hsm-pin.sh --init-import-key --ak-credential CRED.bin`. It opens the credential first
   (a credential for another TPM makes nothing), makes the key, and has the AK certify it (TPM2_Certify);
   the signed certification binds the current challenge. Record the certification and kept challenge together as
   `host.pin_import_key_certification`. A legacy AK without `noDA` requires fresh enrolment
   through the approved replacement process.
   Copy the printed fingerprint
   **by hand** at the console (the ceremony checks it) and record it in the evidence as
   `host.pin_import_key_sha256`. Measured: `pin_import_key_present`, which compares the key at the
   handle with that recorded value and checks its template: an ECC P-256 storage key (SHA-256,
   AES-128-CFB, #671) with exactly fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt|noda.
   Any other key at the handle fails, including the RSA-3072 key of a host commissioned before #671
   (`--init-import-key --replace-import-key`, a new fingerprint, new evidence). Before commissioning,
   `host_probe.py --tpm-algorithms` reports which key types the TPM takes (`tpm2_testparms`); every
   run's report carries the same as `tpm_algorithms`. PIN-IMPORT-DESIGN.md.
   `noda`: the key has no authorization value to guess, so the TPM's dictionary-attack counter
   protects nothing there, and without it every power cut after the key was used would count a try.
2. **PINs:** `sudo deploy/seal-hsm-pin.sh --id … --serial <Nitrokey> --pcrs 7 --from-blob
   pin-hsm_<x>.blob`, and `--yubikey <serial> … --from-blob pin-yubikey_<x>.blob` for the KMS YubiKey
   (PIN-CUSTODY.md). Without a blob, the PIN is typed from the PIN card. Record the binding in the
   evidence (`host.credential_tpm2_pcrs`, and the signed policy's two fields). Measured:
   `pin_credentials_sealed_as_recorded` reads the header of every
   `/etc/credstore.encrypted/regalia-kms-*.pin` and fails unless each is sealed to the host key and
   the TPM together (not the TPM alone, which is what `seal-hsm-pin.sh` made before #75: reseal those
   with `--replace`; not the host key alone) with exactly the recorded PCRs (of the SHA-256 bank) and
   signing key, and opens on this boot under the name the unit loads it by; and unless the host key
   is root's, mode 0400, on a filesystem with dm-crypt beneath it. Without evidence, give the record on
   the command line: `--credential-pcrs 7 [--credential-signed-pcrs 11 --credential-pcr-key-pkfp HEX]`.
3. Then: the mTLS server key in the TPM, certified by an EK-bound attestation key; the fencing epoch in
   a TPM monotonic counter; audit checkpoints in an NV extend index (ADR-0002 D21).
4. **Attestation key (three-site, #65):** `python3 -Es deploy/baremetal/attest.py node-init --out DIR`
   creates the EK and a restricted AK and exports their public areas; a peer enrolls the AK with
   `challenge` / `node-activate` / `enroll` and then verifies quotes with `nonce` / `node-quote` /
   `verify`. Proven on a software TPM (`e2e/tpm-attest-swtpm.sh`); the PCRs to expect and the EK
   certificate check are set on the DL360s (#65 PoC 5.2/5.3).

## 4a. Updating the kernel on three nodes without locking the cluster out (#75)

**The whole procedure, step by step, with what can and cannot be run today: `KERNEL-UPDATE.md`** (gaps:
#156). This section explains the mechanism.

A peer unlocks a node only if its quote matches the reference values the peer holds. Those values are
a **measurement document** (`deploy/baremetal/measurements.py`) that the signed membership manifest
commits to: the manifest's `policy_version` is a digest of the document (174 bits of its SHA-256), so a
peer accepts exactly the document the root approved, and an older one is refused by the manifest the peer holds now (which a
restored disk cannot roll back: the epoch is anchored in the TPM).

**A node keeps documents by digest and judges each epoch by its own (#332).**
- The documents sit side by side in `<state_dir>/measurements/<sha256>.json`, immutable.
- Every reader goes through `measurements.held(store, manifest)`: the attestation verifier, a rolling
  update's decisions, and the sync server's lease and enrolment answers. It takes the document the CURRENT
  manifest commits to, and refuses with "epoch N commits to measurements vX, which this node does not hold".
  There is no other file to fall back to.
- The document travels with the epoch. A node that receives a manifest naming a document it lacks fetches
  it from the same source (sync's `measurements` request) before committing. A node does not commit an epoch,
  nor move its TPM anchor to it, without that epoch's document.
- An operator brings a new document to one node only:
  `python3 -Es -m deploy.baremetal.measurements install --doc DOC --config /etc/regalia/node.json`.

Each node has one accepted set, or two while an update is under way.

**One image, two PCR 11 values.** On a host that boots a unified kernel image, systemd extends PCR 11
as the boot passes its phases. So the same image measures one PCR 11 in the initrd, where the node asks
a peer for its disk, and another once booted, where it asks for a runtime lease. A set therefore gives
PCR 11 **per phase** (`"phases": {"initrd": {"11": …}, "system": {"11": …}}`, both values from the
image's build record), and a peer accepts each request from its own phase only: **an unlock from the
initrd, a lease from the booted system.** A booted system that asks for a disk key is refused, on an
approved image too. A set with one value per PCR (a host that does not boot a UKI) is judged the same in
both. The peer's record of a node says in which phase it last saw it, and **"back on the new image"
means seen up**: a node verified only in its initrd has asked for its disk and may never have come up,
so it does not let the next node reboot and does not count towards retiring the old image.
Until this was added, a set held one PCR 11 value and a real UKI host would have been refused at
one of the two requests; the software-TPM tests extended PCR 11 once and did not show it.

An update is three documents:

| Step | Document | The root signs | What works |
|---|---|---|---|
| before | CURRENT | manifest N | the running image |
| approve | CURRENT + NEXT | manifest N+1 | both; nodes reboot into NEXT one at a time |
| retire | NEXT | manifest N+2 | NEXT only; the old image is refused by every peer |

1. **Build and predict.** Build the new UKI, predict its PCR 11 (`systemd-measure calculate`), sign it
   with the PCR-signing key (so the PIN and the disk unseal under it with no reseal), and write the
   CURRENT + NEXT document. `measurements.transition(old, new)` must say `approve`.
2. **Approve.** The root's operator computes `measurements.version(document)` from the file in hand, at
   signing time, and the root signs manifest N+1 with that as `policy_version`. Copy the chain and document to
   one node and set `DELIVERY` to the absolute path of the directory containing them.

   ```bash
   (cd /usr/lib/regalia-kms &&
       sudo python3 -Es -m deploy.baremetal.deliver --config /etc/regalia/node.json \
           --chain "$DELIVERY/CHAIN.json" --documents "$DELIVERY/DOC.json")
   ```

   As regalia-sync, `deliver` puts the document, commits the epoch through the node's Store and republishes
   the chain. Sync brings both to every other node (#332). (`deliver` replaces #199's retired `authority accept`.)
3. **One node at a time.** On each node, in the order of the node IDs, `rollout.may_reboot(...)` must
   pass before the reboot: an update is approved for this node and it is not yet on NEXT; every node
   before it has been seen back on NEXT by this node's own verifier; and every peer that will have to
   unlock it holds the new manifest and has vouched for it, in its current boot, within one lease
   lifetime (30 s: a runtime lease for this boot session). With every record current, one node can pass at
   a time: the first, in order, that is not on NEXT. **The limit:** a node judges "the one before me is
   back" from its own last re-attestation of that node, which it repeats only at the next lease
   renewal. If the earlier node falls back or goes down just after, the next node may still pass for up
   to the lease lifetime (30 s), and two nodes can then be down together. Three cannot. So
   wait for a node to be back and serving, **and then one lease more (30 s, plus a few seconds)**, before starting the next, and
   do not treat `may_reboot` alone as the interlock. A host that has just restarted issues no lease for one
   lease (lease v2, #489), so while the next node is down the third may get no renewal and stop serving.
   **The same wait applies to every planned restart of a host**, not only an update: a maintenance reboot, a
   burn-in drill, a hardware swap (KERNEL-UPDATE.md, step 3.5). A node that is down
   and must not hold the others up is taken out by a signed manifest (QUARANTINED); there is no
   unsigned way to skip it.
4. **If the new image fails**, the node boots CURRENT again and is unlocked as before: both sets are
   accepted until the retirement. That is the fallback, at every step up to step 5.
5. **Retire.** When `rollout.retire_ready(...)` passes (given the state of every node that may
   authorize: under manifest N+1, every peer that has seen a node last saw it on NEXT, for every node;
   under the single-node profile, the owner's state is the only witness — its `attest-booted` record is
   the retire evidence, and a node's own state never is), and `transition` says `retire` (not `abandon`,
   which is the document that gives NEXT up instead), the root signs manifest N+2 for the NEXT-only document.
   From then on a node booted
   into the old image gets no unlock and no lease. A lease issued just before the retirement runs out
   within one lease lifetime (30 s).

Both manifests can be signed in one root-key session and the second released later; if a revocation
is published in between, the second no longer chains and is signed again.

**The image itself** (#57) is built and signed by `deploy/baremetal/uki.py`. The `build` command
reproducibly builds the image and records its predicted measurements in each phase. The `sign`
command rebuilds the image, signs PCR 11 with one key per phase, and signs the image for Secure Boot
with a third key. The `verify` command checks the image before installation and `set` prints its
measurement set for commissioning.

Under [ADR-0002 D28](https://github.com/Digital-Frontier-LDA/regalia-kms/issues/156#issuecomment-5980986999),
the production signing keys use a dedicated offline Shamir set with a break-glass backup. During a
signing session the keys are reconstructed in RAM. The signing command accepts all three on file
descriptors (`--initrd-key-fd`, `--system-key-fd`, `--secure-boot-key-fd`) with `--offline-session`.

`e2e/uki-build.sh` uses test keys to replay the image on a software TPM and verify each phase's
PCR 11 signature. `e2e/unlock-boot-qemu.sh` boots a test-key UKI with a reproducibly built initrd
and a software TPM. Establishing production signing-key custody, signing the release UKIs, and
commissioning on production hardware remain open.

**Replacing a node during all this** (#76) changes the document too, since the new node needs an entry:
`measurements.check_replacement(...)` requires the manifest to replace the node and the document to
differ by that node's and the new node's entries, and nothing else.

**An emergency** (the current image is compromised) skips the overlap: `transition(..., emergency=True)`
accepts a document that drops CURRENT at once, on every node. Every node still on it is then locked out until it boots
the new image; that is the intent.

Proven on three software TPMs, with real quotes, NV counters and TPM-signed leases
(`e2e/rolling-policy-swtpm.sh`); the rules themselves in `tests/test_baremetal_rollout.py`. **Not done:**
nothing here is wired into a service; `may_reboot` is a check, and it does not stop a reboot it was not
asked about. The reboot itself is `update.py apply` (#75): the firmware's one-shot BootNext into the new
image, after may_reboot on live leases and a check that the image measures NEXT; the fallback is BootOrder,
which still starts with the current image, after a reset the operator makes (KERNEL-UPDATE.md, step 3).
Real UKIs on real firmware, the reset and its deadline, a TPM firmware update (staged the same way, as a
second set) and the timing of three reboots are for the DL360s (#65). And retirement by the peers protects what needs a peer:
see PIN-CUSTODY.md, "Why the host key is in the seal", for the local seal and what is still open there.

## 5. Pass criteria

Commissioning requires `regalia-kms/baremetal-evidence/v2`, including the import key
certification and verifier challenge. The validator refuses v1 evidence. Staging must rerun
commissioning and capture and sign fresh v2 evidence.

For each attempt, the verifier issues a fresh challenge and retains `KEEP.json` independently.
The verifier supplies that file and the independently recorded intake EK Name to the commissioning
pass check. The signed evidence must carry the matching archived challenge and a valid TPM
certification bound to that challenge. Legacy certifications with fixed qualifying data fail verification.

Sign the evidence with the commissioning evidence key (`openssl dgst -sha256 -sign key.pem -out
E.json.sig E.json`), then:

```sh
sudo python3 -Es deploy/baremetal/host_probe.py --evidence E.json --signature E.json.sig \
  --evidence-key commissioning-p256.pem --evidence-key-sha256 <recorded fingerprint> \
  --import-key-challenge KEEP.json --intake-ek-name <intake EK Name>
```

The probe judges the signed UKI the firmware boots next: BootNext's entry, else BootOrder's first,
read from the ESP this host booted from (mounted at `/efi`; `--esp` if elsewhere), as a rollout reads
it (`deploy/baremetal/bootnext.py`). `--image FILE` is optional: the image you expect, which must be
those same bytes. The probe checks only *who* signed the image: that the recorded Secure Boot
certificate is the one a SignerInfo of its Authenticode signature names. It does not verify the
signature itself; the firmware does that at boot.

It must exit 0 with `import_key_certification_verified` true: every measured control true; the evidence at most 24 hours old (the firmware settings
are not re-measured, so sign fresh evidence for each run), complete, signed by the recorded key,
attesting every firmware setting, and agreeing with every measurement (including the import key's
fingerprint, db holding the recorded Secure Boot certificate, and the image signed by it). Then an unattended
**reboot** brings the KMS back with no one present (the disk unseals from the TPM; the PIN from the
TPM and the host key on that disk).

## 6. Backups: the control-plane export, never an image

A KMS host is never backed up, snapshotted, replicated or restored as a disk or machine image. An
image carries memory-resident credentials and runtime state out of the custody boundary, and
restoring one restores operational authority with it.

What a rebuilt site cannot reconstruct on its own (the audit journal, the policy reservation state,
the fencing epoch history) is exported separately, as encrypted, integrity-protected application
data sealed to the custody authority's public key. Runtime credentials, the TPM-sealed PIN blobs,
memory, swap, core dumps, PINs, plaintext outputs and token state are excluded. A rebuilt host gets
its credentials back through the witnessed custody procedure, never from the export.

- `regalia-kms --export-control-plane` on the host;
- `--inspect-export` and `--scan-tree`, offline, from the ceremony checkout;
- `--restore-export F --authority-key-pem K --expect-site S --restore-root /` on the rebuilt host:
  verified first, all or nothing, never over existing state, each journal with its mark.

`internal/controlplane` implements this contract. The evidence attests it
(`runtime_credentials_excluded_from_backup`); nothing measures it. The export, wipe, restore and
serve sequence passed on the bench with the real daemon and a real Nitrokey (2026-09-24). Carrying
an export out of a real site and restoring it on a rebuilt host has not been done (regalia#46).

## 7. Peer-assisted disk unlock (three-site, #67): not commissioned yet

Section 3's TPM-only disk unlock is the single-site baseline. It cannot retire a boot image: the TPM
releases the disk key to every image its policy ever accepted (#135). The three-site design replaces
it: the disk needs the host's TPM **and** one peer, and a peer helps only a node its current manifest
lets be unlocked, on an image the manifest's measurements still list.

Proven on software TPMs and a real dm-crypt volume (`e2e/peer-unlock-swtpm.sh`):

- **The credential** of each peer path is derived from two halves: one sealed in this host's TPM, one
  kept on the peer's encrypted disk. Each peer has a LUKS2 keyslot and a `regalia-peer-unlock` token of
  its own, so either peer restores the host and each path is rotated alone.
- **The peer** (`deploy/baremetal/unlock.py`, on a booted host): the host sends a fresh TPM quote for
  this boot; the peer decides with `replacement.may_unlock`, and answers with its half encrypted to
  this boot's one-time key and signed by its own TPM. A captured exchange is useless in another boot.
- **The pre-root client** (`cmd/regalia-unlock`, a static Go binary that talks to the TPM through
  `go-tpm`, the standard Go library for it; `unlock.py` also holds a
  reference client that the tests use and that is not shipped). It holds no manifest and makes no
  membership decision. It runs no other program and writes no secret anywhere:
  - systemd unseals the local half with the TPM and passes it as the unit's credential
    `regalia-unlock-local` (`LoadCredentialEncrypted=`);
  - the client reads the checked copy of the LUKS2 header for the peer paths, asks the peers of its boot configuration in
    turn (`unlock.boot_config`: node ID, disk, PCRs to quote, and each peer's address and TPM key
    names), each peer once per attempt, by one of its paths (the next one at the next attempt), and
    again after a pause that doubles from 2 s to 60 s (±20 %), for as long as the initrd lasts;
  - it is a **systemd password agent** (#70, the way Clevis does it): systemd-cryptsetup asks for the
    root volume's passphrase through the ask-password protocol (`/run/systemd/ask-password`), the
    console shows that request from the start, and the client answers the same request with the
    derived key once a peer has given its half. Whichever answers first wins. It answers the root
    volume's request only (`cryptsetup:<device>`, derived from the validated `/dev/disk/by-uuid/<luks-uuid>`
    device pinned at boot), and at most five distinct
    requests with one key: a key the volume refuses is not offered for ever.
  - it stands down when the volume is open (`/dev/mapper/root` exists, by its answer or by the recovery
    key) or when systemd stops it at switch-root; NOT when the request merely goes away, since a
    mistyped recovery key makes systemd-cryptsetup (`tries=0`) remove its request and make a new one.
  **Nothing can take the console away.** The client is not in front of the prompt: if it cannot start
  (an undecryptable or absent credential), hangs, crashes, or no peer helps, the prompt is up all the
  same and takes the recovery key. **A blackout ends by itself:** a host that boots while every peer is
  down waits at the prompt with its client still asking, and unlocks unattended when a peer comes
  back, however long that takes. Neither waits forever by accident: the unit that opens the volume says `tries=0,timeout=0`
  (ask again after a wrong key, no time limit on the prompt) and `x-systemd.device-timeout=0`, and the
  image's signed command line mounts `/var` from it with `x-systemd.device-timeout=0` (#61: `/` is a
  tmpfs, and the volume is `/var`, `systemd.mount-extra=`; its mount waits for the volume without limit; systemd's default is 90 s, after which the boot would fail into the
  emergency path). `uki.py build` and `host_probe.py` refuse an image or a host without them.
- **The client's unit** (`deploy/baremetal/initrd/regalia-unlock.service`, wanted by
  `cryptsetup.target`): sandboxed (no capability, no write anywhere but its own `/run/regalia` and the
  answer to the request, no device but the TPM, so no disk). Shown with a running systemd
  and the real systemd-cryptsetup: the volume is mapped with the client's answer; with no peer the
  console's recovery key opens it and the client stands down; a mistyped recovery key neither stops nor
  restarts the client, and its attempts go on being numbered.
  **It says the initrd-phase PCR 11 first** (#75): before it quotes anything, one plain line,
  `regalia-unlock: initrd PCR 11 (sha256) = <64 hex>`, as the TPM holds it then (the unit runs after
  `systemd-pcrphase-initrd`: the `enter-initrd` phase). The unit sends its output to the console as well as the
initrd's journal (`StandardOutput=`/`StandardError=journal+console`), so this line and every attempt and refusal of
the client are on the console with no kernel argument. It is not secret. When a peer refuses the node for its
  PCR 11, compare it on the console (the iLO's too) with `pcr11["initrd"]` in the image's build record
  (`uki.py build`). The boot test (`e2e/unlock-boot-qemu.sh`) checks it against that value, computed on the host.
  A PCR that cannot be read is said instead (`… could not be read: <reason>`); nothing else depends on the line.
  **One boot carries one attested session.** The client is one process for the whole initrd phase and
  makes one boot session; a retry in the same boot (a lost reply, peers that came back) is asked under
  the same session and is answered. One valid response is used per boot: the key made from it is kept
  in memory and given to each later request for the root volume. For the running system it leaves, in
  `/run/regalia`, `boot-session` and `boot-session.pub` (the session's ID and public key, written
  before the session's first quote is taken: the runtime leases of this boot are asked for under them)
  and `key-given-through` (the peer and keyslot). None is secret. systemd stops the process before
  switch-root; it zeroes the local half and the key (the session's private key ends with the process:
  Go keeps a copy of it that a program cannot reach). **If the client is
  started a second time in one boot** (it crashed, or was restarted by hand) it finds the first one's
  session on record and asks no peer, because a peer that recorded the first session refuses any
  other: that boot ends at the recovery-key prompt, and a reboot is a new boot with a new session.
  **A kexec is not a new boot for the TPM** (its counters and PCRs are not reset), so the peers refuse
  the new initrd's session and a kexec always ends at the recovery-key prompt; reboot instead.
  `systemctl soft-reboot` does not run the initrd again and keeps `/run/regalia`. **What remains
  open:** if `/run/regalia` cannot be written when the first quote is taken (a full `/run`) and the
  client then restarts in the same boot, the record can name a session one peer does not hold; that
  peer refuses this boot's leases until the next reboot. The client says so in the journal; it does
  not leave the disk locked for it.
- **The initrd** is built with dracut and the module `deploy/baremetal/initrd/dracut/90regalia-unlock`
  (`dracut --add regalia-unlock`): the client and its unit, `regalia-wg-boot.service` with its
  script (the initrd ruleset first, then the declared address, then WireGuard with the WG-BOOT key
  systemd unsealed), `ip`, `wg`, `nft`, the network drivers, and a crypttab with no active
  line. `regalia-cryptsetup-generator` (the client under another name) writes the unit that opens the root volume,
  by the LUKS2 UUID in the measured `regalia.site.cred`. Only a host shown to be before its genesis is opened by its
  LUKS2 label, `regalia-root`; anything else refuses the boot. Either way the disk is pinned once by its device
  number, kernel `diskseq` (the whole disk's, or the parent gendisk's for a partition; refused if absent), and
  LUKS2 header UUID, and its LUKS2 header is read once in the boot and must have the one shape `install-host.sh` writes (cipher,
  key size, sector size, data offset, one segment, one digest, known tokens, every field LUKS2 requires, and no further header copy: `cmd/regalia-unlock/rootheader.go`).
  Anything else refuses the boot before the attach, any prompt and any peer, and names the field on the console. The bytes that were checked
  are kept for root alone in `/run/regalia-root-header`, which `initrd-switch-root.target` ends and `initrd-switch-root.service` removes before the root takes over; systemd-cryptsetup and the unlock client are given those bytes, never the disk's header again. After attach and in
  `regalia-root-verify.service`, the dm mapping's backing slave must match both the pinned `major:minor` and the
  pinned `diskseq` (any mismatch or missing `diskseq` closes the mapping and refuses the boot). Pins without
  `diskseq`, `luks_uuid` and the copy's `header_sha256` are refused. By the label, the boot is refused too if another disk present at
  that moment carries the same LUKS2 label (a disk that cannot be read is named on the console, not counted), so remove an
  old host's disk before the first boot. **What this does not stop:** it checks the header's shape, not whose volume
  it is. A planted disk with the UUID (before genesis, the label) and exactly the installer's shape is still attached
  and prompted for, and opens with a passphrase of its own; only binding the volume to its enrolled volume-key digest,
  which is not built yet, would refuse it. Nothing
  authenticates the encrypted data. **The image holds nothing per host**, so one
  image has one PCR 11 for every host (it does pin one thing that is the same for every host of a
  deployment: the membership root it trusts, `/usr/lib/regalia/root-key.json`, a build input,
  `build-initrd.sh --root-key`, held byte for byte by the image's review, #156). What differs per host
  comes at boot from the ESP (#66 B3):
  | on the ESP | what | measured (PCR 12) | sealed |
  |---|---|---|---|
  | `loader/credentials/regalia.unlock-local.cred` | the local half | yes | to the TPM (`unlock.seal_local`) |
  | `loader/credentials/regalia.wg-boot-key.cred` | the WG-BOOT private key | yes | to the TPM |
  | `loader/credentials/regalia.site.cred` | the site document (`bootcreds.site_document`): host_ipv4, the root device, the site's `boot_mesh` (the card by its MAC address, its prefix, gateway and tunnel address, the peers' addresses) | yes | no |
  | `EFI/regalia/membership.json` | the signed membership chain | **no** | no |

  Missing `regalia.site.cred` is an expected pre-genesis state **only if** the stub credentials
  directory has no entries, the ESP has no membership chain or loader credentials, and a successful
  TPM inventory lists none of the membership reader's four NV anchor indices (counter, base, both
  record slots). `regalia-unlock -render-check` runs as the render unit's `ExecCondition`: it returns 1
  only after proving all those absences, with one line naming `no site credential: expected pre-genesis
  skip`. Enrolment evidence returns 255 and logs `missing site credential on an enrolled node`;
  filesystem/TPM errors also return 255 because pre-genesis is unproven. A broken link counts as
  present, and an unreadable directory is an error. Nothing is repaired, written or unsealed by this check.

  Systemd v257 runs `ExecCondition` without credential setup, while `ExecStart` sets up credentials:
  see [`service_exec_flags`](https://github.com/systemd/systemd/blob/v257/src/core/service.c#L1517-L1550),
  [`service_enter_condition`](https://github.com/systemd/systemd/blob/v257/src/core/service.c#L2358-L2377)
  and the [`exec_setup_credentials` guard](https://github.com/systemd/systemd/blob/v257/src/core/exec-credential.c#L936-L951).
  Its [documented exit semantics](https://www.freedesktop.org/software/systemd/man/257/systemd.service.html#ExecCondition=)
  make 1 a non-failed skip and 255 a hard failure. The fixed-path `LoadCredential=` stays in place for
  `ExecStart`; present bad credentials still fail during credential setup or render validation.
  A credential removed between the helper and `ExecStart` also hard-fails rather than skipping.

  **The membership chain is verified in the initrd, not measured.** `regalia-boot-render.service` runs
  `regalia-unlock -render /run/regalia-boot`: it finds the ESP by the `LoaderDevicePartUUID` EFI variable,
  mounts it read-only (nosuid, nodev, noexec, in the unit's own mount namespace), reads the chain and
  unmounts it, verifies the chain from the root the image pins and against this TPM's high-water anchor (a
  validly signed but stale or forked chain is refused), and renders the four files the boot mesh and the
  client read: the boot configuration (`unlock.boot_config`), the WireGuard configuration, the ruleset and
  boot.env, byte for byte what **`deploy/baremetal/bootcreds.py`**'s `render(manifest, site, device)` gives
  (`cmd/regalia-unlock/bootcfg`, held to it by a shared vector). So **a membership change does not move PCR
  12**: only a change to the site does. Any refusal ends the render with one line, on the console as well as
  the initrd's journal (the unit's `StandardOutput=`/`StandardError=journal+console`, #413: a production command
  line does not forward the journal); the boot mesh and the client do not start, no peer is asked, and the
  console's prompt takes the recovery key. A TPM that is busy or does not answer is not refused at once: the
  render asks it again, at most five times and for at most 10 s, and then refuses in the same words. What the
  TPM does answer is never asked for again: a stale or forked chain, a missing index or a failed policy is
  refused at the first read. `esp_files(site,
  envelopes, root_key, device, anchor)` is the one call enrolment and the update path make: it verifies the
  chain the same way, renders what the initrd will render (refusing, e.g., a host left with no peer), and
  writes the site document and the chain, and removes the four files an earlier stage rendered onto the ESP.

  **A new manifest reaches the ESP before the TPM anchor does** (the ESP advance). The initrd refuses an ESP
  chain below its anchor (ROLLBACK, boot 12 of the boot test), so the order matters. `regalia-sync` commits and
  publishes a manifest WITHOUT moving the anchor (`membership.Store(anchors=False)`). `regalia-esp-advance`
  (root, no capability, run by its `.path` unit on each new published chain; §8) verifies the published chain,
  writes it to `/efi/EFI/regalia/membership.json` (fsynced, renamed, read back), and only then moves the anchor.
  A crash between the two leaves the ESP ahead, which the initrd accepts up to the jump bound (boot 10), and the
  next run completes it. **Current limitations:**
  - It writes only the chain. A change to the site (the measured `regalia.site.cred`) still goes through
    enrolment's render; nothing at run time rewrites it.
  - Until it has run, the node's own services act on the published chain while the anchor is behind it (the
    chain is root-signed and not below the anchor, so this is not a rollback). `regalia-sync` refuses to run more
    than the jump bound (1000 epochs) ahead.
  - The ESP must be mounted at `/efi` (the unit's `RequiresMountsFor=`). If it is not, or a run keeps failing
    for another reason (an ESP full or read-only, a directory on it refused, a TPM refusal), the run is retried
    every 15 s and the anchor stays behind: rollback protection stands at the anchor's epoch, and sync stops
    1000 epochs ahead. It is SEEN: sync writes the held epoch and the anchor's to `membership.prom`
    (`regalia_membership_epoch`, `regalia_membership_anchor_epoch`), `RegaliaMembershipAnchorBehind` warns after
    fifteen minutes behind, and `regalia-node check` prints both. regalia-esp-advance (root) writes its own
    `esp-advance.prom` at every run, success or not (`regalia_esp_advance_ok`, the anchor as it reads it, and
    `regalia_esp_boot_renderable`): `RegaliaEspAdvanceFailing` and `RegaliaNextBootNeedsRecoveryKey` do not depend
    on sync telling the truth. A compromised sync that stops publishing altogether is not seen on that node
    (regalia-esp-advance never runs, its last `ok` stays 1, and sync's own file can say anything); it is seen
    ACROSS the nodes: `RegaliaMembershipBehindFleet` and `RegaliaAnchorBehindFleet` (the root's reading of the
    anchor, so a sync that writes its peers' epoch does not hide it) warn when a node stays 30 minutes below
    the highest epoch its peers hold, compared within one scrape job (one cluster); the anchor rule compares
    root-read anchors on both sides, so no peer's sync can make the honest nodes fire. A node whose sync or
    ESP advance writes no file at all has no series here: the `*MetricsMissing` rules cover it. A retired or
    revoked node lags by design: take it out of the scrape. **What the operator does:** read
    `journalctl -u regalia-esp-advance`, fix the cause (mount the ESP, free space), then
    `systemctl start regalia-esp-advance`; check that `regalia-node check` shows `anchor` equal to `epoch`.
    `update.py apply` refuses to reboot a node in that state, and one whose chain the initrd could not render
    (the next boot would ask for the recovery key).
  - Each run is recorded in its own hash-chained trail (`/var/log/regalia-esp-advance/esp-advances.jsonl`,
    `trails.py`, shipped by `regalia-audit-ship@esp-advances` through the group `regalia-audit-esp-advances`):
    an `esp-advance-requested` line (epoch, manifest digest, the chain's SHA-256, whether the ESP is to be
    rewritten, whether the next boot renders) BEFORE the ESP or the anchor changes, so a trail that cannot be
    written changes nothing; an ALLOW line with the same facts after the anchor is checked; and a DENY line, best
    effort, for a refusal. A crash between the two leaves a request with no outcome ("may or may not have moved;
    the next run says"), never an ALLOW for a move that did not happen. Every run writes its pair, a run that
    finds the ESP and the anchor already there included (one at each boot and each path trigger). A run systemd
    refuses before it starts (`/efi` not mounted) writes no line: the unit's failure and the alerts say it.
    `--esp-trail` names another file (the three-node fixture gives each node its own).
  - The anchor's run-time writer lock is its own (`/run/regalia-esp-advance/highwater.lock`). Enrolment and
    `reanchor.py`, run by hand, take a different lock, so do not run them while the node's units run.
  - A first enrolment writes the ESP before it defines the anchor, the site document first and synced (regalia-kms-u3zp).
    After a crash or a refusal the next boot is the pre-genesis boot (no site document yet) or asks for the recovery
    key, as every boot does until `enrol paths` is done; one short window is left (LIMITATIONS.md). Run the same `enrol
    commit` again: it resumes from its journal, but refuses an anchor or a counter that a crash left half defined; the
    host still boots with the recovery key. On a TPM that already holds an anchor, the ESP is written after that step.
  - Proven by unit tests (`tests/test_baremetal_esp_advance.py`, `test_baremetal_store_anchors.py`), under a
    real systemd (`e2e/node-units-systemd.py` step 7, on a plain `/efi` directory and not a FAT partition), and
    by QEMU boots of the three ESP/anchor orders (boots 10-12). Those boots write the ESP with the test's own
    code, not with the service, and no physical host has run it.

  **The rootfs site configuration must be this boot's site** (`regalia-site-check`, #615). The initrd builds
  the boot tunnel from the measured site document on the ESP (`loader/credentials/regalia.site.cred`, PCR 12);
  `regalia-wg-apply` builds the tunnels from `/etc/regalia`'s site configuration (node.json's `site`). A node's
  move rewrites only the ESP's document, so a rootfs file left from the old site would bring up the old site's
  tunnels. `regalia-site-check.service`, a oneshot at boot that `regalia-wg-apply` `Requires=` and starts
  `After=`, compares every key the two hold (`node.site_compared()`: `host_ipv4` and `boot_mesh` today) and
  refuses on any difference, and when the document is missing or unreadable (bound with no `-`, so a missing
  one fails the unit at setup). It also refuses, by name, a site configuration whose NTS servers' names cannot be
  resolved: no `outbound` `dns` entry, or none for `tcp` port 53 beside it (`sitecfg.resolver`, regalia-kms-r1s.14). Either way the tunnels stay down. Its result is kept for the boot, through the
  ESP's idle unmount: the unit `Wants=` `efi.mount`, never `Requires=` it, so the automount's stop does not
  clear it and wg-apply's later runs never re-run it against a document a site-advance wrote since
  (regalia-kms-bcw); a failed or missing mount still fails it at setup, by the document's path.
  - Seen as `RegaliaSiteMismatch` (`regalia_site_check_ok == 0`: it ran and refused) or
    `RegaliaSiteCheckMetricsMissing` (no `site-check.prom` since boot: it never ran). Both are `warning` for now.
  - **Recovering a refused node**, at its console or the iLO's (2a; the tunnels are down, the host is not; a production
    host has no sshd, q-20):
    `journalctl -u regalia-site-check` names the differing keys and both files. After a move, the ESP's
    document is the new site's: replace `/etc/regalia`'s site configuration with the new site's (the move
    sheet's). Then refresh the three files `enrol commit` rendered once from the old site — `resolv.conf`,
    `chrony.conf` (`/etc/chrony/regalia.conf`), and `node.json`'s `time_servers` (enrol's `commit` never
    overwrites a configuration file, and no unit re-renders them, so chronyd and `regalia-authtime` would go on
    using the old site's DNS and NTS servers). Run `enrol rerender-site` against the new site file (`SITE` is
    the absolute path `node.json`'s `site` names):

    ```bash
    (cd /usr/lib/regalia-kms &&
        sudo python3 -Es -m deploy.baremetal.enrol rerender-site --site "$SITE") &&
        sudo systemctl restart chrony regalia-authtime regalia-site-check regalia-wg-apply
    ```

    It validates the new site with the same `sitecfg` checks as `enrol commit`, writes each file atomically at
    its `/var` name (`0644`, `root:root`), removes `/var/lib/regalia-etc/resolv.conf` for a site whose NTS
    servers are all addresses, and changes nothing when the site is refused (printing the reason and exiting
    non-zero so nothing is restarted). Then it restarts `chrony`, `regalia-authtime` (to pick up `node.json`'s
    refreshed `time_servers`), and the two site units.
    Never edit the ESP's document to match instead: it is measured, and the peers accept only a PCR 12 the root
    has approved.
  - Proven by unit tests (`tests/test_baremetal_site_check.py`) and under a real systemd
    (`e2e/node-units-systemd.py` section 3b: accept, refuse, a missing document at setup, and the recovery;
    section 3c: the result kept through an idle unmount of an automounted `/efi`, a `Requires=efi.mount` mutant
    failing that check, and a failed or missing mount failing at setup).
    No physical host has run it.

  **Nothing in the initrd acts on a credential by name.** The image's command line (signed, in PCR 11)
  carries `systemd.import_credentials=no`: systemd imports no credential from any source, not the ESP,
  not SMBIOS type 11 or QEMU's fw_cfg (which nothing the peers attest measures), not the command line.
  The stub still unpacks the ESP's files into the initrd at `/.extra/global_credentials/`, and the
  units read exactly their three by fixed paths there: the two sealed ones decrypted by systemd (a
  plain one is refused), and the site document as data (the render's). A missing file keeps its unit from starting, and the
  console asks for the recovery key (within seconds in the boot test). Second layer, for an image built
  without that switch: the dracut module leaves out systemd-debug-generator (which makes units and
  drop-ins from credentials) and resets `ImportCredential=` for the tmpfiles, sysctl, journald,
  sysusers, udev rule-credential and systemd-cryptsetup services (the last imports `cryptsetup.*`: a
  planted passphrase would be tried before anyone is asked). It is partial: fstab-generator
  (`fstab.extra`; it mounts the root), the network generator and PID 1 itself are covered by the
  first layer only. A PE addon on the ESP could add a command line (systemd-stub appends it, and only
  PCR 12 changes); with Secure Boot on, the stub loads only addons signed by a key in db, and the
  peers refuse any changed PCR 12, so it gains no contribution. `uki.py build` refuses an image
  whose command line lacks the switch. The boot test reads systemd's own message ("systemd.import_credentials=no
  is set") from the booted journal, and passes an extra unit through SMBIOS that is never started.
  The machine that builds the image needs no `/etc/regalia`, and the module takes nothing from it.

  **What the unlock client erases, and what it cannot (#221).** For the whole initrd phase the client
  holds the local half (32 bytes), the boot session's RSA-3072 private key, and, once a peer has
  answered, the volume's key. All three are byte slices, never strings. As soon as the boot's one
  response is used, the client zeroes the local half and the private key's numbers and drops every
  reference to the key; it keeps only the volume's key, for any later asker in this boot. When systemd
  stops it at switch-root, or the volume opens, it zeroes the volume's key too. **What this cannot do:** Go's `crypto/rsa` keeps its own internal copy of the private key,
  which no program can reach (an independent read decrypted with it after the zeroing); the garbage
  collector moves and frees memory without clearing it; and slices copied by the runtime or the
  standard library are not tracked. That is why the image's signed command line also carries
  `init_on_free=1 init_on_alloc=1` (required by `uki.py build`): the kernel zeroes every page when it is
  freed and when it is handed out, so nothing the client held survives the process in memory the booted
  system can reuse. The boot test checks the kernel's own boot message ("mem auto-init: … heap
  alloc:on, heap free:on"), since a kernel built without the options would ignore the words. The client
  does not mlock its memory: its unit has no capabilities, so locking is bounded by RLIMIT_MEMLOCK (8 MiB),
  which a Go process exceeds, and granting CAP_IPC_LOCK would widen the unit for a client that holds no
  swap-backed memory in the initrd. The volume key also lives, by design, in dm-crypt in the kernel and
  briefly in systemd-cryptsetup.

  **A failed unlock reboots; it never offers a shell.** `uki.py build` also requires `rd.shell=0` and
  `rd.emergency=reboot`, refuses dracut's older `rdshell` and `rdbreak`, and refuses an initrd fragment
  under `etc/cmdline.d` that says otherwise (#242). A boot whose unlock the peers refuse, as they refuse
  a retired image's, would otherwise reach dracut's emergency shell, and a shell in the initrd can
  extend PCR 11 by hand to the booted phase. The root device's wait must not time out into that
  emergency path while the recovery-key prompt is up; that timeout is set on the root's own entry
  (#70), not as systemd's default device timeout, which the booted system would apply to every device.
  The boot test shows both: no shell on a refused unlock, and the prompt still taking the recovery key
  after 150 s with no peer (boot 8), as the client does once the peers come back (boot 9).

  **The ESP is a channel into the initrd, and PCR 12 is what judges it.** Whoever can write the
  ESP can add credentials of their own, and systemd in the initrd consumes some by name: a unit or a
  drop-in (`systemd.extra-unit.*`, `systemd.unit-dropin.*`), tmpfiles, sysctl and fstab lines. Sealed to
  this machine's TPM with an empty PCR policy, which needs only the TPM's public storage key, such a
  credential decrypts, and a drop-in on the unit that opens the disk could print the volume key, while
  PCR 11 is unchanged and the peers answer. This is systemd-stub's behaviour with or without the files
  here. What catches it is PCR 12: every credential is measured into it, so **the peers must attest PCR
  12 in the initrd phase**, against the value the node's credentials give: `espcreds.pcr12(files)`,
  the stub's own computation (one extend with the SHA-256 of a cpio archive of the files, sorted by
  name), shown equal to a real boot's. The boot test's peers do; a planted credential is refused.
  **Not every credential channel is measured**: SMBIOS type 11 strings and QEMU's fw_cfg reach PCR 1
  at most, through the firmware, which no peer attests. That is why systemd imports none (above); the
  boot test passes a unit drop-in through SMBIOS and it is not acted on.
  OPEN for production: the measurement set's PCR 12 per node, computed by a tool from the node's
  credentials (#66, d9), and the split decided on #66 (membership-derived data signed and verified in
  the initrd, B3).
  The image must be built with `dracut --no-hostonly --no-hostonly-cmdline` (the module refuses
  hostonly mode, which copies the build machine's identity and crypt settings into the image). The
  ruleset credential may hold only `table inet regalia_boot` and include no file; `down` flushes every
  table.
- **Shown on a real boot** (`e2e/unlock-boot-qemu.sh`: a Debian 13 guest in QEMU under UEFI (OVMF)
  with a software TPM, MEASURED BOOT of a unified kernel image built and signed by
  `deploy/baremetal/uki.py` with test keys, its disk an ESP and the LUKS2 partition, the peers reached
  over WireGuard):
  - enrolment: with no credential on the ESP the client gives nothing, the console asks "Please enter
    recovery key for disk regalia-root (root)", and the key opens the volume; the running guest seals
    the two boot credentials to its own TPM, to PCR 7 and to the image's initrd-phase signature of PCR
    11; its PCR 11 is the build record's booted-phase value, and its PCR 12 is zero;
  - unattended: systemd-stub passes the three credentials from the ESP, the render verifies the chain
    against the guest TPM's anchor and renders the boot configuration, systemd unseals the two sealed
    ones in the initrd, the boot mesh comes up, a peer verifies the guest's quote of PCR 7, PCR 11
    (the record's initrd-phase value) and PCR 12, gives its half, and the root volume opens with
    nobody typing anything (about five seconds after the kernel started, in the runs so far); the
    booted PCR 12 is exactly what `deploy/baremetal/espcreds.py` computes from the ESP's files, and
    nothing moves it after the initrd; after switch-root the boot interface, its ruleset and its
    addresses are gone and the link is down;
  - a forked chain (#66 B3): another epoch 1, validly signed by the root the image trusts, in place of
    the one the TPM anchored: the render refuses it (CONFLICT), no peer is asked, and the console takes
    the recovery key; PCR 12 is unchanged, so it is the anchor alone that refuses it;
  - a planted credential: one more file on the ESP (a unit drop-in for the unlock client, an extra
    unit, a tmpfiles line) changes PCR 12, and both peers refuse the quote, so the console asks;
  - no peer for 150 s, past the backoff's cap: the console, up from the start, still takes the
    recovery key, and nothing ended in a shell;
  - the peers back after 150 s: nobody types anything, and the host unlocks by itself.
  NOT shown: Secure Boot (OVMF runs with no enrolled keys, so nothing checks the image's signature
  and PCR 7 says so; kms#543 booted a signed UKI alone under OVMF with Secure Boot on and our
  certificate in db, not this guest), a network card that udev renames in the initrd (the
  guest's is `eth0`), and any physical machine.
- **Reviewing an image.** What opens the root volume is decided inside the initrd, and the running host
  keeps no record of it: after switch-root the unit that opened the volume is no longer loaded (seen
  in the boot test). `/etc/crypttab` on the root is only what the initrd was built from, if it was
  rebuilt since the last edit. So it is checked on the image, before the image is approved:
  ```sh
  lsinitrd IMAGE | grep -E 'regalia|etc/crypttab|etc/cmdline\.d|usr/bin/(wg|nft)$'   # what it holds
  lsinitrd -f etc/crypttab IMAGE | grep -v '^#'   # prints nothing: no active entry
  lsinitrd IMAGE | grep regalia-cryptsetup-generator   # a link to /usr/bin/regalia-unlock
  ```
  No file under `etc/cmdline.d` may configure LUKS (`rd.luks.*`), no crypttab entry may name
  the root volume, and nothing may be under `etc/regalia`.
- **Enrolment** is an operator step between two running hosts; the recovery key authorizes adding the
  keyslot. Order: enrol the recovery key, enrol both peer paths, reboot once and see a peer unlock the
  disk, and only then wipe the TPM-only keyslot (`systemd-cryptenroll --wipe-slot=tpm2`).
- **`unlock.judge_tokens`** judges the LUKS2 header for the probe: one path per expected peer, each with
  a keyslot of its own, and no `systemd-tpm2` token left.

**A dependency this adds.** A peer helps only while it holds a live heartbeat (#69), signed by two of {the
nodes, the owner} (#199). If no two of them can sign for longer than a heartbeat lives, a host that
reboots stays locked until someone types its recovery key, or the owner co-signs a heartbeat at a node's
console (`owner.py beat`, at most an hour). `regalia-node.rules.yml` alerts while heartbeats run out.

**The boot mesh (#66).** Unlock requests travel over WireGuard, and the network decides who can reach
a peer's unlock port at all (`deploy/baremetal/bootnet.py`, proven in network namespaces by
`e2e/wg-boot-netns.sh`):

- The site config's `boot_mesh` says where the nodes are (their addresses outside and inside the
  tunnel, the two ports). Which keys are WireGuard peers comes from the signed manifest only: a node
  that may no longer be unlocked leaves every peer's list with the manifest that says so.
- The booting node, in its initrd: interface `wg-boot` with its WG-BOOT key, and a default-deny ruleset
  that lets out WireGuard to the peers' declared addresses and the unlock port inside the tunnel.
- The running peer: interface `wg-unlock` with its WG-SERVICE key. The host firewall of section 3
  gains two openings: WireGuard from the peers' declared addresses only, and the unlock port inside the
  tunnel only. There is no SSH and no KMS port inside the tunnel.
- A valid key at an undeclared address gets no answer: that is the stolen server powered on elsewhere.
- **WG-BOOT is a transport identity, never an authorization.** Its key is sealed like the local half
  (PCR 7 and the signed PCR 11 policy), so a retired but signed image still brings the tunnel up. It is
  refused at attestation, by the peer, against current measurements.
- A WireGuard configuration is applied with its private key added in memory (`bootnet.with_key`),
  never without it: `wg syncconf` with a file that has no key unsets the interface's key.

**The service mesh (#80).** The running services of the three nodes talk over a second WireGuard
interface, `wg-svc` (the site config's `service_mesh`; it needs a `boot_mesh`, whose node ID and
underlay addresses it uses). Inside it every address is derived from a node's WireGuard key, in one
fixed prefix (`sitecfg.SERVICE_PREFIX`), so the site config names none of them. The host firewall gains,
and only with a `service_mesh`:

- WireGuard (its UDP port) with the peers' declared addresses, and nobody else's;
- the sync port inside the tunnel, only between addresses of that prefix, in both directions;
- **nothing else on that interface**, IPv4 or IPv6, in or out: the rule that drops the rest of the
  interface comes before every zone rule, so a zone's address inside the tunnel opens nothing.

It is the only IPv6 the host carries. Proven by behaviour, with real WireGuard, in section 5 of
`e2e/baremetal-firewall-netns.sh`: a source outside the prefix, another port, the sync port on the
wire, a client-zone address inside the tunnel, and a valid key at an undeclared address each get
nothing.

Not there yet, so **nothing here is to be run on a KMS host**: measured boot with a unified kernel
image (a changed or retired initrd refused on a real boot), the commands an operator types to enrol a
host and to write the ESP credentials after each manifest, the long-running peer process, and every run on
a physical TPM, a DL360 (#65) or the real datacenter networks. Sections 3 to 5 above still describe
the single-site baseline (initramfs-tools, TPM-only crypttab); they change when this is commissioned.

## 8. The node's running services (three-site, #80): not commissioned yet

Six systemd units in `deploy/baremetal/units/`, all run from one configuration, `/etc/regalia/node.json`
(`deploy/baremetal/node.py`; schema `regalia.node/v1`, every field required but `owner_bundle_key`, below):

**On the verity-`/usr` image there is nothing to enable** (regalia-kms-r1s.8). The image enables these units, with
`regalia-site-check`, `regalia-esp-advance` and `regalia-etcd`, under `/usr` (`image/units-enabled.txt`,
`[per-host]`), each gated on `/etc/regalia/node.json` (`units/<unit>.d/per-host.conf`), which enrolment's commit
writes on /var: before enrolment they are skipped, and from the next boot on they start, every boot. An operator's
`systemctl enable` would be gone at the next boot (`/etc` is made from the image), and no step here uses one.

| Unit | Runs as | Privilege | Does |
|---|---|---|---|
| `regalia-authtime` | root | none, no network | asks chrony every 15 s whether time is authenticated; writes `/run/regalia/authtime.json` |
| `regalia-wg-apply` (+ `.path`) | root | `CAP_NET_ADMIN` | makes `wg-svc` and `wg-unlock` what the current manifest says, reads them back, brings them up only then; re-run whenever the published chain changes |
| `regalia-boot-session` | root | none, no network, no device; a oneshot | on a boot where the unlock client presented no session (recovery key), makes one and writes the pair in `/run/regalia` |
| `regalia-admission` | `regalia-admission` (#191) | none; the TPM through `tss`; IPv6 to the tunnel prefix only | holds the runtime lease, asking peers over the tunnel; writes `/run/regalia/admission/admission.json`, its own directory and nothing else. Its trail (`admission_log_dir/audit.jsonl`, `/var/log/regalia-admission`, a directory of its own so that its state directory is 0700, #340, #349) holds each renewal (`admission-renew`: the issuing peer; a refusal whole the first time of its kind, then counted, one line a minute at most, so a node cut off writes tens of lines a day; attempts back off from 2 s doubling to 10 s while they fail (`admission.RETRY_FIRST`, `RETRY_MAX`)) and each change between serving and not (`admission-serving`, with the reason): it serves only once that change is recorded, and stops serving at once, recording after (a failed record is logged loudly and tried again) |
| `regalia-sync` | `regalia-sync` | none; the TPM through `tss` | answers peers and booting nodes, pulls manifests and heartbeats, keeps the membership store (never moving the TPM anchor), runs the heartbeat watch |
| `regalia-esp-advance` (+ `.path`) | root | none, no network; the TPM through `tss`; writes `/efi` only | on each new published chain: writes it to the ESP (`EFI/regalia/membership.json`), then moves the TPM anchor to it (§7, #66 B3) |

- **`owner_bundle_key`, the one optional field** of `node.json`: the public half of the owner's Ed25519 bundle key, 64 lowercase
  hex. That key countersigns a peer's exported chain for `recover` and `reanchor` (MEMBERSHIP-RECOVERY.md); it must not be
  the root key.
  - **Not in `node.example.json`**, so that no node is enrolled with a key that is not its owner's. JSON has no comments, and any
    other field is refused, so the note is here.
  - **Set it at enrolment:** add it to a copy of the example and give that copy to `enrol commit --example`. Enrolment copies it
    into `node.json`; it does not ask for it, and does not say when it is missing.
  - **Without it** the services run as before, but the node takes no bundle: `recover` and `reanchor` refuse every one.
  - **On a node already enrolled** it is a change of `/etc/regalia/node.json`, made ahead of time and never during a recovery.
    `enrol rerender-site` keeps it.
- **One writer of the membership chain.** `regalia-sync` owns the store and publishes the verified chain
  (`/var/lib/regalia-sync/chain.json`, 0644). The other services (wg-apply, admission) verify that copy
  themselves against the root key and the TPM anchor: a `regalia-sync` that withholds or rolls back makes them refuse, so the node
  stops serving rather than serving under an old manifest.
- **The boot session** comes from the unlock client (`/run/regalia/boot-session` and `.pub`, #67); on a
  boot that opened the disk with the recovery key, `regalia-boot-session` (root) makes one and writes the
  pair, before `regalia-admission` starts (`Requires=`). `regalia-admission` only reads it: it cannot write
  root's `/run/regalia`, and the daemon accepts the session only from root.
  Edge cases from the unlock side: an unwritable `/run` at the first quote followed by a client restart in
  the same boot can leave a record one peer does not hold until the next boot; a kexec always ends at the
  recovery prompt.
- `/run/regalia` is created by `regalia.tmpfiles.conf` when the unlock client did not run, and so is
  `/run/regalia/admission` (`regalia-admission`'s, 0755); neither is any unit's `RuntimeDirectory=`
  (systemd would remove it when that unit stops: the boot session, or the last admission file, which must
  stand until it runs out by itself). The two users come from `regalia.sysusers.conf`.
- Each unit's sandbox is pinned by `tests/test_baremetal_units.py`, including systemd's own
  `systemd-analyze verify` and an offline exposure score of at most 3.0.

**Provisioning a node (#190), PARTLY BUILT: `python3 -Es -m deploy.baremetal.enrol`.** Two phases, as root at
the console; every step is journalled in `/var/lib/regalia-enrol` (root, 0700), and a rerun resumes,
removing only what it can prove it made.
- `init --node-id X --system-pub PEM` makes the EK and AK in the TPM, the signing key (#199: at 0x81010003,
  usable only under PolicyAuthorize of the system-phase PCR key, `signkey.py`) with the AK's certification of
  it, the WG-SERVICE key (`/etc/regalia/wg-service.key`, 0600) and the WG-BOOT key, and writes the identity
  bundle (public values) for the manifest ceremony.
- The root's side, on its own machine and without a TPM, in three steps:
  - `challenge --bundle B --out CRED --keep KEEP` makes a credential to the bundle's EK and AK Name. KEEP holds only
    the secret's SHA-256.
  - `activate --credential CRED --out ACTIVATION`, run as root on the node, writes the secret its TPM releases
    and, with it, the AK's quote of PCRs 7 and 11 over the node's identity fields (its bundle.json: both
    WireGuard keys, the signing key, the token serials, the SSH host key), bound to this challenge by the secret's
    SHA-256 (#399). Only the TPM that holds that EK and that AK can release the secret, which proves the AK is the
    EK's; the quote then says every other field is what that TPM's node stated now, on the image it booted. The
    activation holds no lasting secret: the answer opens this one challenge only.
  - `entry --bundle B --system-pub PEM --keep KEEP --activation ACTIVATION` checks the answer, the EK and AK Names
    from their public areas, the signing key certified by that AK (with the attributes and policy of the root's
    own system-phase key), and the identity quote over the bundle's own fields. Only then does it print the
    node's identity fields as a v4 manifest entry carries them, and the PCR 7 and 11 values quoted.
  - `manifest propose --genesis --topology single-node|multi-node` (required, never inferred from the node count;
    regalia-kms-dx7.2) takes each node as `--node BUNDLE KEEP ACTIVATION` (no entry file in between)
    and runs the same checks, then JUDGES each node's quoted PCR 11 against the genesis measurements' system-phase
    value (PCR 7 too where they give it, else the nodes must agree). Enrolment on an image the measurements do not
    list, a bench image included, is therefore refused at the genesis: enrol on the reviewed production image.
- `ownerauth` (#242 step C), after `init` and before `commit`: `gpg --decrypt ownerauth-X.yk.gpg | enrol ownerauth
  --node-id X --root-key ROOT --record ownerauth.record.json` sets the TPM's owner authorization to this node's
  value from the ceremony's envelope (regalia-ceremony#111). **Custody** (owner, 2026-10-05, #242): two independent
  paths. Day to day, `.yk.gpg`, to the owner pair's decryption keys (ADR-0002 D30.7, regalia#568). Break-glass, one binary SOPS file per node
  (`ownerauth-X.bg.sops`), encrypted to the post-quantum "ownerauth-recovery" age identity that offline-keys keeps
  in its D28 key map under the platform SLIP-39 shares (no server holds the value or that key). On the signing
  laptop (regalia-ceremony#111):
  `python3 -Es offline-keys.py open-recovery-identity --sealed offline-keys.sealed.json --out /dev/shm/ownerauth-recovery.key`
  (k offline shares on standard input, then Ctrl-D; it writes a NEW mode-0600 file on a RAM filesystem), then
  `SOPS_AGE_KEY_FILE=/dev/shm/ownerauth-recovery.key sops decrypt --input-type binary --output-type binary ownerauth-X.bg.sops | sudo ...`,
  then `shred -u -- /dev/shm/ownerauth-recovery.key`. On a disk, removing a file does not destroy it. On the laptop
  offline-keys can also check a decrypted value without regalia-kms:
  `... | python3 -Es offline-keys.py ownerauth-check --record ownerauth.record.json --node X --sealed offline-keys.sealed.json`.
  It refuses a record that is not signed by the sealed set's own root (regalia-ceremony#133). The ceremony's drill
  checks every node. It must be a binary SOPS file, not a YAML map: `sops decrypt --extract` drops the newline
  that the value's form requires (measured with sops 3.13.1). The drill, at the ceremony rehearsal, checks a
  decrypted value with no TPM: `... | python3 -Es -m deploy.baremetal.ownerauth check --node-id X --root-key ROOT
  --record ownerauth.record.json`. ROOT is the network's pinned root, from a node's node.json or the root card's
  printed fingerprint, never from the record or the folder it came in. The value comes on standard input only. It is checked against the record verified under the
  pinned root BEFORE the TPM is touched (`deploy/baremetal/ownerauth.py`), and it is never written to disk. Every
  owner-authorized TPM call then gets it through one channel: a sealed in-memory file descriptor, never the command
  line (readable through /proc by root while the call runs). It sets the authorization from EMPTY only: a TPM whose owner authorization is already set is refused, never
  overwritten. `--check` changes nothing and proves, in one call, that the TPM's value is this envelope's.
  It also refuses while systemd's storage root key (0x81000001) is not persistent: systemd-tpm2-setup makes it at
  boot, and once the owner authorization is set systemd can no longer create it.
  From then on every tool that makes an owner-authorized call takes the value the same way (#242 C2):
  `gpg --decrypt ownerauth-X.yk.gpg | sudo <tool> ... --ownerauth ownerauth.record.json`, for `enrol commit`,
  `reanchor` and `recount`, and `seal-hsm-pin.sh --init-import-key --ownerauth-stdin`. The value always comes on
  standard input, never on another descriptor: sudo closes every one above 2. What the operator types (commit's
  root fingerprint, the reanchor and recount phrases) is then read from the terminal itself. With a lab chain (v1–v3)
  `commit` hands the value to its regalia-sync steps through an inherited sealed memfd (runuser keeps it); under v4
  it hands them nothing and makes the owner's definitions itself (#419, below). Under v4 `commit` refuses unless
  the TPM's owner and lockout authorizations are both set and the value is given.
  **Current limitations:**
  - `init` takes no owner authorization; it runs before `ownerauth`.
  - `enrol commit` under v4 with an owner authorization set by `enrol ownerauth` runs on swtpm (`InitOnSwtpm`,
    #420), but its regalia-sync steps run in-process there, not through `runuser` as that user (that needs root and
    the user: a CI e2e), and its heartbeat probe is a stand-in that finds no source.
  - Under v4, commit makes every owner-authorized definition itself, as root (#419): the anchor and the signing
    counter before its regalia-sync step, which then commits by policy with no owner authorization, and the
    heartbeat counter after that step's probe. The probe only fetches the sources' heartbeats; root verifies them
    and defines the counter one below the highest, so the node is fresh at its sync's first pull, not at once. With a
    lab chain (v1–v3) the value is still handed to the regalia-sync steps (a memfd), as before.
  - `seal-hsm-pin.sh` passes the value to tpm2-tools as a file in a root-only directory on /run (tmpfs), removed on
    exit. A run killed outright leaves it until reboot. The script doesn't check it against the record: a wrong
    value is refused by the TPM.
  - **Rotation**, as regalia-ceremony#137 prints it for each node:
    `cd /usr/lib/regalia-kms && (gpg --decrypt <current set>/ownerauth-X.yk.gpg; gpg --decrypt ownerauth-X.yk.gpg) | sudo python3 -Es -m deploy.baremetal.enrol ownerauth --rotate-from <current set>/ownerauth.record.json --record ownerauth.record.json --node-id X --root-key ROOT`.
    Standard input carries the CURRENT value, then the NEW one (the `cd` is the units' WorkingDirectory, which `-m`
    needs to find the package). A node set before the node held its record runs `--check --adopt --record <current
    set>/ownerauth.record.json` once first, with the current value on standard input. Both are checked
    against their records under the pinned root before the TPM is touched. The new record must be strictly later
    (`at`; both are root-signed): a rotation never goes back to an older record, whose envelopes retired or lost cards
    may open (regalia-kms-51). The change is one `tpm2_changeauth` in a session salted to the enrolled EK, where the
    current value authorizes (never sent) and the new one is the encrypted parameter; then the new value is proven.
    A rerun after a stop is idempotent. The ceremony's rotation run, with fresh values and envelopes to the current
    owner cards only, is regalia-ceremony#135 (rc#137, its step t, in review). Measured on swtpm.
    The node remembers which record it is on (`/var/lib/regalia-enrol/ownerauth.json`, root's 0600: the record's
    SHA-256, written by set and rotate once the TPM answers). A rotation from another record is refused before the TPM.
    A node set up before this records its current one with `enrol ownerauth --check --adopt`, one way and only after
    the TPM answered to it. The rotation's one call that a wrong value would make a dictionary-attack strike (the
    changeauth in the EK-salted session) is made only after the current value is proven, and only with `min(3, max)`
    tries left: at the maximum the node's DA-protected keys lock out until `LOCKOUT_RECOVERY`.
  - On the TPM bus (measured on swtpm, #414): owner calls are authorized in HMAC sessions that tpm2-tools opens
    itself, so the value is never sent. Setting it (changeauth's new value is a parameter) goes in a session salted
    to the EK `enrol init` recorded, with parameter encryption. The EK's Name is checked first (`--enrol-dir`), so a
    key substituted on the bus is refused. The proof is an owner `createprimary`, which sends no value. Residual:
    those automatic sessions are unsalted, so an owner call's own parameters (NV attributes and policies, record
    epochs and digests) cross in clear. None of them is secret.
- `check` verifies a root-signed manifest chain against this host and writes nothing.
- `commit` takes the chain, the root fingerprint typed by hand, the measurements document, the site
  configuration and the signed boot image (`--image --image-record --initrd-pub --system-pub
  --secure-boot-cert --esp`). It checks all of them before writing: the image goes through `uki.verify`, and
  its PCR 11 must be accepted for this node. Then it writes, in order:
  - `node.json` and the site configuration under `/etc/regalia`, and the measurements document into the
    node's store by digest (`<state_dir>/measurements/`, `regalia-sync`'s, #332);
  - on the ESP, the public files of `bootcreds.first_esp_files` (#271), the site document first, then the chain: only in
    `loader/credentials/` and `EFI/regalia/`, replaced when there already; a file it names as None is removed;
  - `regalia.unlock-local` and `regalia.wg-boot-key`, sealed to this TPM (PCR 7, and PCR 11 through the initrd key), in
    `loader/credentials`; then the `espcreds` record of every credential there: the PCR 12 the peers must expect;
  - the TPM anchor, the store and the signing counter, then the heartbeat counter (who defines them: #419, above);
    under single-node, last, the four files etcd starts on (section 9a). `enrol etcd` makes them on a host enrolled earlier.
  Each ESP file is synced before the next write or definition. On a TPM that already holds an anchor index the ESP comes last instead, from the anchored chain (`bootcreds.esp_files`).
  No directory on the way is followed through a link or is writable by others, and no sealed file is replaced.
  The initrd key is taken only from the root's chain: the approved set must name the image's signing
  keys (`"signing"`, #267), so a re-signed copy of an approved image is refused.
- `commit --replace OLD_ID` (#76): a host that replaces a node is enrolled only as the replacement typed.
  The manifest that first names it must retire `OLD_ID` and change nothing else (replacement's rules);
  without `--replace`, such a manifest is refused, and so is any other ID.
- The heartbeat counter starts at a heartbeat this node verifies from a peer, never at 0 on a running network.
  With a lab chain (v1–v3) that is `Freshness.accept_first` in the regalia-sync step. Under v4 (#419) root verifies
  the envelopes the step's probe fetched, counts only those live by authenticated time, and defines the counter at
  max(highest verified sequence − 1, 0), so the node's sync takes that heartbeat at its first pull.
  `--bootstrap` allows 0 only at epoch 1, when no reachable source holds a heartbeat. An existing counter is checked
  against the network (v4: adopted only as defined, `HighWater._as_defined`).
- **What stays on disk in the clear, and for how long.**
  - The WG-BOOT private key stays only until its sealed copy is on the ESP.
  - The local unlock contribution (`/var/lib/regalia-enrol/local.bin`, root 0600) stays until
    `enrol paths` has a path from every peer.
  - Both live on the root volume, which at enrolment is open with the recovery key: encrypted at rest,
    readable by root while the host runs. Host backups must exclude `/var/lib/regalia-enrol`.
  - Removal is a plain unlink. Overwriting first buys nothing on ext4 over an SSD with TRIM.
- **The ESP is written by root only** (it is root's and mounted by root). On FAT there is no link(2), so a
  sealed file is published by checking the target is absent and renaming onto it; that check assumes no
  other writer.

- `paths` (after `commit`, root, at the console; run again until it finishes):
  - the AKs go both ways, as `regalia-sync`, over the service tunnel. Each AK is checked against the
    manifest's `ak_name`, and the peer's TPM activates the credential;
  - then this node's LUKS path from every peer that may authorize. The node quotes over its boot session,
    and the quote binds a one-time enrolment key. The peer re-wraps the same secret on a rerun, and gives
    at most 3 wraps per boot session;
  - the recovery key is typed at the console: read from the controlling terminal with echo off, refused
    when standard input is not a terminal (never a pipe, a script, argv or the environment), and zeroed in
    its buffer once used (Python may hold copies it made; that much it cannot promise);
  - each path is journalled;
  - `local.bin` is removed only after every peer's path is journalled AND the LUKS header, read again,
    holds a live token from each (its keyslot present, over the local half this enrolment sealed). A path
    the journal holds but the header lost is asked for again. A peer that is down is named, and `local.bin`
    stays until a rerun completes. It is overwritten with zeros, synced and then unlinked; on an SSD the
    overwrite is best effort, and the root volume's encryption is what protects the freed blocks.
  The peers answer through `sync`'s enrolment operations (`enrolpeer.py`).
- **The enrolment record** (step 8), written by `paths` after the last path and before `local.bin` goes, to
  `/var/lib/regalia-enrol/enrolment.json`. It holds public values only: the manifest epoch and digest, the
  root fingerprint, the EK and AK, the WireGuard keys, the NV indices read back, the `espcreds` record (the
  PCR 12 the peers must expect), and the peers and paths. It is signed by the node's AK in a TPM quote whose
  qualifying data is the record's digest under its own label, so no session quote can stand in for it.
  An `enrol` event carrying its SHA-256 goes to the enrol trail (`/var/log/regalia/enrol.jsonl`, `trails.py`)
  first. To check it with no TPM, run
  `enrol verify-record --record F --manifest CHAIN --root-key K`.

### Shipping the audit trails (#278)

Every trail in `deploy/baremetal/trails.py`'s registry is hash-chained line by line and shipped to the
audit collector by one instance of `units/regalia-audit-ship@.service` per trail
(`cmd/regalia-audit-ship`, `internal/audit/trail.go`). **The image enables all of them**, one per trail in the registry,
with each trail's daily `regalia-audit-prune@<trail>.timer` (`image/units-enabled.txt`, `[per-host]`), gated on this
host's collector configuration, `/etc/regalia/audit-ship.env` (on /var; `units/regalia-audit-ship@.service.d/per-host.conf`):
nothing to enable, and nothing under `/etc/systemd/system`, which a verity host empties at every boot
(regalia-kms-r1s.8). Write the configuration (AUDIT-COLLECTOR.md, section 3, at its /var names under
`/var/lib/regalia-etc/regalia/`); from the next boot on every instance starts. To start them now:

```sh
systemctl start \
    regalia-audit-ship@admission \
    regalia-audit-ship@enrol \
    regalia-audit-ship@esp-advances \
    regalia-audit-ship@reanchor \
    regalia-audit-ship@recount \
    regalia-audit-ship@recovery-key \
    regalia-audit-ship@recovery-reconcile \
    regalia-audit-ship@survivor \
    regalia-audit-ship@sync \
    regalia-audit-ship@time \
    regalia-audit-ship@update
```

A node that ships only some of them raises `RegaliaAuditShipMetricsMissing` until the rest are running
(`tests/test_scrape_job_contract.py` holds this list to the registry).
Each line becomes one audit event on the stream `<site>.<trail>`.

The collector is an **external service** the owner chooses (#351). `AUDIT-COLLECTOR.md` is the contract it must
meet and what each node gives it. `regalia-audit-ship check` validates a node's endpoint configuration (and the
unit runs it before each start); `regalia-audit-ship conformance` checks a candidate service against the contract.
**Upgrading a site: the collector goes before the KMS** when an update brings the policy position (epic #40
`.1.2`). The KMS also refuses to start while the collector cannot be reached at startup. `AUDIT-COLLECTOR.md`,
section 3, has the order and the recovery.
- **No local state.** Each pass rebuilds the events from the file and goes on only if the collector's
  committed head is one of them. A file cut short, rewritten or removed under what was shipped raises an
  alarm in the collector's `alarms.jsonl`, and the instance exits 3. The unit does not restart it, and
  starting it by hand repeats the same check. Investigate first. Then restore the file from a backup
  (each shipped line's SHA-256 is in its event's detail, to check the copy against), and start the unit
  again.
- **Metrics** are in `/run/regalia-metrics/audit-ship/<trail>.prom` (the unit's `-metrics`, node_exporter's textfile
  directory, #305): lines, committed, backlog, tampered.
- **Its own user, no capability.** `regalia-audit-ship` (`units/regalia-audit-ship.sysusers.conf`) reads
  each trail through that trail's group only, given per instance by
  `units/regalia-audit-ship@<trail>.service.d/reader.conf`. Each service trail has a reader group of its own
  (`regalia-audit-sync`, `-admission`; #286). Its writer belongs to it and gives the trail that
  group, and its shipper belongs to it and to nothing of the writer's, so the shipper reads the trail and no
  other file the writer makes. The operator tools' trails use `regalia-audit`. Trails are 0640, and
  `/var/log/regalia` is root:regalia-audit 2750 (`trails.py` makes both so).
  The client key in `/etc/regalia/audit-ship/` is 0640 root:regalia-audit-ship.
- **Rotation.** A trail past 16 MiB is archived as `<trail>.<last seq>` (20 digits) and a new file begun.
  Its first line continues the chain (seq and prev), so the archives and the current file verify as one
  chain (`trails.py verify <trail>`), and a writer killed at any step of a rotation leaves it so. The
  shipper streams them in order, line by line, so a trail of any size ships after an outage.
- **Pruning only on the collector's signed word.** The collector, started with `-receipt-key` (Ed25519,
  root 0600, on its host; the operators' private secrets inventory), signs receipts. A receipt says "this collector holds, in
  this client's stream, at this position, this event and this line". It checks every trail event's
  content against the line hash it names (`regalia.trail/v2` carries the exact line), so a receipt is
  for the line itself. After each pass the shipper fetches a receipt for each archive the collector
  holds wholly, into `/var/lib/regalia-audit-ship/<trail>.head.json`. Each receipt also signs the
  collector's running digest of every line of the stream up to that one (the line chain), so a receipt
  for an archive's last line commits to every line before it.
  `regalia-audit-prune@<trail>.timer` (daily, as the trail directory's owner, no capability) removes an
  archive only if its receipt verifies against `/etc/regalia/audit-ship/collector-receipt.pub` (one
  key a line, so the collector's key can rotate with an overlap), names this host's client certificate
  and `<site>.<trail>`, names the position prune counts itself, and names the archive's last line on
  disk. A compromised shipper therefore cannot get a line removed that the collector does not hold.
  `<trail>.pruned` is written first; the shipper goes on from that marker and still checks the
  collector's head, and a marker ahead of the collector raises the tamper alarm. Without a receipt key
  nothing is pruned, and archives wait.
- **Rotating the audit client certificate (#291).** The collector keys a host's streams by its client
  certificate, so a new certificate takes them over only by a hand-over. Rotate **before** the old
  certificate's NotAfter (the collector checks it against the client CA), in this order:
  1. issue the new certificate;
  2. `regalia-audit-ship handover -collector … -old-cert … -old-key … -tls-cert <new> -tls-key <new>
     -server-ca …` (the old key signs, the new certificate presents it);
  3. swap `client.crt`/`client.key` and restart **every** `regalia-audit-ship@` instance at once.

  The streams, prune markers and receipts carry on; the old certificate is refused from then on (one
  403 alarm a pass from any instance still on it). A shipper started on the new certificate before the
  hand-over refuses to send ("hand-over pending"), and prune waits on a head file of the old one.
  **A 409 from `handover` means another certificate already took these streams: treat it as a
  compromise of the old key.** If the old key is lost: stop the collector, `regalia-audit-collector
  handover -state … -old <fingerprint> -new <fingerprint> -reason …`, start it again. If the new
  certificate shipped before its hand-over anyway (no head file to stop it), add
  `-discard-new-streams`: allowed only when its streams are a prefix of the old one's, moved to
  `discarded/`, kept. Every hand-over is a record in the collector's alarm log.

  **The KMS daemon's certificate is a client of the collector too.** The daemon ships its journal under its own TLS
  certificate (`tls_certificate_path`), so renewing that one needs the same hand-over, before the daemon starts with it.
  Without it the daemon refuses to start (`the client certificate changed`): AUDIT-COLLECTOR.md, 4.3.
- **Client-reported alarms are capped:** 20 an hour per client certificate. Past that the collector
  records one "alarm flood" alarm of its own and answers 429.

### Node metrics and alerts (#305)

Who scrapes them, and what that external service must provide and never receives: [MONITORING.md](MONITORING.md)
(#351).

Each service on a node writes a Prometheus textfile for **node_exporter's textfile collector**: no listener of
ours. The names live in one registry, `deploy/baremetal/metrics.py` (`METRICS`, the way `trails.py` lists the
trails), and `metrics.render()` refuses any series, label or value it does not list. Labels are enums and
values are numbers, never a key, a node secret or a peer's text: authtime's reason becomes a `cause` enum, and
the reason itself goes to the time trail.

| writer | file | series |
|---|---|---|
| `regalia-authtime` | `/run/regalia-metrics/authtime/authtime.prom` | `regalia_time_authenticated{cause}`, `regalia_chrony_latch_set` |
| `regalia-sync` | `/run/regalia-metrics/sync/heartbeat.prom`, `unlock.prom` | the heartbeat watch's `regalia_heartbeat_*`; the unlock listener's `regalia_unlock_refused_total{cause=rate\|connections}`, each refusal counted (the trail records the first of a window) |
| `regalia-admission` | `/run/regalia-metrics/admission/lease.prom` | `regalia_admission_serving`, `regalia_admission_lease_seconds_left`, `regalia_admission_recovery` |
| `regalia-audit-ship@<trail>` | `/run/regalia-metrics/audit-ship/<trail>.prom` | `regalia_audit_trail_*{trail}` |

- **Who can read the files.** Each directory is its writer's, group `regalia-metrics`, setgid, 2750
  (`regalia.tmpfiles.conf` and `regalia-audit-ship.tmpfiles.conf`). The directory is
  the control: nobody outside the group can reach a file in it. The Python writers make files 0640; the Go
  shipper makes them 0644. A host upgraded from before #305 keeps a stale
  `/var/lib/regalia-audit-ship/<trail>.prom` that nothing reads any more: remove it by its exact name.
  node_exporter is the group's only other member, through its unit
  (`units/prometheus-node-exporter.service.d/regalia.conf`: `SupplementaryGroups=regalia-metrics`, so the
  package keeps its own user), so it reads them all and writes none, and no writer can replace another's
  file. No two writers' files share a name.
- **When a directory is missing.** A unit's metrics directory is `-`-prefixed in its sandbox. A missing one
  never stops the service; the file's age raises the alert instead.

**node_exporter on a node.**
- **Package:** Debian's `prometheus-node-exporter`, 1.9 (it reads several textfile directories from one glob).
- **Configuration:** `/etc/default/prometheus-node-exporter` takes the line printed by
  `python3 -Es -m deploy.baremetal.metrics node-exporter-args /etc/regalia/site.json`. That listens on
  `host_ipv4:9100` only and reads `/run/regalia-metrics/*`.
- **TLS:** `/etc/regalia/node-exporter/web.yml` comes from `deploy/baremetal/node-exporter/web.yml`. It sets
  mutual TLS 1.3 and requires a client certificate from the monitoring CA (`monitoring-ca.pem`, beside the
  server's certificate and key).
- **Firewall:** `firewall.py` opens TCP 9100 from `monitoring_cidrs` only, the zone that already scrapes the
  KMS daemon's `/metrics`. The service mesh is not widened (decided on #305). The netns firewall e2e checks it
  is reachable from the monitoring zone and from no other.
- **Who scrapes it: an external monitoring service the owner chooses** (#351). No Prometheus runs on the nodes;
  that service scrapes node_exporter over this mutual TLS from its addresses, configured as `monitoring_cidrs`,
  and loads the rules file below.

**Alerts.**
- **Rules file:** `deploy/monitoring/regalia-node.rules.yml`. Load it beside `regalia-kms.rules.yml`, and
  scrape the nodes as job `regalia-node`. Each threshold is stated in the file's header.
- **Pages:** time not authenticated for a minute; the chrony latch set; the heartbeat under a quarter of its
  lifetime, or none usable; the node not serving for five minutes; a tampered audit trail; an expected file
  (`authtime.prom`, `heartbeat.prom`, `lease.prom`) absent for five minutes on a node that is scraped (`/run` is
  empty after a boot, so a writer that never wrote leaves no series for the other rules); node_exporter down.
- **Warnings:** the heartbeat held issued over two hours ago (its age, whatever its lifetime: at the production
  lifetime of 6 h, renewed every 15 min, that is eight missed renewals, an hour before "under half" would say it,
  #69); the heartbeat under half its lifetime (the half and quarter thresholds are relative to the heartbeat held,
  whose lifetime a manifest sets); an audit trail behind for fifteen minutes, or never shipped; unlock
  refusals; a textfile that stopped moving (two minutes, five for a shipper's); a textfile node_exporter cannot
  read (`node_textfile_scrape_error`).
- **Matching:** every rule comparing two series of a node matches on all their labels, never on `trail` alone.
- **Tests:** `tests/test_node_alert_firing.py` holds every rule to the registry and drives a fault at each one
  under `promtool test rules`. Each must fire, and stay silent when healthy.

### Heartbeats and revocations: the nodes' quorum (#199)

There is no authority host (ADR-0002 D28, #351; membership schema v4). `authority.py`, its units and the
site field `service_mesh.authority` are gone: a site file that still names one is refused.

- **Heartbeats** need two signatures from {node a, node b, node c, the owner} (the manifest's
  `heartbeat_signers`). Each node signs with its TPM signing key (`signkey.py`), usable only under the approved
  image's PCR policy, in the system phase (`regalia-sync.service` is ordered after `systemd-pcrphase.service`, which
  begins it); `beat.py` proposes one from each node every `beat_interval_s` (node.json, at least
  `heartbeat.MIN_INTERVAL_S`, 600 s) and the peers co-sign over sync. A node's highest signed sequence is its own TPM
  counter (`nv_signing`); the highest accepted is `nv_heartbeat`, which `recount.py` redefines when it is unusable (#244).
- **The hand recovery** when fewer than two nodes run: `python3 -Es -m deploy.baremetal.owner beat`, as root at
  the node's console. The node proposes and signs, the owner's YubiKey co-signs after the typed confirmation, and the
  heartbeat lives at most the manifest's `owner_heartbeat_lifetime_s` (one hour by the genesis default; a
  manifest may set it from 300 s up to `heartbeat_max_lifetime_s`).
- **Revocation and quarantine** (`revoke.py`) need one of the manifest's `revocation_signers` rules: two nodes,
  each from root at its own console (`propose`, then `cosign`, which shows the change and takes the typed epoch
  and digest before the TPM signs), or the owner alone, off the nodes (`export`, `owner.py sign-manifest` on the
  owner's machine, `import` on a node). Only QUARANTINED or REVOKED_STOLEN, nothing else; anything permissive
  is the root's. Nothing takes a revocation request from the network.
- **The owner's keys** are the YubiKey 5 approval keys (Ed25519, `owner_keys`), used through `p11sign.py`: the
  token chosen by serial and read in the session that logs in; a refused PIN latches, and only the tool's
  `clear-pin-latch` (manifest.py's) removes it, after the credential is fixed.
- **Time:** a node signs only under authenticated time (`authtime`, NTS-only chrony; fail closed, each
  transition on the time trail, #303).

## 9. Staging TEST genesis material (regalia-kms-223)

For a staging box only, never a production genesis. `deploy.baremetal` verifies the genesis records but does not
write them; regalia-ceremony's `offline-keys.py` writes them with the sealed offline root. A staging box under a TEST
root gets the same records from `deploy/baremetal/testgenesis.py`.

Start with a freshly installed staging node. Finish [firmware setup](#2-firmware-settings-rbsu--ilo),
including appending the TEST Secure Boot certificate to db, and [OS setup](#3-operating-system-debian-13),
including enrolling the LUKS recovery key and keeping its card at the console. Attach exactly one
SmartCard-HSM. Have an Ed25519 SSH host key in persistent storage for `enrol init`. This section is
for first bring-up. [Revocation and replacement (#76)](https://github.com/Digital-Frontier-LDA/regalia-kms/issues/76)
is the intended recovery for an epoch-1 single-node host that loses its disk. A surviving TPM
requires a retire/re-anchor step that has yet to be demonstrated (regalia-kms-s6fu).

### Verify the staging UKI before generation

On the build verifier, use the exact signed TEST UKI selected for staging and its build record. Set `UKI` and
`RECORD` to those files. Set `TEST_INITRD_PUB`, `TEST_SYSTEM_PUB` and `TEST_SB_CERT` to the trusted
public inputs from the staging build. On a Debian verifier, install `python3`, `python3-cryptography`,
`openssl`, `sbsigntool` (for `sbverify`), `zstd` and `lz4` (for those initrd formats).
Use the default initrd inventory. `enrol commit` re-reviews the image with that inventory and
has no override. From the approved checkout, run in Bash:

```bash
python3 -Es -m deploy.baremetal.uki verify --image "$UKI" --record "$RECORD" \
    --initrd-pub "$TEST_INITRD_PUB" --system-pub "$TEST_SYSTEM_PUB" \
    --secure-boot-cert "$TEST_SB_CERT" --print-record-sha256
```

Stop if verification fails. Keep the printed `Verified build record SHA-256` with the verification evidence.
On the owner machine, set `VERIFIED_RECORD_SHA256` to the 64-hex digest from that line.
It covers the exact bytes that the verifier parsed. Pass it as `--verified-record-sha256`, along with the same
UKI and record files. The generator checks both file bindings before reading the TEST root key.

### Prepare both TEST owner recipients

Use two TEST OpenPGP keys with usable encryption subkeys. Put both public keys in the dedicated TEST GnuPG home
used by `owner contribute`. Use `gpg --homedir "$TEST_ENCRYPT_HOME" --with-colons --with-fingerprint
--with-subkey-fingerprint --list-keys` to confirm that each encryption subkey fingerprint belongs to its supplied
primary. Use the full uppercase fingerprints. In a fresh private scratch directory, exercise the exact subkeys
from the contribution keyring. Independently decrypt the probe with each TEST decryption home, each holding only
its own decryption key:

```bash
CHECK=$(mktemp -d) &&
printf 'TEST recipient probe\n' > "$CHECK/probe.txt" &&
gpg --homedir "$TEST_ENCRYPT_HOME" --batch --trust-model always --encrypt \
    --recipient "${MAIN_SUBKEY}!" --recipient "${BACKUP_SUBKEY}!" \
    --output "$CHECK/probe.gpg" "$CHECK/probe.txt" &&
gpg --homedir "$TEST_MAIN_HOME" --decrypt --output "$CHECK/main.txt" "$CHECK/probe.gpg" &&
cmp "$CHECK/probe.txt" "$CHECK/main.txt" &&
gpg --homedir "$TEST_BACKUP_HOME" --decrypt --output "$CHECK/backup.txt" "$CHECK/probe.gpg" &&
cmp "$CHECK/probe.txt" "$CHECK/backup.txt"
```

Proceed only if the probe and both comparisons succeed. Pass the confirmed pairs in main, then backup order.

### Node identity

After adding the TEST certificate to db, select the installed signed staging UKI in the firmware boot menu
and boot it. At this commissioning boot, open LUKS with the recovery key at the console. Keep the node on
this boot through activation, PCR collection and commit. Choose `NODE`, the ID to use throughout, and set
`TEST_SYSTEM_PUB` to the absolute path of the staging system-phase PCR public key on the node. During
provisioning with `ssh-keygen`, place the Ed25519 host key and its public half at
`/var/lib/regalia-etc/ssh/ssh_host_ed25519_key{,.pub}` as specified in the
[persistent file inventory](image/etc-inventory.txt).

In the node console shell, initialize the node and make a private transfer directory:

```bash
NODE_XFER=$(mktemp -d) &&
(
    set -eu
    cd /usr/lib/regalia-kms
    sudo python3 -Es -m deploy.baremetal.enrol init --node-id "$NODE" --system-pub "$TEST_SYSTEM_PUB"
    sudo install -m 0600 -o "$(id -u)" /var/lib/regalia-enrol/bundle.json "$NODE_XFER/bundle.json"
)
```

Transfer `bundle.json` over the authenticated staging channel to a private directory on the owner machine.
Set `OWNER_XFER` to that directory's absolute path, and run from the approved owner checkout:

```bash
BUNDLE="$OWNER_XFER/bundle.json"
KEEP="$OWNER_XFER/challenge.keep.json"
python3 -Es -m deploy.baremetal.enrol challenge --bundle "$BUNDLE" \
    --out "$OWNER_XFER/challenge.credential" --keep "$KEEP"
```

Copy only `challenge.credential` back into `$NODE_XFER`. Keep `$KEEP` on the owner machine.
From the node's console:

```bash
(
    set -eu
    cd /usr/lib/regalia-kms
    sudo python3 -Es -m deploy.baremetal.enrol activate --credential "$NODE_XFER/challenge.credential" \
        --out /var/lib/regalia-enrol/activation.json
    sudo install -m 0600 -o "$(id -u)" /var/lib/regalia-enrol/activation.json "$NODE_XFER/activation.json"
)
```

`challenge` and `activate` refuse existing output files. For a new attempt choose new output names
and keep the bundle, kept challenge and activation from the same exchange.

On the node, read the SHA-256 PCRs of this same boot after the db change. This writes
`{"0":"<64 lowercase hex>",…,"7":"<64 lowercase hex>"}` without requiring a JSON tool on the node:

```bash
(
    set -euo pipefail
    umask 077
    {
        printf '{'
        for pcr in 0 1 2 3 4 5 6 7; do
            value=$(sudo cat "/sys/class/tpm/tpm0/pcr-sha256/$pcr" | tr '[:upper:]' '[:lower:]')
            [[ $value =~ ^[0-9a-f]{64}$ ]]
            if [ "$pcr" -ne 0 ]; then printf ','; fi
            printf '"%s":"%s"' "$pcr" "$value"
        done
        printf '}\n'
    } > "$NODE_XFER/PCRS.json"
)
```

If a read fails, discard the incomplete survey and repeat on the same boot. Transfer `activation.json` and
`PCRS.json` to `$OWNER_XFER`. On the owner machine, set `TEST_SYSTEM_PUB` to its own trusted copy of
the system PCR public key, then check the identity and extract the firmware version from the bundle:

```bash
ACTIVATION="$OWNER_XFER/activation.json"
PCRS="$OWNER_XFER/PCRS.json"
python3 -Es -m deploy.baremetal.enrol entry --bundle "$BUNDLE" --system-pub "$TEST_SYSTEM_PUB" \
    --keep "$KEEP" --activation "$ACTIVATION" &&
TPM_FIRMWARE_VERSION=$(jq -er '.tpm_firmware_version | select(test("^[0-9a-f]{16}$"))' "$BUNDLE")
```

### Generate the TEST bundle

First obtain the host's root LUKS2 UUID on the target machine in canonical lowercase form:

```bash
LUKS_UUID=$(cryptsetup luksUUID /dev/disk/by-partlabel/regalia-root | tr '[:upper:]' '[:lower:]')
```

Then run `testgenesis.py`:

    python3 -I /abs/path/to/checkout/deploy/baremetal/testgenesis.py --root-key HEX --root-pk8 TEST-root.pk8.pem --out DIR --node-id NODE \
        --site SITE --host-ipv4 ... --prefix N --gateway ... --nic-mac ... --boot-address ... \
        --owner-underlay ... --owner-address ... --client-cidr ... --monitoring-cidr ... --admin-cidr ... \
        --audit CIDR:tcp:PORT --outbound dns=ADDR/32:udp:53 --outbound dns-tcp=ADDR/32:tcp:53 --nts NAME=CIDR --nts NAME=CIDR \
        --uki "$UKI" --build-record "$RECORD" --verified-record-sha256 "$VERIFIED_RECORD_SHA256" \
        --pcrs "$PCRS" --tpm-firmware-version "$TPM_FIRMWARE_VERSION" --device "/dev/disk/by-uuid/$LUKS_UUID" \
        --owner-recipient "$MAIN_PRIMARY:$MAIN_SUBKEY" --owner-recipient "$BACKUP_PRIMARY:$BACKUP_SUBKEY"

Use the device path exactly as shown (`/dev/disk/by-uuid/<canonical lowercase uuid>`). `enrol commit` renders
that literal into `regalia.site.cred`, so another spelling for the same volume yields different measured bytes.
Use the same node ID as `enrol init`. It starts with a lowercase letter.

**Coordinated UKI (PCR 11) and `regalia.site.cred` (PCR 12) cutover for existing hosts**: the LUKS2-UUID UKI
(new PCR 11) strictly validates `regalia.site.cred`'s `device` as `/dev/disk/by-uuid/<canonical lowercase uuid>`
and refuses a legacy `PARTLABEL` credential (old PCR 12) with no label fallback; `node.py site-advance` likewise
preserves and strictly validates the existing `device` and does not migrate a legacy `PARTLABEL` credential.
Therefore the UKI and `regalia.site.cred` MUST change together on an existing host:

1. Obtain the host's lowercase LUKS2 UUID (`LUKS_UUID=$(cryptsetup luksUUID /dev/disk/by-partlabel/regalia-root | tr '[:upper:]' '[:lower:]')`).
2. Render the new `regalia.site.cred` with `"/dev/disk/by-uuid/$LUKS_UUID"` (via `bootcreds.site_document` / `enrol.render_credentials`) and compute the host's new PCR 12 (`espcreds.pcr12` over `loader/credentials/`).
3. Publish a signed measurements document / manifest epoch that approves the new measurement set pairing the new UKI's PCR 11 with the new PCR 12 (keeping the legacy UKI + legacy PCR 12 set accepted until every host has cut over).
4. On the host, install the new UKI and replace `loader/credentials/regalia.site.cred` on the ESP together before rebooting — never reboot onto the new UKI with the legacy `PARTLABEL` credential, and never replace `regalia.site.cred` while still booting the old UKI. If a host boots with a mismatched pair, unattended unlock refuses (and the new UKI refuses a legacy `PARTLABEL` credential even before cryptsetup), requiring restoring the matching UKI + `regalia.site.cred` pair on the ESP or console recovery.

**Root-device pin threat model**: physical access during the initrd boot window — such as a same-UUID disk hot-swap or kernel `major:minor` device-number reuse after hot removal — can stop the boot or burn its boot session, and it can do more: a disk planted before the pin, with the UUID and exactly the installer's header shape, is pinned and prompted for like the host's own, and if its own passphrase is typed at the console (the person planting it knows it) the host boots with **that disk's `/var`** (boot 7c of the QEMU suite shows it). Nothing refuses that until the volume is bound to its enrolled identity, which is not built yet. Two more paths need nobody at the console, and nothing refuses them either: the real volume's own ciphertext replayed at the same offsets under a copy of its real header (an older `/var`, or a mix of old and current sectors), and a `/var` forged by someone who holds the volume key; the enrolled identity would match in both, so they are carried to the slice that adds its check (regalia-kms-8uuc, S6). What it does not give is the real volume's data: the derived LUKS2 passphrase opens only the enrolled keyslot (a planted copy of the real header opens with it too, to noise: boot 7e), and obtaining the remote half still requires a peer-verified TPM quote over PCRs 7, 11, and 12 or the owner's card. Pinning the resolved block device (`/dev/block/<maj>:<min>`) together with its non-reused kernel `diskseq` (whole disk or parent gendisk for a partition; failing closed when unavailable) and LUKS2 header UUID, rejecting legacy pins without those fields, and verifying both the dm mapping's backing slave `major:minor` and `diskseq` after attach (closing the mapping and refusing on any mismatch) are defence in depth: they catch a disk that changes after the pin, not one planted before it.
The post-attach answer gate is tracked as Part 1b.

**ESP addon initrd threat model (PENDING (owner))**: `systemd-stub` unpacks ESP addon initrds after the UKI's initrd, so no in-initrd check can refuse them. They are measured into PCR 12, and the peers' PCR 7/11/12 quote then refuses automatic unlock: DoS-only. The residual is the human paths — owner unlock and console recovery — where a tampered initrd could capture what a person types. Before the first ceremony the owner chooses ONE mitigation (**PENDING (owner)**): (i) owner-unlock and console-recovery require a fresh PCR 7/11/12 quote, verified off the host by the owner's tooling, before the owner's contribution or a recovery passphrase is released; or (ii) an only-our-keys Secure Boot `db`, enrolled and verified by the enrolment probe.

Run it by its absolute path under `python3 -I`: nothing from the working directory, the environment or the user site
reaches the module path, and the tool adds the checkout it lives in (found from its own file, never the working
directory). It writes into DIR (made 0700, or an existing empty directory; every file 0600, every name `TEST-…`): the card
ceremony record and the root's signing-state directory (TM-3), the offline-keys record with K_A (TM-4), the
ownerauth record and the node's value (TM-5), the owner, release and SSH keys as plain TEST key files (TM-6), the
owner's WireGuard pair, its public key also in hex (TM-7), the single-node site file (TM-8), the measurements
bootstrap document built with `uki.measurement_set` over PCR 7 from the operator's PCR 0-7 survey, PCR 11 from the
signed build record and PCR 12 from the site credential alone (TM-9), a lockout value (TM-10), and `TEST-SHA256SUMS`.
The selection matches the shipped initrd's unlock quote. Before it reports success it reads every
record back and checks it with the existing verifiers: `manifest.card_record_keys`, `cardrecord.verify`,
`manifest.offline_keys_record`, `ownerauth.verify`, `sitecfg.validate` and `measurements.load`. It makes no SoftHSM, HSM,
TPM, gpg or network call. `TEST-README.txt` lists the remaining stand-ins, including the release fingerprint and the
ownerauth envelope digests.

**What it refuses**:
- a real or ceremony root (`testgenesis.REAL_ROOTS`: the roots regalia-ceremony's writers made for this
  repository's vectors). It is refused even if it is also on the allow-list, and a caller's own deny-list only adds
  to it. When a production root exists, its id
  goes on this list in the same change that records it;
- any root that is not on the explicit TEST allow-list (`testgenesis.TEST_ROOTS`, the dx7-14 staging root
  `6df81ed70ee55731…`), an unknown root included. The command line cannot extend the list;
- a `--root-pk8` that is not the named root's key, is not mode 0600, or is a link;
- a signed build record whose initrd review did not pass, or whose image pins another root or none
  (`initrd_review.root_key`, the SHA-256 of the canonical root-key.json: `"<hex>"` or `["<hex>"]`);
- a `--out` that is not empty, reaches a link, belongs to another user, is writable by group or others, or is inside
  a git checkout. Give the real path under trusted directories. The generator holds an open descriptor for the
  validated output directory and writes relative to it.

On failure or interruption the generator attempts to remove the files and directories it created. If any removal
fails, it reports the remaining names and the bundle is incomplete. Before reporting success it reads every TEST
key file back and checks its public key against the signed records.

### Sign genesis at the controlling terminal

Set `GENESIS` to the fresh bundle directory and run `(cd "$GENESIS" && sha256sum -c TEST-SHA256SUMS)` before signing.
`manifest sign` appends to `TEST-signing-state/signing-record.jsonl`, so that file intentionally differs from its
original checksum after signing.

On the owner machine, set `TEST_ROOT_PK8` to the original TEST root key file and `ROOT` to its pinned public
key. From the approved checkout in interactive Bash, choose new absolute output paths `PROPOSAL`, `SIGNED`
and `CHAIN`. Use the same state directory for propose and sign. Type the single-node acknowledgement and
the two TEST card serials from the bundle at the proposal prompt:

```bash
(
    set -euo pipefail
    test "$(jq -er .root "$GENESIS/TEST-genesis.json")" = "$ROOT"
    python3 -Es -m deploy.baremetal.manifest propose --genesis --topology single-node --root-key "$ROOT" \
        --card-record "$GENESIS/TEST-cards.record.json" --measurements "$GENESIS/TEST-measurements.json" \
        --state-dir "$GENESIS/TEST-signing-state" --offline-keys-record "$GENESIS/TEST-offline-keys.record.json" \
        --system-pub "$TEST_SYSTEM_PUB" --owner-wg-pub "$(cat "$GENESIS/TEST-owner-wg.pub.hex")" \
        --node "$BUNDLE" "$KEEP" "$ACTIVATION" --out "$PROPOSAL"
)
```

Once the proposal succeeds, sign it:

```bash
(
    set -euo pipefail
    root=$(jq -er '.root | select(test("^[0-9a-f]{64}$"))' "$GENESIS/TEST-genesis.json")
    session=$(jq -er '.session | select(test("^[0-9a-f]{32}$"))' "$GENESIS/TEST-genesis.json")
    python3 -Es -m deploy.baremetal.manifest sign --genesis --root-key "$root" \
        --proposal "$PROPOSAL" --signer root --offline-session "$session" \
        --state-dir "$GENESIS/TEST-signing-state" --key-fd 3 \
        --out "$SIGNED" --chain-out "$CHAIN" 3< <(cat "$TEST_ROOT_PK8")
)
```

Descriptor 3 is a pipe carrying the TEST root PEM. The signing prompts read the controlling terminal
(`/dev/tty`). Type the full `root_fingerprint` from the checked TEST bundle and then the displayed epoch and
eight-character digest prefix. Before enrollment, verify the signed chain under the pinned root:

```bash
python3 -Es -m deploy.baremetal.manifest verify --chain "$CHAIN" --root-key "$ROOT"
```

If `manifest sign` reports a recorded signature and a failed `--out` write, stop the ceremony.
Keep `TEST-signing-state/signing-record.jsonl`, the proposal and any input chain for the ceremony owner.
Save only the JSON between the `BEGIN REGALIA MANIFEST ENVELOPE` and `END REGALIA MANIFEST ENVELOPE`
markers on stderr. Append that envelope to a copy of the input chain. At genesis, make a list containing
only the recovered epoch-1 envelope. Run `manifest verify` under the pinned root and compare the reported
tip digest to the audit line before using the recovered chain. If only the audit line survives, keep the
ceremony stopped for review. Do not sign the epoch again or skip to the next one. These steps also apply
to the epoch-2 signing step below.

If `--out` succeeded and `--chain-out` failed, stop and keep the audit record, proposal, envelope and input chain.
Use the saved envelope at `$SIGNED` (the `--out` path at epoch 2). Append it to a copy of the input chain, or make
a list containing only that envelope at genesis. Run `manifest verify` under the pinned root and compare the
reported tip digest to the audit line before using the recovered chain. Do not sign the epoch again.

### Check the PKCS#11 owner signer before enrollment

Import the generated Ed25519 key for the role that will unlock into a dedicated staging TEST token. Use a
SoftHSM build and import tooling that support an existing Ed25519 PKCS#8 key. Import support is unverified
here and varies by build. If the import is refused or the probe below fails, stop and use a TEST PKCS#11
setup that can import and sign with that same key. Generating a different key on the token would disagree
with the signed manifest. After import, use the same module, actual token serial,
and key ID that `owner unlock` will use. The serial in the generated card record is for the genesis ceremony.
Set `REGALIA_CHECKOUT` to the absolute path of the approved checkout and `ROLE` to `owner-main` or `owner-backup`.
Run the probe at a controlling terminal with the approved interpreter. It uses the owner unlock signer's PKCS#11
path and verifies the signature against the generated public key:

```bash
python3 -I - "$REGALIA_CHECKOUT" "$GENESIS/TEST-genesis.json" "$ROLE" \
    "$TEST_PKCS11_MODULE" "$TEST_TOKEN_SERIAL" "$TEST_KEY_ID" <<'PY'
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

checkout, summary, role, module, serial, key_id = sys.argv[1:]
sys.path.insert(0, str(Path(checkout).resolve(strict=True)))
from deploy.baremetal import keyfd, p11sign

with open(summary, encoding="utf-8") as source:
    bundle = json.load(source)
if bundle.get("TEST") is not True:
    raise SystemExit("REFUSED: expected a TEST bundle")
expected = bundle["owner_keys"][role]["key"]

def pin():
    typed = keyfd.tty_secret("TEST token PIN (not shown): ", "the PIN", limit=64)
    try:
        return typed.decode("ascii")
    finally:
        keyfd.zero(typed)

signer = p11sign.Pkcs11Signer(module, serial, key_id, None, only_token=True, pin=pin, alg="ed25519")
if signer.public() != expected:
    raise SystemExit("REFUSED: token public key differs from the generated TEST owner key")
message = b"Regalia staging TEST PKCS#11 signing probe"
Ed25519PublicKey.from_public_bytes(bytes.fromhex(expected)).verify(signer.sign(message), message)
print("Verified TEST owner signature through PKCS#11")
PY
```

Require the successful probe before proceeding. Use the two lines of `TEST-owner-recipients.txt` as the two
`--recipient` arguments to `owner contribute`, with `GNUPGHOME` set to the checked encryption home.

### Approve the enrolled ESP measurements before the first owner-assisted boot

The epoch-1 document is a bootstrap policy. Its site-only PCR 12 holds the PCR selection
and lets enrollment check the signed image. The ESP measures differently once it holds both sealed credentials.
After `enrol init` on a fresh TEST TPM, set the lockout and owner authorizations before the first
`enrol commit --bootstrap`. The single-node genesis has no peer heartbeat source. Use `--bootstrap`
only for first bring-up, before any etcd history or heartbeat exists.

At the enrollment console, set `NODE` to the node ID used by `enrol init` and `ROOT` to the pinned
TEST root public key. Over the authenticated staging channel, put copies in `TEST_INPUTS`, the absolute
path of a mode-0700 directory on the node holding
`TEST-lockout.value`, `TEST-ownerauth-NODE.value`, `TEST-ownerauth.record.json`, `TEST-measurements.json`
and `TEST-site.json`. Also transfer `TEST-regalia.site.cred` there for the later comparison. Keep the
signing and owner private keys on the owner machine. Set `CHAIN` to the absolute path of the verified
epoch-1 chain on the node. Set `ESP` to the node's ESP mount point (normally `/efi`) and `UKI` to
the exact staging UKI on that ESP. Set `RECORD`, `TEST_INITRD_PUB`, `TEST_SYSTEM_PUB` and `TEST_SB_CERT`
to absolute paths on the node for the signed build record and its three trusted public inputs.

On the fresh TPM, set the two authorizations once:

```bash
(
    set -eu
    cd /usr/lib/regalia-kms
    sudo deploy/baremetal/tpm-lockout.sh --set < "$TEST_INPUTS/TEST-lockout.value"
    sudo python3 -Es -m deploy.baremetal.enrol ownerauth --node-id "$NODE" --root-key "$ROOT" \
        --record "$TEST_INPUTS/TEST-ownerauth.record.json" < "$TEST_INPUTS/TEST-ownerauth-${NODE}.value"
)
```

If the owner authorization was already installed, verify it with `enrol ownerauth --check` using
the same arguments and stdin. If that check fails, stop. The next block is independently retryable.
After a failure, correct the cause and retry only the commit block:

```bash
(
    set -eu
    cd /usr/lib/regalia-kms
    sudo python3 -Es -m deploy.baremetal.enrol ownerauth --check --node-id "$NODE" --root-key "$ROOT" \
        --record "$TEST_INPUTS/TEST-ownerauth.record.json" < "$TEST_INPUTS/TEST-ownerauth-${NODE}.value"
    sudo python3 -Es -m deploy.baremetal.enrol commit --bootstrap --manifest "$CHAIN" --root-key "$ROOT" \
        --measurements "$TEST_INPUTS/TEST-measurements.json" --site "$TEST_INPUTS/TEST-site.json" \
        --image "$UKI" --image-record "$RECORD" --initrd-pub "$TEST_INITRD_PUB" --system-pub "$TEST_SYSTEM_PUB" \
        --secure-boot-cert "$TEST_SB_CERT" --esp "$ESP" \
        --ownerauth "$TEST_INPUTS/TEST-ownerauth.record.json" < "$TEST_INPUTS/TEST-ownerauth-${NODE}.value"
)
```

Pass the authorization values only on standard input. Keep their contents out of argv and the
environment. Type the root fingerprint at the controlling terminal when commit prompts for it.

If an older tool already attempted this first commit without `--bootstrap`, confirm this is
the original genesis and no etcd history ever existed. Rerun the same commit with `--bootstrap`.
After it succeeds, remove the existing `restore-pending` marker at the path printed in enrol's
note so etcd and the daemon can start. If any history existed, keep the marker and stop this
genesis procedure. Revocation and replacement (#76) is the intended lost-disk recovery.
On a surviving TPM, the required retire/re-anchor step remains unproven (regalia-kms-s6fu).

#### Enrol the owner's unlock path

Keep the node console and owner terminal open for this exchange.

| Node console | Owner machine |
| --- | --- |
| Run the paths command and type the LUKS recovery key from its card. Leave the command running at the answer-file prompt. | Wait for the node's public request and independently confirmed enrolment-key fingerprint. |
| From a second console, copy out the request. Transfer it using the authenticated staging channel. Compare the fingerprint with the one displayed by the running command. | Run the contribution command with the epoch-1 chain and bootstrap measurements. Type the confirmed fingerprint at the controlling terminal and keep the encrypted envelope and verifier state. |
| Receive the wrapped answer into `$NODE_XFER` and type its absolute path at the waiting prompt. Confirm `enrol paths` finishes and writes `enrolment.json`. | Transfer only the wrapped answer back. The contribution adopts the node's AK for later boot verification. |

On the node:

```bash
(cd /usr/lib/regalia-kms &&
    sudo python3 -Es -m deploy.baremetal.enrol paths --esp "$ESP")
```

In the second console, set `NODE_XFER` to the same private directory used in Node identity.

```bash
sudo install -m 0600 -o "$(id -u)" /var/lib/regalia-enrol/owner-path-request.json \
    "$NODE_XFER/owner-path-request.json"
```

On the owner machine, put the request at `$OWNER_XFER/owner-path-request.json`. From the approved
checkout, use the same `GENESIS`, `CHAIN` and `ROOT` as for signing. Retain the output paths and
`OWNER_STATE_DIR` for epoch 2 and the first boot:

```bash
OWNER_STATE_DIR="$OWNER_XFER/TEST-owner-state"
OWNER_ENVELOPE="$OWNER_XFER/TEST-owner-path.gpg"
WRAPPED_OUT="$OWNER_XFER/TEST-owner-path.wrapped.json"
install -d -m 0700 "$OWNER_STATE_DIR" &&
GNUPGHOME="$TEST_ENCRYPT_HOME" python3 -Es -m deploy.baremetal.owner contribute \
    --chain "$CHAIN" --root-key "$ROOT" --measurements "$GENESIS/TEST-measurements.json" \
    --state "$OWNER_STATE_DIR" --request "$OWNER_XFER/owner-path-request.json" \
    --recipient "$MAIN_SUBKEY" --recipient "$BACKUP_SUBKEY" \
    --envelope-out "$OWNER_ENVELOPE" --wrapped-out "$WRAPPED_OUT"
```

If the exchange fails, keep any encrypted envelope and inspect the verifier's issued-path state before
retrying. The two output names must be new. Use the request and fingerprint from the current waiting console.

#### Measure the live enrolled ESP

From the trusted enrollment console, inspect the actual ESP that the enrolled node will boot. Set
`REGALIA_CHECKOUT` to an approved checkout's absolute path on this system. It must be trusted for
execution as root. Set `CHAIN` to the signed epoch-1 chain and `ROOT` to the pinned TEST root.
Set `ENROLMENT_RECORD` to `/var/lib/regalia-enrol/enrolment.json` and `BOOTSTRAP_INPUTS` to
`$TEST_INPUTS`, which holds the original `TEST-measurements.json` and `TEST-regalia.site.cred`.
Keep the TEST signing keys on the owner machine. Use a fresh, root-owned mode-0700 scratch directory
and mount the live ESP at `LIVE_ESP` with a read-only bind mount. Keep the first owner-assisted
boot pending and keep the credential files fixed through delivery and reboot.

```bash
CHECK=$(sudo mktemp -d /var/tmp/regalia-esp-check.XXXXXXXX) &&
LIVE_ESP="$CHECK/esp" &&
sudo install -d -m 0700 "$LIVE_ESP" &&
sudo mount --bind "$ESP" "$LIVE_ESP" &&
sudo mount -o remount,bind,ro "$LIVE_ESP" &&
sudo findmnt --mountpoint "$LIVE_ESP" -no SOURCE,OPTIONS
```

Match the source to the ESP used by commit and require `ro` before proceeding. Run finalize and
compute the output digest with the same root identity:

```bash
(
    set -euo pipefail
    umask 077
    new="$CHECK/TEST-enrolled-measurements.json"
    sudo python3 -I "$REGALIA_CHECKOUT/deploy/baremetal/testgenesis.py" finalize \
        --root-key "$ROOT" --bundle "$BOOTSTRAP_INPUTS" --chain "$CHAIN" \
        --enrolment-record "$ENROLMENT_RECORD" --esp "$LIVE_ESP" --out "$new"
    sudo sha256sum "$new"
    sudo install -m 0600 -o "$(id -u)" "$new" "$NODE_XFER/TEST-enrolled-measurements.json"
)
```

`finalize` verifies the node's AK-signed enrollment record against the genesis chain and
compares it with a fresh measurement of the live ESP, including the names, lengths and
hashes of `regalia.site.cred`, `regalia.unlock-local.cred`, and `regalia.wg-boot-key.cred`.
If the comparison fails or the ESP cannot be read, stop. Investigate the discrepancy and
obtain matching signed enrollment evidence and a fresh live read before proceeding.

Transfer the resulting document over the authenticated staging channel to the owner machine.
Set `GENESIS` to the original bundle, `CHAIN` to the signed epoch-1 chain and `ROOT` to the
pinned TEST root. Put the transferred document at `$GENESIS/TEST-enrolled-measurements.json`
and set `ENROLLED_MEASUREMENTS_SHA256` to the digest from the trusted console. Set
`OWNER_STATE_DIR` to the `--state` directory used by `owner contribute`. Set `TEST_ROOT_PK8` to the
original TEST root key file on the owner machine.

Use the existing `replace-without-overlap` rollout for epoch 2. The bootstrap policy was
for enrollment and could never match the full three-credential ESP. The replacement
requires the owner's attestation state and an explicit acknowledgement that the TEST node
will be refused if it presents the bootstrap PCR 12. The updated policy accepts only the
enrolled set and preserves the PCR selection and image signing pins.

```bash
(
    set -euo pipefail
    set -C
    umask 077
    test -r "$TEST_ROOT_PK8"
    inputs=$(mktemp -d "$GENESIS/.epoch2-inputs.XXXXXXXX")
    old="$inputs/bootstrap.json"
    new="$inputs/enrolled.json"
    trap 'rm -- "${old:?}" "${new:?}"; rmdir -- "${inputs:?}"' EXIT
    cp -- "$GENESIS/TEST-measurements.json" "$old"
    cp -- "$GENESIS/TEST-enrolled-measurements.json" "$new"
    measured=$(sha256sum < "$new")
    [ "${measured%% *}" = "$ENROLLED_MEASUREMENTS_SHA256" ]
    session=$(jq -er '.session | select(test("^[0-9a-f]{32}$"))' "$GENESIS/TEST-genesis.json")
    test_node=$(jq -er '.node_id' "$GENESIS/TEST-genesis.json")
    witness="owner=$OWNER_STATE_DIR/attest.json"
    python3 -Es -m deploy.baremetal.rollout --json propose \
        --membership "$CHAIN" --root-key "$ROOT" --old "$old" --new "$new" \
        --state "$witness" --emergency --locked-out "$test_node" \
        > "$GENESIS/TEST-epoch2-rollout.json"
    python3 -Es -m deploy.baremetal.manifest propose --chain "$CHAIN" --root-key "$ROOT" \
        --from-rollout "$GENESIS/TEST-epoch2-rollout.json" --old "$old" --new "$new" --state "$witness" \
        --out "$GENESIS/TEST-epoch2.json"
    python3 -Es -m deploy.baremetal.manifest sign --chain "$CHAIN" --root-key "$ROOT" \
        --expected-epoch 1 --proposal "$GENESIS/TEST-epoch2.json" --signer root \
        --offline-session "$session" --state-dir "$GENESIS/TEST-signing-state" --key-fd 3 \
        --old "$old" --new "$new" --state "$witness" --emergency --locked-out "$test_node" \
        --out "$GENESIS/TEST-epoch2.signed.json" \
        --chain-out "$GENESIS/TEST-chain-enrolled.json" 3< <(cat "$TEST_ROOT_PK8")
)
```

The digest check and all three approval commands use the same private measurement
copies. Delivery checks the transferred document against the signed chain.

At the controlling terminal, require `replace-without-overlap`, the expected TEST node
in the lockout acknowledgement, and epoch 2. Confirm the epoch and proposal digest prefix.

If signing fails, inspect `$GENESIS/TEST-signing-state/signing-record.jsonl` first. Only if you
confirm no epoch-2 signature was recorded, remove this attempt's unsigned
`$GENESIS/TEST-epoch2-rollout.json` and `$GENESIS/TEST-epoch2.json`, then retry the block.
If the signature was recorded, use the signed-envelope or chain-write recovery above. Do not
sign epoch 2 again.

On the owner machine, verify the approved chain and record its tip digest:

```bash
python3 -Es -m deploy.baremetal.manifest verify --chain "$GENESIS/TEST-chain-enrolled.json" --root-key "$ROOT"
```

On the enrolled node, unmount the read-only inspection mount and confirm the normal ESP mount
is writable without changing its credentials:

```bash
sudo umount -- "$LIVE_ESP" &&
sudo systemctl start efi.mount &&
sudo findmnt --mountpoint "$ESP" --options rw --noheadings -o SOURCE,OPTIONS
```

Check the source again. Deliver `TEST-chain-enrolled.json` and
`TEST-enrolled-measurements.json` together. Set `DELIVERY` to the absolute path of the directory
holding the two transferred files on the node.

```bash
(cd /usr/lib/regalia-kms &&
    sudo python3 -Es -m deploy.baremetal.deliver --config /etc/regalia/node.json \
        --chain "$DELIVERY/TEST-chain-enrolled.json" --documents "$DELIVERY/TEST-enrolled-measurements.json") &&
    sudo systemctl start regalia-esp-advance
```

Require `DELIVERED: this node is at epoch 2`. On the node, verify both copies against the pinned
TEST root and compare their epoch-2 tip digests to the one recorded on the owner machine:

```bash
(
    set -eu
    cd /usr/lib/regalia-kms
    sudo python3 -Es -m deploy.baremetal.manifest verify --root-key "$ROOT" \
        --chain /var/lib/regalia-sync/chain.json
    sudo python3 -Es -m deploy.baremetal.manifest verify --root-key "$ROOT" \
        --chain "$ESP/EFI/regalia/membership.json"
    sudo journalctl -u regalia-esp-advance -n 20
)
```

In the service log, require confirmation that the ESP chain and TPM anchor are both at epoch 2
and no warning that the initrd cannot render its boot configuration. Keep the node up until
the owner's listener is ready.

#### Bring up the owner's boot tunnel and listener

On the Linux owner machine, use `iproute2`, `wireguard-tools`, GnuPG and the approved checkout.
Set `REGALIA_CHECKOUT` to that checkout's absolute path. Use the same `GENESIS` and pinned
`ROOT`, and the epoch-2 chain and enrolled measurements from the approval step. From
`TEST-site.json` allow incoming WireGuard UDP on `boot_mesh.listen_port` at
`boot_mesh.owner.underlay`, reachable by the staging node. The node initiates WireGuard.
Use a fresh dedicated interface `wg-test-owner` and allow only the node's boot tunnel address
to reach the unlock port on it.

```bash
(
    set -euo pipefail
    site="$GENESIS/TEST-site.json"
    chain="$GENESIS/TEST-chain-enrolled.json"
    address=$(jq -er '.boot_mesh.owner.address' "$site")
    sudo ip link add dev wg-test-owner type wireguard
    python3 -I - "$REGALIA_CHECKOUT" "$site" "$chain" "$ROOT" "$GENESIS/TEST-owner-wg.key" <<'PY' |
import sys
from pathlib import Path

checkout, site_path, chain_path, root, key_path = sys.argv[1:]
sys.path.insert(0, checkout)
from deploy.baremetal import bootnet, manifest, sitecfg

tip = manifest.verify_chain(manifest.read_json(chain_path, 4 * 1024 * 1024), manifest.root_key(root))
conf = bootnet.owner_wg_conf(sitecfg.load(site_path), tip)
sys.stdout.write(bootnet.with_key(conf, Path(key_path).read_text(encoding="ascii")))
PY
        sudo wg setconf wg-test-owner /dev/stdin
    sudo ip address add "$address/32" dev wg-test-owner
    sudo ip link set dev wg-test-owner up
    sudo ip route add "$(jq -er '.boot_mesh.address' "$site")/32" dev wg-test-owner
)
```

The renderer takes the node's boot public key from the verified chain and its tunnel address
from the TEST site. It streams the configuration to WireGuard. The TEST owner WireGuard
private key's contents stay off argv and out of a separate config file. After a partial
interface setup failure, run `sudo ip link delete dev wg-test-owner` before retrying.
Deleting the interface also removes the route to the node's tunnel address.

Set `TEST_DECRYPT_HOME` to the TEST GnuPG home for the owner role serving this boot. Use that
role's verified `TEST_PKCS11_MODULE`, `TEST_TOKEN_SERIAL` and `TEST_KEY_ID`. Keep `OWNER_ENVELOPE`
and `OWNER_STATE_DIR` from the contribution step. From the approved checkout at the owner's
controlling terminal:

```bash
(
    set -euo pipefail
    listen=$(jq -er '.boot_mesh | "\(.owner.address):\(.unlock_port)"' "$GENESIS/TEST-site.json")
    python3 -Es -m deploy.baremetal.owner unlock --contribution-fd 3 \
        --chain "$GENESIS/TEST-chain-enrolled.json" --root-key "$ROOT" \
        --measurements "$GENESIS/TEST-enrolled-measurements.json" --state "$OWNER_STATE_DIR" \
        --listen "$listen" --module "$TEST_PKCS11_MODULE" --serial "$TEST_TOKEN_SERIAL" --key-id "$TEST_KEY_ID" \
        3< <(gpg --homedir "$TEST_DECRYPT_HOME" --decrypt "$OWNER_ENVELOPE")
)
```

Unlock the TEST token at the prompt. After the owner reports `LISTENING` at epoch 2, reboot the
node into the approved staging UKI. In a second owner terminal, check for a recent handshake with
`sudo wg show wg-test-owner latest-handshakes`. The node's first owner-assisted quote must match the
full enrolled ESP. Epoch 2 refuses the site-only PCR 12. Once the console shows the disk opened and the
boot is complete, stop the owner listener and remove the dedicated TEST interface.

## 9a. After enrolment on a single node: etcd, the operational state and the first lease

A single node issues its own runtime lease, and only while its daemon watches etcd. `enrol commit` makes the files etcd
starts on (ETCD.md, "One member"), but it starts nothing, and it does not write the daemon's configuration. Do these
steps once, after the commit. Write step 1's configuration before the owner-assisted boot that ends section 9: that boot is
then the reboot of step 2. STAGING-RUN.md, section 5, has these steps, in the same order, for the staging host.

**1. The daemon's configuration** is `/var/lib/regalia-etc/regalia-kms/config.json`. Take these fields from
`config/daemon.example.json`, with its values (`node_id` aside, which is this node's, as in `node.json`):

- `runtime_admission` (`"required"`), `runtime_admission_path`, `runtime_admission_owner`, `node_id` and `boot_session_path`.
- `membership_chain_path` and `membership_chain_owner`, always together with the next three. They name the chain that
  admissions, and the state epoch once the daemon judges it (regalia-kms-gpg8), are checked against.
- `operational_state_endpoint`, `operational_state_dir` and `session_key_dir`. The daemon refuses to start with only some of
  them, or with `runtime_admission` not `"required"`.
- **Leave out `fencing_lease_path`, `fencing_state_path` and `fencing_public_key_path`.** Nothing on a single node writes the
  site lease they wait for, so the daemon would hold its runtime lease and still never be ready.
- **Set `audit_sink_url` to the audit collector.** The daemon waits for the collector to confirm each allowed operation, so
  without one the node gets its lease and still refuses every operation. With one it cannot reach, the daemon does not start.

**2. Start everything.** systemd reads a unit's conditions only when it starts the unit, so what the last boot skipped stays
skipped until it is started again.

- **After a first commit:** reboot. etcd, the node units and the daemon then start by themselves.
- **On a host whose node units already run** (it was enrolled before `commit` made etcd's files):

```bash
(cd /usr/lib/regalia-kms && sudo python3 -Es -m deploy.baremetal.enrol etcd) &&
    sudo systemctl start regalia-etcd.service &&
    sudo systemctl restart regalia-kms.service
```

**3. Check the lease.** This prints the admission, and must end with `(single-node, under its own lease)`:

```bash
(cd /usr/lib/regalia-kms && sudo python3 -Es -m deploy.baremetal.admission)
```

The host probe's `kms_runtime_admission_required` measures the same chain: the settings, etcd's configuration against the
manifest, `regalia-etcd` active, and the running daemon in the group `regalia-etcd-client`.

**Replacing etcd's peer key** (lost, exposed, or unreadable after a change of the Secure Boot keys): ETCD.md, "Replacing the
peer key".

## 10. A production install set and its marker

`deploy/baremetal/image/install-host.sh` installs five files (`usr.erofs`, `usr.verity`, `rootfs-build.json`,
`NAME.efi`, `NAME.signed.json`) and requires a sixth, the set's marker (`--manifest`), which says what the set is
and lists the five files' SHA-256. The staging build writes its own marker (`TEST-manifest.json`, STAGING-RUN.md).

**The signing step writes a production set's marker.** On the signing machine, give `uki.py sign`
(KERNEL-UPDATE.md, step 1.3) the two /usr images beside their record: `--usr-record rootfs-build.json
--usr usr.erofs --usr-verity usr.verity`. It then also writes `NAME.manifest.json`: `"test_only": false`,
`"variant": "production"`, and the five digests, taken from the files it was given and the two it signed. The
marker holds nothing else, and no key material. Never write one by hand.

- **It refuses, before any key is used,** a certificate that says TEST, a command line that carries
  `regalia.staging`, a /usr record that does not say `production`, and a /usr image that is not the one the record names.
  The command line is the one the image is built with: build records that state another one, or other sections than the
  built image has, are refused too.
- **Give both options at the first signing.** Without them the image is signed, no marker is written, and `sign` still
  exits 0: only a NOTE on stderr says so. Never install a set without the signer's own marker; the installer takes no
  production set without one. A marker then needs another signing, with another `--out`.
- **Keep the five files' names.** The marker lists them by name, and the installer refuses a file it cannot find there.

Then, on the host, without `--staging`:

```bash
sudo deploy/baremetal/image/install-host.sh --disk /dev/sdX --usr usr.erofs --usr-verity usr.verity \
    --rootfs-record rootfs-build.json --uki NAME.efi --uki-record NAME.signed.json \
    --manifest NAME.manifest.json --out DIR
```

**What the marker does not show:** it is signed by nothing. It says the five files belong together and are a
production set, not that the ceremony made them. **Someone who can replace the five files can also write a marker that
matches them.** The two records are signed by nothing either, so they can make those say `production` and leave
`regalia.staging` out, and the installer accepts the set: its checks catch a mixed-up set, not a forged one. The check
against a forged set is yours: compare the root hash and the UKI digest the installer prints with the ceremony's own
record, not with a file that came with the set, before typing the disk's serial. If either differs, stop. Which
root-committed document should name both the /usr image and the UKI is still open (#61, open question 1).
