# Updating the kernel on the KMS hosts

The whole procedure for a Debian kernel (or boot image) update on the KMS, start to finish,
with what each step needs and **whether it can be run today**. The three-site procedure (sections 0 to 5)
cannot be run end to end yet: the decisions and the checks exist, are tested on software TPMs and have an
operator command; signing with the root key, and several pieces of the boot path, do not. Each step says
which. The gaps are tracked in #156. The single-node profile's update (the "planned outage" section) is
built and tested on software TPMs (dx7.8); its hardware run is dx7.13.

Read this before the first update is attempted on real hosts, and update it when a gap closes.

## Why a kernel update is not `apt upgrade` here

A KMS host comes up unattended only because its peers help it: a peer unlocks a node only if the node's
TPM quote matches a boot image the peer currently accepts. Which images are accepted is fixed by the
**root-signed membership manifest** (through the measurement document it commits to;
`deploy/baremetal/measurements.py`). So:

- a host that boots a kernel nobody approved **does not come back**;
- approving a kernel is a decision signed by the **offline root key**, and so is retiring the old one;
- the three hosts must not be down together, or nobody is left to unlock anybody.

## What it costs: two root-key signatures per update

| Manifest | Says | Signed by |
|---|---|---|
| N+1 "approve" | the current image **and** the new one are accepted | root key |
| N+2 "retire" | only the new one is accepted | root key |

The revocation key cannot sign either: it may only take trust away from a node, never change which
images are accepted. That is deliberate. An approved image is one the peers will unlock, so whoever can
approve an image can get a disk unlocked.

Both manifests can be signed **in one root-key session**, and the second kept back until the rollout is
healthy. If a revocation is published in between, the second no longer chains to the current manifest and
must be signed again.

**Decision for the owner (open):** routine Debian security updates each need a root-key session under
this design. The alternatives, none built:

1. *Keep it root-only* (today). One session per update, two signatures. Simple; the root key is used
   more often than for membership changes alone.
2. *A separate image-approval key*, named by the root in the manifest, allowed to change the accepted
   images and nothing else. Fewer root-key sessions, but that key can get a disk unlocked for an image
   of its choosing, so it needs custody close to the root's.
3. *Update less often*: batch kernel updates, and use the emergency path (below) when a fix cannot wait.

Until this is decided, plan for option 1.

## Who and what is needed

| Role | Needs |
|---|---|
| Build operator | the build host, the PCR-signing key (signs the image's expected PCR 11), each host's PCR survey |
| Root-key holder | the offline root key, in a ceremony-grade session; the two documents to sign, checked |
| Host operator | root on each KMS host, one at a time; console access if a host does not come back |
| Recovery | each host's disk recovery key card and the PIN card, in case a host must be opened by hand |

## The procedure

Status column: **exists** = a tested function or tool on `main`; **manual** = can be done by hand today
with the named tools; **NOT BUILT** = no way to do it yet.

### 0. Before starting

| # | Step | Status |
|---|---|---|
| 0.1 | All three hosts are ACTIVE, serving, and hold runtime leases from both peers. Do not start an update with a host down: take it out first with a manifest that quarantines it (the revocation key can sign that) | lease and heartbeat logic **exists** (`lease.py`, `heartbeat.py`); a status command for the operator is **NOT BUILT** |
| 0.2 | `host_probe.py` passes on each host | **exists**; it currently fails by design on every host (#135), which blocks production, not a rehearsal |
| 0.3 | Each host's recovery key card and the PIN card are at hand | **manual** (PIN-CUSTODY.md) |

### 1. Build the new image and predict what it will measure

| # | Step | Status |
|---|---|---|
| 1.0 | **Each builder builds the initrd itself**: `sudo deploy/baremetal/initrd/build-initrd.sh --snapshot TIME --root-key ROOT-KEY.json --out DIR`. ROOT-KEY.json is the membership root the hosts trust, the ceremony record's canonical bytes (#156: one key; a list only during a root rotation's overlap); the builder refuses it if it is not already canonical, and the initrd carries it as `/usr/lib/regalia/root-key.json`. TIME is one snapshot.debian.org time, Debian 13 main + updates + security, chosen for this update and written in its record. The builder compiles the unlock client itself with the exact Go release go.mod names (Go fetches and checksum-verifies it), and refuses a checkout with changes or untracked files. The same inputs give the same bytes (measured, #248), and `DIR/initrd-build.json` names every input: the commit, the Go release, the snapshot, the epoch, the package set, and the sha256 of the client, of this repository's files and of the builder script itself. **Each builder takes nothing from the other**: (a) it fetches the repository itself and checks out the agreed commit by its full hash, (b) it builds the client itself (the script does), (c) it runs its own copy of `build-initrd.sh`, and (d) it never copies the other's initrd. The two records are compared in 1.3, and that comparison checks only what each builder made itself. **Independent builders** means two different machines, each installed from its own media, and ideally operated by two different people; two directories on one machine, or one person driving both, prove only that the build is deterministic, not that it was not tampered with | the builder **exists** (`build-initrd.sh`); reproducibility is checked in CI on three builders, two runners and a Debian 13 container (`initrd-reproducible`, which fails on any difference). `uki.py build` and `sign` take its `initrd-build.json` as an input (`--initrd-build`, required): pinned by its sha256 like every input, and refused unless it names that initrd and the client `--unlock-client` gives (the builder's `DIR/regalia-unlock`); the QEMU boot test boots this builder's initrd (`unlock-boot-qemu`) |
| 1.1 | Build the new kernel as a Unified Kernel Image (UKI): `python3 -Es -m deploy.baremetal.uki build … --initrd DIR/initrd.img --initrd-build DIR/initrd-build.json --root-key ROOT-KEY.json --usr-record rootfs-build.json --unlock-client DIR/regalia-unlock` (DIR and ROOT-KEY.json from step 1.0; rootfs-build.json is build-rootfs.sh's record of the verity /usr; `sign` takes the same inputs, and shows the root the image trusts before any key is touched) writes the unsigned image and its **build record** (the SHA-256 of every input, every measured section and the image, the PCR 11 it will measure in each phase, and the /usr root hash its command line names). The tool adds `root=tmpfs usrhash=<the /usr record's root hash> systemd.verity_usr_options=panic-on-corruption` to `--cmdline`'s words, which may give none of them (#61): the measured command line names the /usr, so another /usr is another PCR 11, and `uki set` puts the root hash in the measurement set (`usr_roothash`), which `install-host.sh` holds the /usr it writes to. The same inputs give the same bytes: build it twice, on two machines, and compare the records | the tool **exists** (`deploy/baremetal/uki.py`; in CI with Debian 13's own tools, `e2e/uki-build.sh`). The boot input versions and SHA-256 digests are pinned in `deploy/baremetal/boot-inputs.json`. |
| 1.2 | Predict its PCR 11 **in the two phases a host is judged in**: the build record's `pcr11.initrd` (what the host measures when it asks for its disk) and `pcr11.system` (when it asks for a lease). The tool computes them from the built image and refuses to write a record if this machine's `systemd-measure` disagrees | **exists**; a software TPM that measures the image's sections reaches both values (`e2e/uki-build.sh`). Not shown by a boot |
| 1.3 | Sign, on the offline signing machine: `python3 -Es -m deploy.baremetal.uki sign … --record A/NAME.record.json --second-record B/NAME.record.json`. The two records come from two machines and must be identical (the record names the ukify and systemd-measure versions, so the two builders must run the same versions: a difference there is a setup mistake, not tampering); the signer shows what it is about to sign before any key is touched, copies every input once and builds only from the copies (a third build, which must give the record's hash, and nothing in the image, the stub's code included, may change while the signatures are added), signs PCR 11 with **two keys, one per phase** (the initrd-phase key for the local unlock share, the system-phase key for the HSM PIN, so neither secret opens in the other's phase), and signs the file for Secure Boot with a third. For a production build, also give the two /usr images, `--usr usr.erofs --usr-verity usr.verity`: the signer then writes the set's production marker, `NAME.manifest.json`, which `install-host.sh` requires to install a host (`deploy/baremetal/README.md`, section 10). **Without these two options `sign` still exits 0** and writes no marker (a NOTE on stderr says so): exit 0 alone does not mean the set can be installed. A set without the marker the signer wrote must not be installed, and a marker is never written by hand: sign again with both options, into another `--out`. The keys are in a PKCS#11 token (`--key-source engine:pkcs11`); no option takes a PIN | the command **exists**, shown with test keys in a software token. **NOT BUILT**: the three keys and their token. Proposed on #57, following ADR-0002 D19: generated on an offline Nitrokey HSM 2, never imported, the DKEK-wrapped blob as backup (an earlier proposal to import them into YubiKeys was withdrawn: it contradicts ADR-0002 D5). Nothing has run with a hardware token. Not shown either: with a real token the PIN is asked three times by three processes (two `systemd-measure`, one `sbsign`), and `systemd-measure` asks through systemd's own password prompt, not OpenSSL's |
| 1.3a | Before installing an image on a host: `python3 -Es -m deploy.baremetal.uki verify --image … --record … --initrd-pub … --system-pub … --secure-boot-cert …` (the image and its stub are the record's, both PCR signatures verify, the Secure Boot signature verifies; the certificate is required, because only that signature covers the stub) | **exists** |
| 1.4 | For each host, write its new accepted set: its TPM firmware version, its PCR values, and the new PCR 11 **per phase** (`"phases": {"initrd": {"11": …}, "system": {"11": …}}`, the two values of step 1.2). The other PCRs come from that host's own survey (`pcr_survey.py snapshot`, `classify`). `python3 -Es -m deploy.baremetal.uki set --record NAME.signed.json --label … --tpm-firmware-version … --pcrs HOST.json --esp ESP` (the SIGNED record of step 1.3: an unsigned one is refused, because the set names the keys the image is signed with, `signing`, which enrol seals to and nothing else, #267) prints the set, with PCR 12 computed from the node's credential files in `ESP/loader/credentials` (required; never given by hand) | the set **exists** (`uki set`, `attest.py`, `measurements.py`); survey **exists**; assembling the whole document is **NOT BUILT** (hand-written JSON today) |
| 1.4a | **Once, when PCR 12 is first attested:** a node whose CURRENT set was written before PCR 12 was attested selects other PCRs than a new set ([…, 11] against […, 11, 12]), and one document cannot hold both for a node. The move is a step of its own: re-enrol the node with the new set alone (it is unlocked through its recovery key or attended for that boot). No node is enrolled today, so the first enrolment already carries PCR 12 | rule **exists** (`attest.validate_sets` refuses two selections); nothing to migrate yet |
| 1.5 | Write the CURRENT + NEXT measurement document: for every host, its current set, then the new one **listed last** | format and checks **exist** (`measurements.validate`); no authoring tool |

Fetch the pinned packages with `python3 -BEs -m deploy.baremetal.bootpins fetch ROLE OUTPUT`,
where ROLE is `linux`, `stub`, or `microcode`. This checks the package digest before
writing OUTPUT. Run `python3 -BEs -m deploy.baremetal.bootpins unpack ROLE PACKAGE PAYLOAD`
to extract and check the pinned member. Supply both `--linux PAYLOAD --linux-package PACKAGE`
and `--stub PAYLOAD --stub-package PACKAGE` to `uki build`. For a release, pass `--release`
and supply `--microcode PAYLOAD --microcode-package PACKAGE`. Test and development builds
may omit the microcode arguments and print a warning when they do. The builder derives the files
it uses from verified copies of those archives. The signer takes the extracted payloads.
The initrd builder uses the pinned kernel package directly and records it as `kernel_input`.
The UKI v2 record carries the versions and digests in `boot_pins` and identifies a release
build with `release: true`. Use the same reviewed
checkout when building, signing and verifying so each step reads the same manifest.
Keep early microcode in the separate UKI input.

For pinned UKIs, the builder and signer require a v2 initrd build record. They compare its
`kernel_input` with the verified UKI kernel and the manifest.

### 2. Approve: the root signs "both are accepted"

| # | Step | Status |
|---|---|---|
| 2.1 | Check the step: `python3 -Es -m deploy.baremetal.rollout transition --old CURRENT.json --new BOTH.json` must answer `approve`. It refuses a renamed set, a changed label, a dropped host, two steps in one document | **exists** |
| 2.2 | **Compare the document with each host's PCR survey by eye.** No check can tell an unapproved image entered under an approved name | **manual**, and it is the control |
| 2.2a | **Review what the image's initrd does to open the root disk**: its own `etc/crypttab`, its `etc/cmdline.d`, and the unlock client's units and socket. The initrd must take the key from the unlock client's socket and from nowhere else. This is checked on the image, before it is approved, because it cannot be checked afterwards: once a host has booted, nothing on it shows what the initrd held (measured, #135). `host_probe.py` reads the root's `/etc/crypttab` and the kernel command line only | **exists** (#198): `uki build` unpacks the initrd it measures and records the review (`initrd_review` in the record): the one generic crypttab line, no `rd.luks*` or other refused word in `cmdline.d`, this repository's unlock units and script as systemd takes them, the client and the two enable links, and no path outside the image in the unlock path (sourced, executed or read; the stub's `/.extra/global_credentials/NAME.cred` and runtime directories excepted). `uki sign` refuses a record whose review did not pass and reviews its own copy again; `uki verify` reviews the image's `.initrd` again. It judges what it names: dracut's own hooks and systemd's units outside the unlock path are not reviewed |
| 2.3 | Compute the document's version from the file in hand, at signing time: `python3 -Es -m deploy.baremetal.rollout version --measurements BOTH.json` | **exists** |
| 2.4 | Write manifest N+1, unsigned: `python3 -Es -m deploy.baremetal.rollout propose --membership CHAIN.json --root-key HEX --old CURRENT.json --new BOTH.json`. It prints the current manifest with `epoch + 1`, `prev_digest`, and `policy_version` set to that version, and signs nothing | writing the proposal **exists**; signing it is step 2.6 |
| 2.5 | In the same session, write and sign manifest N+2 for the NEXT-only document (step 5), and keep it back | as 2.4 |
| 2.6 | Sign with the offline root key | `python3 -Es -m deploy.baremetal.manifest sign --expected-epoch N --signer root --key 'pkcs11:serial=…;token=…;id=…;type=private' --old CURRENT.json --new BOTH.json …`. A proposal that changes the measurements is not signed without the two documents: the tool judges the step itself and never takes the proposal's word for it (#75) signs on the root's Nitrokey (#156); `--chain-out` gives the chain the retiring manifest is proposed from. **NOT BUILT**: no ceremony generates the root key yet. **Decided (ADR-0002 D28, 2026-10-04):** the root is an Ed25519 software key in the offline Shamir set, reconstructed only in the offline signing laptop's RAM for the session and wiped after; `manifest sign` then takes it from the laptop's key tool (`offline-keys --exec`, through a file descriptor, never a path; not built) instead of a PKCS#11 token. The steps 1 to 7 and the typed confirmation stay |
| 2.7 | Bring manifest N+1 and the document to all three hosts; each commits the manifest (its TPM epoch counter rises) and judges by the document N+1 commits to | **exists** (#332). Install the document on one host (`python3 -Es -m deploy.baremetal.measurements install --doc DOC --config /etc/regalia/node.json`). Sync carries the manifest and its document to the others. A node keeps documents by digest, side by side, and judges each epoch by the document that epoch commits to (`measurements.held`): there is no file to replace and no policy to reload. It does not commit an epoch, nor move its TPM anchor, without that epoch's document, and says which document it lacks |
| 2.8 | Check that all three hold epoch N+1: on each host, `python3 -Es -m deploy.baremetal.rollout epoch --membership CHAIN.json --root-key HEX --tpm-index 0x…` (the TPM epoch counter is read, never advanced; a chain that is not the one the TPM recorded is refused; the TPM read is `--tcti`'s, default `device:/dev/tpmrm0`, the output names it, and a `TPM2TOOLS_TCTI` left in the shell is refused), and compare the three answers | **exists**, one host at a time; nothing collects the three |

### 3. Update the hosts, one at a time, in the order of their node IDs

The hosts boot the signed UKI straight from the firmware: no boot loader sits between them, so nothing but the image
is measured into PCR 4. The trial boot of a new image is therefore the firmware's own one-shot, **BootNext** (#75,
`deploy/baremetal/bootnext.py`), not a boot loader's boot counting. *Earlier versions of this page described
systemd-boot (`bootctl`, boot counting). Those steps were never rehearsed and are removed: adding a boot loader would
change the measured chain, which is a decision of its own.*

Until the boot-time judge exists, **roll out to one server at a time**. Start the next server only after the previous one has served continuously on the new image for **one hour**. The operator must time this interval.

| # | Step | Status |
|---|---|---|
| 3.1 | Copy the new UKI to the ESP beside the current one (e.g. `\EFI\Linux\<name>.efi`) and give it its own firmware entry: `efibootmgr --create --disk … --part … --label 'regalia-kms <name>' --loader '\EFI\Linux\<name>.efi'`, then put the CURRENT entry back first in BootOrder (`efibootmgr --create` puts the new entry first: `efibootmgr --bootorder CURRENT,NEW,…`). The current entry stays first: it is the fallback, and `update.py apply` refuses unless BootOrder starts with the entry the host is running | **manual**; needs `efibootmgr` on the host |
| 3.2 | `sudo python3 -Es -m deploy.baremetal.update apply --config /etc/regalia/node.json --entry XXXX` (XXXX is the new entry). `apply` checks the published manifest against the TPM high-water mark and identifies the running set from the PCRs. It reads `policy_path` from `/etc/regalia-kms/config.json` and checks every deployed Cosmos policy. Each `max_fee` denomination needs a `max_per_transaction` cap in the same policy. A daily cap alone is insufficient. Fix any refusal before retrying. `apply` asks for a **fresh lease from each peer** for this boot and uses `rollout.may_reboot` to check approval, turn order and both leases. It holds leases under `/run` in a temporary root-only directory separate from admission. It checks the ESP image against NEXT’s PCR 11 in both phases and matches `usrhash` to the approved signed set. Review the plan and **deadline**, then type the confirmation phrase. `apply` refuses if the policy changed or either file cannot be read. It renews the leases, records the request and issuers in `/var/log/regalia/update.jsonl`, sets BootNext and reboots. | **exists** (#75), pending hardware rehearsal (#65) |
| 3.3 | The host reboots into the new image, once (BootNext) | the firmware's |
| 3.4 | The host is unlocked by a peer and the KMS serves again, with nobody present. The peer accepts the unlock request only from the image's initrd phase, and the lease request only once the host has booted | the peer's decision **exists** (`replacement.may_unlock`, `unlock.py`); the boot-time client that asks for it is **NOT BUILT** (#66, #67 in progress). Today the disk unlocks from the local TPM alone (#135) |
| 3.5 | **Wait for one hour of continuous service on the new image before starting the next server.** Restart the hour if service stops. This includes the minimum wait of one more lease after service resumes (30 s plus a few seconds for the floor sampled every 5 s). That minimum applies to **every planned restart**. Under lease v2, a restarted host cannot issue leases during that interval (`lease.RevisionFloor`, #489). Taking the next host down too early could leave the third without a lease. Always honor `update apply`’s WAIT. `may_reboot` can still allow a reboot briefly after another host falls back or goes down. | The operator times the hour. See `rollout.py` for lease limits. |
| 3.6 | **If the host is not back up on the new image by the deadline** (it hangs at the recovery prompt because its peers refuse it, or it does not boot): reset it through the iLO (Power: Reset). BootNext was used once, so this boot follows BootOrder: the current image, still approved, and its peers unlock it. **Nothing resets a hung trial boot by itself**: a hardware watchdog armed across the reboot would, but none is set up; that is a rehearsal item for the DL360s (#65). A kernel panic reboots by itself only with `panic=` on the image's command line | the fallback **exists** (BootOrder, both sets approved); the reset is the **operator's** |
| 3.7 | If it booted but its peers refused it, the prediction in step 1 was wrong: after the reset, fix the document, and repeat step 2 with a new manifest | **manual** |
| 3.8 | Once the host is back up on the new image: `sudo python3 -Es -m deploy.baremetal.update promote --config /etc/regalia/node.json`. It refuses unless the host runs its target set (from its PCRs), the image it booted measures that set, and at least one peer has just given this boot a lease; then BootOrder puts the running entry first. **Promote every host before step 5**: a host whose BootOrder still starts with the old image boots it at its next reset, and after the retire that boot is refused | **exists** (#75) |

### 4. Check the rollout is complete

| # | Step | Status |
|---|---|---|
| 4.1 | Collect each host's attestation state file and ask `python3 -Es -m deploy.baremetal.rollout retire-ready … --state a=A.json --state b=B.json --state c=C.json`. It needs every host's file and refuses unless every host was last seen **up** on the new image by every peer that has seen it (a host seen only in its initrd, where it asks for its disk, does not count) | **exists**; collecting the files is **manual** |
| 4.2 | Let the cluster run on the new image for the agreed time before retiring the old one. Until step 5 the old image is the fallback | **manual**; the time is not decided |
| 4.3 | On every host: `sudo python3 -Es -m deploy.baremetal.update status --config /etc/regalia/node.json --require-promoted`. It reads only, and exits 1 unless BootOrder's first entry is the target image and no BootNext is armed, i.e. a reset boots the new image. **The retire's tools cannot see a host's BootOrder** (`rollout propose` and `manifest sign` judge from the peers' records): this check is the operator's, on each host, before step 5 | **exists** (#75); running it on each host is **manual** |

### 5. Retire: the root signs "only the new one"

| # | Step | Status |
|---|---|---|
| 5.1 | Check the step: `python3 -Es -m deploy.baremetal.rollout transition --old BOTH.json --new NEXT.json` must answer `retire`. `abandon` means the document drops the NEW image instead: the wrong half. `python3 -Es -m deploy.baremetal.rollout propose … --state a=A.json --state b=B.json --state c=C.json` then prints manifest N+2, unsigned. It needs the same state files as step 4.1, and refuses (NOT YET, naming the host and the peer that saw it) while any host may still run the image that goes. The same holds for an `abandon` while a host is already on the new image. Sign it with `manifest sign … --old BOTH.json --new NEXT.json --state a=A.json --state b=B.json --state c=C.json`, which runs the same check again from the documents and the files, not from the proposal. A host that neither unlocks nor serves (QUARANTINED) cannot be checked, so it must be named with `--locked-out`. Neither tool sees a host's BootOrder: step 4.3 (`update status --require-promoted` on every host) must have passed | **exists** |
| 5.2 | Release manifest N+2 (signed in step 2.5, or sign it now); every host commits it | as 2.4 to 2.7 |
| 5.3 | From now on a host booted into the old image gets no unlock and no lease. A lease issued just before runs out within 30 s (300 s before ADR-0002 D32) | **exists**; shown on three software TPMs (`e2e/rolling-policy-swtpm.sh`) |
| 5.4 | Remove the old image's entry on each host: `sudo python3 -Es -m deploy.baremetal.update forget --config /etc/regalia/node.json --entry XXXX`. It refuses unless the entry's image measures none of the sets the manifest still approves for the host, and the entry is neither the one booted, the first, nor BootNext. Then delete the file from the ESP | the entry: **exists** (#75); the file: **manual** |

**After step 5 there is no automatic fallback.** If the new image then breaks, the root signs again:
either the next update, or a document that re-approves the old image.

## Single-node host: the update is a planned outage (dx7.8)

The single-node profile (v5 `topology`) has no other node to unlock or lease the host: the owner's machine is
its only peer, and every reboot is a **planned outage** attended by the owner. The procedure above still
applies, with these differences:

### What changes

| Step | Three-site | Single-node |
|---|---|---|
| 3.2 `update apply` | asks a fresh lease from each peer; `may_reboot` needs both peers' state | `--planned-outage` (the operator's word that the host is down until the owner unlocks it); no peer lease is asked for or owed; the trail records `planned_outage: true` and `topology: "single-node"` on every event |
| 3.4 unlock | a peer unlocks the host from its initrd | the owner's tool (`owner.py unlock`) answers on the boot mesh, as the host's only peer |
| 3.8 `update promote` | needs at least one peer's lease for the boot | needs the host's **own** lease for the boot (the self-issued one, which the single-node profile alone allows); the self-lease is the record that the host booted in this session under this epoch, and the trail records `planned_outage: true` as it did for the apply |
| 4.1 `retire-ready` | reads every peer's state file | reads the **owner's** state file only (`--state owner=OWNER.json`): the owner's `attest-booted` record is the retire evidence |
| 5.1 `propose` (retire) | needs every peer's state | needs the owner's state only |

### The owner's role (what the owner does, and when)

1. **Before the update:** the owner is present, with the decrypted contribution envelope (the two owner
   cards' touch) and the boot mesh endpoint ready. The host's boot configuration already names the owner
   as its only peer, with the owner's Ed25519 keys (dx7.5).

2. **At the trial boot (after `update apply --planned-outage` reboots the host):** the owner runs
   `owner.py unlock` on the boot mesh. The host's initrd asks for its disk; the owner's tool verifies the
   quote (initrd phase, under the tip's measurements) and gives the contribution. Each response is a card
   touch. The host opens its volume and comes up.

3. **After the host is up and serving (system phase):** the owner issues a nonce and takes the host's
   quote for it, in this order. First the owner issues the nonce:
   `python3 -Es -m deploy.baremetal.owner attest-booted --chain … --root-key … --measurements … --state …
   --node … --nonce` prints it (64 hex). Then, on the host (its serving path is up -- a self-issued lease for
   this boot is the proof), the operator runs `python3 -Es -m deploy.baremetal.update quote-for-owner
   --config … --nonce <the hex>`, which prints the host's system-phase quote as one JSON line. The owner
   carries that line back and, **within 120 s of issuing the nonce** (it lives `NONCE_TTL`, is good once, and
   is evicted by eight other nonces the same verifier issues in the meantime -- do not run other unlocks or
   attestations in between), runs `owner.py attest-booted … --session … --evidence <the JSON>`. The tool
   verifies the quote under the tip's measurements (an unlisted image, PCR 11, and an unlisted site, PCR 12,
   are refused exactly as an unlock is) and writes the record `{"label", "epoch", "phase": "system"}` into the
   owner's attest state. **That record is the retire evidence.** An unlock (initrd) record is not: a boot
   that asked for its disk and never came up is not a boot.

4. **At the retire (step 5):** `rollout propose --state owner=OWNER.json` reads the owner's record. It
   refuses (NOT YET) while the owner has not seen the host up on the new image. The node's own state never
   counts: it "says nothing about itself."

### Expected downtime

The host is down from the trial boot's reset until the owner's `owner.py unlock` gives it its disk and it
boots. That is the planned outage: the owner is present, the boot mesh is up, and the downtime is the owner's
walking time plus the boot. There is no unattended fallback: if the new image does not come up, the owner
resets through the iLO, and the host boots the old image (still approved under BOTH) and is unlocked again.

### Site advance (PCR 12)

A site advance (moving the host, or changing the credential files that PCR 12 measures) changes PCR 12. The
owner's unlock tool judges it the same way as an image: the quote is verified against the document the tip
commits to, and a PCR 12 the document no longer lists is refused, naming the PCR. No separate step: the owner
updates the document (a new measurement set with the new PCR 12), signs the new manifest, and the host is
unlocked (or attest-booted) under the new document as usual.

## A membership format change: schema v3 and typed keys (#199, #156)

Typed keys exist so that the revocation key (#199) and the root (#156) can live on Nitrokeys. A typed key is an
`{"alg": "ecdsa-p256", "key": ...}` entry: ECDSA P-256, because the token's PKCS#11 offers no EdDSA. A typed key
is valid **only in a `regalia.membership/v3` manifest**. A verifier that knows only Ed25519 must refuse such a
manifest whole, never misread a key, and that includes the initrd's Go `accept()` until it is ported. The order
is therefore fixed:

1. **An image whose verifiers know v3** (the Python services and the initrd's Go `accept()`, both checked
   against `tests/vectors/typed-keys-p256.json`) is approved, rolled out and booted on every node by the
   procedure above.
2. **Only then does the root sign a v3 manifest** that introduces a typed key. The schema only moves forward,
   and only the root can move it (`membership.accept`).

A v2 manifest carrying a typed key is refused everywhere (a vector checks it). Before the first ceremony there
is no chain yet, so the **first** manifest can already be v3, provided both verifiers have merged before that
ceremony (a ceremony prerequisite).

## If something goes wrong

| Situation | What to do | Status |
|---|---|---|
| `update apply` says WAIT and a peer "gave no lease: this issuer has watched etcd for N s, less than one lease (30 s)" | The peer must observe a full lease interval before it can issue a lease (`lease.RevisionFloor`, #489). Honor the indicated delay. During a rollout, also observe the full hour of service in step 3.5 before starting the next server. | **exists** (#489) |
| A host does not come back, before step 5 | reset it through the iLO: BootNext was used once, so it boots the current image (first in BootOrder), still accepted (step 3.6) | **manual** |
| A host does not come back and no peer will unlock it | open its disk with its recovery key at the console (PIN-CUSTODY.md, "The disk recovery key") | **exists** (`recovery-key.sh`) |
| A host is down and must not hold the others up | a manifest that sets it QUARANTINED; the revocation key may sign it. The others then update without it | rule **exists**; signed with `deploy.baremetal.manifest sign --signer revocation` on the revocation key's token |
| The CURRENT image is found compromised | the emergency path: one manifest whose document drops it on every host at once (`python3 -Es -m deploy.baremetal.rollout propose … --emergency --state …`). Every host still running it is locked out until it boots the new image, and both `propose` and `manifest sign … --emergency` refuse unless each of them is named with `--locked-out NODE`: exactly those, no more and no fewer. The output names them. A host that cannot boot the new image is opened with its recovery key at the console. Root key | writing the proposal **exists**; signing it does not |
| All three hosts are down | total-outage recovery: PIN-CUSTODY.md and the recovery keys | **manual** |

## What has been shown, and where

- **On three software TPMs, in CI** (`e2e/rolling-policy-swtpm.sh`): an unapproved image is refused; both
  images are accepted during the rollout; only one node is told it may reboot at a time; a failed image
  falls back and is still unlocked; retirement is refused until every node is on the new image; after
  it, the old image gets no unlock and no lease; a peer's membership restored from before the
  retirement refuses to load.
- **On three nodes with their real services, in CI** (`e2e/rolling-threenode.py`, #75's tier N; an image is
  PCR 11, extended after a power cycle). It shows the whole sequence:
  - CURRENT, then NEXT before it is approved: no key from either peer while the other two serve;
  - CURRENT and NEXT approved in one epoch, which every node holds;
  - `may_reboot`, asked as `update apply` asks it (as root in the node's namespace, on leases asked for at that
    moment, the running set read from the TPM), says yes to one node and WAIT to the others;
  - each node onto NEXT, unlocked by the real pre-root client through a peer and leased by the real admission
    service, and vouching for the nodes still on CURRENT;
  - a rollback to CURRENT under the same epoch, still unlocked;
  - the retire judged from the peers' real attestation state: refused naming the node still on CURRENT, accepted
    once every node is seen on NEXT;
  - after the retire, CURRENT gets no key;
  - during every reboot the two other nodes are given fresh leases.

  Its limits: PCR 11 is one `tpm2_pcrextend` of the image's name, not systemd-stub measuring a real UKI; `update apply`
  itself (BootNext, the trial boot, the reset) is not run, only the `may_reboot` question it asks; the epochs and
  heartbeats come from the fixture's nodes, signing by quorum (#199). The document reaches each running node with its
  epoch, by sync, and no service is stopped for it (2.7, #332). Tier Q, real UKIs
  under OVMF with the firmware's BootNext, is #75's next step.
- **On one software TPM** (`e2e/pcr-signed-policy-swtpm.sh`): a PIN sealed once opens under the new
  image with no reseal, and does not open without the host key.
- **On no physical machine.** Nothing here has run on a DL360, a physical TPM, a real UKI or a real
  reboot. The hardware checklist is on #65.

## What is missing before this can be run (#156)

1. The root key: its generation ceremony, its custody, and a tool that writes and signs a manifest.
2. ~~One operator command for the checks~~: built, `python3 -Es -m deploy.baremetal.rollout` (`version`, `transition`, `epoch`,
   `propose`, `may-reboot`, `retire-ready`, `check-replacement`). It reads and proposes; it signs nothing.
   Still missing around it: where a running host's leases, boot session and authenticated time come
   from for `may-reboot`, and collecting the three hosts' answers in one place.
3. Installing a measurement document on a running host and reloading its attestation policy.
4. For the image (#57): the build, its record, the signing command and the verification exist
   (`deploy/baremetal/uki.py`). Still missing: the initrd without per-host files (#66);
   the three signing keys and the offline HSM that holds them; Secure Boot enrolment
   of our certificate on each host; a first boot of such an image; and a stated way to list what an
   image's initrd uses to open the root disk (step 2.2a).
5. The boot-time unlock client, so that a peer is actually needed to open the disk (#66, #67, #135).
6. A rehearsal on the three DL360s (#65), including the boot loader's automatic fallback.
7. The owner's decision on who approves an image (above).

## A booted host and the image that was reviewed (#198)

Once a host has booted, nothing on it shows what its initrd used to open the root disk (#135). What ties
the running boot to a reviewed image is the PIN credentials. `host_probe.py`'s
`pin_credentials_sealed_as_recorded` requires them to be sealed under the signed PCR 11 policy (recorded
as `credential_tpm2_signed_pcrs` 11 with its key's fingerprint) and to open on this boot. When they open,
the TPM has checked this boot's PCR 11 against a signature of the system-phase key, and `uki sign` signs only an
image whose initrd passed its review (step 2.2a). A host whose PINs are sealed without that policy fails the
control. There is no record file on the host: one that root could write would add nothing.

Two limits, so this is not read as more than it is:

1. It holds only if every system-phase signature comes from `uki sign`. Whoever holds that offline key could
   sign an unreviewed image by hand, so the key's custody (the owner, #156) is part of this guarantee.
2. It shows an image that passed the review when it was signed, not that it is the current one. A retired image
   that once passed still opens until it is retired: that is #135's (pcrlock retirement).

## The initrd's inventory and the archive snapshot (#198)

`uki build`, `sign` and `verify` compare every entry of the initrd with
`deploy/baremetal/initrd/initrd-inventory.txt` and refuse any difference, so the image is built from a pinned
snapshot of the Debian archive, its updates and its security suite (`REGALIA_BOOT_MIRROR` and
`REGALIA_BOOT_SECURITY_MIRROR`, one date for both in `.github/workflows/ci.yml`).

**Every image update starts by moving the snapshot date and refreshing the inventory**, in one pull request:

1. Move the snapshot date.
2. Build.
3. Write the inventory with `python3 -Es -m deploy.baremetal.uki initrd-inventory --initrd INITRD --root /`.
4. Read the diff: the `generated` lines first, then the packages whose versions moved.

Each builder then checks the COMMITTED inventory, the one read in step 4. Its own initrd's inventory must equal
that inventory line for line, class and origin included. Every `package` line is checked against its `.deb`
along Debian's signed chain (`deploy/baremetal/debverify.py`, #246). That chain is trusted only through the pinned
keyring (`KEYRING_SHA256`) and a good signature by a pinned trixie key (`SIGNERS`). A `generated dracut-over:`
line is accepted only for a path on `uki.DRACUT_OVER`, the pinned list of the paths dracut writes over, each
with the dracut line that writes it. A link must point where the list says; a file must be the dracut-core file
the list names. A dracut update that writes over another package path fails the build until that list grows in
a reviewed change; it is never reclassed by itself. Moving the snapshot to a new Debian release, or to a
new archive key, moves `KEYRING_SHA256`, `SIGNERS` and `e2e/lib/debian-keyring.sh` in the same pull request.

### Updating boot pins

1. Authenticate each candidate archive before computing a replacement pin. For Debian, use the
   trusted snapshot keyring to verify the suite's `InRelease`, check the package index against its
   signed SHA-256, and match the candidate archive to the exact package, version, architecture and
   SHA-256 in that index. For Arch microcode, obtain the archived package and its detached signature
   and run `pacman-key --verify PACKAGE.sig PACKAGE` with the trusted Arch Linux keyring. Refuse an
   unauthenticated candidate.
2. Run `sha256sum PACKAGE` for `package_sha256`. Extract only the expected payload from that same
   archive. Use `dpkg-deb --fsys-tarfile PACKAGE | tar -xOf - ./boot/vmlinuz-RELEASE` for the kernel,
   or the same command with `./usr/lib/systemd/boot/efi/linuxx64.efi.stub` for the stub. For microcode,
   use `tar --zstd -xOf PACKAGE boot/intel-ucode.img`. Enable pipefail, save the extracted bytes,
   and run `sha256sum PAYLOAD` for `sha256`. Record the exact archive URL and version, plus the
   kernel's release for `uname`.
3. If the kernel pin moves, run `{ cat VMLINUZ; head -c 4096 /dev/zero | tr '\0' R; } | sha256sum`
   on the extracted pinned kernel and update `QEMU_KERNEL_SHA256` in `tests/uki_qemu_kernel.py`.
   Review the new pins and derived digest alongside the inventory and snapshot updates.

A pinned snapshot also freezes security fixes, so how stale it may get has a limit. **The date must be moved
whenever a Debian security advisory (DSA, or a point release's security update) touches a package that the
inventory names**, and in any case before an image is signed for production. The client binary is not pinned by
a hash: its line says `=compiled`, and `build --unlock-client` holds it to the binary this commit compiles.
