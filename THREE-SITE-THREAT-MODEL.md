# Three-site KMS: threat model and invariants (Phase 0, #60)

**Status: proposal under evaluation (#59).** This document defines what the three-site design must
withstand before any production bootstrap code is written. It does not change a current contract:
until a phase's evidence and a recorded decision exist, [PIN-CUSTODY.md](PIN-CUSTODY.md) (static,
TPM-sealed user PINs, no runtime PKA), [FENCING.md](FENCING.md) (one independent activation
signer) and `deploy/baremetal/` (single-site commissioning, TPM-only disk unlock as the interim
baseline) remain authoritative. The secrets and their lifecycles are in
the operators' secrets inventory, kept in their private repository.

## The goal, stated as invariants

**Availability.**
- **A1.** Any one node that reboots is restored, unattended, by either healthy ACTIVE peer.
- **A2.** Any two nodes that reboot are restored by the remaining healthy ACTIVE node.
- **A3.** A total outage (all three down) is restored by one manual recovery at one node, after which
  A1/A2 restore the rest.
- **A4.** No single provider, datacenter, network path or device failure stops the cluster from
  serving. **Since ADR-0002 D32 (2026-10-05), every server serves** under its own majority-co-signed lease,
  and stateful operations commit on a majority (FENCING.md). What follows is the single-active design D32
  supersedes: one serving site at a time under fencing, the others standby. Every site needs a
  short-lived activation lease, and recovery does not grant one (FENCING.md). **Decided (ADR-0002 D28 and #351, 2026-10-04), not
  built:** the lease's issuer is **majority agreement**, not a separate authority host: an activation lease
  needs two signatures from {node a, node b, node c, the owner}, two of the three servers being the normal
  path and the owner's touch-required key the recovery path, so a total-outage recovery (one server
  opened by hand plus the operator) can issue one, the owner alone cannot, and no lease may overlap
  another site's. A partition minority cannot activate itself. Two compromised servers could, the same
  bound D28 accepts for heartbeats. *Until it is built*, the issuer is `regalia-fence`, a single key
  that must sit in a failure domain independent of both providers; if it is lost, the surviving site
  stops serving at lease expiry.

**Security.**
- **S1.** In unattended bootstrap, no single location holds what unlocks a node's disk: the node's
  TPM contribution and one authorized peer's contribution are both required, so local possession of
  the hardware is not enough. **The one exception is the A3 manual recovery path:** the per-node
  recovery keyslot credential unlocks a node by itself. It is therefore held apart from every site,
  by the Owner under formal physical custody, and every use is logged (S6) and followed by rotation.
- **S2.** Eligibility is defined separately for the two roles, from the current signed membership:
  - **to receive** a peer contribution (be unlocked): ACTIVE or MAINTENANCE;
  - **to authorize** (give a contribution): ACTIVE only.
  DRAINING, QUARANTINED, RETIRED and REVOKED_STOLEN nodes neither receive nor authorize.
- **S3.** A captured bootstrap exchange cannot be replayed: every contribution is bound to one boot
  session's fresh ephemeral key and the peer's nonce.
- **S4.** Unlocking a disk grants nothing else: serving needs a fencing lease from the independent
  authority (FENCING.md; the current single-active contract. Under ADR-0002 D32, decided and not built, serving
  needs the server's own runtime lease, co-signed by two of the three servers); key use needs the HSM's own authorization; neither is a bootstrap result.
- **S5.** Long-term service private keys never leave hardware; no online bundle carries an SO PIN,
  a YubiKey PUK or management key, a membership-root key or a recovery credential.
- **S6.** Every security decision (quote verdicts, contributions issued or denied, manifests,
  revocations, recoveries) leaves an off-node, tamper-evident audit record without secrets.

## Failure domains

| Domain | What compromising it gives | What still holds |
|---|---|---|
| One server, powered off, stolen | Its disks, TPM, HSM (if attached), WG-BOOT key sealed in the TPM | S1: no peer contribution once revoked or once away from the datacenter networks (peers accept WG-BOOT only from the declared datacenter addresses); HSM keys need the HSM PIN, sealed to that TPM's measured boot |
| One server, running, root compromised | Its unlocked disk, its HSM session, its WG-SERVICE identity | S4: no activation lease unless it is the fenced active site (current; under D32, decided and not built, no runtime lease without two co-signers, and every server is active); S5: no exportable key; revocation (#69) and lease expiry (#74) bound the window; detection is the audit trail and attestation drift |
| One datacenter (physical) | Every server in it; staff cannot open the locked drawers (custody plan) | Other sites; chassis-intrusion and access logs as detection |
| One provider (two sites may share provider X) | Both of its sites' power, network and remote hands: **one administrative failure domain** | The site at provider Y; A3 manual recovery |
| Network partition | Peers cannot reach each other | Fail closed: a peer whose membership is older than the freshness bound authorizes nothing (design question 1); serving continues only under a valid lease |
| A malicious or compromised peer | It can refuse to help (availability) or try to help the wrong node | The alternate peer path (A1); it holds only its own contribution, never a whole unlock credential (S1); it cannot mint membership (offline root) |
| Stale membership on one peer | It may still help a node revoked elsewhere | Freshness bound (question 1); revocation is restrictive-only and propagates to every reachable peer |
| Rollback of a node's disk, or of its manifest | Old manifest, old epoch | Highest accepted epoch kept in physical TPM NV, which disk restore cannot roll back, checked at every decision. Beside it the TPM keeps the digest of the manifest accepted at that epoch, so a substituted chain of the same length (possible only if a key signed two manifests for one epoch) is refused as well, on disk or fetched from a single peer. **Rolling back the TPM NV itself** (a physical attack on the TPM) defeats that node's own anchor; the independent anchor is its peers, which each keep their own highest epoch and refuse a requester whose transcript names an older one. A whole-cluster NV rollback is out of scope |
| TPM (vendor bug, fTPM, physical attack) | Sealed local secrets on that node | S1 still needs a peer contribution; measured-boot claims are only as good as #65's real PCR mapping |
| HSM model or batch (Nitrokey batch defect seen on one unit; Pico disclosure GHSA-wq3w-g2fj-q2jq) | Availability of that device kind; for Pico, key protection is unqualified | Heterogeneous fleet only after #62–#64; until then production stays Nitrokey (decision record) |
| Management controller (iLO), its account or its network | The host's console, its power and its virtual media | A dedicated out-of-band network with no path to or from the service network (attested, not measured); credentials held by the owner, never on a host; Secure Boot and the peers' image check for what it boots; the disk stays shut without a peer or the recovery key. The console's strong login and the session audit are not built ("Break-glass access" below) |
| YubiKey | Its PIV/OpenPGP keys if the PIN leaks | PIN retry counters; admin credentials never online (S5) |
| Administrator (single owner) | Everything the owner can authorize | Offline membership root under ceremony custody; independent witness triggers (governance) |
| Package repository / firmware supply chain | Code on the node | Signed packages and pinned versions, signed firmware (HPE SPP), measured boot + IMA attestation (#65); rolling CURRENT/NEXT policies (#75) |
| Bootstrap protocol implementation (pre-root code in initramfs) | Everything it handles before root exists | Small, audited code (#67 gate 3), established libraries only, no custom primitives |

## Attacker cases the phases must test

1. **Intact powered-off theft.** The thief has the whole server and can power it anywhere. Claim
   available *before* revocation reaches a peer: the stolen node can unlock only if it reaches a peer
   over WG-BOOT **from a declared datacenter address** and that peer still lists it ACTIVE within its
   freshness bound. Away from its datacenter it gets nothing. Inside its datacenter (an insider),
   detection (access logs, chassis intrusion) must trigger revocation before the freshness bound
   lapses, so the claim is time-bounded and must be stated with the bound (#69).
2. **Running root compromise.** Out of scope for cooperative enforcement after unlock; bounded by
   fencing leases, short-lived service certificates, revocation, measured-boot reattestation and
   audit (#74). Stated limit, not a solved problem.
3. **Malicious peer.** Can deny service (handled by the other path) and can attempt to authorize a
   revoked node only if its own manifest is stale (freshness bound) or it is itself compromised
   (then: one contribution only, never a whole credential).
4. **Stale membership.** Covered by epochs, TPM-anchored highest-epoch, the freshness bound and
   restrictive-only revocation.
5. **Rollback.** Disk snapshots, old manifests and old boot images: refused by the TPM-NV epoch
   anchor (#68) and by retiring old measured policies (#75). Old TPM NV contents on one node: refused
   by the peers' own anchors (the failure-domain row above).
6. **Independent provider or site failure.** A4 and A3; two sites at one provider are one domain.

## Break-glass access

Production break-glass is the host's console and nothing else: the **physical console**, or the **iLO's virtual serial
console**. No production host runs a remote login service: the build refuses an sshd in a production image, the firewall admits
SSH from no zone, and the host probe measures that the running host has no such server. The older administrator-SSH design
([deploy/baremetal/SSH.md](deploy/baremetal/SSH.md)) is kept as a record only. The rules below are decided; the last list says
what is not built.

- **An enabled iLO is mandatory at every production site** (the owner decided). A site whose iLO is disabled or unreachable has
  on-site-only break-glass: a fault to repair, since a manual recovery (A3) and the reset of a hung update (KERNEL-UPDATE.md,
  step 3.6) then wait for the trip to the host.
- **The iLO's network.** The iLO is a way in, so it is an asset to defend.
  - *Address:* one static address per iLO, on the site's dedicated out-of-band network, through the iLO's dedicated port and
    never a port shared with the host. It is never on the service network, and no address of the KMS or of its tunnels is on
    the out-of-band network.
  - *Firewall:* default deny in both directions. In: the operators' management hosts only. Out: the iLO's event log to the audit
    collector only. Nothing is routed between this network and the service network, and nothing reaches it from the internet.
  - The addresses themselves are in the operators' private records, not in this public repository.
- **Console authentication.** The console's shell needs the same strong local authentication as the disk unlock: the owner's card,
  or an equivalent. A password-only root login is never allowed, over the virtual serial console above all.
- **Credentials.** The owner holds the production iLO credentials, encrypted with SOPS and never on a host. No automated agent
  holds or uses them.
- **Audit (S6).** Every console session and every iLO session is logged to the audit collector, the iLO's by forwarding its
  event log.
- **The exception, and its end.** Production is changed through the infrastructure code, never by hand. Break-glass is the one
  exception: only when that path cannot do the work, always audited, and every change it made is brought back into the
  infrastructure code by a pull request within a stated time. That time is still to be set.

**Not built** (tracked in regalia-kms-fvg):
- a console login: every account in the image is locked, so no console admits anybody;
- the serial console: the iLO path gives no shell;
- the console's strong authentication;
- the forwarding of console sessions and of the iLO's event log to the collector;
- a check that a break-glass change was brought back into the infrastructure code.

Until they are, nothing here claims that break-glass works or is audited. What a check enforces and what is only attested is in
[deploy/baremetal/README.md](deploy/baremetal/README.md), section 2a.

## The Phase 0 design questions, answered (to be confirmed by the phases)

**1. Freshness of restrictive membership updates under partition.** A newer manifest proves only
*ordering*, not that no restrictive update happened since. Freshness therefore comes from a
**heartbeat**: it carries the current manifest epoch, a monotonic
sequence number, an issue time and an **expiry** (at most 24 hours after issue under a v1 manifest; a
v2 manifest states the bound, `heartbeat_max_lifetime_s`, root-signed, from one hour to seven days). A peer authorizes a
bootstrap only while it holds an unexpired heartbeat for its manifest's epoch. *Who signs it* (ADR-0002 D28 and #351, 2026-10-04;
built by #199, which retired the revocation authority's single key): two signatures from {node a, node b, node c, the owner}, each node signing with a TPM key usable
only under the approved image's PCR policy, the owner with any of the owner's YubiKey 5 approval keys, and
no separate authority host. The peer checks:
- the expiry against **authenticated time** (NTS-authenticated NTP, with the TPM clock as a monotonic
  floor between syncs). FENCING.md already requires authenticated time for the same reason: an
  attacker who controls the clock can make an old proof look current;
- the sequence against the highest one it has accepted, kept in **TPM NV** outside restorable disk
  state, so a captured older heartbeat cannot be replayed after a rollback.
Without authenticated time, or past the expiry, the peer fails closed: availability yields to
security, and A3 covers the gap. The bound is the explicit trade: it is both how long a partitioned
peer goes on helping a node revoked meanwhile and how long the nodes may go without a quorum (or the owner's
hand recovery, `owner.py beat`) before every reboot needs the recovery key. The owner sets it in the manifest; `heartbeat_watch.py` warns while it runs out.

**2. The powered-off theft claim before revocation.** As case 1: denied away from the datacenter
networks; inside them, bounded by detection plus the heartbeat expiry (question 1). Not "immediately
global", and only as strong as the peers' authenticated time.

**3. Bootstrap eligibility versus service signing authority.** Different capabilities with different
issuers. ACTIVE (or MAINTENANCE) membership makes a node *eligible to be unlocked*; ACTIVE makes a
peer *eligible to authorize*; neither makes a node a signer. Serving needs the fencing authority's
lease (FENCING.md; since D32, each server's own lease, co-signed by 2 of the 3 servers and non-exclusive,
not built; today one independent signer); key use needs the HSM's own
authorization. Peer runtime leases (#74) must not become a second activation authority.

## Device profiles and their assurance

| Profile | Devices | Measured boot / attestation | Local secret | Key protection | Status |
|---|---|---|---|---|---|
| A | TPM2 + Nitrokey HSM 2 + YubiKey | Yes (TPM quotes, #65) | TPM-sealed | Nitrokey, qualified | Production candidate (current fleet) |
| B | TPM2 + PicoHSM | Yes | TPM-sealed | Pico, **unqualified**; open disclosure | Lab only until #62–#64 and a decision |
| C | Bootstrap YubiKey + Nitrokey + operational YubiKey | **No TPM: no measured boot, no quote** | YubiKey-held, presence-based only | Nitrokey | Needs an explicit alternative-assurance decision |
| D | Bootstrap YubiKey + PicoHSM | No | YubiKey-held | Pico, unqualified | Lab only |

A TPM-free profile does not inherit measured-boot properties: a YubiKey can hold a secret but
cannot attest what code asked for it. It also has nowhere to seal an unattended PIN (the user PIN and
the YubiKey PIN are TPM-sealed systemd credentials today), so **profiles C and D cannot meet the
unattended-availability invariants A1 and A2**: unlocking them needs an operator, or a non-TPM PIN
mechanism that a separate decision would have to define and justify. Hardware equivalence is never
assumed.

## Single-node profile (regalia-kms-dx7)

**Status: decided 2026-11-18 and built, but not run on production hardware yet.** CI runs one node on a software TPM and a
software token (`e2e/one-node.py`). Enrolment writes etcd's files, and the daemon, once configured, watches etcd and writes the
state files that a lease request needs, so an installed node with an audit collector configured gets its runtime lease and serves.
Without a collector it refuses every operation (regalia-kms-2kmi, see
[LIMITATIONS.md](LIMITATIONS.md#single-node-deployments)). The design is [docs/design/single-node.md](docs/design/single-node.md); the limits the operator
acknowledges at genesis are [docs/single-node-limits.md](docs/single-node-limits.md); what is still missing is in
[LIMITATIONS.md](LIMITATIONS.md#single-node-deployments).

A single-node deployment is a profile of its own, signed at genesis (`topology.profile` = `single-node`), not a
three-node cluster in a permanent outage. The owner, present with a card, takes the peer's place where a peer was
the party with current knowledge (boot unlock, image retirement, revocation). Where nobody can take it, the
invariant is lost, and the operator acknowledges it.

| Invariant | On one node | Why |
|---|---|---|
| **A1** one rebooted node restored unattended by a peer | **does not hold** | No peer. Every boot needs the owner's card (decision Q1), or the recovery key |
| **A2** two rebooted nodes restored by the third | **does not hold** | There is one node |
| **A3** a total outage restored by one manual recovery | **holds, and is every boot** | One owner-attended unlock restores the whole deployment; there is no rest of the cluster. Anchor damage is re-anchored from the owner's chain, cross-checked against the audit collector (Q5) |
| **A4** no single provider, site, path or device failure stops serving | **does not hold** | One node at one site is a single failure domain |
| **S1** no single location holds what unlocks a disk | **holds** | The disk still needs the TPM's contribution and a second one: the owner's, encrypted to both owner cards and never stored on the node, given in the existing protocol. The recovery-key exception is unchanged |
| **S2** eligibility to receive and to authorize, from the current membership | **holds, with the owner as the authorizer** | The owner's unlock tool applies the same check a peer does: the node must be ACTIVE or MAINTENANCE, on an image the manifest lists. No node authorizes |
| **S3** a captured exchange cannot be replayed | **holds** | The owner's answer is bound to the boot session's fresh key and nonce, as a peer's is |
| **S4** unlocking grants nothing else | **holds, weaker** | Unlocking still grants no lease and no key use (the HSM's own authorization). But the runtime lease is self-issued and the activation 1 of 1: no party outside the node can withhold serving |
| **S5** long-term keys never leave hardware | **holds** | Unchanged |
| **S6** an off-node audit record of every decision | **holds as far as the collector has acknowledged** | The external audit collector is mandatory (Q4): stateful operations are refused while none is configured. An allowed operation already waits for the collector to acknowledge its record, and fails closed without it (`requireRemote` in `internal/operations/coordinator.go`). Other records (denials, the node's own trails) are on the node's disk until the collector takes them, so a node destroyed or stolen before then takes them with it. With no peer, the collector holds the only off-node copy |

Attacker cases on one node:
- **Powered-off theft (case 1):** defended by the owner unlock. A stolen node does not open without the owner's card,
  wherever it is powered on. There is no freshness-bound window, since no peer helps it.
- **Running root compromise (case 2):** not bounded by co-signers. The node is its only signer. Revocation is the owner
  alone, and it reaches the node only if the node is reachable (hot theft, Q7, accepted).
- **Malicious peer (case 3) and stale membership on a peer (case 4):** no peer.
- **Rollback (case 5):** the node's TPM anchor holds as on three nodes. With the anchor damaged, the bound is the owner's
  copy of the chain plus the audit collector's highest epoch, not two independent TPM anchors.
- **Provider or site failure (case 6):** a full outage.

## Lab baseline (recorded 2026-10-01)

| Item | State |
|---|---|
| One Nitrokey HSM 2 (staging) | attached; firmware 4.1, hardware 24.13; PKCS#11 contract 14/0 (#62) |
| Two more Nitrokey HSM 2 (staging) | on the bench, not attached |
| Two PicoHSM staging units | not attached; firmware under disclosure GHSA-wq3w-g2fj-q2jq |
| Three YubiKeys (staging) | not attached |
| ACS ACR40U (SLE-4442) | attached; validated (regalia#43) |
| HPE DL360 Gen9 ×3 with TPM 2.0 | **not delivered** at this baseline (expected mid-October). Since then: on 2026-11-03 one host's TPM EK certificates were measured with standard tooling (tpm2-tools and openssl), not this software (`LIMITATIONS.md`, #190); the other two are not measured. Every TPM, PCR, initramfs and LUKS phase of this software on real hardware is still open |
| Software | Debian 13, OpenSC 0.26.1, pcscd 2.3.3, libccid 1.6.2, OpenSSL 3.5.1, cryptsetup 2.7.5, nftables 1.1.3, swtpm (kernel vTPM via tpm_vtpm_proxy for harness work) |

Invariants under test are A1–A4 and S1–S6 above. Evidence format: each phase records device serials (in the operators' private records),
firmware and software versions, the exact commands, positive and negative outcomes, sanitized logs
and stated limits on its issue; harness evidence (swtpm, SoftHSM, network namespaces) is labelled as
such.

## Lab and evidence (to be filled per phase)

Each phase records: device serials (staging only for destructive work), firmware and software
versions, the exact commands, positive and negative outcomes, sanitized logs and stated limits, on
its issue. Software and emulation (swtpm, network namespaces) are harness evidence; they never
substitute for the physical qualification a phase names.
