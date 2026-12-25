# Regalia KMS: the limits of a single-node deployment

Version: regalia.single-node-limits/v3

This is the text an operator acknowledges at a single-node genesis (regalia-kms-dx7). The genesis
tool prints it and records the SHA-256 of this file's bytes in the root-signed membership manifest,
as topology.single_node_limits_sha256. One changed character changes that digest, so this file is
never edited in place: a change is a new version, with a new version line. It is plain ASCII text.

Every row states what is built, and marks what is not, with the two markers below. Where the design
and the code differ, the row says what the code does. The "3 nodes" column is the three-node design
(ADR-0002 D32); LIMITATIONS.md says what of it is built. The per-row status is in LIMITATIONS.md,
section "Single-node deployments".

The node count is chosen at genesis and signed into the manifest. It is never inferred from how many
nodes answer: a node alone in a three-node manifest is a three-node cluster in an outage. A one-node
deployment becomes a three-node one only through a new genesis.

Words used:
- supported: the guarantee holds as it does on three nodes;
- degraded: it works, with the consequence named;
- not supported: the guarantee does not exist on one node;
- built: in the code on main;
- not built: in the design, not in the code.

| Feature or guarantee | 1 node | 3 nodes | Consequence with 1 node |
|---|---|---|---|
| Signing and decryption (stateless operations) | supported | supported | One HSM per node holds the keys either way. Built: the daemon serves signs and decrypts under its runtime lease. |
| Stateful operations (approval spend-once, Cosmos sequence, key state) | degraded | supported | One disk holds the state, with no replica: a lost disk loses the latest spends. Built: the daemon reserves each spend in its own policy journal on that disk, refuses the operation while no audit collector is configured, reconciles the journal against the collector's acknowledged stream at startup, and a snapshot restore raises the state epoch that the daemon judges against the chain: it starts only once the store holds it, and serves only on the state its lease names. Not built: the collector's spend audit that detects a re-spend (a library, no daemon writes it and no running collector runs it), the spends committed to the installed single-member etcd, and a run of the restore end to end, a replacement included: the pieces are in the code, the run is not. |
| Activation (who may serve) | degraded | supported | Built: the manifest's 1-of-1 activation rule and the library that verifies it. Not built, in the running system, for one node and three alike: nothing issues or enforces an activation yet; what gates serving is the runtime lease, below. No second signer can refuse a root-compromised node. |
| Activation after a crash during a grant | degraded | supported | In the built library, a grant whose record cannot be written after the counter's raise stops the node's activations, the same site's renewals included: with 3 nodes a co-signer names the last grant, with one the node stays stopped until the owner restores the floor. Not built: the owner's floor restore, and, in the running system, any activation (above). |
| Runtime lease (a revoked or cut-off node stops within 30 s) | degraded | supported | Built: the node issues its own 30 s lease, bound to its measured boot and its current state, and the daemon serves under it in admission mode single. The daemon judges the state epoch the lease names against the membership chain it verifies, and serves a key operation only while the lease and the state it holds agree: the joined gate is asked before the token, and again after the audit record is acknowledged, and a refusal there withholds the result. Self-issued: nobody outside the node can withhold it. Not built: a run of this gate over a restore end to end (the daemon's half is in the code and tested, the run is not), and the state entries a node or an approver set signs: the daemon's judge knows neither, and refuses them all. |
| Survives the loss of a node | not supported | supported | Inherent to one node; nothing to build. Any node failure, reboot or maintenance is a full outage of the KMS. |
| Survives a site, provider or network-path outage | not supported | supported | Inherent to one site; nothing to build. One site is a single failure domain. |
| Unattended reboot | not supported | supported | Built: the owner's machine is the node's one unlock peer, so every boot needs the owner's card, or the disk recovery key. A power cut means downtime until the owner acts. |
| Theft of a powered-off node | supported | supported | Built: the disk opens only with the owner's contribution (3 nodes: a peer's), so a stolen box does not unlock. |
| Theft of a running node (hot theft) | degraded | supported | Built: no peer stops leasing it: it serves until it loses power or the owner's revocation is imported on that node, so a revocation does not reach a stolen node that is no longer reachable. |
| Root compromise of the node | not supported | degraded | Inherent to one signer; nothing to build. The node is its only signer (3 nodes: no lease without two co-signers). |
| Retiring an old signed boot image | supported | supported | Built: the owner's unlock tool verifies the node's quote and refuses an image the manifest no longer lists (3 nodes: the peers). |
| Revocation | degraded | supported | Built: the owner alone revokes, and revoking or quarantining the only node is typed as a shutdown of the KMS before it is committed. |
| Heartbeats | degraded | supported | Built: the node signs its own heartbeat, one of one, with no peer and no owner co-signature: it proves only the node's own freshness, with no peer bound to stop helping a revoked node. |
| Rolling measured-boot update | degraded | supported | Built: each reboot is a planned outage, refused by the owner's tool without the flag; the owner unlocks the node on the new image, and its state is the retire evidence. |
| Site advance (PCR 12) | degraded | supported | Built: the same planned outage, and the owner judges the new site configuration in the quote its unlock verifies. |
| Rollback protection of the membership (TPM anchor) | supported | supported | Built: the TPM counter and record work on one node. |
| Re-anchor after anchor damage | degraded | supported | Built: from the owner's copy of the chain, cross-checked against the audit collector, instead of two independent nodes. A compromised owner laptop can roll the node back, but not below what the collector saw. A compromised laptop and a compromised collector together are not bounded. |
| Recovery after a total outage | degraded | supported | Built: one owner-attended boot on the node's own disk, and a lost disk or a replacement stays held at every boot until its restore. There is no rest of the cluster to restore from, and anchor damage is the re-anchor row above. |
| Lone-survivor mode, fencing, take-over, rejoin | not supported | supported | Built: nothing to survive or fence: a survivor authorization, a fence, a take-over and a rejoin are each refused, naming the profile. |
| Cross-node detection (fleet alerts, a withheld chain) | not supported | supported | No fleet to compare with. Built in part: two alerts compare the node with the audit collector's witness of its own streams, and they fire only while the monitoring service scrapes the collector, which is a contract with a reference implementation, not a deployed service. |
| Audit trail | supported | supported | Built: every operation, the stateless ones included, is refused unless a reachable audit collector acknowledges its record, and a stateful one earlier still while none is configured. The collector is a contract with a reference implementation in this repository: no production service is chosen or deployed. |
| Operation approvals (m-of-n card holders) | supported | supported | Built: not bound to nodes. An approval names the one node, with no failover. |
| Key backup and restore (DKEK, Shamir) | supported | supported | Built: the encrypted envelope format, whose unit tests open an envelope rewrapped to a new KEK on a second simulated device; and the restore drill, which seals to a real card's KEK and, after the card's wipe, opens the same envelope only once the KEK is restored from its DKEK-wrapped backup, under the same pinned public key. The drill needs a disposable real card, a ceremony checkout and sc-hsm-tool's destructive steps, and runs on the bench, not in CI. Not built: the Shamir-protected KEK material, the production ceremony that restores the KEK into a replacement token, blocked and in conflict with the on-token-origin guard, and a restored node, a replacement included, getting its lease and serving. The design's recovery path, not a working one today. |
| Latency of stateful operations | supported | supported | Built: no majority round trip; the spend goes to the journal on the same disk, faster than 3 nodes. |

## The owner's decisions (2026-11-18)

- Q1. Who gives the second half of the disk key at boot? The owner's card, at every boot: reboots
  are attended. A TPM-only unlock is not offered, and an external unlock witness is not built.
- Q2. Heartbeats: self-signed by the node (threshold 1 of the node). The owner does not co-sign them.
- Q3. Changing size in place (1 to 3, 3 to 1): not in this version; a new genesis. 1 to 3 in place
  may come later as its own root-signed step; 3 to 1 in place never.
- Q4. The external audit collector is mandatory: stateful operations are refused without one.
- Q5. After anchor damage: re-anchor from the owner's chain, cross-checked against the collector,
  not a new genesis. A collector that saw a higher epoch, or does not answer, is a refusal.
- Q6. The owner's two cards are kept, unchanged: they hold the owner's unlock contribution, and one
  lost card must not strand the node.
- Q7. Hot theft (a running stolen node serves until it loses power): accepted, and documented here.

With no peer to restore from, the recovery path is the backup: a timed restore of the DKEK backup
and the owner cards onto a fresh node is part of the single-node production gate, and its measured
time is the single-node recovery time objective.
