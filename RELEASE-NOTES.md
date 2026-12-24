# Release notes

## 1.0 (single node)

Read this before you install. It says what 1.0 does on one node, and then what it does not do. Each limit names its source in this
repository. The full technical list is in [LIMITATIONS.md](LIMITATIONS.md).

### What 1.0 does

- It keeps your signing and encryption keys in hardware tokens on a server you own. Clients use the keys through an API and never
  receive them ([README](README.md#what-it-does--doesnt-do)).
- It checks every caller's certificate, applies your policy to every operation, and writes a tamper-evident audit log.
- It signs releases, commits and Cosmos transactions, issues certificates, unwraps SOPS data keys, and protects secrets such
  as passwords and API tokens.
- It runs on one node. The owner unlocks the disk at each boot. A server that is stolen while switched off stays locked.
- An automated test runs one node from first setup to revocation, with a software TPM and a software token
  ([`e2e/one-node.py`](e2e/one-node.py)).

### What 1.0 does not do

#### 1. Rotating the system-phase PCR signing key is not built

This offline key signs the boot measurements of each approved system image. The TPM lets the node update its anchor, the
record that stops an old membership from being restored, only under that key. The anchor names one key, and there is no
way yet to accept an old and a new key side by side.

- **What it costs you:** Rotating the key makes the node's anchor unusable until it is re-anchored. This is the same for a planned rotation and
  after a suspected compromise. With one node, that is an outage of the whole KMS, and the owner has to run the re-anchor. The
  re-anchor has been rehearsed on software TPMs only, and that end-to-end rehearsal used three nodes. The one-node form has unit tests only.
  No physical TPM has been re-anchored. The key that signs the node's heartbeats is tied to the same PCR key and is made once, at
  enrolment, so a re-anchor alone does not bring heartbeats back. Without a live heartbeat the node cannot renew its permission to serve, so
  the KMS stays down until the node is enrolled again. Enrolling a server again when its TPM was already enrolled has not been shown to work. The
  production image also has no console login yet to run the re-anchor from (see "You cannot log in to a production node" below).
- **What to do instead:** Do not plan routine rotations of this key on 1.0. Keep it offline. If you suspect a compromise, plan for an outage with
  the owner present, and for enrolling a replacement node on other hardware. Rotation is planned as the first item after 1.0.
- **Source:** [LIMITATIONS, "Rotating the system-phase PCR key: not built" and "The total-outage re-anchor is rehearsed on software TPMs only"](LIMITATIONS.md#membership-heartbeats-and-recovery-deploybaremetal);
  [what the rehearsal does not show](deploy/baremetal/MEMBERSHIP-RECOVERY.md#in-a-total-outage-388); [the one-node re-anchor](deploy/baremetal/MEMBERSHIP-RECOVERY.md#single-node-docsdesignsingle-nodemd-47);
  the heartbeat key: `policy` and `create` in [`signkey.py`](deploy/baremetal/signkey.py), `node_beat_signer` in [`node.py`](deploy/baremetal/node.py);
  the permission to serve: `_issue` in [`lease.py`](deploy/baremetal/lease.py); enrolling again: `signing_key` in [`enrol.py`](deploy/baremetal/enrol.py) and
  [the one-node limits of re-enrolment](deploy/baremetal/ETCD.md#one-member-under-the-single-node-profile-regalia-kms-dx76).

#### 2. It has not run on production hardware yet

Neither this software nor a key ceremony has run on the production servers. The Nitrokey HSM 2 is not yet qualified for production, and the
Pico HSM is supported but not qualified. The drill that pulls a token out and puts it back has not been run.

- **What it costs you:** The tests use software TPMs and software tokens. A real server, TPM or token may behave in a way they do not show.
- **What to do instead:** Use it for development, testing and staging. Do not protect production keys with it until the hardware is qualified.
- **Source:** [LIMITATIONS, "Overall"](LIMITATIONS.md#overall) and ["Tokens and the HSM gate"](LIMITATIONS.md#tokens-and-the-hsm-gate-72); [README](README.md).

#### 3. One node is one point of failure

There is no second node to take over.

- **What it costs you:** Any failure, reboot or maintenance of the node stops the KMS. So does an outage of its site, provider or network.
- **What to do instead:** Make sure the systems that call the KMS can wait while it is down. If they cannot, one node is not the right choice.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Survives the loss of a node" and "Survives a site, provider or network-path outage".

#### 4. When the audit collector is down, the KMS is down

The audit collector is a separate service that you provide. 1.0 defines what it must do, and includes a reference version for tests, but not a production
service. The KMS waits for the collector to confirm each allowed operation before it uses a key.

- **What it costs you:** If a collector is configured but cannot be reached, the KMS refuses every operation, and it does not start. If no collector is configured, the
  KMS starts, but then refuses every operation it would otherwise allow. There is no switch to turn this off. After an
  outage the KMS sends the missing records by itself, but only if the collector still holds every record it had confirmed. If the collector is empty, or lost
  records it had confirmed, the KMS does not start until the owner signs a statement for that collector, and then the missing records are sent again. If confirmed
  records were lost, the KMS also raises an alarm at the collector. Part of this owner step runs on the node's console, and the production image has no console
  login yet (see "You cannot log in to a production node" below).
- **What to do instead:** Set up the collector on another machine before you install, and configure it before the KMS first starts: a collector added later is
  empty, so it needs the owner step too. Check it with `regalia-audit-ship conformance`. Run it as carefully as the KMS itself, and back up its records. If the KMS
  refuses the collector because it is empty or lost records, follow the owner step below. Before the owner signs, ask whoever runs the collector what it lost. If
  the KMS says that its client certificate changed, hand the records over to the new certificate instead. If the two histories differ, or the collector holds more
  than the KMS, treat it as an incident: no signature lifts that. The same section covers all three.
- **Source:** [LIMITATIONS, "Audit and monitoring"](LIMITATIONS.md#audit-and-monitoring); [POLICY-ANCHOR, "Availability trade-off"](POLICY-ANCHOR.md#availability-trade-off-a-collector-outage-becomes-a-kms-outage-at-startup)
  and ["Operator recovery"](POLICY-ANCHOR.md#operator-recovery);
  [the owner step](deploy/baremetal/AUDIT-COLLECTOR.md#43-the-daemon-refuses-to-start-a-collector-that-is-empty-or-lost-events); refused operations, in both cases:
  `Execute` in [`coordinator.go`](internal/operations/coordinator.go) and `Record` in [`audit.go`](internal/audit/audit.go); the start, in both cases: `ReconcileContinuity` in
  [`reconcile.go`](internal/audit/reconcile.go); sending the missing records: the background shipper in [`shipper.go`](internal/audit/shipper.go), after `RecordCatchUp` in
  [`collector_recovery.go`](internal/audit/collector_recovery.go) recorded that the collector is behind, and `FinishCollectorRecovery` in the same file for the owner step; no collector configured: `auditSinkFor` in [`main.go`](cmd/regalia-kms/main.go).

#### 5. The node does not restart without the owner

Every boot needs the owner's card, or the disk recovery key.

- **What it costs you:** After a power cut, the KMS stays down until the owner acts.
- **What to do instead:** Decide who holds the owner cards and how you reach them. Keep both cards, and keep the recovery key sealed and offline. Use
  backup power.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Unattended reboot"; [PIN-CUSTODY, "The disk recovery key"](PIN-CUSTODY.md#the-disk-recovery-key).

#### 6. A short TPM error at boot can stop the normal unlock

The boot step that prepares the owner's unlock reads the TPM once. It does not try again. The check that runs before
it (`-render-check`) also asks the TPM only once, on a node that is not enrolled yet.

- **What it costs you:** One brief TPM error ends that step. The owner's unlock cannot be used for that boot, and the console asks for the recovery key.
- **What to do instead:** Restart the node and unlock it as usual. Use the recovery key only if the error comes back: a used recovery key must be replaced.
- **Source:** [LIMITATIONS, "One transient TPM error fails an anchor read"](LIMITATIONS.md#membership-heartbeats-and-recovery-deploybaremetal); `preGenesis` in [`pregenesis.go`](cmd/regalia-unlock/pregenesis.go);
  [`regalia-boot-render.service`](deploy/baremetal/initrd/regalia-boot-render.service); [PIN-CUSTODY](PIN-CUSTODY.md#the-disk-recovery-key).

#### 7. Every update is a planned outage

No other node can serve while this one reboots. This also applies to a change of the measured site configuration, such as a move.

- **What it costs you:** The KMS is down from the reboot until the owner unlocks the node. The owner must be there to accept the new image. The update has not
  been run on a physical server.
- **What to do instead:** Plan a maintenance window with the owner present, and follow the one-node update procedure.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Rolling measured-boot update" and "Site advance (PCR 12)";
  [KERNEL-UPDATE, one-node procedure](KERNEL-UPDATE.md#single-node-host-the-update-is-a-planned-outage-dx78) and [what has been shown](KERNEL-UPDATE.md#what-has-been-shown-and-where).

#### 8. Used approvals and Cosmos sequences are kept on one disk

The node records which approvals and Cosmos sequence numbers were used. There is no second copy on another node.

- **What it costs you:** If the disk is lost, the latest records are lost with it. The KMS refuses to start on a restored copy that is older than what the audit
  collector has acknowledged, and it stays stopped until you put the newer copy back. If the newer copy was lost with the disk, the KMS stays
  stopped: an empty record is refused in the same way, and there is no documented procedure for this case yet. The separate check that looks for an approval used twice is a
  library only. No running service uses it yet.
- **What to do instead:** Take the control-plane export often, and always before planned work. Keep the newest copy away from the node. An export
  is enough to start again only if the collector has recorded nothing since it was taken. Carrying an export out of a real site and restoring it on a rebuilt node has not been done yet.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Stateful operations"; [LIMITATIONS, "The collector's D25 check is a library, not yet a running collector"](LIMITATIONS.md#membership-heartbeats-and-recovery-deploybaremetal);
  [POLICY-ANCHOR, "Operator recovery"](POLICY-ANCHOR.md#operator-recovery); [the control-plane export](deploy/baremetal/README.md#6-backups-the-control-plane-export-never-an-image);
  `reconcilePositions` in [`reconcile.go`](internal/audit/reconcile.go).

#### 9. The first Cosmos sequence number is not checked

After the first one, the KMS accepts only the next number. It accepts any number the first time it signs for an account on a chain, and again after a reset or a migration.

- **What it costs you:** A wrong first number is accepted. The KMS then expects the number after it, not the one your chain expects.
- **What to do instead:** Read the account's sequence from the chain before the first signature for each chain and account, and after every reset or migration. If the first number
  was too high, `regalia-kms -recover-cosmos-sequence` is the way back. Follow its procedure closely: a wrong value typed there can block the account.
- **Source:** [LIMITATIONS, "Every rule takes only the next Cosmos sequence, but the first value is unconstrained"](LIMITATIONS.md#membership-heartbeats-and-recovery-deploybaremetal);
  [COSMOS-SUPPORT, the recovery procedure](COSMOS-SUPPORT.md#procedure-cosmos-sequence-recovery); per chain and account: `sequenceKey` in [`policy.go`](internal/policy/policy.go).

#### 10. A node stolen while running keeps serving

A node that is switched off is protected: its disk stays locked. A running node renews its own permission to serve, and
nobody outside can stop it.

- **What it costs you:** A stolen node serves until it loses power, or until the owner's revocation is imported on that node. A revocation cannot reach a
  node you can no longer reach.
- **What to do instead:** Protect the server physically. Make sure that moving it cuts its power. Make sure your other systems can stop trusting its keys.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Theft of a running node (hot theft)" and "Runtime lease".

#### 11. Nothing outside the node limits an attacker with root access

The node is its only signer. With three nodes, others would have to agree before it could serve.

- **What it costs you:** If an attacker gets root access on the node, no other node can refuse to let it serve.
- **What to do instead:** Watch the audit collector and the alerts from outside the node. If you suspect root access, treat it as a compromise of the KMS.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Root compromise of the node" and "Activation (who may serve)".

#### 12. Revoking the only node shuts down the KMS

Only the owner can revoke it, and there is no other node to carry on.

- **What it costs you:** Revoking or quarantining the node stops all operations.
- **What to do instead:** Prepare a replacement node before you revoke, if you have the time. The tool asks you to type a phrase that confirms the shutdown.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Revocation".

#### 13. Repairing a damaged anchor relies on the owner's records

With three nodes, two other nodes confirm the correct state. With one node, the owner's copy is used and is checked against the audit collector.

- **What it costs you:** The KMS is down during the repair. The repair is refused if the collector has no record to check against. An attacker who controls the owner's
  laptop can take the node back to an older state, but not to one older than the collector has seen. If the attacker controls the collector too, there is no such limit.
  An old collector export still passes the check, because its receipts carry no signed time.
- **What to do instead:** Keep the owner's laptop and the collector separate, and under different access. Export fresh collector records for each repair.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Re-anchor after anchor damage"; [LIMITATIONS, "Collector receipts carry no signed time"](LIMITATIONS.md#audit-and-monitoring);
  [the one-node procedure](deploy/baremetal/MEMBERSHIP-RECOVERY.md#single-node-docsdesignsingle-nodemd-47).

#### 14. Recovery from a lost node is a restore, and it has not been timed

There is no other node to copy from. You enrol a replacement node and restore the keys and the owner cards from backup.

- **What it costs you:** The KMS is down until the restore is finished. We do not have a measured recovery time to give you.
  You may not be able to reuse the same server: enrolment refuses a TPM that was already enrolled, and the step that would clear it has not been shown to work.
- **What to do instead:** Keep the key backup and its shares away from the node. Plan for other hardware, with a TPM that was never enrolled. Rehearse
  a full restore on it, and time it, before you depend on the KMS.
- **Source:** [LIMITATIONS, "Single-node deployments"](LIMITATIONS.md#single-node-deployments): "Key backup and restore" and "Recovery after a total outage"; [the one-node limits](docs/single-node-limits.md#the-owners-decisions-2026-11-18);
  a TPM that was already enrolled: `signing_key` in [`enrol.py`](deploy/baremetal/enrol.py) and [the one-node limits of re-enrolment](deploy/baremetal/ETCD.md#one-member-under-the-single-node-profile-regalia-kms-dx76).

#### 15. One node cannot grow into three

The number of nodes is fixed when the KMS is first set up.

- **What it costs you:** Moving to three nodes means a new setup from the start. It is not an upgrade.
- **What to do instead:** If you expect to need three nodes, decide that before you install.
- **Source:** [The one-node limits, decision Q3](docs/single-node-limits.md#the-owners-decisions-2026-11-18).

#### 16. The anchor-policy key cannot be replaced

This offline key is chosen at first setup. No one can change it later, not even with the root key.

- **What it costs you:** If it is lost or has to be replaced, you need a new setup and must enrol the node again.
- **What to do instead:** Protect its backup shares as carefully as those of the root key.
- **Source:** [LIMITATIONS, "K_A and the card record are pinned in the v4 manifest"](LIMITATIONS.md#ceremony-inputs-manifest-propose---genesis-enrol-the-card-record-build-provenance).

#### 17. The system log does not survive a reboot

The production image keeps the system journal in memory. Only the audit records are sent off the node.

- **What it costs you:** After a reboot or a power cut, the earlier system log is gone. That includes the log of whatever caused the restart.
- **What to do instead:** Use the audit collector and your monitoring service for anything you need to keep.
- **Source:** [`journald.conf` of the staging image](deploy/baremetal/image/staging/journald.conf), which states the production default;
  [LIMITATIONS, "`regalia-sync`'s journal is a summary; the trail is the record"](LIMITATIONS.md#audit-and-monitoring); [shipping the audit trails](deploy/baremetal/README.md#shipping-the-audit-trails-278).

#### 18. You must provide the monitoring service

1.0 supplies the metrics and the alert rules. The service that reads them and alerts you is yours to choose and run.

- **What it costs you:** Without it, nobody is told when the node is down or needs attention. There is no command yet to check that a service meets the contract.
- **What to do instead:** Set it up on another machine before you install. Load the supplied alert rules, and test that an alert reaches you.
- **Source:** [LIMITATIONS, "Audit and monitoring"](LIMITATIONS.md#audit-and-monitoring); [MONITORING, "How to check a candidate service"](deploy/baremetal/MONITORING.md#5-how-to-check-a-candidate-service).

#### 19. You cannot log in to a production node, even in an emergency

A production node has no remote shell, on purpose. The emergency login at its console is not built yet: every account is locked. The serial console and the
recording of console sessions are not built either.

- **What it costs you:** You can type the recovery key at the boot prompt, but you cannot open a shell. Everything that must be typed as root at the
  node's console has no login to run from on the production image. That covers enrolment, the import of a revocation, the re-anchor, and recovery of the membership from the
  owner's copy. Other commands that run on the node need a login too: the image update, the control-plane export, the Cosmos sequence recovery and the
  owner step for an audit collector that lost records.
- **What to do instead:** Rehearse repairs on the staging image. Do not depend on a production node until the console login is built.
- **Source:** [Break-glass: what is enforced and what is not built](deploy/baremetal/README.md#2a-break-glass-the-console-on-site-or-through-the-ilo);
  the commands: [`enrol.py`](deploy/baremetal/enrol.py), [`revoke.py`](deploy/baremetal/revoke.py), [`reanchor.py`](deploy/baremetal/reanchor.py), [`recover.py`](deploy/baremetal/recover.py) and [`update.py`](deploy/baremetal/update.py).

#### 20. A failed boot-partition update needs an operator

After a membership change, the node writes the change to its boot partition and then moves its anchor. If the write fails, for example because
the disk is full, it keeps trying but cannot repair the cause.

- **What it costs you:** Until it is fixed, protection against restoring an older state stays at the older point.
- **What to do instead:** Act on the alerts `RegaliaEspAdvanceFailing` and `RegaliaMembershipAnchorBehind`. Both fire after 15 minutes.
- **Source:** [LIMITATIONS, "The ESP advance: what it does not cover"](LIMITATIONS.md#membership-heartbeats-and-recovery-deploybaremetal); [alert rules](deploy/monitoring/regalia-node.rules.yml).

#### 21. A power cut during first enrolment can need a repair by hand

A cut at the wrong moment can leave an empty file on the boot partition, or a half-made TPM record.

- **What it costs you:** The node may refuse to boot until you remove the file from a rescue system. With a half-made TPM record, the node boots with the recovery key but its enrolment does not finish.
- **What to do instead:** Enrol on backup power, before the node holds anything you need.
- **Source:** [LIMITATIONS, "A first enrolment writes the ESP before it defines the anchor"](LIMITATIONS.md#membership-heartbeats-and-recovery-deploybaremetal).

#### 22. Owner cards carry no proof of how they were set up

Card attestation is not built. Attestation is a certificate from the card that shows where its key was made and that it needs a touch.

- **What it costs you:** You rely on the setup record for these facts. The card does not prove them.
- **What to do instead:** Set up the cards yourself, with a witness, and check the touch setting on each card.
- **Source:** [LIMITATIONS, "Card attestation: not built"](LIMITATIONS.md#ceremony-inputs-manifest-propose---genesis-enrol-the-card-record-build-provenance).

#### 23. Some integrations are not built

There is no OpenBao plugin, no Kubernetes KMS provider, and no tool for signing releases with a key held on a release card.

- **What it costs you:** You cannot connect OpenBao or Kubernetes secret encryption to 1.0 directly.
- **What to do instead:** Use the API or the SOPS adapter. To sign releases, commits and tags with a key held in the KMS, use `regalia-sign`.
- **Source:** [LIMITATIONS, "Products on the roadmap"](LIMITATIONS.md#products-on-the-roadmap); [SOPS-TRANSPORT](SOPS-TRANSPORT.md); [`regalia-sign`](adapters/gpgsign/README.md).

### Multi-node

1.0 is for one node. Three-node operation has limits of its own, listed in [LIMITATIONS.md](LIMITATIONS.md#membership-heartbeats-and-recovery-deploybaremetal).
