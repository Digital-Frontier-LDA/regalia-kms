# Regalia KMS

**A self-hosted, hardware-backed key-management service for the everyday key needs of a small or
medium software company.** Keys are used through one centralized service, rooted in dedicated
hardware you own — SmartCard-HSM tokens (Nitrokey HSM 2, or a Raspberry Pi Pico running
[Pico-HSM](https://github.com/polhenarejos/pico-hsm), which is supported but not yet qualified),
YubiKey PIV, and OpenPGP cards. Clients call a **mutually-authenticated API** and never receive a PIN, a PKCS#11 path, a key
handle, or raw key bytes. Every operation is authenticated, policy-checked, and written to a
tamper-evident audit log. No cloud KMS, no vendor-held custody, no per-call billing.

Written in Go. Single binary. Fail-closed by default.

> ⚠️ **Status: pre-production / pre-1.0.** The software — API, operation stack, policy/registry,
> audit, envelope storage, and the PKCS#11 backend — is implemented and covered by an extensive Go
> test suite (unit, contract, property, and mutation-swept guards). **Production hardware
> qualification (Nitrokey HSM 2) is not yet complete.** Use it for development, testing, and staging;
> don't protect production keys with it yet. See [does / doesn't do](#what-it-does--doesnt-do).

## What it covers

One device serving every cryptographic role a small company actually has:

| Capability | What it's for | Evidence boundary |
|---|---|---|
| **SOPS data-key wrap/unwrap** | secrets, commit & release signing via [SOPS](https://github.com/getsops/sops)/GPG | local + E2E-tested KMS adapter |
| **Signing** (release, commit, SSH, wallet) | purpose-shaped signing over a policy-gated API | KMS signing API + policy |
| **X.509 CA / key agreement** | internal certificate issuance, service TLS | operation stack + E2E coverage |
| **Opaque secrets** (API tokens, passwords, symmetric keys) | hardware-rooted envelope custody | seal, release, and re-wrap |
| **Cosmos / Akash wallet ops** | secp256k1 transaction signing (optional) | SignDoc binding; policy gates apply |
| **RBAC · mTLS · policy · fencing · audit** | the control plane around all of the above | implemented contracts; production gates explicit |

"Covered" ≠ "production-qualified" — see the backend status below.

## Features

- **Operations execute on the token.** Signatures and certificate signing never expose the private
  key. Opaque secrets get hardware custody via **AES-256-GCM** data keys wrapped by a hardware-held
  KEK; plaintext is size- and lifetime-bounded and zeroized after use. ([`ENVELOPE.md`](ENVELOPE.md))
- **mTLS identity + purpose-bound policy.** The caller *is* its verified certificate chain — no
  bearer tokens, no shared secrets — and a declarative registry decides who may do what, to which
  object, for which purpose. ([`IDENTITY.md`](IDENTITY.md), [`POLICY.md`](POLICY.md), [`config/REGISTRY.md`](config/REGISTRY.md))
- **Tamper-evident audit** — a hash-chained journal, shippable off-host. ([`AUDIT.md`](AUDIT.md))
- **Serving by majority lease** (decided, ADR-0002 D32, not built): every server serves while it holds its own lease, which 2 of the 3 servers co-sign. Stateful operations commit on a majority before the HSM is used. Today's code still runs the superseded single-signer fence. ([`FENCING.md`](FENCING.md))
- **SOPS sidecar** — a local Unix-socket adapter makes Regalia the decryption authority; clients
  hold no age/PGP identities. ([`SOPS-TRANSPORT.md`](SOPS-TRANSPORT.md))

## Backends

Three token configurations are supported — Pico HSM alone, Pico HSM + YubiKey, and Nitrokey HSM 2 +
YubiKey. What each can serve, and which are qualified, is in [`CONFIGURATIONS.md`](CONFIGURATIONS.md).

| Backend | Transport | Status | Notes |
|---|---|---|---|
| **Nitrokey HSM 2** (SmartCard-HSM) | PKCS#11 | ✅ software · 🚧 production qualification | The designated production HSM (audited NXP firmware). Device-cert identity and on-token key-provenance probes await final hardware sign-off. |
| **Pico HSM** — RP2350 running [Pico-HSM](https://github.com/polhenarejos/pico-hsm) | PKCS#11 | ✅ software · 🚧 not qualified | An open-hardware SmartCard-HSM (~$5 board), supported as a key-holding HSM but with no qualified stack yet ([`CONFIGURATIONS.md`](CONFIGURATIONS.md)). Digital Frontier's own fleet reserves production for the Nitrokey (policy D1) — a trust decision. Firmware/drills: [regalia-ceremony](https://github.com/Digital-Frontier-LDA/regalia-ceremony). |
| **YubiKey PIV** | PIV (`-tags piv`) | ✅ implemented · ⚠️ not wired into the default daemon | Built only under `-tags piv`; the default build links a stub. P-256, P-384, RSA-2048 and, on firmware 5.7 and later, Ed25519. Beside the PKCS#11 backend it needs OpenSC to ignore the YubiKey ([`deploy/opensc/ignore-yubikey.conf`](deploy/opensc/ignore-yubikey.conf)). |
| **YubiKey OpenPGP applet** | PKCS#11, through OpenSC's OpenPGP card driver | ✅ served for Ed25519 signing · 🚧 not qualified | An alternative home for an Ed25519 key, for a host that does not serve its YubiKeys through PIV (PIV slots are the default home). Needs a `local-usb` attestation and a `token_label` ([`OPENPGP-COMPATIBILITY.md`](OPENPGP-COMPATIBILITY.md)). The hand-written PC/SC adapter in `internal/backend/openpgp` is not served. |
| Software / file-based KEK | — | ❌ refused in production **by design** | Production KEKs must be non-exportable hardware keys; there is no software fallback. |

## What it does / doesn't do

**Does**
- ✅ Root every production key operation in hardware, with **no software key-material fallback**.
- ✅ Authenticate every client by mTLS; gate every operation by declarative, purpose-bound policy.
- ✅ Give hardware custody to non-token-native secrets via wrapped envelopes.
- ✅ Produce a tamper-evident audit trail and enforce single-signer fencing.
- ✅ Act as the SOPS decryption authority and sign Cosmos-SDK transactions.

**Deliberately doesn't**
- ❌ Export private keys, recovery sources, token credentials, or unwrapped KEKs.
- ❌ Let clients choose a reader, slot, backend, or arbitrary mechanism.
- ❌ Fall back to software cryptography or another token in production.
- ❌ Authenticate human administrators through the cryptographic-operation API.
- ❌ Manage public TLS certificates: no ACME client, DNS-provider API or certificate distribution
  ([`CERTIFICATES.md`](CERTIFICATES.md)).
- ❌ Promise transparent hot high-availability between two signing devices (see the trade below).
- ❌ Turn rotation/revocation/destruction into unreviewed runtime verbs — those are manifest- and
  ceremony-controlled workflows ([regalia-ceremony](https://github.com/Digital-Frontier-LDA/regalia-ceremony)).

**Not yet**
- ⚠️ **Before you install 1.0 on one node**, read what it does not do, and what to do instead, in [`RELEASE-NOTES.md`](RELEASE-NOTES.md).
- ⚠️ **The full list of current limitations** (not built, not measured, accepted risks) is in [`LIMITATIONS.md`](LIMITATIONS.md).
- ⚠️ **Not production-qualified** — Nitrokey HSM 2 hardware qualification is open.
- ⚠️ **No OpenBao plugin yet** — the contract it will meet is [`OPENBAO-COMPATIBILITY.md`](OPENBAO-COMPATIBILITY.md); nothing in it is a support claim until its real-server tests pass.
- ⚠️ **Not a KMIP server** — Regalia exposes its own minimal mTLS API ([`api/openapi.json`](api/openapi.json)), not KMIP.
- ⚠️ **Not a general-purpose cloud KMS** — no cloud/database/disk-encryption integrations.

## 1 node or 3 nodes?

Regalia KMS is designed for three nodes at three sites. One node is a supported topology too
(regalia-kms-dx7, [design](docs/design/single-node.md)). The node count is chosen at genesis and signed into
the membership manifest; it is never inferred from how many nodes answer. Some guarantees do not exist on one node,
and the operator acknowledges them at genesis.

**Status on `main`: a one-node deployment is built, and an enrolled node can serve, but it has not run on production
hardware.** Enrolment writes etcd's files, and the daemon watches etcd and writes the state files that the runtime lease
needs (regalia-kms-2kmi). CI runs one node from genesis to revocation on a software TPM and a software token
([`e2e/one-node.py`](e2e/one-node.py)), and the test writes none of those files itself. What is built:

- **Genesis:** `manifest propose --genesis` takes a required `--topology single-node|multi-node`. For one node it
  prints the limits text and records its digest after the operator types the acknowledgement.
- **Boot:** the owner's machine unlocks the disk at every boot, in the place of a peer.
- **Serving:** the node issues its own 30 s runtime lease, and the daemon serves under it. An installed node needs the
  steps after enrolment ([section 9a](deploy/baremetal/README.md#9a-after-enrolment-on-a-single-node-etcd-the-operational-state-and-the-first-lease))
  and an audit collector: without a collector it refuses every operation.
- **Update:** each reboot is a planned outage, with the owner present ([`KERNEL-UPDATE.md`](KERNEL-UPDATE.md)).
- **Recovery:** from the owner's copy of the chain, checked against the audit collector
  ([`MEMBERSHIP-RECOVERY.md`](deploy/baremetal/MEMBERSHIP-RECOVERY.md)).
- **Revocation:** the owner alone revokes the node, and that stops the KMS.

The table says what one node gives up. What is still missing, row by row, is in
[LIMITATIONS](LIMITATIONS.md#single-node-deployments).

The table is copied from [`docs/single-node-limits.md`](docs/single-node-limits.md), the text the operator
acknowledges at genesis, and a test keeps the two equal. **supported**: the guarantee holds as on three nodes;
**degraded**: it works, with the consequence named; **not supported**: it does not exist on one node; **built**: in the code on main; **not built**: in the design, not in the code.

Every operation, the stateless ones included, is refused unless a reachable audit collector acknowledges its
record, on one node or three alike, and a stateful one earlier still while none is configured
([AUDIT-COLLECTOR.md](deploy/baremetal/AUDIT-COLLECTOR.md), section 4.1).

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

## Break-glass access

**A production host has no remote shell.** When the normal paths fail, an operator works at the host's console: the
physical one, or the iLO's virtual serial console. The owner decided the terms:

- **An enabled iLO is mandatory at every production site**, on a dedicated out-of-band network, never the service network.
  Without a working iLO a site has on-site-only break-glass, which is a fault to repair and not a posture to choose.
- **Break-glass is the one exception to "no manual change in production"**: used only when the automated path cannot do the
  work, every session audited, and every change brought back into the infrastructure code by a pull request within a stated time (still to be set).
- **The owner holds the production iLO credentials**, encrypted with SOPS, never on a host. No automated agent holds or uses them.

**Not built yet** (tracked in regalia-kms-fvg): a console login (every account in the image is locked), the serial console (so
the iLO gives no shell), the strong authentication that login must have, the forwarding of console and iLO sessions to the
audit collector, and a check that a break-glass change was brought back into the infrastructure code. Details:
[`deploy/baremetal/README.md`](deploy/baremetal/README.md#2a-break-glass-the-console-on-site-or-through-the-ilo).

## Why self-hosted — the trade, stated honestly

Two HSMs you buy once, on hosts you already run, instead of a metered cloud service:

| | AWS CloudHSM | Regalia |
|---|---|---|
| **cost** | ~$25,400/yr (2 HSMs for HA × [$1.45/hr](https://aws.amazon.com/cloudhsm/pricing/) × 8,760 h) | ~€220 once — two Nitrokey HSM 2 (~€99–109 each) |
| **who holds the keys** | the provider, in their regions | you, in your racks |
| **recovery** | provider-dependent | k-of-n Shamir shares (4-of-6 by default) on metal, offline, no original device needed |

What you give up — this is a real trade, not a free lunch:
- **Throughput:** ~12–14 signatures/sec (with a large spread by key type), not thousands. Fine for
  treasury ops, secrets, and a CA; not for high-volume token issuance.
- **Availability:** cold standby with a human RTO of hours, not managed multi-AZ failover — a
  deliberate choice, because two hot signers on one account is worse than an outage.
- **No FIPS 140-2 Level 3 validation.** If you're procuring against that box, this isn't it.
- **You are the support contract.**

If your key operations are treasury-scale rather than transaction-scale, the trade is
overwhelmingly favourable. If not, buy the managed service.

## Quick start

```sh
go build ./...            # Go 1.26+
go test ./...
go run ./cmd/regalia-kms -listen 127.0.0.1:8443   # loopback dev mode
```

The daemon serves mutual TLS once `tls_certificate_path`, `tls_private_key_path`, and
`tls_client_ca_path` are set, and refuses a non-loopback listener without them. Configuration is one
strict JSON object (≤32 KiB) with **no** fields for PINs, credentials, or key material; examples in
[`config/`](config/). The YubiKey PIV backend compiles only under `-tags piv`.

## Repository layout

| Path | What it is |
|---|---|
| `cmd/regalia-kms/` | Daemon entry point |
| `internal/` | Server, operations, backends (PKCS#11 / PIV / OpenPGP), registry, policy, audit, fencing, envelope |
| `adapters/sops/` | SOPS key-service sidecar adapter (separate Go module) |
| `adapters/gpgsign/` | `regalia-sign`: OpenPGP release, commit and tag signatures from a KMS-held key (separate Go module) |
| `api/` | OpenAPI contract |
| `config/` | Example configs and the custody-manifest JSON schema |
| `tools/` | Developer tooling (mutation-guard enumerator, inventory, the production remote-access guard, PKCS#11 throughput benchmark) |
| `*.md` | Per-component design docs (`API`, `IDENTITY`, `POLICY`, `ENVELOPE`, `AUDIT`, `OBSERVABILITY`, `FENCING`, `PIN-CUSTODY`, `SOPS-TRANSPORT`, `COSMOS-SUPPORT`, `CONFIGURATIONS`, `OPENPGP-COMPATIBILITY`, `OPENBAO-COMPATIBILITY`, `CERTIFICATES`, `TESTING`, `LIMITATIONS`) |

## Security

- **No secrets in the repository.** Secret scanning runs over the whole tree with content-only
  allowlists (never path allowlists). See [`.gitleaks.toml`](.gitleaks.toml).
- **Report vulnerabilities** privately via GitHub Security Advisories, not a public issue.

## Related

- [regalia-ceremony](https://github.com/Digital-Frontier-LDA/regalia-ceremony) — air-gapped Qubes
  key-ceremony tooling, the Pico HSM staging emulator, and the RP2350 firmware work.

## Design records

Some code comments and docs cite internal design records (`ADR-0001`, the threat model, requirements)
that live in the operators' private repository and are not part of this release. The in-repo `*.md`
files are self-contained for understanding and using the code.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
