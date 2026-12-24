# Design: starting again when the audit collector is behind the journal

Status: proposed for v1.0 (regalia-kms-l7kx). Nothing here is built. Line numbers are those of main at 1705d08b.

## The problem

The KMS refuses to start, for good, when its audit journal has events and the collector has none of them, even
though the collector answers. Two ordinary histories lead there: a collector configured after the daemon ran without
one, and a restart after an outage that began before the collector's first acknowledgement.

## Today

- At start the daemon compares the journal with the collector's last event (`cmd/regalia-kms/main.go:443`), then the
  policy journal (`main.go:450`), then opens the recorder, which ships the rest in the background (`main.go:454`).
- Collector empty, journal not: refused (`internal/audit/reconcile.go:46-49`, again in `policy_position.go:51-54`).
- Collector behind on our chain: accepted, and the shipper sends the rest (`reconcile.go:73-77`, `audit.go:370`).
  Nothing records that this happened.
- Collector behind our own `.shipped` mark, as after a collector restored from an older backup: refused
  (`reconcile.go:63-65`). If it were let through, the shipper would start after the mark and be refused as out of order
  (`collector.go:763`).
- Different event at the collector's last position: refused, naming that position, not the first difference
  (`reconcile.go:74-76`).
- [POLICY-ANCHOR.md](../../POLICY-ANCHOR.md) says there is no procedure for a collector that is permanently lost. This is one.

## The cases

N is the journal's last sequence, C the collector's, M the local `.shipped` mark.

| Case | Decision | What the operator sees |
|---|---|---|
| **Equal**: C = N, same hash | Start. Nothing to record | The normal start |
| **Behind on our chain**: 0 < C < N, and our event C has the collector's hash | Record it, send C+1 to N in order, start. No owner step | Warning: `collector is behind: holds C of N, sending the rest`. If M > C, also: `it had acknowledged M: ask its operator what it lost` |
| **Chains differ**: our event C has another hash | Refuse. Send nothing | `journal and collector differ from event K: ours <hash>, collector's <hash>; events 1 to K-1 agree` |
| **Collector ahead**: C > N | Refuse, as today | `the journal ends at N, the collector holds C`, and whether they agree at N |
| **Collector empty**: C = 0, N > 0 | Refuse until the owner step below is done | `collector holds nothing for this stream but the journal has N events`, M, our client certificate's fingerprint, and the command to run |
| **Journal empty**, collector empty | Start: a new stream | The normal start |
| **Journal empty**, collector not | Refuse: it is the "ahead" case with N = 0 | As "ahead" |

An unreachable collector stays its own refusal (`ErrCollectorUnreachable`). No case deletes or rewrites an event.

**Behind.** The record is written to the journal before anything is sent, and is not repeated if the journal's last event
is already that same record, so a restart loop adds one event, not one per attempt. When M > C, events C+1 to M are sent
before the policy journal is checked, so that check still sees every position the collector once acknowledged. The rest go
through the background shipper as today. Above 4,096 waiting events the daemon runs but is not ready until they ship.

**Differ.** Each hash covers every event before it, so two chains that agree at K agree up to K. The daemon finds the first
difference by binary search over `GET /v1/receipt?sequence=n`, already in the collector contract: about 20 requests for a
million events. This only improves the message. If a collector gives no receipts, the message says
`differ at or before event C`, and the refusal is the same.

## The owner step, for an empty collector

An empty collector may be new, may have lost its data, or may have been put there by somebody else. The daemon cannot
tell, so the owner says so.

**First rule out a certificate change.** The collector files our events under the daemon's TLS client certificate. After
a renewal without a hand-over it shows an empty stream although it still has everything. The fix is then
`regalia-audit-ship handover`, not this step, and this step would make that hand-over impossible. The request
and the owner's tool both show the fingerprint and say this.

1. **On the node**, daemon stopped (`systemctl stop`, or systemd restarts it every 5 s):
   `regalia-kms -config … -collector-recovery-request request.json` writes the statement to sign. It sends no event.
2. **On the owner's machine**, off the nodes: `owner.py sign-collector-recovery` shows every field. The owner compares the
   collector's certificate fingerprint with the one its operator gave them by another route, then types N and the first
   8 hex digits of the journal's head hash. The card signs.
3. **On the node**: `regalia-kms -config … -recover-collector signed.json` checks, records and sends. Then start the daemon.

**What is signed**: `regalia-collector-recovery/v1\0` followed by the canonical JSON of:

| Field | Binds |
|---|---|
| `node_id`, `site` | this node and this stream |
| `journal_sequence`, `journal_hash` | N and its hash, so every event up to N |
| `shipped_sequence` | M: whether a collector had acknowledged events before |
| `collector_origin`, `collector_cert_sha256` | the collector's address and the certificate it presents |
| `client_cert_sha256` | the identity our events are filed under |
| `manifest_epoch`, `manifest_digest` | the membership manifest that names the owner's keys |
| `issued_at`, `expires_at` | the time, at most 1 hour apart |

**By which key**: one of the `owner_keys` (the owner's approval cards) in the current membership manifest, verified from
the node's pinned root. This is the key and the check that `membership.CountingParties` already applies to the owner's
restore and survivor statements. No new key is made.

**How it is checked.** The command takes the policy journal's lock, which refuses it while the daemon runs. It then requires:
the signature is the owner's; every field equals what the node reads now; the time is inside the window; the journal
verifies; the collector still holds nothing. Every later connection must present the signed certificate. Any failure
stops the step before it writes or sends anything. A refusal is printed, not journalled: a new event would move the head
the owner signed.

**How it is recorded.** The command appends event N+1, `collector-recovery-authorized`, **before** sending anything. It
carries the signed fields, the owner's key and the signature in existing event fields, within their 512-byte limit; N and
its hash are the event's own place in the chain. So the collector's copy alone is enough to check the owner's signature,
and no collector needs an upgrade. The command then sends 1 to N+1, checks that the collector's last event is N+1, and
appends and sends `collector-recovered`.

**If it is interrupted.** Before the collector takes event 1: run it again with the same statement, or make a new
one if it expired. N+1 is not written twice. After event 1: start the daemon, because this is now the "behind" case. The
statement cannot be used again once the journal has moved past N+1.

**What it does not stop.** Someone with root on the node has the client key and can send events to an empty collector
without this step. What shows it is a stream with no owner-signed record.

## Tests to write first

Each uses the real sink over mutual TLS and this repository's collector, and fails on today's code unless marked.

| Case | Test |
|---|---|
| Equal | starts, and adds no event (passes today) |
| Behind | starts with no owner step; the collector ends with every event in order, and one `collector-behind` record |
| Behind, M > C | the same, from a collector restored to an earlier state; a rolled-back policy journal is still refused. Replaces the "mark ahead of the collector" refusal in `reconcile_test.go` |
| Differ | refused; names the first different event at positions 1, middle and last; with no receipts, names the bound; the collector is unchanged |
| Ahead | refused; says whether the chains agree at N |
| Empty | refused without a statement; with one, both histories above start, and the signature verifies from the collector's copy alone |
| Empty, bad statement | one row per signed field changed, plus: expired, not an owner key, replayed, daemon running, collector no longer empty. Each leaves the journal and the collector byte-identical |
| Empty, interrupted | stopped after the record, after event 1 and after event N: each finishes, with one authorization record |
| Journal empty | starts with an empty collector; refused with a non-empty one (both pass today) |

A shared test vector holds the Go and Python statement bytes equal.

## What changes where

| File | Change |
|---|---|
| `internal/audit/reconcile.go` | names the case, finds the first difference |
| `internal/audit/collector_recovery.go` (new) | the records and the ordered, acknowledged sending |
| `internal/audit/httpsink.go` | reports and pins the collector's certificate; tells "no receipts" from "no answer" |
| `cmd/regalia-kms/main.go`, `collector_recovery.go` (new) | the two flags, the statement check, the "behind" step at start |
| `internal/admission/admission.go` | exports the verified manifest it already reads |
| `deploy/baremetal/owner.py`, `collectorrecovery.py` (new), `tests/vectors/` | the owner's signing command and the vector |
| `deploy/baremetal/AUDIT-COLLECTOR.md`, `POLICY-ANCHOR.md`, `AUDIT.md`, `LIMITATIONS.md`, the 1.0 release notes | the procedure, and the advice to configure the collector before the first start |

The collector, its contract and the event format do not change.

## Limits

- The first difference is exact only if the collector gives receipts. The contract requires them; this repository's
  collector gives them only when started with `-receipt-key`.
- The owner step needs `membership_chain_path` and a manifest with `owner_keys`. A lab host without them has no owner key to
  check, so the step refuses there.

## What needs the owner

Only the signature, when a real node meets an empty collector: the card, its PIN and the typed line. Building and testing
use test keys.

## Estimate

About 1.5 hours of agent work: 0.5 to write the code, tests and documents, and 1 for test runs and fixes. The second
figure is a guess, as no run was timed. Review and CI queues are extra.
