# Policy spend journal: anchored to the audit collector

Status: design note for epic #40 gap `.1.2` (threat model T09). Its two owner items are accepted (below).
The council approved option (C) of the proposal recorded on that bead. Option (A), a TPM NV counter, is
follow-up `.1.6`.

## Owner decisions (accepted 2026-11-13)

Both items were accepted at 21:05Z on 2026-11-13, under the owner's standing grant to
assess and implement its recommendations, and recorded on the `.1.2` bead:

1. **Fail closed when the collector is unreachable at startup, with no bypass flag.** The trade-off is below.
2. **Upgrade order: the collector before the KMS.** This is stated in the deploy notes an operator upgrading a
   site reads: `deploy/baremetal/AUDIT-COLLECTOR.md`, section 3, and the audit-shipping section of
   `deploy/baremetal/README.md`. There is no changelog.

## The gap

The policy spend journal (`internal/policy/state.go`) records every nonce and quota reservation. Three local
checks hold it today:

- its hash chain from genesis catches an edit;
- the `.high-water` mark catches truncation and an equal-length rewrite;
- the fencing epoch catches a stale leader (#428).

All three live on the disk the journal lives on. A journal and its mark restored together from one earlier
backup agree with each other, so they pass every one of them, and every nonce and quota unit spent since that
backup becomes spendable again.

## The anchor

The audit trail already has an off-host memory that the host cannot rewrite: the collector commits each
event's hash before it acknowledges it, and `audit.ReconcileContinuity` refuses a journal that disagrees with
the collector's committed head at startup.

1. Every allowed operation writes an `authorized` audit record with `requireRemote = true`, after policy has
   reserved and before the card is touched. That record now also carries the policy journal's head:
   `policy_sequence` and `policy_hash`, read from `FileState.Head()`, which advances only after the append is
   synced.
2. At startup, after `ReconcileContinuity`, `operations.ReconcilePolicyState` reads the greatest policy
   position carried by any event the collector committed (`audit.AcknowledgedPolicyPosition`). It then
   requires the journal to reach that reservation with the same hash (`FileState.RequireAcknowledged`).
   It takes the greatest, not the last. The head is read when the authorized record is built, and that
   read is not serialized with the audit append, so concurrent operations can acknowledge their heads
   out of order (one records 2, then another records 1). The last one would understate how far the
   journal had reached.

A journal restored to before an operation the collector acknowledged is therefore refused, and so is one
replaced by a different journal of the same length.

## States at startup, each its own error, each failing closed

| State | Error | Daemon |
|---|---|---|
| Journal reaches the acknowledged reservation with the same hash | none | serves |
| Journal ends before the acknowledged reservation (restored together with its mark, or wiped) | `policy.ErrBehindCollector` | refuses to start |
| Journal holds the acknowledged reservation with another hash (replaced or rewritten) | `policy.ErrDivergedFromCollector` | refuses to start |
| Collector does not answer, or answers in a shape it never emits | `audit.ErrCollectorUnreachable` | refuses to start |
| Collector holds no position (fresh stream, or only events from before these fields) | none | serves |

`audit.ReconcileContinuity` now returns `audit.ErrCollectorUnreachable` for the same condition, and it runs
first, so an operator sees one name for it whichever check reaches it.

## Availability trade-off: a collector outage becomes a KMS outage at startup

**Accepted (owner decision 1 above).** A daemon that cannot reach its collector at startup does not
start. That is already true of `ReconcileContinuity` on a host configured with a sink, so this change adds a
second reason, not a new class of outage. The policy check runs only at startup; a running daemon is not
stopped by it.

While running, every allowed operation already waits for the collector to acknowledge its authorized record,
so a collector outage already stops allowed operations; this change does not alter that. The trade-off is
deliberate: a host that could start whenever the collector is down could be rolled back by first taking the
collector down.

## Operator recovery

- **Collector unreachable at open (`audit.ErrCollectorUnreachable`).** Restore reachability: the network path,
  the collector process, the mTLS client certificate and its validity window, and the site header. Then
  restart the daemon. There is deliberately no flag that skips the check: such a flag would be the rollback's
  bypass.
- **Journal behind or diverged (`ErrBehindCollector`, `ErrDivergedFromCollector`).** This is an incident, not
  an outage: the policy journal on this host is older than, or different from, what the site already
  acknowledged. Find the newer journal (the copy that was replaced) and put it back with its mark, then
  restart. Do not delete the journal to get a fresh start: a wiped journal is refused the same way.
- **Collector permanently lost, replaced or restored from an older backup.** The daemon refuses to start:
  `ReconcileContinuity` finds the stream empty, or ending before what this host saw acknowledged. The owner
  signs a statement for that exact position, and the missing events are sent again
  ([deploy/baremetal/AUDIT-COLLECTOR.md](deploy/baremetal/AUDIT-COLLECTOR.md), 4.3). The policy journal is
  still held to every position the audit journal carries, so a rolled-back policy journal is refused after that
  step as before it. A host with no membership chain has no owner key to check, so there is no procedure there.

## Residuals

- **A journal-only host** (no sink configured) has no off-host memory, and both checks accept it, as before.
- **Reservations whose authorized record was never acknowledged** (the sink failed after the reservation) can
  be restored away. Those operations were never served, because the authorized record fails closed before the
  card, so no output was released twice. Their nonces become reusable.
- **A host attacker who also controls the collector**, or who can restore the collector's state with the
  journal, defeats this anchor. Option (A), a TPM NV counter (`.1.6`), is the defence-in-depth for that case.

## Compatibility

- **Hashed bytes.** `policy_sequence` and `policy_hash` are `omitempty`, so an event without them marshals to
  the bytes it always did, and existing journals keep verifying (`TestAnEventWithoutAPolicyPositionKeepsItsBytes`).
- **Upgrade order: collector first (owner decision 2 above).** The reference collector decodes events with
  `DisallowUnknownFields`, so one older than this change refuses an authorized record that carries the new
  fields. An external service must accept them too (`deploy/baremetal/AUDIT-COLLECTOR.md`, section 1).
- **No new device writes.** This adds no TPM writes and no new state file.

## Tests

`internal/operations/policy_anchor_test.go` drives the real coordinator, a real `policy.FileState`, a real
`audit.Recorder` and a collector double that commits what it acknowledges. It has rows for:

- an intact reopen (the control: served);
- a journal and mark restored together (`ErrBehindCollector`);
- a wiped journal with the collector ahead (`ErrBehindCollector`);
- a replaced journal (`ErrDivergedFromCollector`);
- a collector unreachable at open (`audit.ErrCollectorUnreachable`, from both checks).

It also pins that only the authorized record carries the head. `internal/audit/policy_position_test.go` pins
the field rules. It also pins that heads acknowledged out of order (2, then 1) yield 2, and that an event the
collector has not committed is never read.
