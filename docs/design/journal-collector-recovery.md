# Design: starting again when the audit collector is behind the journal

Status: decided for v1.0 (regalia-kms-l7kx), after two design reads. Line numbers are those of main at 1705d08b,
before this change.

## The problem

The KMS refuses to start, for good, when its audit journal has events and the collector has none of them, even
though the collector answers. Two ordinary histories lead there: a collector configured after the daemon ran without
one, and a restart after an outage that began before the collector's first acknowledgement.

## Before this change

- At start the daemon compares the journal with the collector's last event (`cmd/regalia-kms/main.go:443`), then the
  policy journal (`main.go:450`), then opens the recorder, which ships the rest in the background (`main.go:454`).
- Collector empty, journal not: refused (`internal/audit/reconcile.go:46-49`, again in `policy_position.go:51-54`).
- Collector behind on our chain: accepted, and the shipper sends the rest (`reconcile.go:73-77`, `audit.go:370`).
  Nothing records that this happened.
- Collector behind our own `.shipped` mark, as after a collector restored from an older backup: refused
  (`reconcile.go:63-65`), with no way forward.
- Different event at the collector's last position: refused, naming that position, not the first difference
  (`reconcile.go:74-76`).
- [POLICY-ANCHOR.md](../../POLICY-ANCHOR.md) said there is no procedure for a collector that is permanently lost.

## The rule

N is the journal's last sequence, C the collector's, M our `.shipped` mark: the last event a collector acknowledged.

- **Automatic catch-up only when the collector lost nothing**: 0 < C < N and M <= C.
- **A collector behind our mark (C < M) lost something it had confirmed.** Refuse, raise an alarm, and require the same
  signed owner step as an empty collector.
- **The signed statement names the collector's position**, so it cannot be used at another one.
- **Chains differ**: refuse and name the point.
- **No event is dropped or rewritten**, and the recovery is itself an audit event.

Why C < M needs the owner: otherwise anyone who swaps the collector gives the new one a single old event, and the
empty-collector step is bypassed. A host and a collector rolled back to different points would also pass, and the
nonces and quota spent since could be spent again. The step costs little, because `.shipped` is written only after an
acknowledgement: an ordinary outage or crash always leaves M <= C.

## The cases

| Case | Decision | What the operator sees |
|---|---|---|
| **Equal**: C = N, same hash | Start. Nothing to record | The normal start |
| **Behind, nothing lost**: 0 < C < N, M <= C, and our event C has the collector's hash | Record it, start, and send M+1 to N in order (the collector acknowledges again the events up to C, and adds none of them). No owner step | Warning: `collector is behind: holds C of N, sending the rest` |
| **Behind our mark**: 0 < C < M, same hash at C | Refuse until the owner step is done. Alarm at the collector | `a mark ahead of the collector`, C, M, and the command to run |
| **Collector empty**: C = 0, N > 0 | Refuse until the owner step is done. Alarm if M > 0 | `collector holds nothing for this stream but the journal has N events`, M, and the command to run |
| **Client certificate changed**: C < M, and the mark was written under another certificate | Refuse, at start and in the owner step. Alarm | Both fingerprints and the hand-over |
| **Chains differ**: our event C has another hash | Refuse. Send nothing | `the collector reports they first differ at event K: ours <hash>, the collector's <hash>`, or `they differ at or before event C` |
| **Collector ahead**: C > N | Refuse | `the local journal ends at N`, C, and whether they agree at N, if the collector says |
| **Owner step begun, not finished** | Refuse. Alarm if C < M and the signed file no longer finishes it (the floor, below) | Run the same command again, or, below the floor, the command to make a new request |
| **Journal empty**, collector empty | Start: a new stream | The normal start |
| **Journal empty**, collector not | Refuse: the "ahead" case with N = 0 | As "ahead" |

An unreachable collector stays its own refusal (`ErrCollectorUnreachable`).

**The "behind" record.** Event `collector-behind` is written after the policy journal has passed its own check, so a
start refused there adds nothing, and before the shipper sends anything. **When it is not written again:** if the
journal already holds a `collector-behind` record that the collector does not hold yet, that record covers this
start too. C, N, the time and the request ID change from one attempt to the next, so none of them is compared. A
restart loop therefore adds one record, even if each attempt sends a few events. Above 4,096 waiting events the daemon
runs but is not ready until they ship.

**The alarm** goes to `POST /v1/alarms`, already in the contract, with M, its hash and the reason. It reaches the
collector's operator even though the daemon does not start. If it cannot be delivered, the refusal is the same. In a
restart loop the collector takes 20 an hour from one client, then records one flood alarm.

**Differ.** Each hash covers every event before it, so two chains that agree at K agree up to K. The daemon finds the first
difference by binary search over `GET /v1/receipt?sequence=n`, about 20 requests for a million events. It is the only
read-only way: sending an event again would also tell, but a mismatch raises an alarm.
- The daemon does not check the receipts' signatures, so K is what the collector *reports*. It decides nothing: the
  refusal is already made.
- If a collector gives no receipts, or any answer fails, or the search passes 20 seconds in all, the message is
  `they differ at or before event C`. It is never reported as an unreachable collector.
- "Ahead" asks for one receipt, at N. Agree, differ (then the same search below N) and "not known" are each said.

## The certificate comes first

The collector files our events under the daemon's TLS client certificate, which is also its listener's. After an
ordinary renewal without a hand-over the collector shows an empty stream although it still has everything. Signing then
would split the stream for good: the new certificate has a stream, so no hand-over is possible any more. It could
also pass off a rolled-back journal as good.

So the software checks it, and does not rely on the owner noticing:
- `.shipped` also records the client certificate's fingerprint (`client_cert_sha256`, absent in older marks).
- If C < M and that fingerprint is not the current one, the start, the request and the owner step all refuse, and name
  the hand-over. No fingerprint recorded is shown and signed as `unknown`.
- A start that finds continuity under a new certificate, as after a proper hand-over, records the new fingerprint.

The two hand-over routes:
1. `regalia-audit-ship handover`, with the old certificate and key. The old certificate must be unexpired, and its key
   ECDSA or Ed25519.
2. If either is gone: `regalia-audit-collector handover -state … -old … -new … -reason …` on the collector's host, with
   the collector stopped. An external service has no such command in its contract; its operator must do the same another
   way.

## The owner step

For an empty collector and for one behind our mark. The daemon cannot tell a new collector from one that lost its data or
one somebody else put there, so the owner says so.

**Before signing, the owner asks the collector's operator**, by another route than the node:
- the fingerprint of the collector's certificate;
- every stream held for this site **under any certificate**, with its last sequence and hash;
- what was lost, or restored from which backup;
- the alarm log.

A higher sequence than the journal's anywhere means stop: this host's journal is the one that was rolled back. The
fingerprint proves which endpoint answers, not that its memory is honest.

1. **On the node**, with the daemon stopped (`systemctl stop`, or systemd restarts it every 5 s), as `regalia-kms`:
   `regalia-kms -config … -collector-recovery-request request.json` writes what is to be signed. It sends no event.
2. **On the owner's machine**, off the nodes: `owner.py sign-collector-recovery --chain … --root-key … --request …`.
   It verifies the owner's own copy of the membership chain from the pinned root, and requires the request to name
   that chain's last manifest, and the card's key to be one of its `owner_keys`, before any PIN. It shows every field,
   C and M side by side. The owner types the site, the node, M, C, N and the first 8 hex digits of the journal's head
   hash and of the collector's certificate. The card signs.
3. **On the node**, as `regalia-kms`: `regalia-kms -config … -recover-collector signed.json` checks, records and sends.
   Then start the daemon.

**Which user.** The marks are replaced by new files of whoever runs the command. Run as root, they would become files the
daemon cannot read. So both commands refuse any user but the audit journal's owner.

**What is signed**: `regalia-collector-recovery/v1\0` followed by the canonical JSON of:

| Field | Binds |
|---|---|
| `schema` | `regalia.collector-recovery/v1` |
| `node_id`, `site` | this node and this stream |
| `journal_sequence`, `journal_hash` | N and its hash, so every event up to N |
| `shipped_sequence` | M |
| `collector_sequence`, `collector_hash` | C and its hash; 0 and empty for an empty collector |
| `collector_origin`, `collector_cert_sha256` | the collector's address and the certificate it presents |
| `client_cert_sha256` | the identity our events are filed under |
| `previous_client_cert_sha256` | the identity `.shipped` was written under, or `unknown` |
| `manifest_epoch`, `manifest_digest` | the membership manifest that names the owner's keys |
| `issued_at`, `expires_at` | set by the owner's tool from its own clock, at most 1 hour apart |

**By which key**: one of the `owner_keys` in the last manifest of the node's membership chain, verified from its
pinned root. No new key is made. The node accepts an Ed25519 or a P-256 owner key, as the manifest allows. The
owner's tool signs with Ed25519 cards only, as its other commands do.

**How it is checked.** The command takes the policy journal's lock, which refuses it while the daemon runs; without
`policy_state_path` it refuses. It then requires:
- the owner's signature, and no other party's, and a node that counts under that manifest;
- every signed field equal to what the node reads now;
- `0 < expires_at - issued_at <= 3600`, `issued_at <= now + 300` and `now < expires_at`, by the node's clock;
- a journal and marks that verify.

Every connection, from the first question to the last event, must present the signed collector certificate. Any failure
stops the step before it writes or sends anything. A refusal is printed, not journalled: a new event would move the head
the owner signed.

**How it is recorded.** The command appends event N+1, `collector-recovery-authorized`, **before** sending anything. Its
`detail` field, already in the event format and bounded at 48 KiB, holds the statement and the signature. The record's
registry, policy and RBAC digests are those of the configured documents, as in the Cosmos sequence recovery. The
command then sends C+1 to N+1, checks that the collector's last event is N+1, moves `.shipped` there, appends and sends
`collector-recovered` (N+2), and moves `.shipped` to N+2. Before each of the two sendings it reads the collector's position
again and holds it to the floor below, and brings `.high-water` up to the journal's last event if a failed write or a crash
left it behind: a `.shipped` mark ahead of it would make every later check refuse the journal. The daemon's start does
the same before it sends the rest.

**What an auditor can conclude** from the collector's copy alone: that the key named in the record signed this statement
over this history. That the key is the owner's takes the membership chain and the pinned root as well.

**If it is interrupted**, run the same command with the same file.
- It resumes only if that very statement is the journal's last authorization, the owner's signature still verifies, and
  the collector holds an exact point of our chain, at or after the floor. The certificate stays pinned.
- **The floor** is the signed C until `.shipped` records that the collector confirmed the authorization, and from then on
  what `.shipped` records. Once `collector-recovered` is written, it is at least the event before that one. If the command
  stops after the collector confirmed the authorization and before `.shipped` says so, the floor is still the signed C. A
  collector that ends lower lost something else, and that needs a new statement. So a finished statement is spent: run
  again while the collector holds everything it changes nothing, and after any later loss it is refused.
- The hour limits writing the authorization, not finishing the sending.
- `.shipped` does not move during the sending. The daemon refuses to start while an authorization has no
  `collector-recovered` after it, so one event sent cannot turn the case into ordinary catch-up. Other records may follow
  the authorization, as a Cosmos sequence recovery run meanwhile leaves one: they lift nothing, and are sent with the rest.
- If it stopped after `collector-recovered` was written, starting the daemon is enough.
- If the statement expired before the authorization was written, or the collector's certificate, the manifest or the
  collector's position changed since, make a new request. If an authorization is already in the journal it stays, and the
  new one is a second record.

**A lab host** without a membership chain has no owner key to check, so the step refuses there. Configure the collector
before the first start, or start a new lab journal and keep the old one. There is no bypass flag.

## Tests

Each uses the real sink over mutual TLS and this repository's collector unless it says otherwise.

| Case | Tests |
|---|---|
| Equal | starts, and adds no event |
| Behind, nothing lost | starts with no owner step; every event in order and one record. Ten starts that each send one more event add one record in all. A start refused by the policy journal adds none. Over 4,096 waiting: not ready, then ready |
| Behind our mark | refused at C = 1, middle and M-1, nothing sent, journal unchanged, alarm raised; accepted with a statement. Host and collector rolled back to different points: refused |
| Differ | names the first difference at positions 1, middle and last; with no receipts, with failing and with lying ones, the refusal is the same |
| Ahead | agree at N, differ at N, no receipts |
| Empty | refused without a statement; with one, both histories above start, and the signature verifies from the collector's copy |
| Certificate changed | refused and names the hand-over; starts after it. Also when the old stream is ahead of the journal: refused before the hand-over and, as "ahead", after it |
| Bad statement | one row per signed field changed; signed for C = 0 and used at 5, and the reverse; a node's key; a former owner key; a P-256 owner key (accepted); a node that does not count; time window edges; replayed; daemon running; wrong user; no policy journal; no chain; corrupt journal or mark. Nothing changes on either side |
| Interrupted | after the record, mid-way, after N+1 with and without the collector's confirmation, before N+2 is sent; expired in between; the collector's certificate changed during the sending; the collector lost events during the sending; it lost some before `collector-recovered` was written, and the start asks for a new request and raises an alarm; a Cosmos sequence recovery's record after the authorization; the `.high-water` write failed for either record, then the same file again, or the daemon's start |
| After a recovery | `.shipped` at N+2; the same file again changes nothing, and is refused once the collector lost any event, N+2 alone included; a rolled-back policy journal is still refused |
| The owner's tool | refused on a node; wrong typed line; a card that is not the owner's, before any PIN; `--pin-env` outside tests |

A shared test vector holds the Go and Python statement bytes equal.

**Tests this changes.** `TestTheDaemonStartsOnlyWhileItsConfiguredCollectorAnswers` waited for exactly 2 shipped events
after a restart; the "behind" record makes it 3. The tests that pin the refusal of a mark ahead of the collector
(`TestReconcileContinuity`, `TestReconciliationAgainstARealCollector`) and of an empty collector stay as they are.

## What changes where

| File | Change |
|---|---|
| `internal/audit/reconcile.go` | names the case, raises the alarm, finds the first difference |
| `internal/audit/collector_recovery.go` (new) | the records and the ordered, acknowledged sending |
| `internal/audit/httpsink.go` | reports and pins the collector's certificate, reports our own |
| `internal/audit/audit.go`, `shipper.go` | `Draft.Detail`; the certificate's fingerprint in `.shipped` |
| `cmd/regalia-kms/main.go`, `collector_recovery.go` (new) | the audit start as one function, the two flags, the statement check |
| `internal/admission/admission.go` | `ReadVerifiedTip`: the verified manifest, with no gate and no boot session |
| `deploy/baremetal/owner.py`, `collectorrecovery.py` (new), `tests/vectors/` | the owner's signing command and the vector |
| `deploy/baremetal/AUDIT-COLLECTOR.md`, `POLICY-ANCHOR.md`, `AUDIT.md`, `LIMITATIONS.md` | the procedure, and the advice to configure the collector before the first start |

The collector, its contract and the event format do not change.

## Limits

- **Root on the node** has the client key and can send events to an empty collector without this step. The collector then
  holds a stream with no owner-signed record, but so does every normal new stream, so that alone proves nothing.
- **A missing or lowered `.shipped`** reads as "nothing was acknowledged", and the case then looks like ordinary lag. Who
  can write the state directory can do that, and so can a write of the mark that failed: the daemon does not report one.
- **"The last manifest" is the last one in the node's chain file.** The chain is verified from the pinned root, but this step
  does not notice a file cut back to an older manifest. Someone who can do that and holds a former owner key could sign.
- **The hour is the node's clock.** A host restored to exactly N within that hour, against a collector at exactly C,
  could use the statement again. What normally stops a second use is that the journal has moved on.
- **An attacker who restores the host and the collector to matching points** still wins (POLICY-ANCHOR.md, Residuals).
- **The first difference is exact only if the collector gives receipts.** The contract requires them; this repository's
  collector gives them only when started with `-receipt-key`.
- **The certificate changed and the collector lost the old stream too.** The hand-over then has nothing to hand over. Do
  the owner step with the old certificate, then the hand-over. If the old certificate is gone, there is no procedure.
- **The node's trail shippers** (`regalia-audit-ship`) still catch up silently with a collector that lost lines. That is
  separate work.

## What needs the owner

At run time: the card, its PIN, the typed line, and the questions to the collector's operator. Building and testing
use test keys.

## Estimate

About 3.5 to 5 hours of agent work: 2 to 3 to write, 1.5 to 2 for test runs and fixes. The second figure is a guess, as
no run was timed. Review and CI queues are extra.
