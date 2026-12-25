# Design: recovering a request that was refused after the policy reservation committed

Status: proposed. Line numbers are those of main at 825ca180, before this change.

## The problem

A sign request spends three things the moment its policy reservation is durably committed: the
request nonce, the daily quota, and — for a request carrying a Cosmos transaction — the account
sequence. The commit is `FileState.Reserve` (`internal/policy/state.go:329`), reached from
`Engine.Evaluate` (`internal/policy/policy.go:465`): a hash-chained journal line is appended and
synced (`internal/policy/state.go:393-400`), the high-water mark is written (`state.go:409-415`),
and then the nonce, the quota and the sequence are applied (`state.go:423-446`). After that commit,
nothing in `FileState` un-spends them: the journal only grows, and the one supported move of a
sequence is the operator's backward re-anchor, `-recover-cosmos-sequence`
(`cmd/regalia-kms/sequence_recovery.go:1-18`, procedure in COSMOS-SUPPORT.md:234-345).

But several refusal paths run **after** that commit, and none of them gives the spend back
(FENCING.md:97-102 names the last of them):

| # | Refusal, after the reservation committed | Where | What was spent | What was audited | What the caller sees |
|---|---|---|---|---|---|
| P1 | the "authorized" audit record is not acknowledged by the collector (none configured, or unreachable; the write itself may also fail) | `internal/operations/coordinator.go:457-464`, `internal/audit/audit.go:388-439` | nonce + quota + sequence | "allow"/"authorized", carrying the journal head (`coordinator.go:636-652`); the event is durable locally and ships when the collector recovers (`audit.go:424-434`) | 503 `DEPENDENCY_UNAVAILABLE`, retryable (`coordinator.go:463`) |
| P2 | the admission runner's first check (after the operation is queued) | `internal/admission/admission.go:904-906` → `coordinator.go:520-522` | nonce + quota + sequence (the token is not touched) | "allow"/"authorized" + "deny"/"not-admitted" | 503, retryable |
| P3 | the admission runner's second check (when the operation starts) | `admission.go:908-910` → `coordinator.go:520-522` | same (the token is not touched) | same | 503, retryable |
| P4 | the admission runner's third check (when the operation has finished) | `admission.go:914-916` → `coordinator.go:520-522` | same, **plus a verified signature is discarded** — for a chain request the operation includes the verification (`coordinator.go:488-501`), so at this check the Cosmos signature is valid | "allow"/"authorized" + "deny"/"not-admitted" | 503, retryable |
| P5 | the Cosmos signature fails verification | `coordinator.go:530-533` | same, plus an unusable signature | "allow"/"signature-unverified" | 500 `INTERNAL`, not retryable |
| P6 | the token fails or times out | `coordinator.go:534-535`, `classifyExecution` at `coordinator.go:724-736` | same; any signature the token made is not in the KMS's hands | "allow"/"backend-failed" | 429, 504 or 500 per `classifyExecution`; 503 `BACKEND_UNAVAILABLE` for anything else |
| P7 | the operation reported success and produced nothing | `coordinator.go:537-544` | same | "allow"/"empty-output" | 500 `INTERNAL`, not retryable |
| P8 | the "success" audit record is not acknowledged | `coordinator.go:545-548` | same, **plus a verified signature is zeroed** (`coordinator.go:546`) | "allow"/"authorized" + "allow"/"success", durable locally, unacknowledged off-host | 503, retryable |
| P9 | the final gate check, after the success record is acknowledged and before the output is handed back | `coordinator.go:549-557` | same, **plus a verified signature is zeroed** | "allow"/"authorized" + "allow"/"success" (acknowledged off-host) + "deny"/"not-admitted" | 503, retryable |

P2–P4 and P9 are the gate path: the gate that is asked at each is the runtime admission joined
with the operational-state gate (`cmd/regalia-kms/main.go:1032-1057`), and its refusal kinds are
lease, session key, live cache, cluster, state epoch, revision floor and staleness
(`internal/opstate/gate.go:90-133`); P4 and P9 additionally have a verified signature in
existence at the moment of refusal. P1 is the collector path: every allowed operation needs its
"authorized" record acknowledged before the token is used (`coordinator.go:457-461`), and the
record is written after the reservation, so a refusal there has already spent it.

The contrast with the pre-commit paths is the whole problem. A refusal **before** the commit —
policy's own rules (`coordinator.go:447-455`), routing, RBAC, the not-admitted check at
`coordinator.go:248-251` — spends nothing, and the client retries freely. A refusal **after** the
commit spends everything and delivers nothing, and:

- a retry of the identical request (same nonce, same sequence) is refused as a replay of the
  nonce: `state.go:356-358` → `policy.go:477-478` → 409 `CONFLICT` (`coordinator.go:450-451`);
- a retry with a new nonce at the same sequence is refused as a sequence error: the journal
  strictly requires previous+1 (`state.go:371-374`) → `policy.go:486-487` → 403 `DENIED`, rule
  `sequence` (`coordinator.go:447-449`);
- a retry at the next sequence is accepted by policy and refused by the chain, which still wants
  the earlier one (COSMOS-SUPPORT.md:225-232);
- after a below-first-reservation re-anchor, the slots it orphaned refuse by name:
  `state.go:363-368` → `policy.go:484-485` → 403, rule `orphaned-slot`.

For a Cosmos account that is the wedge: the journal is ahead of the chain, and the one supported
way out today is the manual, operator-run, daemon-stopped, backward-only re-anchor, which frees no
nonce and no quota (COSMOS-SUPPORT.md:234-345, 279-280).

**Three nodes.** Each daemon opens its own file journal (`cmd/regalia-kms/main.go:317`), the
default path being `/var/lib/regalia-kms/policy-state.jsonl` on each host
(`internal/config/config_test.go:37-38`): three hash-chained journals on three disks, each with
its own high-water sidecar (`state.go:73-100`), nothing linking them. The shared state — one
`Reserve` as one etcd transaction, committed by a majority before the HSM is used
(`internal/opstate/reserve.go:20-35`) — is built and tested (`opstate/reserve.go:53`,
`internal/opstate/reserve_test.go`) but wired nowhere outside `internal/opstate`. So today: under
the single-active contract that still runs, a retry reaches the node holding the lease, whose
journal knows the spend (409/403); and once every server serves, the same retry can reach any of
the three, and a node that never spent answers with a fresh reservation and signs the same
sequence — two valid signatures for one slot. No node judges another node's entries
(LIMITATIONS.md:469-474). Every contract below has to state what it means on each of those three
disks, and what it needs of the shared-state wiring.

The client's need, stated by the client (the batch payment signer, whose design stores the
unsigned document before asking and the signed one before sending it): after a lost answer it
asks again with the same request nonce and the same document bytes, and expects the same
signature back — no new copy, no operator. And whatever the KMS builds, the client will never
re-sign at the chain's sequence: it re-broadcasts the same bytes, or it does nothing.

## Candidate recovery contracts

### (a) The same-signature answer

**Mechanism.** The moment the token's output exists and, for a chain request, has verified —
before `Execute` records "success" (`coordinator.go:545`) — the result is persisted durably,
keyed by the committed reservation. The journal event already holds most of the key: object,
principal, nonce, payload SHA-256, sequence (`internal/policy/state.go:25-31`,
`policy.go:172-199`); the reservation carries no operation name, so the store entry records it.
A retry is matched against the store before policy is asked; on a match — same object, operation,
principal, nonce, payload digest **and** sequence — the stored result is released without touching
the token and without a new reservation. The release is conditioned on the refusing condition
having cleared and being re-checked: the same gate that refused (admission joined with the state
gate, `opstate/gate.go:90-133`) must answer Ready again, and the request re-passes RBAC
(`coordinator.go:234-241`) and its transport authentication. The release is audited as its own
event — a new request id, a new outcome, referencing the original request id and journal event.

**What it covers.** P4, P8, P9, and the case where the answer was lost in flight (the KMS
succeeded and the client saw nothing: to the client that is a P9-shaped event, and the re-ask
finds the stored result). It does **not** cover P1–P3, P5, P6, P7: no usable signature exists to
return, and there is nothing for the store to hold.

**What a replaying attacker gains.** Nothing beyond the original authorization. The release key
includes the principal and the nonce (`state.go:557-559`), and the release re-passes RBAC
(`coordinator.go:234-241`) under the transport's client authentication — so the set of parties
who can fetch the stored result is the set of parties who could have made the original request.
For a Cosmos sign the result is not a secret: the transaction is in the request, and the
signature is public on the chain once broadcast. For the operations whose result **is** a secret
(release/decrypt), the same key binds the replay to the original principal and the original
nonce; the nonce is caller-chosen and single-use, which is what it was built for. The one honest
exposure: a party who holds the client's credential and saw the nonce could fetch the result —
but that party could have made the original request directly. "Never return a signature for a
changed document" holds twice over: a same-nonce request with different bytes is refused as a
nonce replay before policy (`state.go:356-358`), and the release path itself requires the payload
digest to match the stored one.

**What the auditor sees.** One token use per reservation, always. The original trail stands
unchanged ("authorized" → "success" / "not-admitted"), and the release is a new, named event
referencing the original request id — "one intent, one signature, N deliveries" is visible and
countable. A release event with no matching acknowledged-or-durable "success" for its reservation
is a contradiction the trail check flags.

**Single node vs three nodes.** Single node: the store sits on the same disk as the policy
journal, with the same durability discipline (an append-only, hash-chained or marked file opened
under the journal's exclusive lock, as the high-water sidecar, `state.go:73-100`). Three nodes:
the store must sit in the shared state, next to where the reservations live — because today each
node's journal is its own (`main.go:317`, one file per host), a retry that reaches a node that
never signed finds neither the reservation nor the result, and the answer would differ by node.
The contract is only as correct as the shared-state wiring (`opstate/reserve.go:53`); the client
re-sends the same bytes to any serving node, and every node must answer identically. That
coupling is the reason this contract is decided together with the three-node recovery, below.

**What the client must do.** Store the unsigned request bytes before asking. On any failure after
the request was admitted, re-send **exactly those bytes** — same nonce, same document — to any
serving node. Never re-sign at the chain's sequence: no new nonce for the same sequence, no
changed document, no advance to the next sequence until the chain has moved past the open one.
The KMS refuses the first two (409/403) and the third lands nothing (COSMOS-SUPPORT.md:227-228).

### (b) The audited void

**Mechanism.** A journal event in the family of the sequence-recovery event — hash-chained, under
the high-water mark, re-checked against every rule at each open and each verification
(`internal/policy/sequence_recovery.go:5-13`) — that un-spends one **named** reservation: its
nonce, its sequence slot and its quota amount, with an audited reason (which post-commit refusal
caused the spend), the failed request id, and the actor. After the void, the identical retry
passes policy and is signed fresh. The rules are at least the recovery's own: it is audited
before and after (`cmd/regalia-kms/sequence_recovery.go:11-18`), v1 runs it with the daemon
stopped under the journal's exclusive lock (the same guarantee as today's recovery,
`sequence_recovery.go:7-9`), and a hard invariant stands above the rest:

> **A void is refused while any off-host copy of the reservation's "success" exists** — while the
> collector has acknowledged it (`internal/audit/audit.go:439`) or the ship has passed the
> `.shipped` mark. A void after an acknowledged success contradicts the off-host ledger and
> authorizes a second signature for an intent that was delivered.

That invariant partitions the paths: P1–P3, P5–P7 (no "success" was ever recorded) may be voided;
P8 (durable locally, unacknowledged) may be voided only while it stays unacknowledged — a void
whose success is later acknowledged is refused at the next open, where the re-check meets the
contradiction; **P9 may never be voided** — its only release is (a).

The nonce question: the void either re-arms the original nonce — bound to the reservation's
payload digest (`policy.go:191`), so the re-sign can only be of the same document — or it requires
a new nonce. Both are stated as an open decision, below; binding to the digest is the condition
under which re-arming is safe.

**What a replaying attacker gains.** The danger of (b) is not the client's retry — a client can
never force a void; there is no request path that carries one, and a retry never un-spends
anything by itself. The danger is a **double execution of an intent**: void, re-sign the same
intent at the same sequence, while a copy of the first signature exists somewhere and lands.
Per path: P1–P3 never signed; P5's signature is invalid (it fails verification,
`coordinator.go:530-533`) and cannot execute; P6/P7's signature, if one was made, is not in the
KMS's hands and was never delivered (the output is zeroed, `coordinator.go:504`); P8's is in the
store or was zeroed, and the client holds nothing. So a void under the invariant authorizes at
most one live signature per slot — the same bound the recovery already argues per intent
(COSMOS-SUPPORT.md:370-371: the chain executes at most one transaction per account sequence).
Who can make a void is the real question: root on a KMS host can, exactly as root can today type
a wrong observation into the manual recovery (`sequence_recovery.go:15-21`); the mitigations are
the recovery's own — the event is hash-chained and re-checked at every open, the off-host
collector detects a void that contradicts an acknowledged success (a cross-check of the kind
FENCING.md:156-158 asks of spend-once), and in the multi-node deployment the void is a majority
transaction, so one compromised node cannot void alone (FENCING.md:156-158 concedes a
compromised member can break spend-once today; the collector is the detector).

**What the auditor sees.** One new event: the voided journal event's number, the reason code
(naming the refusal path), the failed request id, the operator. Checkable invariants: no void
follows an off-host-acknowledged success; every void is preceded in the trail by the refusal that
caused the spend; after a void, the account's next reservation is the re-armed sequence (same
document digest) or the recovery's own move.

**Single node vs three nodes.** Single node: a file-journal event under the exclusive lock,
daemon stopped for v1. Three nodes: the void must be a shared-state transaction, visible to every
node before any of them signs the freed sequence — the same etcd wiring as (a) and as the
three-node recovery. On today's three separate journals (`main.go:317`), a void on one node
un-spends nothing for the other two — which did not know the spend either (LIMITATIONS.md:469-474).
The single-node void is the stepping stone that makes the contract exist; it is not the end
state.

**What the client must do.** Nothing more than under (a): re-send the same bytes. The KMS
re-reserves and re-signs — a new signature at the same sequence — and the client never held the
first (it was zeroed before the 503), so there is nothing to lose by re-signing.

### (c) Client discipline and an alarm, no KMS change

The floor, which stands whatever else is built: the client treats "the policy allowed it" as the
point of no return (from then on the only correct retry is the identical bytes), it alarms on
the first `sequence`-rule denial per account (the rule name is the operator's signal,
COSMOS-SUPPORT.md:242-246), and wedges are cleared by the manual recovery
(COSMOS-SUPPORT.md:234-345). A replaying attacker gains nothing — no new surface. The auditor
sees what they see today. Single node: a way out exists (minutes of stopped signing). Three
nodes: **there is no way out yet** — the recovery opens only the file journal
(`sequence_recovery.go:285`) and the shared state is unwired (`opstate/reserve.go:53`) — so this
candidate alone leaves the three-node wedge with nothing until the shared-state work lands.

### (d) Re-signing the same sequence (rejected)

Allow a retry to re-sign the same sequence without a void. Rejected: it weakens the spend-once
rules that exist to stop exactly this (`state.go:356-358`, `371-374`) — a caller who lost the
answer could re-sign the same sequence with a **changed** document. The only safe variant binds
the re-sign to the original payload digest, at which point it is (b) with a constraint, plus (a)
where the first signature is still held. And the build has no deterministic signing to lean on:
signatures are verified against the key (`coordinator.go:488-501`) and nothing pins a canonical
form, so a re-sign produces different bytes anyway.

## Recommendation

**Build (a) as the primary contract and (b) as the escape; keep (c) always; reject (d).**

- (a) is the contract the client asked for — a lost answer costs nothing — and it is the only
  one that covers the post-acknowledgement veto (P9, the path FENCING.md:97-102 names) and its
  neighbours P4 and P8, where a **verified** signature exists and must never be signed twice.
  It adds a store and a release check; it moves no journal state and weakens no rule.
- (b) is the only way to free a sequence that was spent with no usable signature (P1–P3,
  P5–P7). It re-uses the recovery's proven rule family — back only, operator-acted, audited,
  re-checked at every open — plus one new invariant (no void after an acknowledged success),
  rather than inventing a new class of state change.
- Together they cover all nine paths: P1–P3, P5–P7 by void; P4, P8, P9 by re-release. (c) is what
  the client does in the meantime and forever.
- What this leaves open, and who decides:

| Decision | Recommendation | Decided by |
|---|---|---|
| The lifetime of a stored result: no expiry, or a bounded window | No expiry — the reservation is single-use and the key is per-principal, so a stored result is not a standing exposure; a window adds a second failure mode (the client re-asks just after it expired) | Owner |
| The nonce after a (b) void: re-arm the original nonce bound to the payload digest, or require a new one | Re-arm, bound to the digest — the client's identical retry then works unchanged, and the digest binding is what makes it safe | Owner |
| Whether a void may ever run while a node serves | No for v1: daemon stopped, as today's recovery runs (`sequence_recovery.go:7-9`); a while-serving void is a new class of state change to earn separately | Owner |
| The shared-state coupling: the result store and the void ride the same etcd wiring as the three-node recovery (one transaction family, `opstate/reserve.go:53`), and the build order between that work and this one | Wire them together — a per-node store or a per-node void would fail node by node under multi-serve, and would be deleted when the shared state lands | The architecture review, together with the three-node recovery |
| Releasing an (a) result while the collector is unreachable (P8): the release event requires a fresh off-host acknowledgement, or is recorded locally and shipped with the backlog | Record it locally, shipped with the backlog — the operation's "success" is already durable and queued (`audit.go:424-434`), and the release adds no new fact about the signature; requiring a fresh ack would make an unreachable collector withhold a signature the client is owed | The architecture review, together with the three-node recovery |

## Building it in slices

Each slice starts from its red test. All of them run against `FileState` first; slice 5 moves the
state to the shared store.

1. **The gap, red.** Force P9 with the existing wiring test (the daemon's serving path,
   `cmd/regalia-kms/opstate_gate_test.go`): the gate closes after the success acknowledgement,
   the result is withheld. Re-ask the identical request. Assert: the original signature comes
   back. Today it fails — the nonce is spent, 409 `CONFLICT` (`state.go:356-358`,
   `coordinator.go:450-451`). The twin: force P1 (no collector configured,
   `coordinator.go:457-464`); the identical re-ask today gets 409, and a new-nonce re-ask gets
   403 rule `sequence` (`state.go:371-374`).
2. **The result store, single node.** Persist the verified result before the "success" record
   (`coordinator.go:545`), on the journal's disk. Red: sign, withhold the answer (P9), restart
   the daemon, re-ask — the stored signature comes back. Today: 409, because the journal knows
   the spend and holds no result.
3. **The release gate.** Release only while the gate is Ready (`opstate/gate.go:90-133`); while
   it refuses, the stored result stays pending — no release, no journal change. Red: P9 with the
   gate still closed returns 503, not the signature; the gate recovers (a fresh lease) and the
   same re-ask returns it.
4. **The audited release and the match.** The release event (new request id, the original
   referenced) and the full-key match. Red: the trail verifier accepts a release that follows a
   "success"; a release with a different payload digest is refused — same nonce, changed
   document, no signature, by the nonce-replay rule (`state.go:356-358`) before the release path
   is ever reached.
5. **The void, single node.** The journal event that un-spends a named reservation, in the
   recovery's rule family: daemon stopped, audited before and after, re-checked at every open,
   refused while an off-host success exists. Red: a P1-shaped refusal wedges the account
   (409/403 on every retry); the operator voids it with the reason and the failed request id;
   the identical retry signs. The negative twins: a void for a reservation with an acknowledged
   "success" is refused; a void with a broken chain is refused at open.
6. **Three nodes.** The result store and the void in the shared state (an extension of the
   transaction in `internal/opstate/reserve.go:20-35`, opened by `NewEtcdState`,
   `reserve.go:53`), decided together with the three-node recovery. Red, in the three-node
   scenario harness (`e2e/lib/threenode.py`, `e2e/three-node-*.py`): one node withholds a
   verified signature (P9); a retry that reaches a **different** node returns the same stored
   bytes; a void made on one node is visible to all three before any of them signs the freed
   sequence — the freed sequence is signed exactly once.
7. **The alarm.** Count `sequence`-rule denials per account (`policy.go:486-487`; the symptom
   text, COSMOS-SUPPORT.md:242-246) and raise one alarm on the first, per account, per wedge.
   Red: a wedged account raises exactly one alarm, and no further KMS calls follow from the
   client's side (the client contract, (c)).

## Test plan

- **Unit (Go, per slice).** Each slice's red test above, plus the invariants held under mutation:
  the release never returns a signature whose payload digest differs from the stored one; the
  void never follows an acknowledged "success" (the trail check flags it); the store never holds
  a signature the verification did not pass (for Cosmos, the verification at
  `coordinator.go:488-501` precedes the store at `coordinator.go:545`, and a mutated build that
  moves the store earlier is caught by the P5 test: an unverified signature is stored for no
  request); a release while the gate is closed changes nothing durable. `go test ./...` runs
  untagged and with the tagged backends, as TESTING.md requires of every change.
- **The trail.** Every new event (release, void) is a hash-chained record with a bounded outcome
  (`internal/audit/audit.go:569-574`); the journal verification (which re-applies every rule at
  open, `internal/policy/sequence_recovery.go:11-13`) refuses a tampered release or void the way
  it refuses a forged recovery (COSMOS-SUPPORT.md:480-483).
- **End to end.** The Cosmos drill pattern (COSMOS-SUPPORT.md:395-397) extended: sign, cut the
  answer after verification (P9), re-ask with the stored bytes — one signature, one payment
  lands; sign, refuse at P1, void, re-ask — lands; a void with a live orphaned signature above
  the slot is refused (the orphan rules, COSMOS-SUPPORT.md:370-391, are untouched and re-tested);
  the three-node scenario of slice 6, with the real store, not a stand-in.
- **Citations.** This page is a new file; the repository's citation suite pins
  `docs/design/single-node-inventory.md` (tests/test_single_node_inventory_citations.py), not
  this page, so this page's file:line citations are held by review at the commit they were
  written against, and by the suite itself for everything it does pin. The limits suite
  (tests/test_single_node_limits.py) is unchanged by this page and is run with the citation
  suite at the commit that adds it, to prove the rest of the tree still holds.
