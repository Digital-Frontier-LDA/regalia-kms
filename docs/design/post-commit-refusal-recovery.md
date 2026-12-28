# Design: recovering a request that was refused after the policy reservation committed

Status: proposed. Line numbers are those of main at ca99ab68, merged into this branch (the other
commits on this branch are docs-only). They were first taken at 825ca180; the code main has gained
since changes none of the lines this page cites.

## The problem

A sign request spends three things the moment its policy reservation is durably committed: the
request nonce, the daily quota, and — for a request carrying a Cosmos transaction — the account
sequence. The commit is `FileState.Reserve` (`internal/policy/state.go:329`), reached from
`Engine.Evaluate` (`internal/policy/policy.go:465`): a hash-chained journal line is appended and
synced (`internal/policy/state.go:393-400`), the nonce, the quota and the sequence are applied to
memory (`state.go:401-404`, the `apply` function at `state.go:423-447`), and then — never before —
the high-water sidecar is written (`state.go:416-419`; the sidecar's constant, struct, read and
write at `state.go:67-113`). The high-water write is the last step: if it fails after the journal
append is durable (`state.go:416-419`), the spend is already on disk and the call is an error.
After that commit, nothing in `FileState` un-spends them: the journal only grows, and the one
supported move of a sequence is the operator's backward re-anchor, `-recover-cosmos-sequence`
(`cmd/regalia-kms/sequence_recovery.go:1-18`, procedure in COSMOS-SUPPORT.md:234-347).

But several refusal paths run **after** that commit, and none of them gives the spend back
(FENCING.md:97-102 names the last of them):

| # | Refusal, after the reservation committed | Where | What was spent | What was audited | What the caller sees |
|---|---|---|---|---|---|
| P1 | the "authorized" audit record is not acknowledged — a configured collector that is unreachable, or the local write of the record itself fails | `internal/operations/coordinator.go:457-464`, `internal/audit/audit.go:388-440` | nonce + quota + sequence | "allow"/"authorized" — durable locally only if the record's own write and sync succeeded (`audit.go:413-418`); with a shipper it stays queued and ships when the collector recovers (`audit.go:435-439`); with no shipper nothing ships until one is configured (`audit.go:429-434`) | 503 `DEPENDENCY_UNAVAILABLE`, retryable (`coordinator.go:463`) |
| P2 | the admission runner's first check (before the operation is queued, `internal/admission/admission.go:899-902`) | `admission.go:904-906` → `coordinator.go:520-523` | nonce + quota + sequence (the token is not touched) | "allow"/"authorized" + "deny"/"not-admitted" — the refusal record itself is written with the collector's acknowledgement required (`coordinator.go:521`), so it too may fail to acknowledge | 503 `DEPENDENCY_UNAVAILABLE`, retryable (`coordinator.go:522`) |
| P3 | the admission runner's second check (when the operation starts) | `admission.go:908-910` → `coordinator.go:520-523` | same (the token is not touched) | same | 503, retryable |
| P4 | the admission runner's third check (when the operation has finished) | `admission.go:914-916` → `coordinator.go:520-523` | same, **plus a verified signature is discarded** — for a chain request the operation includes the verification (`coordinator.go:488-501`), so at this check the Cosmos signature is valid, and the output is zeroed on the refusal (`coordinator.go:504`) | same | 503, retryable |
| P5 | the Cosmos signature fails verification | `coordinator.go:530-533` | same, plus an unusable signature (it fails verification against the key the manifest pins, and the KMS refuses it and zeroes it on the refusal, `coordinator.go:504`: the client never holds it) | "allow"/"signature-unverified" | 500 `INTERNAL`, not retryable |
| P6 | the token fails or times out — including a public-key read that fails after the sign succeeded (`coordinator.go:497-500`) | `coordinator.go:534-535`, `classifyExecution` at `coordinator.go:724-736` | same; a signature the token made **is** in the KMS's hands (captured at `coordinator.go:484`, zeroed at `coordinator.go:504`), and for a chain request it is **unverified**: if sign and verification had both completed, the run would have returned nil, and P6 is what surfaces when either did not | "allow"/"backend-failed" | 429, 504 or 500 per `classifyExecution` (504 retryable for a timeout, not for a cancel, `internal/executor/executor.go:89-97`); 503 `BACKEND_UNAVAILABLE` for anything else |
| P7 | the operation reported success and produced nothing | `coordinator.go:537-544` | same | "allow"/"empty-output" | 500 `INTERNAL`, not retryable |
| P8 | the "success" audit record is not acknowledged | `coordinator.go:545-548` | same, **plus a verified signature is zeroed** (`coordinator.go:546`) | "allow"/"authorized" + "allow"/"success" — the success is durable locally only if its own write succeeded (`audit.go:413-418`); the shipper keeps draining the queue in the background after the refusal (`internal/audit/shipper.go:132-184`), so an unacknowledged success may be acknowledged later, and the `.shipped` mark can lag what the collector confirmed (the mark's write error is ignored, `shipper.go:159-162`) | 503, retryable |
| P9 | the final gate check, after the success record is acknowledged and before the output is handed back | `coordinator.go:549-557` | same, **plus a verified signature is zeroed** (`coordinator.go:554`) | "allow"/"authorized" + "allow"/"success" (acknowledged off-host) + "deny"/"not-admitted" | 503, retryable |
| P10 | the high-water write fails after the journal append is durable | `state.go:416-419` → `internal/policy/policy.go:488-489` → `coordinator.go:446-456` | nonce + quota + sequence (on disk; a restart replays the journal line and the spend stands — including the window where the line was written and the kernel flushed it before the `Sync` error surfaced, `state.go:393-400`) | "deny"/`policy-STATE_UNAVAILABLE:durable-state` — no "authorized" at all | 503 `DEPENDENCY_UNAVAILABLE`, retryable. Three-node twin: an ambiguous etcd commit, refused while the transaction may have committed (`internal/opstate/reserve.go:221-225`, LIMITATIONS.md:484-487) |
| P11 | the envelope's integrity check fails after commit (`envelope.ErrInvalidEnvelope`) | `coordinator.go:513-516` | nonce + quota (no sequence: a Cosmos sign's document is parsed and refused, if malformed, before policy, `coordinator.go:414-423`, so only the envelope operations reach this) | "allow"/"authorized" + "allow"/"integrity-failed" | 400 `INVALID_ARGUMENT`, not retryable |
| P12 | the site lease lapses: `FencedRunner`'s three checks (only when active/passive fencing is configured, wired at `cmd/regalia-kms/main.go:366-369, 899-912`) | `internal/fencing/runner.go:26-27, 30-31, 47-48` | nonce + quota + sequence; at the third check (when the operation has finished, `runner.go:36-48`) a verified signature is zeroed (`coordinator.go:504`) | "allow"/"backend-failed" — `ErrFenced` is not distinguished from any other backend failure (`coordinator.go:520` matches only `admission.ErrNotAdmitted`) | 503 `BACKEND_UNAVAILABLE`, retryable (`coordinator.go:534-535, 735`) |
| P13 | the executor's timeout or cancel wins — waiting for a slot, or after the operation has run | `internal/executor/executor.go:50-52, 54-56, 73-77, 89-97` | same; the pre-operation checks win before the token is touched (no signature exists); if it wins after sign and verification both completed, a verified signature is zeroed (`coordinator.go:504`) | "allow"/"backend-failed" | 504 `DEADLINE_EXCEEDED` (retryable) or 504 `CANCELED` (not), `coordinator.go:730-733` |
| P14 | the response id's random draw fails after the success is acknowledged and the final gate check has passed | `coordinator.go:558-562` | same, **plus a verified signature is zeroed** (`coordinator.go:560`) | "allow"/"authorized" + "allow"/"success" (acknowledged off-host); no refusal record | 500 `INTERNAL`, not retryable |
| P15 | the HTTP response write fails after everything above has passed — the KMS considers the operation complete | `internal/api/handler.go:239-245` (the encode error is discarded; the result is zeroed at `handler.go:239`) | same, and nothing more | "allow"/"authorized" + "allow"/"success" (acknowledged off-host) | the caller sees a torn or empty response |
| P16 | the result store's write fails after verification (a path (a) introduces, below) | inside the `runner.Run` callback, after the output is verified (chain: `coordinator.go:501`; `seal-envelope`: `coordinator.go:469`; the rest: `coordinator.go:484`) → `coordinator.go:504` | same, **plus the verified result is zeroed** (`coordinator.go:504`), and **the write's outcome decides what may stand** — the write is three durable steps (each a temp file, `fsync`, rename, directory sync): the marker in state "pending" (the key facts, nothing of the result), the entry, and the marker re-written in state "created"; a known failure of the "pending" write records neither, an ambiguous "pending" write may leave a "pending" marker standing, a known failure of the entry's write (nothing was renamed) leaves a "pending" standing with no entry, an ambiguous entry write leaves a "pending" beside the entry that may stand, and a failure of the "created" re-write is an ambiguous success with the entry standing: none is cleaned up (the states, and their release and void answers, are in the on-disk states table below) | "allow"/"authorized" + a bounded outcome of its own — no "success": the refusal precedes `coordinator.go:545` | 503 `BACKEND_UNAVAILABLE`, retryable (`coordinator.go:534-535, 735`) |

P1 is the collector path: every allowed operation needs its "authorized" record acknowledged before
the token is used (`coordinator.go:457-462`), and the record is written after the reservation, so a
refusal there has already spent it. One branch of P1 is not a post-commit path at all: with **no
collector configured**, a single node in `ModeSingle` refuses stateful operations — a Cosmos sign
among them — before policy, "collector-not-configured", spending nothing (`coordinator.go:280-285`;
the decision, `cmd/regalia-kms/serving.go:29-45`). Only stateless operations reach P1 that way, and
they carry no sequence. The wedge case is always a configured collector that is unreachable.

P2–P4 and P9 are the gate path: the gate that is asked at each is the runtime admission joined
with the operational-state gate (`cmd/regalia-kms/main.go:1032-1058`), asked through two runner
wrappers (`main.go:395, 409, 1057`), and its refusal kinds are lease, session key, live cache,
cluster, state epoch, revision floor, staleness and clock (`internal/opstate/gate.go:90-133`);
P4, P9 and the third check of P12 additionally have a verified signature in existence at the
moment of refusal.

The contrast with the pre-commit paths is the whole problem. A refusal **before** the commit —
policy's own rules, which run before the journal append (replay, `state.go:356-358`; epoch,
`state.go:347-354`; orphaned slot, `state.go:365-368`; anchored and next-only sequence,
`state.go:369-374`; quota, `state.go:376-382`), routing, the agent refusal at
`coordinator.go:234-237`, RBAC at `coordinator.go:238-241`, object admission at
`coordinator.go:290-300`, the not-admitted check at
`coordinator.go:248-251` — spends nothing, and the client retries freely. The policy-refusal block
the coordinator answers from (`coordinator.go:436-456`) contains both those pre-commit refusals
**and** the post-commit P10 (`durable-state`, `policy.go:488-489` → 503 at
`coordinator.go:448-449`), which is why "policy refused it" is not, by itself, a pre-commit
certificate. A refusal **after** the commit spends everything and delivers nothing, and:

- a retry of the identical request (same nonce, same sequence) is refused as a replay of the
  nonce: `state.go:356-358` → `policy.go:477-478` → 409 `CONFLICT` (`coordinator.go:450-451`);
- a retry with a new nonce at the same sequence is refused as a sequence error: the journal
  strictly requires previous+1 (`state.go:372-374`) → `policy.go:486-487` → 403 `DENIED`, rule
  `sequence` (`coordinator.go:446-447`);
- a retry at the next sequence is accepted by policy and refused by the chain, which still wants
  the earlier one (COSMOS-SUPPORT.md:225-232);
- after a below-first-reservation re-anchor, the slots it orphaned refuse by name:
  `state.go:365-368` → `policy.go:484-485` → 403, rule `orphaned-slot`.

For a Cosmos account that is the wedge: the journal is ahead of the chain, and the one supported
way out today is the manual, operator-run, daemon-stopped, backward-only re-anchor, which frees no
nonce and no quota (COSMOS-SUPPORT.md:234-347, 279-280).

**Three nodes.** Each daemon opens its own file journal (`cmd/regalia-kms/main.go:317`); the
sample deployment puts it at `/var/lib/regalia-kms/policy-state.jsonl` per host
(`config/daemon.example.json:6` — a value in the example configuration, not a default in code:
`internal/config/config.go:44, 237-238` sets the path only from the configuration file). Three
hash-chained journals on three disks, each with its own high-water sidecar (`state.go:67-113`),
nothing linking them. The shared state — one `Reserve` as one etcd transaction, committed by a
majority before the HSM is used (`internal/opstate/reserve.go:22-42`) — is built and tested
(`opstate/reserve.go:53`, `internal/opstate/reserve_test.go`) but wired nowhere outside
`internal/opstate` (LIMITATIONS.md:467-469). So today: under the single-active contract that
still runs, a retry reaches the node holding the lease, whose journal knows the spend (409/403);
and once every server serves, the same retry can reach any of the three, and a node that never
spent answers with a fresh reservation and signs the same sequence — two valid signatures for one
slot. No server holds another server's entries: without a sessions resolver the daemon's
`opstate.Judge` refuses every reservation, good or bad, so peer-side enforcement is planned, not
running (LIMITATIONS.md:478-482). Every contract below has to state what it means on each of those
three disks, and what it needs of the shared-state wiring.

The client's need, stated by the client (the batch payment signer, whose design stores the
unsigned document before asking and the signed one before sending it): after a lost answer it
asks again with the same request nonce and the same document bytes, and expects the same
signature back — no new copy, no operator. And whatever the KMS builds, the client will never
re-sign at the chain's sequence: it re-broadcasts the same bytes, or it does nothing.

## Candidate recovery contracts

### (a) The same-signature answer

**What may be stored.** Only a result that is not a secret. The store's contents are the public
outputs of the sign-side operations — `sign`, `certificate-sign`, `wrap`, `seal-envelope`
(`internal/api/handler.go:141-149`): signatures, and ciphertext envelopes whose plaintext is
elsewhere. For a Cosmos sign the result is not a secret: the transaction is in the request, and
the signature is public on the chain once broadcast. The operations whose result **is** the
secret — `release-secret`, `unwrap`, `key-agreement` — are **excluded**: storing their output
would put a secret on the journal's disk and, in the three-node form, in etcd, breaking "etcd
holds operational state only, and no secret" (FENCING.md:52) and "The KMS stores no secret"
(`internal/api/handler.go:364`), and undoing the output zeroing the coordinator already does
(`coordinator.go:504, 538, 546, 554, 560`, `handler.go:239`). For those operations (a) holds
nothing to release, and nothing is ever stored for them, on any path; the recovery they get is
the audited void of (b) where its invariant permits, and **none** where it does not. The
partition for them, stated here in full and repeated identically in (b), in the recommendation,
in the open-decision table and in the test plan, is two buckets: **voidable** — no durable
"success" and no output left the host — P4, the third check of P12, the after-verification
sub-case of P13, and P8 in the sub-case in which the "success" record's own local write failed,
plus the paths that are voidable for every operation (P1–P3, P5, P6, P7, P10, P11, P16 in the
sub-cases in which its write recorded neither, and P12/P13 before verification);
**never voidable, no release (the client re-issues)** — a
durable "success" exists — P8 in the sub-case in which its "success" was durable locally, P9,
P14 and P15. The reason the void is refused in the second bucket is the exclusion itself:
re-delivery would require a durable copy of the secret, which this system does not keep, so the
client's remedy where the void is refused is a fresh request — a fresh nonce, expiry and
approvals — not a release. For `release-secret` the re-issue normally reuses the original
envelope: the envelope is bound to the object, purpose and environment (its content AAD,
`internal/envelope/envelope.go:428-430`, digests the release context the route builds from the
three, `envelope.go:390-392`), not to the request nonce, so the re-issue carries only the fresh
nonce, expiry and approvals. The exception is the object's own envelope-age bound,
`rotation.envelope_max_age_days` (`internal/registry/registry.go:260`, read into the route at
`registry.go:442-451`): once it has expired the coordinator refuses the envelope — its own
denial, outcome `envelope-expired`, 403 not retryable, `coordinator.go:342-344` — and
re-sealing a fresh one needs the original secret, which a client recovering a lost release may
not hold.

**Mechanism.** The moment the token's output exists and, where a verifier exists, has verified —
for a chain request, after `verifyCosmosSignature` (`coordinator.go:501`); for `seal-envelope`,
once the envelope is sealed (`coordinator.go:469`); for the other operations once the output is in
hand (`coordinator.go:484`) — the result is persisted durably, keyed by the committed reservation,
and the entry records the two epoch facts: the reservation's fencing epoch, stamped from the
site's lease (`policy.go:175-180`, `main.go:381-383`), and the operational-state state epoch the
serving lease named when read immediately before the reservation's commit (`gate.go:25-31`). The write records with the entry a
**two-state marker** — durable, non-secret, the entry's key facts and nothing of the result. On
one node the write is three durable steps, each a temp file, `fsync`, rename, directory sync:
first the marker is written in state **"pending"**; the entry's own write proceeds only once
the "pending" marker is durable; and only then is the marker re-written in state **"created"**
— the write is a success only when the "created" marker is durable. The "created" marker
outlives the entry's collection: the void guard (below) and the trail check read it for a
reservation whose entry has been collected, so a result's existence does not end with its
bytes. A "pending" marker with no entry is a refused or crashed write's leftover — its result
was never durably stored, and it is never a result in flight — and it may be removed when the
reservation is voided (only at the live state epoch) or expires, under the store lock held for
the whole write, or at open (below). The write lands before the runner's third
check (`admission.go:914-916`), before `Execute` records "success" (`coordinator.go:545`), before
the response id draw (`coordinator.go:558`) and before the response write (`handler.go:242`). That
is what makes P4, P8, P9, the third check of P12, the after-verification sub-case of P13, P14 and
P15 all hold an entry for the operations the store holds: each of them loses the output after
that moment. Two failures of the write
itself are named now, because each is a new post-commit path: **only non-empty output is
persisted** — an operation that reports success and produces nothing (P7, `coordinator.go:537-544`)
leaves no entry and no marker, exactly as it leaves no deliverable result; and **the write is a
required durability step whose outcomes decide what may stand** — success leaves the entry and
its "created" marker standing; a **known failure of the "pending" write** (nothing was renamed)
records neither, because the entry's write is never attempted; an **ambiguous "pending" write**
(the marker's rename committed before the failure, the directory could not be synced) may leave
a "pending" marker standing with no entry; a **known failure of the entry's write** (nothing was
renamed) leaves a "pending" marker standing with no entry; an **ambiguous entry write** (the
entry's rename committed before the failure, the directory could not be synced) leaves a
"pending" marker beside the entry that may stand; and a **failure of the "created" re-write**
is an ambiguous success — the entry stands, and a "pending" marker stands beside it. None is
cleaned up, and the entry, where it stands, is the durable record of a verified result. Each
failure or ambiguous outcome refuses the operation the same way — a retryable 503
`BACKEND_UNAVAILABLE` (`coordinator.go:534-535`, `735`), zeroes the result with the refusal
(`coordinator.go:504`) and stores no "success" (P16, in the table above); nothing is handed back
in any of them.

**The on-disk states, one node.** The write's steps leave exactly one of five reachable states
on disk — the sixth row below, no marker with an entry, is unreachable under the write's order,
and is read fail-closed if it is ever seen — and each state has fixed release and void
answers. The void's check reads the journal as well as the store's files: a state is voidable
only if, beside the files, no durable "success" and no durable "release" event stands for the
reservation, and the check runs with the daemon stopped, so no write is in flight when it looks:

| On-disk state | May it be released? | May it be voided, daemon stopped? | Recovery on the next open or retry |
|---|---|---|---|
| no marker, no entry | no — there is no entry | yes — only if no durable "success" or "release" event stands for the reservation (the journal is read as well as the files); nothing then stands for the reservation in the store (the voidable paths: P1–P3, P5, P6, P7, P10, P11, the empty-output sub-cases, P8's failed-local-write sub-case, P16's record-neither sub-cases). The never-voidable form of this row: a secret-bearing operation with a durable "success" — P8 durable-locally, P9, P14, P15 — for which nothing is ever stored; the void is refused and the client re-issues | nothing is stored; a void frees the spend and the identical retry signs fresh; without a void the client's remedy is the path's own (re-issue, re-anchor) |
| "pending" marker, no entry | no — there is no entry | yes, only if the reservation's state epoch is the live one — the voidable leftover of a refused or crashed write; a restore from a copy taken between "pending" and the entry shows the same picture after a signature has gone out, so a changed state epoch refuses it; the void removes the leftover (the journal is read too; no durable "success" or "release" can stand without the "created" marker) | at the live state epoch, the void frees the nonce, the sequence slot and the quota, and the identical retry signs fresh — for a Cosmos sign the account is un-wedged, because the re-issue the former fail-closed answer gave — a fresh nonce at the same sequence — was refused as a sequence error (this page's lines 73-75: `state.go:372-374` → 403 `DENIED`, rule `sequence`), and a retry at the next sequence lands nothing (COSMOS-SUPPORT.md:225-232); a changed state epoch refuses the void; expiry may remove the leftover under the store lock, or at open (below) |
| "pending" marker, entry | yes, **only after a durability step succeeds** — the directory synced again and the marker re-written to "created" (durably the same way); a failure of the step refuses the release (a 503-like refusal) and the retry tries again — a partial step may have advanced the state toward the "created" + entry row (the directory synced before the marker's re-write failed, or the marker's rename committed before the step's directory sync); that is safe: no release happens unless the step fully succeeds, and the retry sees at worst the "created" + entry row, which releases normally | no — the standing entry blocks it (the journal is read too; no durable "success" or "release" can stand beside this row, for the same reasons as the row above) | the release's durability step lands the state on the "created" + entry row and the release delivers; a failed step leaves the state releasable — it may have advanced toward "created" + entry, which is safe; and collection and expiry of this state do the durability step first — the marker promoted to "created" (durably) — and only then collect the entry's bytes, landing on the "created" marker, no entry row, a failed step collecting nothing and trying again later, so a never-voidable state never degrades into a voidable one |
| "created" marker, entry | yes — the normal release (gate, epochs, match key, audited event, below) | no — the entry and the "created" marker block it (a durable "success" or "release" may also stand for this row, and either refuses the same way) | the re-ask returns the stored result |
| "created" marker, no entry (the entry collected) | no — the entry's bytes are gone | no — the "created" marker stands (a durable "success" or "release" may also stand for this row, and either refuses the same way) | nothing is delivered; the trail check reads the marker as "result created" for the reservation, so a release beside it stands unflagged |
| no marker, entry (unreachable under the write's order) | yes, **only after a durability step succeeds** — read fail-closed as the "pending" marker, entry row: the step is the write's two remaining steps, the marker written in state "pending" (durably) and then re-written in state "created" (durably), the entry already standing | no — read fail-closed as the "pending" marker, entry row: the standing entry blocks it, and the missing marker is a corruption the check does not assume away (the journal is read too, as for every row) | unreachable: the entry is written only once the "pending" marker is durable, and nothing removes a marker while an entry stands — a void beside an entry is refused, and collection and expiry promote the marker to "created" before they remove the entry's bytes; a live expiry cannot unlink the "pending" between the write's steps, the removal running under the store lock the write holds for the whole write, or at open (below). If it is ever seen (disk corruption, or a bug), it is treated fail-closed as ("pending", entry): never voidable, and releasable only after the durability step |

Storing is not publishing: an entry is never served
directly, every delivery is a fresh release through the checks below, and a release while the gate
is closed changes nothing durable — the gate's check precedes the release's one durable change,
the durability step, so a refused release touches nothing. **The write is a conditional commit on the reservation's state
record.** The executor's timeout does not end the operation's goroutine (`executor.go:63-84`): a
sign that timed out for the caller can still finish, reach the write, and land an entry after a
void has committed for its reservation — a stored result beside a void is the double execution
the void exists to prevent. So the write and the void are serialized on the record, and the write
fails — no entry, no marker, the output zeroed with the refusal — where the record carries a
void (on three nodes, or a state version above the write's). That refusal is the one guaranteed
sub-case, beside the known failure of the marker's "pending" write, in which the write records
neither: the re-check that refuses it (below, under `FileState.mu`) runs before the "pending"
marker is written, and the three-node transaction that fails commits nothing. The zeroing is the
coordinator's own (`coordinator.go:504`) where the refusal reached it;
where the executor's timeout won before the operation's goroutine finished
(`executor.go:82-85`), the coordinator's zeroing ran while `output` was still nil, and the late
goroutine zeroes its own buffer inside the callback when the conditional commit fails — and a
late output of a secret-bearing operation, which attempts no commit, is zeroed there always:
nothing will hand the buffer back, and nothing else will zero it. On one
node there are two different locks, and only one of them is the check's ground: the journal's
`flock` is held for the process lifetime from open (`internal/policy/state.go:313-321`), and
it is what keeps the offline void CLI out of the journal while the daemon runs — the CLI opens
the same journal (`cmd/regalia-kms/sequence_recovery.go:285`) and the lock refuses it
(`sequence_recovery.go:7-9`) — so the stopped-daemon premise stands beside the re-check, not on
it alone; in-process, the write and any in-process void or void fixture serialize on
`FileState.mu` (`internal/policy/state.go:34`), and the write re-checks, under it, that no void
stands for the reservation — and `FileState.mu` is the one lock for every change to the store's
files: it is held for the whole three-step write (the "pending" marker, the entry, the
"created" re-write) and for any collection, expiry, promotion or release durability step, so
nothing in process can observe or change a state between two of the write's writes; the
removal of "pending" leftovers by collection and expiry runs under that lock, or only at open —
a live expiry cannot unlink a "pending" marker between the write's step 1 and step 2 (the race
that would leave the unreachable no-marker, entry row). On three nodes the write is a shared-state transaction that fails on
a void, or on a state version above the write's, in the reservation's record
(`reserve.go:22-42`). The one never-voidable path a void
can refuse the write of — P13's after-verification sub-case, in the window between the 504 and
the write — is already voided when the write is refused, so the at-most-one-void rule ends the
story and the entry it would have held never exists.

The journal event already holds most of the key: object, principal, nonce, payload SHA-256,
sequence and the `ExpiresAt` (`internal/policy/state.go:25-31`, `policy.go:172-199`); the
reservation carries no operation name, so the store entry records it. The full match key is:
same object, operation, principal, nonce, payload digest **and** sequence, plus the
reservation's purpose and environment (`policy.go:172-199`), the request's content type, and
the reservation's own `ExpiresAt` (`policy.go:197`) — the release runs before policy is asked,
so nothing the policy would have checked is skipped by the match — and for `seal-envelope`,
whose `Data` is empty and whose approval commits to the nonce and ciphertext length-framed
(`coordinator.go:684-696`), the entry also binds those two parts (the envelope's AAD is the
route's, derived from the object and binding, not caller-chosen), and for `wrap`, the
request's envelope AAD — the `envelope_aad_base64` field the handler accepts
(`handler.go:111`, decoded at `handler.go:392` and carried to the backend as `handler.go:57`),
which the token's wrap consumes (`internal/backend/nitrokey/provider.go:442`; the YubiKey
backend's wrap does the same, `internal/backend/yubikey/provider.go:351`) — a retry that keeps the nonce, the payload
and the digest but changes the AAD never matches the stored entry. A retry is matched against the
store before policy is asked; on a match — and only on a match — the stored result is released without touching the token
and without a new reservation. A same-nonce request with different bytes does not match the stored
digest — and a `wrap` retry with a changed envelope AAD does not match the stored key, digest or
no — so it takes no release path and is refused as a nonce replay by policy
(`state.go:356-358`). The release is conditioned on the refusing condition having cleared and
being re-checked: the same gate that refused (admission joined with the state gate,
`opstate/gate.go:90-133`) must answer Ready again — but that check compares the **current**
lease with the **current** store (`opstate/gate.go:112-121`), not with the epochs the reservation
was committed under, so it is not enough on its own: the entry's two epoch bindings must also
hold — the reservation's fencing epoch (`policy.go:175-180`) and the state epoch the serving lease
named when read immediately before the reservation's commit, both matching what the node holds now; and when active/passive fencing is configured,
the site's `fencing.Standby` answers Ready again (`fencing/standby.go:47`) — the release does not
run through the `FencedRunner` (`fencing/runner.go:25-52`), so without that re-check a site that
lost its lease would release a signature it produced under a superseded one. The request re-passes
the agent refusal and RBAC (`coordinator.go:234-241`), object admission (`coordinator.go:290-300`),
and its transport authentication. Approvals are not re-verified: for an approval-gated original
request (`policy.go:439-441, 512-522`), the parties who can fetch the stored result are the
original principal alone, under its transport credential. The release is also re-checked for
freshness: the re-asked request's own `ExpiresAt` must still hold (`policy.go:437-438`), so a
release can never outlive the request it answers; and the key's reservation-side `ExpiresAt`
refuses the release once the reservation's `ExpiresAt` has passed, whatever the re-asked
request's own expiry says — a retry that lengthens the expiry does not renew the reservation the
result was committed under. The order of the release's steps is part of the contract: every
pre-release check — the transport authentication, the agent refusal and RBAC, object admission,
the full match key, the re-asked request's freshness (`policy.go:437-438`) and the reservation's
`ExpiresAt` in the key, the gate's Ready, the entry's two epoch bindings, the
`fencing.Standby` re-check — runs before anything the release changes; the durability step (the
table above) is the release's only durable change and runs after them; and the audited
"release" record — the `requireRemote` record at `coordinator.go:636` — runs only once the
step has succeeded. After the off-host acknowledgement of that record and directly before the
bytes leave, the release re-checks the gate, the `fencing.Standby` (when fenced), and both
epochs; only the short response-write window remains (not any wait). The release is audited as
its own event — a new request id, a new outcome, referencing the original request id and
journal event — and on every path (including those that never wrote a durable "success": P4,
P12's third check, P13 after verification, P8 when its "success" local write failed at
`audit.go:413-418`, and P16's entry-bearing sub-cases after the durability step, whose refusal
precedes `coordinator.go:545`) the release record is written with the collector's
acknowledgement required (`requireRemote`, the parameter of the error-returning record at
`coordinator.go:636` — the release does not use `recordOrCount`, `coordinator.go:590`, which
counts a failed write and goes on) so a stored result is never released before the off-host
acknowledgement of its "release" record and of the original signing entry. For the remaining P8
case (its "success" was recorded locally while the collector is unreachable), that rule is
decided: a stored result is never released before off-host acknowledgement of both the original
"success" and the "release" record, so the re-ask answers "not yet" (retryable 503) until then.

**What it covers.** P4, the third check of P12 and the after-verification sub-case of P13 in
their non-empty-output sub-cases (only non-empty output is persisted, above), P8, P9, P14 and
P15 in the sub-cases in which the entry stands for them — which is every sub-case for each:
empty output never reaches them, because P7 (`coordinator.go:537-544`) intercepts it as 500
`INTERNAL` "empty-output" before the "success" record at `coordinator.go:545` — and P16 in the
sub-cases in which its write left the entry standing (after the release's durability step,
above), and the case where the answer was lost in
flight — P15 by mechanism: the KMS succeeded
and the client saw nothing, and the re-ask finds the stored result. It does **not** cover P1–P3,
P5, P6, P7, P10, P11, P16 in the sub-cases in which its write left no entry standing, or the
pre-verification sub-cases of P12 and P13, or the empty-output sub-cases of P4, the third check
of P12 and the after-verification sub-case of P13: no verified, deliverable
result exists to return; and it covers no path of the secret-bearing operations at all — it
holds nothing to release for them (nothing is ever stored for them, above), and their recovery
is the (b) void where its invariant permits (the voidable set stated above) and re-issue where a
durable "success" stands (the never-voidable, no-release set stated above).

**What a replaying attacker gains.** Nothing beyond the original authorization. The release key
includes the principal and the nonce (the nonce key, `state.go:557-559`), and the release re-passes
RBAC and object admission under the transport's client authentication — so the set of parties who
can fetch a stored result is the set of parties who could have made the original request (and,
for an approval-gated original, the original principal alone). For the operations the store holds,
the result is not a secret; for the operations it excludes, there is nothing stored to replay.
"Never return a signature for a changed document" holds twice over: a same-nonce request with
different bytes is refused as a nonce replay before policy (`state.go:356-358`), and the release
path itself requires the payload digest to match the stored one — and, for a `wrap`, the
envelope AAD, which the digest does not cover. The one honest exposure: a party
who holds the client's credential and saw the nonce could fetch the result — but that party could
have made the original request directly.

**The lifetime of a stored entry.** Bounded by the reservation's `ExpiresAt`, never "no expiry":
a release is refused once the reservation's `ExpiresAt` has passed — the entry's own record, in
the match key — and once the re-asked request fails its own freshness (`policy.go:437-438`); the
request's life itself is capped (`internal/opstate/verify.go:31`, 900 s); and in the shared-state
form the entry's bytes are collected the way the nonce key already is — at `ExpiresAt` plus the
skew (`internal/opstate/reserve.go:108`) — while the entry's "created" marker outlives the
collection and stands until the reservation's audit trail ends; a "pending" marker with no
entry is a refused or crashed write's leftover, and it may be removed when the reservation is
voided (only at the live state epoch) or expires — never outliving either. Collection and expiry run
under `FileState.mu` — or only at open — never live beside the write, which holds the lock for
the whole three-step write (above), and each state's behaviour is fixed: (no marker, no entry) — nothing;
("pending" marker, no entry) — removed by a void (only at the live state epoch) or the reservation's
expiry, at the reservation's `ExpiresAt` itself — the leftover's life is the reservation's,
never a margin later — landing on the no-marker, no-entry row; ("pending" marker, entry) — the
collection does not remove the entry's bytes directly: it first does the release's durability
step — the marker promoted to "created", durably (the directory synced, the marker re-written
the same way) — and only then collects the entry's bytes, landing on the "created" marker, no
entry row; if the step fails it collects nothing and tries again later, so a never-voidable
state never degrades into a voidable one, and the rationale of the un-released P4 (its
"created" marker stands for its collected entry) holds for it; ("created" marker, entry) — the
entry's bytes are removed at the collection margin and the "created" marker is kept — the
"created" marker, no entry row; ("created" marker, no entry) — the marker stands until the
reservation's audit trail ends; (no marker, entry) — unreachable, and treated fail-closed as
the "pending" marker, entry row (the promotion, then the collection) if it is ever seen.
"No expiry" would let an expired request be replayed
indefinitely and would outlive etcd's garbage collection; a bounded window that ends *before*
the client re-asks is the second failure mode, and it is what `ExpiresAt` itself already is —
so the contract re-uses it rather than adding a second clock. The exact collection margin
(at `ExpiresAt` or at `ExpiresAt + SkewS`, as the nonce key uses) is an open decision, below.

**What the auditor sees.** One token use per reservation, always. The original trail stands
unchanged ("authorized" → "success" / "not-admitted"), and the release is a new, named event
referencing the original request id — "one intent, one signature, N deliveries" is visible and
countable. A release needs a "success", or a "created" marker, or a stored entry — a release
event with no matching acknowledged-or-durable "success", **no stored verified result, and no
"created" marker** for its reservation is a contradiction the trail check flags, and a
"pending" marker alone never justifies a release — a "release" record standing beside a
"pending" marker, in either form (with or without an entry, and the unreachable no-marker,
entry row read as "pending" + entry), is a contradiction for the same reason: a legitimate
release writes the "created" marker before its record, so no release record stands beside a
"pending" marker at the open: the escape clauses are the refusal trails that
leave no success record — P4's ends
"not-admitted", the P12-third-check and P13-after-verification trails end "backend-failed"
(`coordinator.go:520` matches only `admission.ErrNotAdmitted`), and P16's ambiguous-release
trail ends in the write's own bounded outcome — yet each releases its stored result (its
durability step re-writing the marker to "created" first, above), and the "created" marker is
what keeps a legitimate P4 release unflagged once its entry has been collected; and a
"created" marker standing with no entry, a collected entry's leftover, the trail check
reads as "result created" for the reservation; a "pending" marker standing with no entry, a
refused or crashed write's leftover, is voidable only at the live state epoch (the (b) guard,
the table above): nothing can be released beside it (there is no entry, and a "pending" marker
alone never justifies a release), so only a live-state-epoch void (removing it) or expiry follows
it, and nothing the trail would have to explain.

**Single node vs three nodes.** Single node: the store sits on the same disk as the policy
journal, with the same durability discipline (an append-only, hash-chained or marked file opened
under the journal's exclusive lock, as the high-water sidecar, `state.go:67-113`). The boundary
is the disk itself: a lost disk, or a restore that loses the store while the collector kept the
"success", leaves neither (a) (no entry) nor (b) (the restored local journal may not hold the
success) able to return the signature — the client's remedy is re-issue or re-anchor, and the
cost is the existing single-node limit, "a lost disk loses the latest spends"
(docs/single-node-limits.md:29), not a new one. Three nodes:
the store must sit in the shared state, next to where the reservations live — because today each
node's journal is its own (`main.go:317`, one file per host), a retry that reaches a node that
never signed finds neither the reservation nor the result, and the answer would differ by node.
The shared state holds operational state only and no secret (FENCING.md:52), which is exactly
the exclusion above. On three nodes one transaction writes the entry and the "created" marker
together — there is no "pending" state there (slice 6, below). The contract is only as correct
as the shared-state wiring
(`opstate/reserve.go:53`); the client re-sends the same bytes to any serving node, and every node
must answer identically. That coupling is the reason this contract is decided together with the
three-node recovery, below.

**What the client must do.** Store the unsigned request bytes before asking. On any failure after
the request was admitted, re-send **exactly those bytes** — same nonce, same document — to any
serving node, while the request's `ExpiresAt` still holds. Never re-sign at the chain's sequence:
no new nonce for the same sequence, no changed document, no advance to the next sequence until
the chain has moved past the open one. The KMS refuses the first two (409/403) and the third
lands nothing (COSMOS-SUPPORT.md:227-228).

### (b) The audited void

**Mechanism.** A journal event in the family of the sequence-recovery event — hash-chained, under
the high-water mark, re-checked against every rule at each open and each verification
(`internal/policy/sequence_recovery.go:11-14`) — that un-spends one **named** reservation: its
nonce, its sequence slot and its quota amount, with an audited reason (which post-commit refusal
caused the spend), the failed request id, and the actor. After the void, the identical retry
passes policy and is signed fresh. The rules are at least the recovery's own: it is audited
before and after (`cmd/regalia-kms/sequence_recovery.go:11-18`), v1 runs it with the daemon
stopped — the journal's `flock`, held by the daemon for the process lifetime from open
(`state.go:313-321`), is the same lock the recovery's CLI takes, the same guarantee as today's
recovery (`sequence_recovery.go:7-9`) — and in-process the void, the store write and every
collection and expiry serialize on `FileState.mu` (`state.go:34`), the lock the write holds for
the whole three-step write (above), so the void never sees a state mid-change: the (a) write is
a conditional commit that fails where a void stands, so a late write from a sign whose timeout
won (`executor.go:63-84`) cannot land beside the void — and the following invariants stand
above the rest:

> **A void is refused if any of these exists for the reservation: a durable "success" audit
> event, a durable "release" audit event, an entry in the result store, or a "created" marker —
> which outlives the entry's collection.** The check runs with the daemon stopped, so no write
> is in flight, and it **permits** the void when only a "pending" marker stands with no entry and
> the reservation's state epoch is the live one (a restore between "pending" and the entry shows
> the same picture after delivery): freeing the spend cannot sign twice, and the void removes
> the leftover. On one node the local audit journal and
> the local store are the authority: if the "success" the coordinator attempted at
> `coordinator.go:545` was written and synced (`internal/audit/audit.go:413-418`), the void is
> refused, whatever the collector says; a durable "release" (the (a) event), a store entry, or
> a "created" marker, refuses it the same way — the "release" guards the case where a
> P4/P12-third-check/P13-after-verification result was released and its entry later collected,
> and the "created" marker guards that same case where the result was never released (a P4
> holds no "success" and no "release", and once collection removes its entry the marker is the
> fact that stands); a "pending" marker standing with no entry — a refused or crashed write's
> leftover — is not a refusal fact only at the live state epoch (changed: refused); and the store entry is what P4,
> P12-third-check and P13-after-verification
> leave behind (they are refused before the "success" record is attempted), and what P8 leaves
> behind when that record was never durable. The `.shipped` mark is not evidence in either direction:
> the shipper ignores the mark's write error, so the mark can say less than the collector
> confirmed (`internal/audit/shipper.go:159-162`), and the background shipper keeps draining the
> queue after a refusal (`shipper.go:132-184`), so a success that is unacknowledged at the moment
> of the decision may be acknowledged after it. The mark is a lagging position, never a
> certificate. And a success that is durable locally ships on the next open
> (`internal/audit/audit.go:378`), so a void that ignored it would contradict the off-host
> ledger by construction, not by accident. The rule also covers the store's own failure: when the
> write fails, the operation is refused (P16) before the "success" record and before any
> response, the result is zeroed with the refusal, and the outcome decides what the void sees.
> The write's three steps (the "pending" marker, the entry, the "created" re-write, above)
> leave one of the six on-disk states in the table above — the five reachable under the
> write's order, the sixth (no marker, entry) unreachable and read fail-closed as the "pending"
> marker, entry row if it is ever seen, so a standing entry refuses the void in either
> reading: a standing entry — the ambiguous
> entry write whose entry stood, or the "created" re-write's failure, an ambiguous success —
> refuses the void in either form: a void beside a stored result that stands is the
> double-signature the void exists to prevent, and the standing entry stays releasable, so the
> remedy there is the release — which does the durability step first (the directory synced
> again, the marker re-written to "created"), above — not a re-sign beside it; a "pending"
> marker standing with no entry — the "pending" write's ambiguous failure, the entry's known
> failure, or an ambiguous entry write whose entry did not stand — **permits** the void only if
> the reservation's state epoch is the live one (a restore between "pending" and the entry shows
> the same picture after delivery): it removes the leftover, frees the nonce, the sequence slot
> and the quota, and the identical retry signs fresh — for a Cosmos sign that is what un-wedges
> the account the former fail-closed answer left wedged, because a re-issue at the same
> sequence is refused as a sequence error (the problem section above, lines 73-75) and a retry
> at the next sequence lands nothing (COSMOS-SUPPORT.md:225-232). That is the right answer,
> not a gap: nothing left the host either way (the refusal precedes the response write,
> `handler.go:242`), and in the no-entry form nothing was ever committed, so nothing can be
> signed twice. The P16 outcomes that store nothing — no "success", no "release", no store
> entry and no "created" marker — are the conditional-commit refusal (the re-check that
> refuses the write runs before the marker is written: on one node under `FileState.mu`, on
> three nodes the transaction that fails commits nothing) and the known failure of the
> marker's "pending" write (the entry's write is never attempted); the void is not refused on
> either, and the re-sign is digest-bound like every other — and where a void already stands
> for the reservation, the at-most-one-void rule ends the story.
> Fail-closed either way: a signature that may have
> left the host is always one a durable "success" covers — the "success" record at
> `coordinator.go:545` precedes the response write, and a record that is acknowledged is one that
> was written and synced locally (`audit.go:413-418`). For the secret-bearing operations, whose
> entries the exclusion never writes, the durable "success" is the only fact that can exist for
> them: it stands for P8 in its durable-locally sub-case, P9, P14 and P15, and it refuses the
> void on each of them — no "release" can ever stand for them (there is no entry to release),
> and their remaining paths hold no fact and are voidable.

The invariant partitions the paths, and nothing in the partition rests on prose: a path is
voidable because no refusal fact — a durable "success", a durable "release", a
store entry or a "created" marker — exists for it, and never voidable because one does. The
empty-output sub-cases of P4 / P12-third-check / P13-after-verification persist no entry and no
marker (only non-empty output is persisted, above) and never reach the "success" record, so no
fact exists for them: they are **voidable**, which the guard already permits — nothing was
produced, so nothing can be signed twice, and the void releases nothing that was never
delivered; (a) holds nothing to release for them, and the client's remedy is the identical
retry under the void (digest-bound, tail-only, below), or re-issue where the request has
outlived its expiry. P16's own sub-cases fall out of the same rule: the conditional-commit
refusal and the known failure of the marker's "pending" write record neither (the re-check,
and the entry's precondition of a durable "pending" marker, precede any entry — so no entry
and no marker stand for them, and where a void already stands for the reservation the
at-most-one-void rule ends the story); the "pending"-with-no-entry form (the "pending" write's
ambiguous failure, the entry's known failure, or an ambiguous entry write whose entry did not
stand) is voidable, daemon stopped, only if the reservation's state epoch is the live one,
removing the leftover; every P16 outcome with a standing entry is never voidable (below) —
the check runs daemon stopped, no write in flight, and what stands is what the guard sees.
**Voidable** — P1–P3, P5, P6, P7, P10, P11, P16 (in the sub-cases in which no entry and no
"created" marker stand — the conditional-commit refusal and the known failure of the marker's
"pending" write record neither, and the "pending"-with-no-entry form stands a "pending" marker
alone, voidable daemon stopped only at the live state epoch, removing the leftover — and where
a void already stands for the reservation the at-most-one-void rule ends the story), the
pre-verification sub-cases of P12 and P13, the empty-output sub-cases of P4, the third check of
P12 and the after-verification sub-case of P13 (for the store-holding operations; for the
secret-bearing operations those paths are voidable in every sub-case — the exclusion writes no
entry and no marker for them), and P8's failed-local-write sub-case where no entry stands (the
secret-bearing operations on any path; no sub-case of it for the operations the store holds,
whose entry always stands — the store write precedes the "success" record it fails on, and P7
(`coordinator.go:537-544`) keeps empty output away from that record — so it is in the
release-only set below): no
fact exists for them (no
"success" is recorded on any of them, the store entry and its two-state marker are written only
after verification, only for non-empty output and only for the operations the store holds, and
no "release" can follow
an entry that does not exist), and whatever the token made never left the host — P5's signature
fails verification and is refused, P6's is unverified, P7 produced nothing, the empty-output
corners produced nothing and hold nothing (nothing can be signed twice — the re-sign is
digest-bound like every other), P16's is zeroed
with the refusal, the secret-bearing P4, P12-third-check and P13-after-verification hold nothing
at all (the exclusion writes no entry and no marker, no "success" is durable — each is refused
before the record is attempted — and the output is zeroed on the refusal), P8's failed-local-
write sub-case holds no durable "success" (its own write failed) and its output is zeroed on the
refusal, and the rest
never reached a verified output — with whatever existed zeroed on the refusal
(`coordinator.go:504, 538, 546`). **Never voidable, release only** — for the operations the
store holds, where each member holds an entry releasable while both epochs match: P4, the third check of P12
and the after-verification sub-case of P13 in their
non-empty-output sub-cases, P8 in all its sub-cases in which the entry stands, P9, P14 and
P15, and P16 in the sub-cases in which its write left the entry standing (an ambiguous entry
write whose entry stood, or the "created" re-write's failure — a "pending" marker stands
beside the entry in both) — a standing entry, or a durable "success" for the rest, is one of
the facts that exists for each, and the only release is (a) — for P16's entry beside a
"pending" marker, after the release's durability step (the directory synced again, the marker
re-written to "created"), whose failure refuses the release and the retry tries again. P4, the
third check of P12, the
after-verification sub-case of P13 and P8 hold the store entry — the write lands before the
check or the record that fails on them, and the conditional commit (above) makes it land only
where no void stands, so a reservation whose late write a void refuses is already voided and
holds no fact; P9, P14 and P15 hold the durable "success" — acknowledged before they are
refused, or before the
caller sees the response torn. P8 in particular is never voidable in all its sub-cases for
the operations the store holds in which the entry stands: the store write precedes the
"success" record that fails on
it, so the entry exists whether or not that record was durable, and (a) holds the result either
way; for the secret-bearing operations, whose entry the exclusion never writes, the
failed-local-write sub-case holds no fact at all and is voidable on the ground stated above,
and its durable-locally sub-case, like P9, P14 and P15, is never voidable and holds no release
(the client re-issues).

**Never voidable, no release (the client re-issues)** — for the secret-bearing operations, P8
in the sub-case in which its "success" was durable locally, P9, P14 and P15: a durable
"success" exists for each, the void is refused, and there is no entry to release — the
exclusion writes none — so the client's remedy is re-issue, with the spend still spent (for
`release-secret`, with the original envelope while its `rotation.envelope_max_age_days` bound
still holds it — the exception, above in (a)). A standing entry whose epochs moved (including P16)
has neither release nor void — recovered only by asking again before renewal or manual re-anchor —
and a P16 "pending"-only leftover is voidable only at the live state epoch (table above). Nothing is stored for
secret-bearing operations: the exclusion writes no entry and no marker on any path, so their
partition is exactly the two sets stated for them in (a) above — the voidable set, and this
never-voidable, no-release set.

**The sequence, and the nonce.** Un-spending a Cosmos sequence is allowed only where no
signature may have left the host (the voidable set above: every one of them zeroed whatever the
token made before the refusal, `coordinator.go:504, 538, 546`) **and** only at the tail: no later sequence
for the account has been reserved since. If a later sequence stands above the voided one, the
void is refused — re-opening the lower slot would let a fresh reservation at the upper slot pass
the previous+1 rule (`state.go:372-374`) beside a signature that may still be live, and the
journal's one-range-per-account record of what it signed is the recovery's, not the void's
(`internal/policy/sequence_recovery.go:67-83`); the operator's move in that case is the
re-anchor, which records the orphaned range. The re-sign is bound to the same payload digest: the
void re-arms the original nonce, and the freed sequence may be reserved only by a request whose
payload digest is the voided reservation's (`policy.go:191`). That is the safe variant of (d): a
re-sign with changed bytes at a voided slot is a new intent wearing an old slot — exactly what
the spend-once rules exist to stop — while the digest binding is what lets the client's identical
retry work unchanged. A void applies to one reservation, and **at most one void per
reservation**: it is refused if the reservation is not currently spent, if it is already voided,
or if its nonce or slot has been re-reserved — checked at the write and re-checked at every open
and verification, so a replayed or duplicate void event is refused where the chain is refused.

**The expiry of the request.** An offline void takes operator time (daemon stopped, rules
checked, journals written, daemon restarted), and the request it frees was capped at 900 s
(`internal/opstate/verify.go:31`). If the void outlives the request, the identical retry is
refused by freshness (`policy.go:437-438`) even with the slot freed: the void does not extend an
expiry, and it must not — the expiry is part of what the original authorizations were judged
against. The client then re-issues: a new nonce and a new expiry, the same document at the same
sequence, admitted only under the digest binding above — and for `release-secret`, the same
document is the original envelope, which the re-issue reuses while the object's
`rotation.envelope_max_age_days` bound still holds it (the exception, above in (a)). For an
approval-gated original the
re-issue also needs **fresh approvals**: an approval commits to the nonce and the expiry of the
request it authorises (`coordinator.go:405-409`; the binding, `internal/approval/approval.go:129-139`),
so the original approvals do not transfer to the new nonce and expiry. And the re-arm has an end:
when the re-issue's new nonce reserves the freed slot, the original nonce the void re-armed is
retired with it — the re-arm exists to serve the freed slot, and once another nonce has taken it,
the old nonce must not be able to reserve a new one (a nonce spends once, `state.go:356-358`).

**What a replaying attacker gains.** The danger of (b) is not the client's retry — a client can
never force a void; there is no request path that carries one, and a retry never un-spends
anything by itself. The danger is a **double execution of an intent**: void, re-sign the same
intent at the same sequence, while a copy of the first signature exists somewhere and lands.
Because every path where a verified signature existed is void-unreachable (the partition above),
a void under the invariants authorizes at most one live signature per slot — and for the
secret-bearing operations, which hold no signature at all, at most one delivery of the secret:
the output was zeroed on the refusal and never left the host, so a void cannot release what was
never delivered — the same bound the recovery already argues per intent
(COSMOS-SUPPORT.md:370-371: the chain executes at most one transaction per account sequence). Who can make a void is the real question, and the answer is
not "the quorum":

- **One node:** the operator runs it, daemon stopped, exactly as today's recovery runs
  (`sequence_recovery.go:7-9`). The actor is an unauthenticated field the operator types
  (`cmd/regalia-kms/sequence_recovery.go:177-186`; the observation is likewise unauthenticated,
  `internal/policy/sequence_recovery.go:16-23`): root or the owner on the KMS host can void,
  exactly as root can today type a wrong observation into the manual recovery. That is the
  existing trust boundary of this journal, not a new one; the event is hash-chained and
  re-checked at every open, so a forged or tampered void does not stand.
- **Three nodes:** the void is a shared-state transaction — but etcd is not Byzantine-tolerant
  (FENCING.md:156-159): a transaction commits what its client signs, and each entry is signed by
  one node's session key (`internal/opstate/verify.go:397-419`), so a single compromised node
  can commit a single-node-signed void through the quorum, exactly as a compromised member can
  today break spend-once (FENCING.md:157). A quorum stops a partition, not a traitor. What the
  void entry must additionally carry — an approver-set threshold signature, verified by every
  peer's `Judge` the way a key-state entry's is (`internal/opstate/verify.go:420-458`), or an
  explicit owner approval recorded in the event — is an open decision, below, decided with the
  three-node recovery.

**What the auditor sees.** One new event: the voided journal event's number, the reason code
(naming the refusal path), the failed request id, the operator. Checkable invariants in the
journal itself: no void follows a durable "success" or a durable "release" for its
reservation, and no void stands while a store entry for it exists or its "created" marker
stands (an entry that has been collected) — a void may stand where a "pending" marker stood
alone with no entry only at the live state epoch, removing the leftover; at most one
void per reservation; a sequence void is
tail-only and digest-bound. The cross-check **against the audit
trail and the collector** — a void whose reservation's success is later acknowledged off-host is
a contradiction — is not something today's open does: the journal verification re-applies the
journal's own rules (`internal/policy/sequence_recovery.go:11-14`), and the startup
reconciliation requires only that the journal's head be acknowledged
(`internal/operations/policy_reconcile.go:19-28`); nothing reads the audit trail for this. The
off-host detector of a contradicting void is the collector's spend audit (FENCING.md:158), which
is a library no daemon writes and no running collector runs (docs/single-node-limits.md:29, 49).
The open-time reconciliation is therefore named as something to build, in its own slice (slice
5), not claimed as a property the void has.

**Single node vs three nodes.** Single node: a file-journal event, daemon stopped for v1 —
the journal's process-lifetime `flock` (`state.go:313-321`) is what refuses the CLI while the
daemon runs (`sequence_recovery.go:7-9`), and in-process the result store's write re-checks for
a void under `FileState.mu` (`state.go:34`, slice 2), so a void and a late write cannot
interleave, and the stopped-daemon premise stands beside that check, not on it alone. Three nodes: the void must be a shared-state
transaction, visible to every node before any of them signs the freed sequence — and the result
store's write is a conditional commit on the same reservation's record: it fails where the
record carries a void, or a state version above the write's, so a late write from a sign whose
timeout won (`executor.go:63-84`) cannot land beside the void — the same etcd wiring as (a) and
as the three-node recovery. On today's three separate journals (`main.go:317`), a void on one node
un-spends nothing for the other two — which did not know the spend either (LIMITATIONS.md:478-482).
The single-node void is the stepping stone that makes the contract exist; it is not the end
state.

**What the client must do.** Nothing more than under (a): re-send the same bytes, while the
request's `ExpiresAt` still holds. The KMS re-reserves and re-signs — a new signature at the same
sequence, bound to the same digest — and the client never held the first (it was zeroed before
the 503, or never verified), so there is nothing to lose by re-signing. If the offline void
outlived the request, the client re-issues instead (above).

### (c) Client discipline and an alarm, no KMS change

The floor, which stands whatever else is built: the client treats "the policy allowed it" as the
point of no return (from then on the only correct retry is the identical bytes), the operator
alarms on the first `sequence`-rule denial per account from the server-side trail — the rule name
is in the audit record, not in the API answer, which tells the caller only `DENIED`
(`internal/policy/policy.go:525-528`; the symptom text, COSMOS-SUPPORT.md:242-246) — and wedges
are cleared by the manual recovery (COSMOS-SUPPORT.md:234-347). A replaying attacker gains
nothing — no new surface. The auditor sees what they see today. Single node: a way out exists
(minutes of stopped signing). Three nodes: each node's own journal still has the per-node
file-journal recovery, so a wedge visible in one node's journal is still clearable from that
node; what does not exist is the cluster-wide recovery — the op opens only one node's journal
(`cmd/regalia-kms/sequence_recovery.go:285`), and the shared state is
unwired (`opstate/reserve.go:53`, LIMITATIONS.md:467-469) — so this candidate alone leaves a
wedge that lives in the shared state with nothing until the shared-state work lands
(COSMOS-SUPPORT.md:485-487).

### (d) Re-signing the same sequence (rejected)

Allow a retry to re-sign the same sequence without a void. Rejected: it weakens the spend-once
rules that exist to stop exactly this (`state.go:356-358`, `372-374`) — a caller who lost the
answer could re-sign the same sequence with a **changed** document. The only safe variant binds
the re-sign to the original payload digest, at which point it is (b) with a constraint, plus (a)
where the first signature is still held. And the build has no deterministic signing to lean on:
signatures are verified against the key (`coordinator.go:488-501`) and nothing pins a canonical
form, so a re-sign produces different bytes anyway.

## Recommendation

**Build (a) as the primary contract and (b) as the escape; keep (c) always; reject (d).**

- (a) is the contract the client asked for — a lost answer costs nothing — and it is the only
  one that covers the post-acknowledgement veto (P9, the path FENCING.md:97-102 names) and its
  neighbours P4, P8, P12-third-check, P13-after-verification, P14 and P15, and P16 in the
  sub-cases in which its write left the entry standing (after the release's durability step,
  above), where a **verified** signature exists and
  must never be signed twice — and on every release path (including P4, P12-third-check,
  P13-after-verification, P8's failed-local-write and locally-recorded sub-cases, and P16's
  entry-bearing sub-cases), the release record requires off-host acknowledgement
  (`coordinator.go:636`), and a locally recorded P8 "success" with the collector unreachable
  answers "not yet" until both it and the release are acknowledged. It stores no secret; it moves
  no journal state and weakens no rule.
- (b) is the only way to free a spend that was made with no verified, deliverable signature
  (P1–P3, P5, P6 and P12/P13 before verification, P7, P10, P11, P16 in the sub-cases in which
  no entry and no "created" marker stand — the conditional-commit refusal and the known
  failure of the marker's "pending" write record neither, and the "pending"-with-no-entry form
  (the "pending" write's ambiguous failure, the entry's known failure, or an ambiguous entry
  write whose entry did not stand) is voidable, daemon stopped, only at the live state epoch,
  the void removing the leftover — and the empty-output sub-cases of P4, P12-third-check and
  P13-after-verification — and, for the
  secret-bearing operations, P4, the third check of P12, the after-verification sub-case of
  P13, and P8 in its failed-local-write sub-case, where the exclusion writes no entry and no
  marker and the output never left the host). It re-uses the recovery's proven rule family — back only, operator-acted,
  audited, re-checked at every open — plus the invariants above (no void past a durable
  "success", a durable "release", a store entry or a "created" marker; a "pending" marker
  alone with no entry is voidable only at the live state epoch; tail-only and
  digest-bound sequences; at most one void per reservation), rather than inventing a new class
  of state change. For a Cosmos sign at a P16 no-entry outcome it is the un-wedge: the void
  frees the sequence, and the identical retry signs fresh — the re-issue the former fail-closed
  answer gave was refused as a sequence error (this page's lines 73-75).
- Together they cover the paths whose epochs still match: the voidable set by void (P16's
  "pending"-with-no-entry sub-cases among them, voidable only at the live state epoch — removing
  the leftover un-wedges a Cosmos account the former fail-closed answer left wedged); the
  never-voidable set by re-release while both epochs match (P16's entry-bearing sub-cases after
  the durability step); a standing entry whose epochs moved has neither release nor void, and is
  recovered only by the client asking again before renewal or by the manual re-anchor (LIMITATIONS.md);
  and the secret-bearing operations by void-where-permitted (above) and by re-issue where a durable
  "success" stands (P8's durable-locally sub-case, P9, P14 and P15) — nothing is ever stored for them.
  (c) is what the client and the operator do in the meantime and forever.
- What this leaves open, and who decides:

| Decision | Options and recommendation | Decided by |
|---|---|---|
| The secret-bearing operations (`release-secret`, `unwrap`, `key-agreement`): confirm the exclusion from the durable store, and the recovery partition that follows (the audited void where its invariant permits; none where a durable "success" exists — the client re-issues), **including the classification of their P4, the third check of P12, the after-verification sub-case of P13, and P8 in its failed-local-write sub-case as voidable, and of P8 in its durable-locally sub-case, P9, P14 and P15 as never voidable with no release** | Excluded, partition as stated — a durable copy of a secret is the one thing the store must not hold (FENCING.md:52, `handler.go:364`), and nothing is ever stored for them; P4, the third check of P12, the after-verification sub-case of P13, and P8 (in its failed-local-write sub-case) hold no entry, no marker and no durable "success" — the output was zeroed on the refusal and never left the host — so voidable is the recommendation for those corners, and P8 (in its durable-locally sub-case), P9, P14 and P15 hold a durable "success" and no entry — the void is refused and there is no release, so the client re-issues; whether any exception to the exclusion is ever acceptable (for instance a sealed, release-bound copy) is refused for v1 | Owner |
| Void authority: one node — the operator's CLI, daemon stopped, the recovery's existing trust boundary (root/owner on the host, an unauthenticated actor field). Three nodes — what the void entry carries beyond the committing node's session-key signature, given that etcd is not Byzantine-tolerant (FENCING.md:156-159) and one node's session key signs an entry (`internal/opstate/verify.go:397-419`) | One node: as today's recovery. Three nodes: an approver-set threshold signature verified by every peer (`verify.go:420-458`), or an explicit owner approval recorded in the event — named here as open, to be decided with the three-node recovery's credential design | Owner (one node); the architecture review, together with the three-node recovery (three nodes) |
| Releasing an (a) result while the collector is unreachable (P8 whose "success" was recorded locally, as well as every other release path — P4, P12-third-check, P13-after-verification, P8's failed-local-write sub-case, and P16's entry-bearing sub-cases) | **Decided (closed):** a stored result is never released before the off-host acknowledgement of its "release" record and of the original signing entry ("authorized", and "success" when recorded locally); a locally recorded P8 "success" with the collector unreachable answers "not yet" (retryable 503) until both are acknowledged off-host | Decided |
| The collection margin of a stored entry's bytes: at `ExpiresAt`, or at `ExpiresAt + SkewS` as the nonce key is (`internal/opstate/reserve.go:108`) | The release is refused at the reservation's `ExpiresAt` itself — the match key's record, decided with the key — and bounded by it, never "no expiry" (the re-asked request's freshness, `policy.go:437-438`; the 900 s cap, `verify.go:31`); the margin between refusal and collection is the question, for the entry's bytes alone — the "pending" leftover expires at the reservation's `ExpiresAt` itself, it being a leftover, not a deliverable | Owner |

## Building it in slices

Each slice starts from its red test. All of them run against `FileState` first; slice 6 moves the
state to the shared store.

1. **The gap, red.** Force P9 with the daemon's serving path test
   (`cmd/regalia-kms/opstate_gate_test.go`), wired to a real `policy.Engine` over a `FileState`
   journal: the existing `countedPolicy` stub there (`opstate_gate_test.go:227-233`) always
   allows and never spends a nonce, so the 409/403 assertions below cannot run against it — the
   reservation must be a real one. The gate closes after the success acknowledgement, the result
   is withheld. Re-ask the identical request. Assert: the original signature comes back. Today it
   fails — the nonce is spent, 409 `CONFLICT` (`state.go:356-358`, `coordinator.go:450-451`).
   The twin: force P1 with a collector that is **configured but unreachable** — the no-collector
   branch on a single node refuses stateful operations before policy, spending nothing
   (`coordinator.go:280-285`), so it cannot produce the wedge; the identical re-ask today gets
   409, and a new-nonce re-ask gets 403 rule `sequence` (`state.go:372-374`, `policy.go:486-487`).
2. **The result store, single node (write-only).** Persist the non-secret result at the moment
   it is verified (chain: `coordinator.go:501`; `seal-envelope`: `coordinator.go:469`; other
   operations: after `coordinator.go:484`), on the journal's disk, under the same lock and
   durability discipline as the high-water sidecar (`state.go:67-113`). The entry records the
   reservation's fencing epoch and the state epoch its lease names (above); the two-state
   marker — non-secret, the entry's key facts and nothing of the result — is written in state
   **"pending"** durably first (a temp file, `fsync`, rename, directory sync), the entry's own
   write proceeds only once the "pending" marker is durable, and the marker is re-written in
   state **"created"**, durably the same way, only then — the write is a success only when the
   "created" marker stands (above); the "created" marker is retained past the entry's
   collection, and a "pending" marker with no entry may be removed when the reservation is
   voided (only at the live state epoch) or expires; empty output writes neither (P7); a failed
   write refuses the operation (P16) — the write has the outcomes stated above: a known
   failure of the "pending" write records neither; an ambiguous "pending" write, the entry's
   known failure (nothing was renamed), and an ambiguous entry write whose entry did not stand
   each leave a "pending" marker standing with no entry — voidable, daemon stopped, only at the
   live state epoch, removing the leftover — and the ambiguous entry write whose entry stood, and the "created"
   re-write's failure, leave a "pending" marker beside the entry that stands, and are not
   cleaned up. The secret-bearing operations write no entry or marker, ever, and a late output
   of one of their own is zeroed in the callback always (above). **The write is a conditional
   commit on the reservation's state record**: the journal's
   `flock` is held by the daemon for the process lifetime from open
   (`internal/policy/state.go:313-321`), which is what keeps the stopped-daemon void CLI out of
   the journal (`cmd/regalia-kms/sequence_recovery.go:7-9, 285`); in-process, the write and any
   void serialize on `FileState.mu` (`internal/policy/state.go:34`) — the lock the write holds
   for the whole three-step write, and the one every collection and expiry runs under — and the
   write re-checks, under it, that no void stands for the reservation, failing where one does
   (no entry, no
   marker, the output zeroed — by the late goroutine's own buffer, in the callback, where the
   executor's timeout won first), so a sign whose timeout won (`executor.go:63-84`) cannot land
   a late write beside a committed void, and slice 4's stopped-daemon premise is not the check's
   only ground. No release path exists in this slice: the store is inert until slice 3.
   Red: sign, withhold the answer (P9), restart the daemon, and the store still holds the entry
   — read it back under the reservation's key and verify it on disk. Today: nothing is stored,
   so the read-back finds no entry; the re-ask still gets 409, because the journal knows the
   spend, and the re-ask returning the stored bytes is slice 3's red. Twin red: the same drill
   for a `release-secret` writes no entry or marker. Third red: a failed store write after
   verification (P16) refuses the operation with a retryable 503, zeroes the result, and stores
   no "success" — the "pending" marker is committed durably first and stands; the entry's
   write fails through the store's swappable function **before its own rename**, a known
   failure, and leaves the "pending" marker standing with no entry: those assertions are the
   known failure's answer — with the daemon stopped, a void of the reservation is then
   **permitted** only at the live state epoch (only a "pending" marker with no entry stands), removing the leftover
   and frees the nonce, the sequence slot and the quota — for a Cosmos sign the account is
   un-wedged and the identical retry signs fresh, the re-issue the former fail-closed answer
   having been refused as a sequence error (this page's lines 73-75) — and no release exists
   (no entry). The
   write's ambiguous entry outcome (a rename committed before the failure, the entry may stand,
   always with a "pending" marker beside it, and it is not cleaned up) is named above, and the
   red does
   not assert it. Fourth red, scoped to
   this slice: a store write against a reservation
   record that is already voided — a test fixture: the journal opened with a committed void, no
   release and no re-sign — is refused by the conditional commit and records neither, because
   the re-check precedes the "pending" marker's write: no entry and no marker. Fifth red,
   scoped to this
   slice: a secret-bearing backend that returns its secret after the executor's timeout
   (`internal/executor/executor.go:82-85`) — the late output is zeroed in the callback, on the
   buffer local to the callback, whenever the callback's own context has ended; the operation
   attempts no commit, so no conditional-commit failure is the trigger for the zeroing, and no
   entry and no marker are written for it. The end-to-end late-write-versus-void red (a void while a sign is running; nothing
   released; the retry signs fresh) moves to slice 4, which builds the void.
3. **The release path: gate, audit and match in one slice.** The release lands only together
   with all of: the gate-Ready condition (`opstate/gate.go:90-133`); the entry's two epoch
   bindings — the reservation's fencing epoch (`policy.go:175-180`, `main.go:381-383`) and the state
   epoch the serving lease named when read immediately before the reservation's commit (`gate.go:25-31`)
   — both matching what the node holds now; the `fencing.Standby` Ready re-check when fencing is configured (`fencing/standby.go:47`,
   `fencing/runner.go:25-52`); the agent refusal and RBAC re-check (`coordinator.go:234-241`);
   the object admission re-check (`coordinator.go:290-300`); the audited release event (new
   request id, the original referenced, a bounded outcome, `coordinator.go:611-616`), written
   through the error-returning record (`coordinator.go:636`) rather than `recordOrCount`
   (`coordinator.go:590`), so that a failed off-host acknowledgement refuses the release, with
   the gate, `Standby` (when fenced), and both epochs re-checked right after the "release"
   acknowledgement (`coordinator.go:549-557`; only the response-write window remains),
   and written with the collector's acknowledgement required on every release path — both those
   that never wrote a durable "success" (P4, P12-third-check, P13-after-verification, P8 when
   its "success" local write failed, and P16's entry-bearing sub-cases after the durability
   step, whose refusal precedes `coordinator.go:545`) and the P8 collector-outage case whose
   "success" was recorded locally (`coordinator.go:636`): a stored result is never released
   before off-host acknowledgement of its "release" record and of the original signing entry, so
   a locally recorded P8 "success" with the collector unreachable answers "not yet"; the full match key (object, operation,
   principal, nonce, payload digest, sequence, purpose, environment, content type, the
   reservation's `ExpiresAt`; the seal's nonce and ciphertext for `seal-envelope`,
   `coordinator.go:684-696`; the request's envelope AAD for `wrap`,
   `internal/backend/nitrokey/provider.go:442` (and `internal/backend/yubikey/provider.go:351`)); and the
   freshness re-check (`policy.go:437-438`) — the re-asked request's own — beside the key's
   refusal of a release once the reservation's `ExpiresAt` has passed. An entry that stands
   beside a "pending" marker — the write's ambiguous outcomes (an ambiguous entry write whose
   entry stood, or the "created" re-write's failure) — is released **only after a durability
   step succeeds**: the directory is synced again and the marker is re-written to "created"
   (durably the same way); a failure of that step refuses the release (a 503-like refusal) and
   the retry tries again — a failed step may still have advanced the state monotonically
   toward the "created" + entry row (the directory synced before the marker's re-write failed,
   or the marker's rename committed before the step's directory sync); that is safe: no
   release happens unless the step fully succeeds, and the retry sees at worst the "created" +
   entry row, which releases normally. The step runs after every pre-release check — the
   transport authentication, the agent refusal and RBAC, object admission, the full match key,
   the re-asked request's freshness and the reservation's `ExpiresAt`, the gate's Ready, the
   entry's two epoch bindings, the `fencing.Standby` re-check — and before the audited
   "release" record (the `requireRemote` record, `coordinator.go:636`) and the response: a
   release refused by any of the checks runs no step and changes nothing durable, and a
   release never acknowledges off-host before the entry and the "created" marker are durable.
   Red: P9 with the gate still closed returns 503, not the signature, and changes nothing
   durable (the gate's check precedes the durability step, so the refused release touches
   nothing); the gate recovers (a fresh lease) and the same re-ask
   returns it. Twin red: a re-ask with the same nonce and changed bytes is refused — 409 by the
   nonce-replay rule (`state.go:356-358`), the changed request never matching the stored digest
   — and, for a `wrap`, a retry that keeps the nonce, the payload and the digest but changes
   the envelope AAD is refused the same way, the changed AAD never matching the stored key — so
   no release is attempted and the trail shows none. Third red: the trail verifier accepts a
   release that follows a "success" or that references a stored verified result (the P4 trail)
   — including a P4 release whose entry has been collected, which the "created" marker keeps
   unflagged — and refuses a release with no "success", no stored result and no "created"
   marker; a "pending" marker alone never justifies a release.
   Fourth red: with fencing configured, a site that has lost its lease cannot release (the
   `Standby` re-check refuses), and an entry whose stored epoch differs from the live one is
   refused — a transient loss at the same epochs can match again, but any state-epoch change
   or fencing-epoch advance (a lease renewal) never does; it stays refused. Fifth red: a
   re-ask with the same nonce, digest and sequence but a later `ExpiresAt`, after the
   reservation's `ExpiresAt` has passed, is refused — the key's reservation-side `ExpiresAt`
   has lapsed, whatever the re-asked request's own freshness says. Sixth red, the crash after
   the release: force the ambiguous entry outcome (the entry's rename committed, the directory
   not synced, a "pending" marker standing), let the release's durability step succeed (the
   directory synced again, the marker re-written to "created"), release, crash, restart — the
   released result's entry and its "created" marker both survive, and the re-ask still returns
   the stored bytes.
4. **The void, single node.** The journal event that un-spends a named reservation, in the
   recovery's rule family (`internal/policy/sequence_recovery.go:11-14`): daemon stopped, audited
   before and after (`cmd/regalia-kms/sequence_recovery.go:11-18`), re-checked at every open.
   Rules: the reservation is currently spent and not already voided; at most one void per
   reservation; the check reads the journal as well as the store's files, and refuses while
   any of the facts for it exists, durable or standing: a durable "success", a durable
   "release", an entry in the result store, or a "created" marker (the entry may be
   collected) — so a no-marker, no-entry reservation of a secret-bearing operation with a
   durable "success" (P8 durable-locally, P9, P14 or P15) is refused even though the store's
   files hold nothing for it — **permitted** when only a "pending" marker stands with no entry
   and its state epoch is the live one (daemon stopped; a restore shows the same picture after
   delivery), removing the leftover — `.shipped` is not consulted (`shipper.go:159-162`);
   the void takes the journal's `flock` with the daemon stopped — the same process-lifetime
   lock (`internal/policy/state.go:313-321`) the daemon holds from open and the one the CLI
   takes (`cmd/regalia-kms/sequence_recovery.go:7-9, 285`) — and the result store's write,
   in-process, re-checks for a void under `FileState.mu` (`internal/policy/state.go:34`,
   slice 2) — the lock the write holds for the whole three-step write, and the one every
   collection and expiry runs under — so a late write after a committed void is refused and the
   stopped-daemon premise stands beside that check, not on it alone; a sequence void is
   tail-only (no later sequence reserved) and re-arms the nonce bound to the reservation's
   payload digest (`policy.go:191`), retiring the re-armed nonce when a re-issue's new nonce
   takes the freed slot. Red: a P1-shaped refusal wedges the
   account (409/403 on every retry); the operator voids it with the reason and the failed
   request id; the identical retry signs while the request is still fresh. Twin red, the
   exclusion's corner: a P4-shaped refusal for a `release-secret` — the check fails, the output
   is zeroed, no entry, no marker, no "success" — is voidable: no fact stands for it, and the
   identical retry releases the secret while the request is still fresh. End-to-end red, the
   late write versus the void (moved here from slice 2, which keeps only the write-scoped red):
   a void committed while a sign is still running (its timeout has won, its goroutine still
   holds its slot) — the late store write is refused by the conditional commit, no entry and no
   marker land, nothing is released for the reservation, and the voided reservation's retry
   signs fresh while the request is still fresh. The late goroutine zeroes its own buffer
   inside the callback when the conditional commit fails: the executor's timeout arm
   (`internal/executor/executor.go:82-85`) has already returned, and the coordinator's zeroing
   (`internal/operations/coordinator.go:504`) ran while the output was still nil, so it is the
   callback's buffer that must be zeroed — and a late output of a secret-bearing operation,
   which attempts no commit, is zeroed there always (above): no conditional-commit failure is
   the trigger for it. Negative twins: a void for a
   reservation with a durable "success" is refused — including the no-marker, no-entry form:
   the secret-bearing operation whose store files hold nothing, no marker and no entry, but
   whose journal holds the durable "success" (P8 durable-locally, P9, P14 or P15) — the check
   reads the journal as well as the files, and the client's remedy is the re-issue; a void for
   one whose result store entry
   still exists (P4-shaped: the refusal happened, the entry is there) is refused; a void after
   the entry's "release" is refused (the "release" event stands even where the entry has
   been collected); a void for a P4-shaped reservation whose entry has been collected and whose
   result was never released is refused (the "created" marker stands); a void for a P16-shaped
   reservation whose entry stands beside a "pending" marker (an ambiguous outcome) is refused
   (the standing entry blocks it — the release does the durability step first); a void for
   one whose "pending" marker stands with no entry (a refused or crashed write's leftover) is
   **permitted** only at the live state epoch (removing the leftover and freeing the nonce,
   sequence slot and quota; a changed state epoch is refused as the restore case), and no
   release exists for it (no entry); a second void of the same
   reservation is refused; a void with a broken chain is refused at open; a void whose account
   has a later reserved sequence is refused.
5. **The open-time audit reconciliation (the detector, built).** At open, reconcile the audit
   trail and the store against the voids: a release needs a "success", or a "created" marker,
   or a stored entry — a release beside none of them is a named contradiction, a "pending"
   marker alone never justifies a release, and a "release" record standing beside a "pending"
   marker, in either form (with or without an entry, and the unreachable no-marker, entry row
   read fail-closed as "pending" + entry, the table above), is a named contradiction for the
   same reason — a legitimate release writes the "created" marker before its record — and a
   void whose reservation's "success"
   was acknowledged (or shipped) after the void, or which stands beside a store entry, its
   "created" marker, or a "release" for the same reservation, is a named contradiction the
   daemon reports; a void beside a "pending" marker standing with no entry at the live state epoch
   is **not** a contradiction (changed: refused) — the voidable leftover it removes — and the
   trail check reads the "created" marker as the stored result for a release whose entry has
   been collected, so a legitimate P4 release is not flagged. This is a detector to build, not
   a property the void has: today nothing reads the audit trail at open for this
   (`internal/operations/policy_reconcile.go:19-28` requires only the head's acknowledgement),
   and the off-host spend audit is a library no daemon runs (docs/single-node-limits.md:29, 49).
   Red: a "success" acknowledged after a void is reported at the next open, and the daemon
   refuses to serve on the contradiction; a void standing beside a "created" marker (its entry
   collected, its result never released) is reported the same way; a "pending" marker
   standing with no entry, beside no void, flags nothing (no release can follow it — a
   "pending" marker alone never justifies one — and the void or the reservation's expiry may
   remove it); and a legitimate P4 release
   beside a "created" marker is not flagged — the marker is what the trail check reads for
   the stored result.
6. **Three nodes.** The result store and the void in the shared state (an extension of the
   transaction in `internal/opstate/reserve.go:22-42`, opened by `NewEtcdState`,
   `reserve.go:53`), decided together with the three-node recovery. The store write is a
   conditional commit on the reservation's record: the transaction fails where the record
   carries a void — or a state version above the write's — so a late write from a sign whose
   timeout won (`executor.go:63-84`) cannot land beside the void, and a void and a stored result
   never coexist for one reservation; **one transaction writes the entry and the "created"
   marker together — there is no "pending" state on three nodes** — and the marker rides the
   same shared state, retained past the entry's collection boundary (above). The
   transaction's error answers the write's
   two outcomes (above): a known failure commits nothing, and an ambiguous commit — the
   transaction answered an error but may have committed, which the reservation path already
   treats as its own ambiguity (`reserve.go:221-225`) — leaves the entry and the "created"
   marker possibly
   standing, not cleaned up, so the void's guard sees them and refuses, fail-closed, and the
   standing entry stays releasable — and because there is no "pending" state, an ambiguous
   commit is either the success state (entry and "created" marker standing, the void refused)
   or nothing at all: there is no one-node no-entry "pending" form to void, and the one-node
   table's unreachable no-marker, entry row has no three-node form at all — the single
   transaction either writes the entry and the "created" marker together, or writes nothing.
   Prerequisites, named as
   blockers because they are not built: the daemon does not use `EtcdState` as its `policy.State`
   and its `Judge` knows no sessions and no approver sets (LIMITATIONS.md:467-469); that needs
   the lease's digest and expiry from the admission file, a sessions resolver for the verified
   `sessions/` entries, and the coordinator handing the reservation the approver set's digest and
   the counted approvals' digest (LIMITATIONS.md:470-472), plus the `Reservation.Epoch` wiring
   (LIMITATIONS.md:473); and the void and the store entries need a schema version across the
   Go verifier (whose transition refuses replacing a spend, moving a sequence backward, or
   shrinking a quota, `internal/opstate/verify.go:462-487`), `deploy/baremetal/opstate.py`, and
   `tests/vectors/opstate-v1.json`. Red, in the three-node scenario harness
   (`e2e/lib/threenode.py`, `e2e/three-node-*.py`): one node withholds a verified signature
   (P9); a retry that reaches a **different** node returns the same stored bytes; a void made on
   one node is visible to all three before any of them signs the freed sequence — the freed
   sequence is signed exactly once; a void committed while a sign is still running (its
   timeout has won, its goroutine still holds its slot) makes the late store write fail on the
   conditional commit — no entry and no marker land, nothing is released for the freed slot;
   and an ambiguous store-write commit (the transaction answered an error, the entry may stand)
   is left standing, blocks a void of the same reservation, and its entry stays releasable
   (the "created" marker standing beside it — the no-"pending" state of three nodes, above).
7. **The alarm.** Count `sequence`-rule denials per account on the server side, from the
   policy's own decision (`policy.go:486-487`; the rule name is in the audit record, never in the
   API answer, `policy.go:525-528`; the symptom text, COSMOS-SUPPORT.md:242-246), and raise one
   alarm on the first, per account, per wedge. Red: a wedged account raises exactly one alarm,
   and a second denial in the same wedge raises none. (No assertion about the client's later
   behaviour: a KMS test cannot observe it, and the client cannot even see the rule name.)

## Test plan

- **Unit (Go, per slice).** Each slice's red test above, plus the invariants held under mutation:
  the release never returns a signature whose payload digest differs from the stored one — or,
  for a `wrap`, whose envelope AAD does, which the digest does not cover; the void never follows
  a durable "success", a durable "release", a store entry or a "created" marker (the trail
  check and the open-time reconciliation flag it); the store never holds a signature the
  verification did not pass (for Cosmos, the verification at `coordinator.go:488-501` precedes
  the store, and a mutated build that moves the store earlier is caught by the P5 test: an
  unverified signature is stored for no request); the secret-bearing operations write no store
  entry or marker on any path, and their partition is the one stated in (a) and (b)
  above — P4, the third check of P12, the after-verification sub-case of P13, and P8 in its
  failed-local-write sub-case (with the paths voidable for every operation) hold no durable
  "success" and no output left the host, so they are voidable, the output having been zeroed
  and never left the host; P8 in its durable-locally sub-case, P9, P14 and P15 hold a durable
  "success" and no entry, so the void is refused and no release exists — the client re-issues;
  a P16 refusal's write is the three-step write (above): the "pending" marker durably first
  (a temp file, `fsync`, rename, directory sync), the entry's write proceeding only once the
  "pending" marker is durable, and the marker re-written to "created" durably only then, the
  write a success only when the "created" marker stands — a known failure of the "pending"
  write records neither; an ambiguous "pending" write may leave a "pending" marker standing;
  a known failure of the entry's write (nothing was renamed) leaves a "pending" marker
  standing with no entry, records no "success", zeroes the result, and the void is
  **permitted**, daemon stopped, only at the live state epoch (the "pending"-with-no-entry form;
  changed: refused), removing the leftover and freeing the sequence — for a Cosmos sign the account is un-wedged and the
  identical retry signs fresh, and no release exists (no entry); an ambiguous entry write
  (the entry's rename committed before the failure, the directory could not be synced) leaves
  a "pending" marker beside the entry that may stand, is not cleaned up, and an entry
  standing in either entry-bearing form is refused by the void's guard, the standing entry
  staying releasable — the release only after its durability step (the directory synced again,
  the marker re-written to "created"), whose failure refuses the release and the retry tries
  again — and a failure of the "created" re-write is the ambiguous success (the entry stands,
  the void is refused, the release does the durability step first), with a crash after a
  release whose durability step succeeded leaving the entry and the "created" marker standing
  (slice 3's sixth red); the sub-cases that record neither are the conditional-commit refusal
  (the
  re-check precedes the marker's write — on one node under `FileState.mu`, on three nodes the
  transaction that fails commits nothing) and the known failure of the marker's "pending"
  write (the
  entry's write never attempted); a late output of a secret-bearing
  operation is zeroed in the callback always, on the buffer local to the callback — it attempts
  no commit, so no conditional-commit failure is the trigger for it, and the slice 2 red
  exercises it with a backend that returns the secret after the executor's timeout
  (`internal/executor/executor.go:82-85`); a release after the reservation's `ExpiresAt` is refused (the entry's own record, in
  the match key), and a release whose re-asked request fails its own freshness is refused
  (`policy.go:437-438`); a release whose stored epochs no longer match the serving lease's
  (fencing epoch, state epoch) is refused; a release while the gate is closed changes nothing
  durable; the store write is a conditional commit on the reservation's state record — a void
  committed while the sign is still running refuses the late write (no entry, no marker), and
  nothing is released for the reservation, on one node by the re-check under `FileState.mu`
  (the journal's process-lifetime `flock`, `state.go:313-321`, keeping the offline void CLI out
  of the journal standing beside it, not on it alone), on three nodes by the failing
  transaction. `go test ./...` runs untagged and with the tagged backends, as
  TESTING.md requires of every change.
- **The on-disk states table.** One test per row of the on-disk states table (above in (a)),
  each asserting that row's release, void and recovery answers: (no marker, no entry) — a
  P1-shaped path, or P7's empty output: the release is refused (no entry), the void is
  permitted, and the identical retry signs fresh under the void — and the row's journal twin:
  the secret-bearing operation (P8 durable-locally, P9, P14 or P15) whose store files hold
  nothing, no marker and no entry, but whose journal holds a durable "success": the void is
  **refused** — the check reads the journal as well as the files — and the client's remedy is
  the re-issue; ("pending" marker, no entry) — forced through the store's swappable function
  failing before the entry's rename: the release is refused (no entry), the void is permitted
  daemon stopped only at the live state epoch (changed: refused as the restore case),
  removing the leftover, and the retry signs fresh; expiry also removes the leftover
  without a void, the removal running under the store lock, or at open; ("pending" marker,
  entry) — forced by an ambiguous entry outcome: the release is refused while the durability
  step fails, and succeeds only after it (the directory synced again, the marker re-written to
  "created"), and the void is refused (the standing entry) — and the row's collection: an
  expired entry beside a "pending" marker (an un-released P4 past its `ExpiresAt`) is
  collected only after the step promotes the marker to "created" (durably), landing on the
  "created" marker, no entry row — a never-voidable state never degrades into a voidable one —
  and a failed promotion collects nothing, leaves the state unchanged and tries again later;
  ("created" marker, entry) — the success state: the release delivers the stored result, and
  the void is refused; ("created" marker, no entry) — the entry collected: the release is
  refused (no entry), the void is refused (the "created" marker stands), and the trail check
  reads the marker as "result created", a legitimate release beside it unflagged; (no marker,
  entry) — the unreachable row: the test writes it directly to disk, simulating the corruption
  or the bug, and the daemon treats it fail-closed as the "pending" marker, entry row — the
  void is refused (the standing entry), the release is refused until the durability step
  succeeds (the marker written "pending" durably, then re-written "created"), and only then
  does the release deliver. Plus the crash matrix: a crash after each of the three durable
  writes — the "pending" marker, the entry, the "created" marker — leaves exactly one of the
  table's rows (the "pending"-with-no-entry, the "pending"-with-entry, and the
  "created"-with-entry rows; the no-marker-no-entry row is the state before the first write),
  and the test asserts that row's release, void and recovery answers — the no-marker, entry
  row is not in the matrix: no crash produces it, the entry being written only once the
  "pending" marker is durable and the lock — held for the whole three-step write and for every
  collection and expiry — keeping any removal of a "pending" marker from interleaving with the
  write; that row is produced in a test only by writing the file directly. Plus the
  live-expiry race, closed by the lock: the test pauses the store's write between its step 1
  (the durable "pending") and step 2 (the entry) with the reservation past its expiry, runs
  the expiry sweeper, and asserts that the sweeper — serialized on the store lock, or running
  only at open — removed nothing and that the write completed to its normal row, no
  no-marker, entry state arising in process.
- **The trail.** Every new event (release, void) is a hash-chained record (`internal/audit/audit.go:397-407`)
  with a bounded outcome (`internal/operations/coordinator.go:611-616`); the journal verification
  (which re-applies every rule at open, `internal/policy/sequence_recovery.go:11-14`) refuses a
  tampered release or void the way it refuses a forged recovery (COSMOS-SUPPORT.md:480-483).
- **End to end.** The Cosmos drill pattern (COSMOS-SUPPORT.md:395-397) extended: sign, cut the
  answer after verification (P9), re-ask with the stored bytes — one signature, one payment
  lands; sign, refuse at P1, void, re-ask while the request is fresh — lands; a void with a
  live orphaned signature above the slot is refused (the orphan rules, COSMOS-SUPPORT.md:370-391,
  are untouched and re-tested); the three-node scenario of slice 6, with the real store, not a
  stand-in.
- **Citations.** This page is a new file; the repository's citation suite pins
  `docs/design/single-node-inventory.md` (tests/test_single_node_inventory_citations.py), not
  this page, so this page's file:line citations are held by review — the revision's evidence
  file lists every one — and by the suite itself for everything it does pin. The limits suite
  (tests/test_single_node_limits.py) is unchanged by this page and is run with the citation
  suite at the commit that revises it, to prove the rest of the tree still holds.
