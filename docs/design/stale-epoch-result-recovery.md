# Design: releasing and voiding a stored result after its epochs moved

Status: proposed. Slices 3-4 of docs/design/post-commit-refusal-recovery.md build the release and the void; this page decides the remedy they leave open.

## The problem

A verified result stored by the result store (slice 2, internal/policy/result_store.go) carries the two
epochs of its commit: the reservation's fencing epoch (result_store.go:127) and the state epoch its
serving lease named (result_store.go:128). The planned release (post-commit-refusal-recovery.md:834-897,
170-275, 420-445) returns the stored bytes only while both equal the node's live ones, and a standing
marker or entry refuses the void — so when either epoch has moved since the commit, the spend has no remedy.

## Way 1 — the release first

A release hands back the SAME bytes for the SAME request; it never makes a second signature. Its invariants:
- I1 An entry with a durable "success" or a durable "release" is never voided, whatever its epochs say.
- I2 Release across epochs only for the FENCING epoch, and only if the shared state's own record proves that this node held every lease from the commit to now, with no other holder and no gap in the lease numbers in between. The node's own memory or journal is NOT that proof. No proof: refused, as today.
- I3 A change of the STATE epoch never allows a release (the shared state may have been restored from an older copy and the slot signed again).
- I4 Every other release check stays — gate, match key, principal, object admission, freshness, Standby, the durability step, the audited event — and the release event names both epochs: the entry's and the live ones.

## Way 2 — the void of an entry

A second narrow way, only for what I2 and I3 refuse: the daemon stopped; no durable "success"; no durable "release"; the entry's bytes durably destroyed BEFORE the void is written — a crash between the two leaves it refused; a named operator and an audited event; on three nodes only as one shared-state transaction.

## Cases

| success | release | fencing epoch | state epoch | node(s) | answer |
|---|---|---|---|---|---|
| no | no | same | same | 1 | release — every check passes; the same bytes go back, no second signature |
| no | no | same | same | 3 | release — the same checks; the entry stands in the shared state |
| yes | no | same | same | 1 | release — I1 keeps it releasable and never voidable; the re-ask gets the stored bytes |
| yes | no | advanced | same | 1 | refused — I1: a durable success is never voided; the client re-issues |
| no | yes | advanced | same | 3 | refused — I1: a durable release is never voided; the bytes already left |
| no | no | advanced | same | 1 | void (Way 2) — I2 refuses the release (finding below); destroy the bytes, void the spend |
| no | no | same | changed | 3 | void (Way 2) — I3 never releases across a state epoch; one shared-state transaction |
| no | no | advanced | changed | 1 | void (Way 2) — I3 dominates; no release for either epoch; destroy the bytes, void |

## Why the invariants stand: two planted counter-examples each

I1 dropped (a): the sign succeeds, "success" durable, the client holds the signature; the fencing epoch advances in a failover drill; the void frees the spend; the client re-issues — a second signature for one approval and one quota, the double execution the void exists to prevent.
I1 dropped (b): the result is released, "release" durable, the entry collected; the state epoch changes in a restore; the void runs beside the standing "created" marker — the client is signed a second time on top of the bytes it already holds.
I2 dropped ("no other holder"): the node commits under epoch 12 and is cut off; another site is promoted at 13; the first returns, re-granted at 14, its own journal showing only 12 and 14 — a check that trusts the node's own records releases a result committed under a superseded site.
I2 dropped ("no gap in the numbers"): the node is granted 13 and crashes before serving under it; 14 goes to another site; 15 comes back — "I was granted 13, I hold 15" would release across a window in which another site signed.
I3 dropped (a): the shared state is restored from an older copy, the state epoch rises, and the same slot is signed again under the new state — a re-ask releases the old entry's bytes: a second delivery for a commit the current state no longer records.
I3 dropped (b): a survivor's take-over writes a new state-epoch entry (internal/opstate/state_epoch.go:14-21) and the old tail, the original "success" among it, is lost — the release would hand back a result whose reservation no longer stands in the store.
I4 dropped (post-epoch re-checks): the lease is lost mid-flight; without the Standby and gate re-check the site releases from a result it made under a lease it no longer holds — a site past its lease still serves stored signatures.
I4 dropped (event epochs): the release event records only the live epochs and the entry's differ — the trail cannot say which pair the release was decided under, and a stale-pair release is indistinguishable from a live-pair one.

## The I2 finding

No — I2 cannot be proven from what the lease record in the shared state holds today. The shared state's spend record holds the admission lease's digest and expiry and the node and boot ids (internal/opstate/reserve.go:104-107), with no fencing epoch at all; the digest is the admission's, not the fencing lease's (reserve.go:50-51).
The fencing epoch the entry carries comes from the site's local lease file, read per reservation (cmd/regalia-kms/main.go:381-383, 878-890), and the state epoch from the node's own admission file (main.go:491-497); the one lease check that exists, MaySign, proves only that the node still holds the very admission lease the spend names, unexpired (internal/opstate/session_entry.go:282-295) — the "same" row, silent on the fencing epoch and on other holders.
The two facts I2 needs — a strictly increasing epoch, no overlap between sites — stand in the off-host authority's issuer state (internal/fencing/issue.go:75-87), beside the daemon's local, audit-only hash-chained journal (internal/fencing/gate.go:67, 212-240; FENCING.md:23-24); the admission document is a per-node file (internal/admission/admission.go:92-93) that names the manifest and state epochs, not the fencing epoch, and the state-epoch entry records which history the state holds (internal/opstate/state_epoch.go:14-21), not who held which lease.
So the release across a fencing epoch is refused, and the release-1 answer for LIMITATIONS.md is: "refused; the operator's manual sequence re-anchor stays the way". This page invents no weaker proof; Way 2 stays the only remedy for the entry that stands.
