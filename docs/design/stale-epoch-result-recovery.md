# Design: releasing and voiding a stored result after its epochs moved

Status: decided. Slices 3-4 of docs/design/post-commit-refusal-recovery.md build the release and the void; this page records the decision for entries whose epochs have moved.

## The problem

A verified result stored by the result store (slice 2, internal/policy/result_store.go) carries the two epochs of its commit:
the reservation's fencing epoch (result_store.go:127) and the state epoch its serving lease named (result_store.go:128).
The release path (post-commit-refusal-recovery.md:834-897, 194-201, 429-493) returns stored bytes only while both equal the live ones,
and a standing entry or "created" marker blocks the void — so when either epoch has moved, the spend needs an explicit rule.

## The decision

1. **Release — both epochs must match.** A stored result is released only while BOTH its fencing epoch and its state epoch equal
   the live ones. Every other case is refused, on one node and on three. Every other release check stays: runtime admission gate,
   full match key, principal, object admission, freshness, `fencing.Standby` (when fenced), the durability step, and the audited
   "release" event naming both epochs (the entry's and the live ones).
2. **Void of a standing entry or a "created" marker (Way 2) — rejected.** Neither is ever voided while "success" and "release" are
   not written in the record the void itself reads before a byte leaves (today they are not). Both orders of events break Way 2:
   - (i) **Three nodes:** a survivor take-over raises the state epoch (internal/opstate/state_epoch.go:14-21), the void reads only
     the shared state where "success" and "release" are not, voids an entry whose signature was delivered, and the same sequence is
     signed again.
   - (ii) **One node:** a fencing-epoch gap is routed into a void and the slot is re-signed.
3. **Void of "pending" with no entry — stays, with one more condition.** A "pending" marker standing with no entry may be voided
   only if the reservation's state epoch is the live one. Reason: a restore from a copy taken between "pending" and the entry shows
   the same picture ("pending" marker, no entry) after a signature has gone out. One node only: on three nodes the entry and
   its "created" marker are written in one shared-state transaction, so no "pending" state exists there.
4. **Post-acknowledgement re-check.** After the off-host acknowledgement of its "release" record and directly before the bytes leave,
   the release re-checks the runtime admission gate, the site-fencing `Standby`, and both epochs. The short time between this last
   check and the last byte remains; it is bounded by the write of the response, not by any wait.
5. **The price.** With site fencing on, a lease renewal comes at least every 10 minutes (`fencing.MaxLeaseDuration`,
   FENCING.md:218) with a higher epoch, so a client must ask again AT ONCE after a lost answer; after a renewal only the operator's
   manual sequence re-anchor is left. Without fencing, only a restore or a take-over ends it.

## Cases

| store state | success | release | fencing epoch | state epoch | node(s) | answer |
|---|---|---|---|---|---|---|
| entry / created | no | no | same | same | 1 or 3 | release — all checks + post-ack re-check of gate, Standby, both epochs |
| entry / created | yes | no | same | same | 1 or 3 | release — same bytes go back; never voided |
| entry / created | no | yes | same | same | 1 or 3 | release — same bytes go back; never voided |
| entry / created | any | any | advanced | same | 1 or 3 | refused — (1) I2 unprovable today; (2) never voided; manual re-anchor |
| entry / created | any | any | same | changed | 1 or 3 | refused — (1) no release across state epoch; (2) never voided; manual re-anchor |
| entry / created | any | any | advanced | changed | 1 or 3 | refused — (1) both epochs moved; (2) never voided; manual re-anchor |
| created, no entry | any | any | any | any | 1 or 3 | refused — entry collected; (2) "created" marker never voided |
| pending, no entry | no | no | any | same | 1 | void permitted — (3) live state epoch; void removes leftover, retry signs fresh |
| pending, no entry | no | no | any | changed | 1 | refused — (3) restore from copy between pending and entry shows same picture after delivery |

## The I2 finding

Release across a fencing epoch (I2) — requiring proof that this node held every lease from commit to now with no other holder and no gap —
cannot be proven from what the lease record in the shared state holds today. The shared state's spend record holds the admission lease's
digest and expiry and the node and boot ids (internal/opstate/reserve.go:104-107), with no fencing epoch at all; the digest is the
admission's, not the fencing lease's (reserve.go:50-51).
The fencing epoch the entry carries comes from the site's local lease file, read per reservation (cmd/regalia-kms/main.go:381-383, 878-890),
and the state epoch from the node's own admission file (main.go:493-499); the one lease check that exists, MaySign, proves only that the
node still holds the very admission lease the spend names, unexpired (internal/opstate/session_entry.go:282-295) — the "same" row, silent
on the fencing epoch and on other holders.
The two facts I2 needs — a strictly increasing epoch, no overlap between sites — stand in the off-host authority's issuer state
(internal/fencing/issue.go:75-87), beside the daemon's local, audit-only hash-chained journal (internal/fencing/gate.go:67, 212-240;
FENCING.md:23-24); the admission document is a per-node file (internal/admission/admission.go:92-93) that names the manifest and state
epochs, not the fencing epoch, and the state-epoch entry records which history the state holds (internal/opstate/state_epoch.go:14-21),
not who held which lease. A later ticket can let the issuer sign since which epoch a site has held the lease; until then, release across
a fencing epoch stays refused and the operator's manual sequence re-anchor stays the way.
