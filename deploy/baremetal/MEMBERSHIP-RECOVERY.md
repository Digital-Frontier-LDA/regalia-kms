# When a KMS node refuses its own membership: what it means and what to do (#68)

A node keeps the signed membership chain on disk and anchors it in its TPM: a counter for the epoch it
has accepted, and a record of which manifest that was (`membership.py`). When the disk and the anchor
disagree the node refuses to load its membership, authorizes nobody and serves under no new lease.
That is deliberate. This page says, for each refusal, what happened and how the node comes back.

## The refusals

| The node says | What happened | Who can fix it | How |
|---|---|---|---|
| `ROLLBACK: the membership on disk is epoch N but the TPM high-water is M` | The file is older than what this node accepted: a restored disk, or the file was lost | **An operator**, from two other nodes | `python3 -Es -m deploy.baremetal.recover apply --config /etc/regalia/node.json --bundle A.json --bundle C.json`, with a bundle from each of two other nodes ("Bundles", below), also while the record names the manifest at the anchored epoch |
| `CONFLICT: the manifest at epoch N is not the one this node's TPM recorded` | The file holds another validly signed chain: a substituted disk, and a key that signed twice for one epoch | **An operator**, from two other nodes, **and an incident** | `recover apply`, as for ROLLBACK; if the disk still holds the other chain the restore refuses it too: record the incident, keep the file as evidence, remove it, recover |
| `recovery needs whole chains from 2 different sources` | A crash fell between the counter and the record; the record names the epoch below | **An operator**, from two sources | `recover apply`, as for ROLLBACK: the chains of two other nodes the manifest lets authorize (#199: there is no authority to be the second source). With only one such node left (the other revoked or down), nothing goes on by itself: the OWNER is the second source (#387, below, "One other node and the owner") |
| `cannot write the record index …` / `did not take the write` | The TPM refused a write, or power was lost during one | Nobody needs to | Start the service again: `load()` completes it. A record write that was cut half-way damages one slot only; the other still holds the epoch before |
| `the fetched chain ends at epoch N, below the TPM high-water M` | The peer asked is itself behind | The node | Ask another peer |
| `epoch jump N exceeds the bound 1000: anomaly` | The chain offered is more than 1000 epochs ahead of this node's anchor | The node, in steps; an operator to look first | Manifests change rarely, so first find out why a node is so far behind. Then: a node whose chain on disk is intact catches up through `convergence.catch_up`, which applies at most 1000 envelopes a message and commits them one by one. A node whose chain is lost restores the chain cut at its anchored epoch + 1000 (`Store.restore` of the first epochs), then catches up the rest the same way. Nothing is anchored more than 1000 epochs at a time, and nothing needs a re-anchor |
| `NO RECORD: neither record slot … holds a valid record` | Both record slots are unreadable as records. Two cut writes in a row cannot do it (the second write goes to the slot the first one damaged); a failing TPM or a deliberate write can | **An operator, on the host** | Re-anchor (below) |
| `cannot read NV index …: … the index is not defined` | The TPM answers, and says an index of the anchor does not exist: it was deleted, or the anchor was never defined | **An operator** | Re-anchor |
| `record index … is N bytes, not 48` / `is not an ordinary index` / `is not a written counter` | An index of the anchor exists and is not what this software defines (for example an anchor defined by an older version, whose single record was 40 bytes) | **An operator** | Re-anchor. The counter's epoch is kept as the floor, but an old 40-byte record is NOT read: it had no integrity tag, so its digest cannot be told from garbage, and the chain is not compared with it. No host was commissioned with that layout |
| `NV index … does not have this anchor's attributes` / `… is write-locked` | An index of the anchor can be written or read otherwise than this software defines (for example by its own empty authorization), or is locked | **An operator** | Re-anchor. What the index holds still counts as a floor before it is replaced |
| `the TPM record is for epoch N but the TPM high-water is M: the anchor is inconsistent` | The counter was moved by something other than this software (`tpm2_nvincrement` by hand), or the record was written by hand | **An operator** | Re-anchor, on a chain that reaches the counter and carries what each valid slot records. If no manifest reaches epoch M, the root signs manifests up to it; the counter is never lowered |
| `cannot read N bytes from NV index …: what the anchor holds cannot be known` (when re-anchoring) | A record slot, or the counter or its base, can be read neither with the owner's authorization nor its own (defined that way, or read-locked). Re-anchoring refuses: it cannot know what that index holds, and deleting it could drop the highest record, or the counter's floor | **An operator, deliberately** | Find out what defined it so. If you accept losing what it holds, delete it (`tpm2_nvundefine <index> -C o`), then re-anchor |
| `the fetched chain ends at epoch N, below epoch M, which this node's TPM still holds (a record slot)`, with an M no real chain has reached | A record slot holds a valid-looking record far above anything signed: written by something other than this software (the tag is not a secret) | **An operator, and an incident** | Re-anchoring cannot lower a floor, by design. Find out what wrote it, then delete EVERY slot holding a record above the signed chain (`tpm2_nvundefine <index> -C o`; both, if both were written) and re-anchor |
| `the two record slots name different manifests at epoch N` | Something other than this software wrote a record | **An operator, and an incident** | Find out what wrote it. Re-anchoring honours every slot that still holds a valid record, so it refuses while two disagree: delete the index that is wrong (`tpm2_nvundefine`, owner authorization) once you know which, then re-anchor |
| `the TPM does not answer` / `… the TPM lists it and did not give it` / `cannot read N bytes from …` | The TPM, or the tool that talks to it, failed. This says nothing about the anchor | **An operator, but not by re-anchoring** | The command refuses. Fix the TPM access (the device, `tpm2-abrmd`, permissions) and start the service again. If the TPM is dead or was replaced, this is a node replacement (`replacement.py`), not a repair |
| `the anchor's write policy is not this node's approved-image policy` (#242) | An index of the anchor is written under a policy, and not this node's: defined under another system-phase PCR key (a key rotation, until #361), or by someone else | **An operator** | Re-anchor with `--node-config`: the new indices are defined under the policy of the key the node's signed measurements approve |
| `NV index … is owner-written: under regalia.membership/v4 the anchor is written by policy only` (#242 B3) | The chain's tip is v4 and an index of the anchor is owner-written: defined before the chain moved to v4, or by someone holding the owner authorization | **An operator** | Re-anchor with `--node-config` (it defines by policy). See the ordering note below |
| `this node's approved-image write policy cannot be established: …` (#242) | The policy-written anchor cannot be judged: the image's `.pcrpkey`, the chain, or the measurements document its manifest commits to is missing, or the image's key is not one they approve. This says nothing about the anchor | **An operator, but not by re-anchoring** | Find what is missing (`/run/systemd/tpm2-pcr-public-key.pem`, the store's measurements) and start the service again. A key no signed set approves means this boot is not an approved image |

**Moving a chain to v4 (#242 B3, regalia-kms-ed).** Under a v4 tip the anchor is written by policy only. A node whose anchor
is owner-written (a v1-v3 lab node) cannot take the root's v3 -> v4 step: the commit is judged by the NEW tip and refused
before the disk is written, so the node stays at v3, its anchor as it was. Such a node is enrolled
again, which defines its anchor by policy. It cannot be re-anchored first: a bundle's chain must already be v4. Production
networks start at a v4 genesis, so their nodes are enrolled by policy from the beginning and never meet this.

The rows that say "Nobody" or "The node" need no operator. The rows that are repaired
by re-anchoring have one thing in common: the TPM answered, and what it holds can no longer say which
chain this node accepted, so no chain a peer sends can be checked against it.

## Bundles: how another node's chain reaches this one

`recover apply` and `reanchor` take no bare chain: nothing in one says who gave it. They take **bundles**, each with the whole
chain of ONE other node, signed for this one operation twice: by that node's own TPM key, and by the owner's **bundle key**,
which lives on its own token off the nodes and has no other role (`chainbundle.py`). A majority of the cluster's designed
nodes must give one, so both others of three, and all must end at the same epoch.

**Before you start: the servers and the offline machine are all in one place.** Step 4 must end within 15 minutes of step 1,
carrying the files to each server and to the offline machine included. That limit was decided for machines in one place. If
yours are not, do not start: rehearse the whole procedure first, time it, and have the limit (`recover.SESSION_TTL`) set from
that, the same on every node. The nodes cannot check where the machines are, so this is yours to confirm.

Here b is the node being repaired:

```sh
# 1. on b, root at its console: this operation's session (a fresh nonce and the boot ID, 15 minutes). It prints SESSION, ISSUED and SITE
python3 -Es -m deploy.baremetal.recover session --config /etc/regalia/node.json
# 2. on a, and the same on c, root at its console: its chain for THAT session, signed by its TPM (--purpose reanchor for a re-anchor)
python3 -Es -m deploy.baremetal.recover export --config /etc/regalia/node.json --site SITE --node-id b --purpose recover \
    --session SESSION --session-issued ISSUED --out a.export.json
# 3. on the owner's machine or the offline laptop, for each export: check it, then sign it with the bundle key
python3 -Es -m deploy.baremetal.owner countersign --export a.export.json --root-key "$ROOT_KEY_HEX" --record signing-record.jsonl \
    --purpose recover --node-id b --session SESSION --session-issued ISSUED \
    --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so --serial BUNDLE_KEY_SERIAL --out a.bundle.json
# 4. back on b, root at its console, within the same 15 minutes
python3 -Es -m deploy.baremetal.recover apply --config /etc/regalia/node.json --bundle a.bundle.json --bundle c.bundle.json
```

- Give steps 2 and 3 what **b's own console** shows, not what an export says: that is what ties the files to this operation.
- `countersign` refuses an export whose chain or node signature does not verify, that is for another session, node or command, or
  that ends below what this machine's signing record holds. It shows the tip, every change above the record and the bundle
  key's fingerprint, and signs only after the line it prints is typed.
- Before anything changes, b asks for the **SHA-256 of the bundle key, typed from the owner's paper record**, and compares it
  with `owner_bundle_key` in its `node.json`. A mismatch changes nothing and does not say the expected value: find out who
  changed `node.json` before going on. A node with no `owner_bundle_key` takes no bundle; the key comes with its
  configuration, never at a recovery.
- **The session is used once.** It is used up after the phrase and before the first change. If the command is refused before
  that, the same bundles can be given again while the session lasts. After it, start again from step 1.
- Root on a node can already sign with that node's TPM key, so one taken over node can give a bundle for a chain of its choice
  that the root signed. That is why one node is never enough, and why the owner checks each export.

## Re-anchoring

Re-anchoring deletes the node's membership anchor and defines a new one on a chain the operator has
established. **It is the one operation that resets a node's rollback protection.** After it, the node
believes the chain it was given, exactly as a newly enrolled node does. So:

- it is a command an operator runs on the host, never something a service or a peer can trigger;
- it needs whole chains from **at least two other nodes** that the newest manifest lets authorize, agreeing at
  every epoch and **ending at the same epoch** (#199: there is no authority host, so no single source is
  trusted more than another; the trust is the nodes' quorum, as for heartbeats and revocations). One node
  alone is refused, the node being re-anchored is not accepted as its own peer, and chains that end at
  different epochs are refused: the newest epochs of the longer one would rest on that node alone. Let the
  nodes sync, and export again once the newest epoch has reached both;
- it refuses when the anchor is usable (that case is `recover`'s, under the anchor as it is), and when
  the TPM does not answer (nothing is known about the anchor then);
- **nothing the TPM still holds is forgotten**: the chain must reach the old counter's epoch while it
  reads, must reach the epoch of every record slot that still holds a valid record, and must carry that
  slot's manifest at that epoch;
- everything is verified before anything is changed, and a refusal changes nothing;
- **the new record goes into a record slot before the old counter is touched, and the new counter is
  defined at the chain's epoch.** No valid record slot is deleted. Interrupted at any point, the node
  holds what it held before, or the new record beside a counter out of step with it (unusable), or the
  finished anchor: never less than it held, and never an empty anchor that would accept another chain;
- the operator types a phrase naming the node, the epoch and the manifest digest, at a terminal;
- the request (naming the epoch and manifest) and then the outcome are appended to an audit log, and
  without a writable log nothing is done.

```sh
gpg --decrypt ownerauth-b.yk.gpg | sudo python3 -Es -m deploy.baremetal.reanchor \
    --membership /var/lib/regalia-sync/membership.json --root-key "$ROOT_KEY_HEX" \
    --tpm-index 0x1500016 --tcti device:/dev/tpmrm0 --node-id b --node-config /etc/regalia/node.json \
    --bundle a.bundle.json --bundle c.bundle.json --ownerauth ownerauth.record.json
```

The membership file is the node's sync store (`state_dir` in `node.json`); the root key, the index and the
TPM are `node.json`'s `root_key`, `nv_epoch` and `tcti`. The bundles are made as above, with `--purpose reanchor`.
`--node-config` is always needed with them: the session and the owner's bundle key are found by it, as is the approved-image
policy the anchor is written by (#242). The audit log defaults to the
reanchor trail (`trails.py`). Run as root, it writes the membership file as root; when it is done (or
INCOMPLETE) it gives that file, and any lock it made, back to the owner of the state directory
(`regalia-sync`, as `enrol` made it), or the node's own sync could not read its chain (#388). The lock it
takes is the node's own (`highwater.lock` in the state directory, `node.Node.anchor()`'s). The node's one
run-time writer of the anchor, `regalia-esp-advance` (#410), takes its own lock (`/run/regalia-esp-advance/`),
so the two do not serialize: stop the node's units first, `regalia-esp-advance.path` included (below).

Once the phrase is typed it writes the chain to the ESP (`--esp`, default `/efi`), as `regalia-esp-advance`
does, and only then replaces the anchor: the initrd accepts an ESP chain ahead of its anchor and refuses one below
it (a ROLLBACK), so no reboot after the command, or in the middle of it, lands below the new anchor. Before
anything is asked it checks that the ESP holds a chain (every enrolled node's does): none there is an ESP not
mounted at `--esp`.

It needs the TPM's owner authorization, as defining the anchor did at commissioning (#242 step C,
`ownerauth.py`): this node's value comes on standard input from its envelope, decrypted with the owner's
card, and is checked against the ceremony's signed `ownerauth.record.json` under the pinned root before the
TPM is touched. It is never typed and never an argument. The phrase is then read from the terminal itself.
Without `--ownerauth` the commands use an empty owner authorization, which only a TPM whose owner
authorization was never set accepts (the software TPMs of the tests). The TPM is
tpm2-tools' default one, or the one named with `--tcti`; a `TPM2TOOLS_TCTI` left in the environment is
refused, because it could point at another TPM, which would truthfully report the indices missing. That
authorization is what authorizes the change. The typed phrase is a deliberate act, not a secret: it can
be computed from the chain files.

| Exit status | Audit line | Meaning | What to do |
|---|---|---|---|
| 0 | `ALLOW` | Done | Start the service |
| 1 | `DENY` (also for a run refused before any plan because the node's units run or regalia-esp-advance holds its lock: epoch 0, no manifest; #340. Until the bundles were checked, `sources` gives the nodes they name as `unverified:NAME`. A plain `owner` or `owner-chain` there says only which path was used: the owner's statement may not have been checked yet), or none if the arguments were refused | Refused. Nothing was changed in the TPM or the chain. If the refusal came after the phrase (a TPM refusing the redefinition before it began), the ESP may already hold the new chain: ahead of the anchor, which the initrd accepts. A lock the run made as root is given back too, as at status 0 | Read the reason. If it also says a lock or file could not be given back, do as for status 5 |
| 2 | none | The command line itself is wrong (a missing or unknown option). Nothing was read or changed | Correct the arguments |
| 3 | `INCOMPLETE` | The re-anchor had begun and a step failed (the chain file could not be written, or a TPM command was refused). The verified chain may or may not be on disk yet; the node's membership does not load | If the reason is a storage error (disk full, read-only), fix that first. Then **run the same command again, with a new session and new bundles of the same chains** (the session was used): it completes from wherever it stopped. A shorter or different chain is refused: the file on disk, if it was written, and whatever the TPM still holds bind the second attempt |
| none | a `reanchor-requested` line with no outcome after it | The process was killed or the power was lost while it ran: there is no exit status and no outcome line. Anything from nothing changed to finished is possible | The same as status 3. If the anchor is already usable, it says so and changes nothing; start the service |
| 4 | request line only | Done, but the outcome could not be written to the audit log | Record it by hand; the message gives the epoch and digest |
| 5 | `ALLOW` | Done, but the membership file could not be given back to the owner of the state directory | Run the `chown -h --reference=… -- …` command the message prints, then start the service. Until then the node's sync cannot read its chain. If the message says **do NOT chown it** (a link, a second name, or another user's file in regalia-sync's directory), it prints no command: chowning it could give away what the entry names. Look at it with `ls -l`, find out what made it, and remove the entry by name before running again |

### Deciding that the sources are right

The command checks the signatures, the chain, and that the sources agree. It cannot check that a chain is the
newest one: a node that withholds a later epoch signs an older chain as readily. That is the operator's part, before typing the phrase:

1. **Make each export yourself, at its own node's console**, and read SESSION, ISSUED and SITE from the console of the
   node being repaired. Two exports cannot come from one node: each is signed by its own node's TPM key.
2. **Compare the epoch and digest the command prints with what a healthy peer reports for itself**
   (`python3 -Es -m deploy.baremetal.rollout epoch --membership … --root-key … --tpm-index 0x1500016` on that
   peer: it checks the peer's chain against the peer's own TPM). The digest must be the same.
3. **Compare with the last signing record** for the root, and with the last revocation the nodes or the
   owner signed (`revoke.py`): the newest epoch signed is the epoch you expect. A chain that ends below it is old.
4. **Ask why the anchor is unusable** before repairing it. A power cut explains one damaged slot, not
   two. If you cannot explain it, treat the host as suspect: quarantine the node in a manifest first,
   and re-anchor it afterwards.

If the sources disagree with each other, stop: two manifests were signed for one epoch. That is an
incident for the root key's holder, not something to resolve on this host.

## One other node and the owner (#387)

When only one other node that may authorize is left (the other revoked, or down for good), a node in the
crash window (`recovery needs whole chains from 2 different sources`) or with an unusable anchor would have
no second source. The owner is the second source, as for heartbeats and revocations (#199: 2 of {a, b, c,
owner}). Nothing does this by itself.

**Before you start: the servers and the offline machine are all in one place.** The session lasts 15 minutes from
`recover session`, and the owner's statement one minute less: the whole recovery has 14 minutes, carrying files between the
machines included. That limit was decided for machines in one place. If yours are not, do not start: rehearse the whole
procedure first, time it, and have the limit (`recover.SESSION_TTL`) set from that, with the minute added. Set the same
value on the node and on the offline machine: each reads its own copy. The node cannot check where the machines are, so
this is yours to confirm. A statement that has run out when the node checks it is refused and nothing is changed: begin
again with a new session and a new statement. The node checks it before it asks for the phrase
and again after.

```sh
# 1. on the node, root at its console: this operation's session (a fresh nonce and the boot ID, 15 minutes)
python3 -Es -m deploy.baremetal.recover session --config /etc/regalia/node.json
# 2. on the ONE other node, root at its console: `recover export`, as in "Bundles" above
# 3. on the owner's machine or the offline laptop: `owner countersign` of that export, as above, with the BUNDLE key; and the
#    owner's own statement over the same export, with an APPROVAL key, the manifest signing record, and the audit collector's export and receipt of each node's sync stream
python3 -Es -m deploy.baremetal.owner sign-recovery --purpose recover --node-id b --session SESSION --session-issued ISSUED \
    --export a.export.json --root-key "$ROOT_KEY_HEX" --record signing-record.jsonl \
    --witness a-sync.json:a-receipt.json --stream site-a.sync [--witness ... --stream ...] \
    --receipt-keys collector-keys.json --collector-identity ID [--counter-epoch N] \
    --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so --serial SERIAL --out statement.json
# 4. back on the node, root at its console
python3 -Es -m deploy.baremetal.recover apply --config /etc/regalia/node.json --bundle a.bundle.json \
    --one-source --owner-statement statement.json
#    or, for an unusable anchor: reanchor ... --bundle a.bundle.json --one-source --owner-statement statement.json \
#        --node-config /etc/regalia/node.json      (with sign-recovery --purpose reanchor)
```

`--stream` is the name the collector holds that node's sync trail under: `<SITE>.sync`, with the `SITE` of the node's
`/etc/regalia/audit-ship.env`. `site-a.sync` here is an example. `SITE` is free text and need not hold the node ID, so the tool
cannot tell from the name whose stream it is. Before you type the line it shows, for each witness, the stream, the identity of
the certificate that shipped it, and the highest epoch in it. Check that they are that node's: `regalia-audit-ship check` on the
node prints its site and its identity. Under a single-node tip, a witness that names no epoch is refused, and so is a recount
whose witnesses hold no heartbeat sequence.

The owner's tool refuses, and signs nothing, when the peer's tip is below the highest epoch the laptop's
signing record holds a verified signature for, or the chain does not hold that exact manifest there; when
it is below the node's counter (`--counter-epoch`, where it still reads); or when the audit collector's
signed record of any node's sync stream shows a higher epoch (a revocation withheld). It shows every epoch
above the signing record with its changes, says the record is a lower bound, and asks the operator to type
a line naming the purpose, node, epoch and digest; with no collector consulted the line must end in
`no collector`. The statement is signed with an approval key that must be one of the TIP manifest's
`owner_keys`, over `regalia-recover/v3\0` or `regalia-reanchor/v3\0` and the canonical statement, which names the peer that
signed the export. Neither owner signature stands in for the other: the bundle's lets the chain through, the statement
is the second source.

The node refuses, and changes nothing, unless: the chain verifies from the pinned root and extends the
manifest the node's own disk still holds (same digest at that epoch: no fork); the statement is over that
tip, names this node, the peer whose bundle it is, this purpose and the session it printed in THIS boot, and has not expired by
authenticated time; its key is one of the tip's `owner_keys` and the signature verifies; and no second node
that may authorize answers over the service tunnel (if one does, use the two nodes). Then the operator types
the phrase at the console's terminal: it names the node, the epoch, the digest and the sources
(`recover b to epoch 3 1a2b3c4d from a and the owner`; from two peers, `... from a+c`). Every decision of
`recover apply`, a refusal included, is a `recover` line in the sync trail, written as regalia-sync; a one-source
line carries `one_source`, the owner's key and the SHA-256 of the statement. A re-anchor's outcome is in the
re-anchor log, which names `owner` among the sources.

**What is left.** The owner and one node together can install a chain neither of the others has seen:
that is the 2-of-{a, b, c, owner} rule itself, not a gap in it. What it cannot catch: the owner and ONE
COMPROMISED PEER offering a tip at or above the laptop's floor that predates a revocation two nodes signed.
Such a revocation is restrictive and never root-signed, so it is in no signing record; only the collector
holds it. Without the collector (`no collector` typed, and so in the signed line's record), the operator's
answer to "do you know of any later revocation" is the only guard left. A witness export that is old
verifies too, and only lowers what the collector is said to have seen: fetch it during the operation.
The collector's receipt signs no time, so nothing yet refuses an old one (#398 will bind it). The check
that no second node answers asks over this node's own service tunnel: a node whose tunnel is down cannot
tell a dead peer from an unreachable one, and it counts both as not answering. The owner's judgement and
the witness cover that case, not the probe.
The statement expires 14 minutes after the node issued the session (`recover.SESSION_TTL` less one minute), by the
node's authenticated time, never by the laptop's clock. The statement cannot be replayed into another operation,
boot, node or tip.

### In a total outage (#388)

All three servers are down, and when the first one comes back its anchor is unusable (one of the operator rows
above). There is no authority host to give a chain, so the two chains come from the two other servers, and
they are opened by hand too. Rehearsed end to end on three nodes by `e2e/three-node-reanchor.py` (CI job
`three-node-reanchor`).

1. **The damaged server (here b): start nothing on it yet.** It is opened last (step 5).
2. **Open the two other servers (a and c) by hand**, each at its own console with its own recovery key
   (the PIN card and the host cards, [PIN-CUSTODY.md](../../PIN-CUSTODY.md)): the outage runbook's first step, done on both. Once
   both run, they sign each other's heartbeats; the owner's hand recovery (`owner.py beat`) is needed only if
   one of them runs alone.
3. **Let the two sync** until both hold the same epoch (`regalia-node check` on each): their bundles must end at the same one.
   They are made in step 5, once b can print its session.
4. **Check the sources** ("Deciding that the sources are right", above): each peer's own `rollout epoch`,
   the last signing record, and why b's anchor is unusable.
5. **Open b by hand** with its own recovery key. It boots, and its services start by themselves: its sync
   refuses its membership (the reason above). **Stop them before anything else**:
   `systemctl stop regalia-esp-advance.path regalia-esp-advance regalia-sync regalia-admission`, and check
   with `systemctl is-active` that all four are inactive, so that nothing but the command touches the anchor
   (`regalia-esp-advance` is the node's one run-time writer of it, #410, under a lock of its own). The
   command checks it too: it refuses while any of the four runs, and holds `regalia-esp-advance`'s own lock for
   its whole run, so an advance started meanwhile waits for it. Then, within 15 minutes: make b's session, a's and c's
   exports and the owner's bundles ("Bundles", above, with `--purpose reanchor`), and run the command above at b's console
   as root. Type the bundle key's fingerprint from paper, read what it prints, then type the phrase.
6. **Status 0: start b's services** (`systemctl start regalia-sync regalia-admission regalia-esp-advance.path`),
   then **`systemctl start regalia-esp-advance`** and check that `regalia-node check` shows `anchor` equal to
   `epoch`. The command already wrote the ESP before the anchor, so the advance finds it right and agrees; it is
   also what the node runs at every boot. b loads its membership
   at the chain's epoch under the new anchor, takes the heartbeat a and c signed, asks them for a lease and
   serves again; it issues leases to them in turn. Any other status: the table above.

**A server whose two peers are both destroyed is not re-anchored.** No two other nodes can give it a chain,
and nothing else may: a single source is refused by design. That is a **root ceremony**: new nodes enrolled
under a root-signed manifest (`replacement.py`, `enrol.py`), with the owner's keys and the shares it needs.
With only ONE other node left (the other destroyed or revoked), a single peer's chain is refused as now. The
decided path (regalia-kms-24 on #388, the v4 rule 2 of {a, b, c, owner}) is **the owner as the second source**:
an owner-key signature, by touch on an owner card (D30.7), over that peer chain's tip digest and epoch, verified
against the `owner_keys` the chain itself names; behind `--one-source`, with a phrase typed at `/dev/tty`, and
recorded. For the refusals table's crash window that path is `recover apply --one-source` ("One other node and
the owner", above, #387). Both peers gone remains a root ceremony.

**What the rehearsal does not show.** It is one run of the path on software TPMs, not evidence about a host:

- **The TPM is a software TPM.** No DL360's TPM has been re-anchored, and nothing here shows how a physical TPM
  behaves if power is lost during the redefinition (the unit tests cut the power at every TPM command, also on a
  software TPM).
- **One kind of damage.** The epoch counter is undefined, with a record slot still valid. Other operator rows of the
  table (both record slots invalid, an inconsistent counter, a foreign index) reach the same command, but are
  rehearsed only in `tests/test_baremetal_reanchor.py`. A replaced TPM is a node replacement, not this path.
- **"Opened by hand" is the fixture's `cryptsetup open` with the recovery key**, on a loop device, as root on the
  runner: not the initrd's prompt at a physical console, and the node does not boot through its initrd.
- **The operator's checks are not run.** The exports and bundles are passed on as local files, not carried between machines, so
  the 15 minutes are not tried. Each peer's `rollout epoch` ("Deciding that the sources are right") is not exercised.
- **The owner's bundle key is a software key**, and its paper record a variable: no token, PIN or touch.
- **The terminal is a pty** driving `systemd-run --pty` in b's namespace. It shows the command needs a terminal and
  reads the phrase from it, but not a physical console.
- **A set TPM owner authorization is not rehearsed.** The fixture's software TPMs keep an empty one, and the
  rehearsal runs `reanchor` without `--ownerauth`. The owner-authorized path (#242 step C: the value from the
  envelope on standard input, given to tpm2-tools through a memfd) is held by `tests/test_baremetal_ownerauth.py`
  and the swtpm tests of the anchor's owner calls, not by this rehearsal (as for `enrol commit`, #420).
- **Not rehearsed:** one peer left (the owner as the second source, #387: built and unit-tested in
  `tests/test_baremetal_recover.py` and `tests/test_baremetal_reanchor.py`, not run on three nodes) and both peers
  destroyed (a root ceremony).

## Single node (docs/design/single-node.md 4.7)

Under a single-node topology (schema v5, `topology.profile` = `single-node`), the node has no peers to
recover from: there is no other node whose chain it could take. The owner's whole chain is the sole
source, checked by the owner's v2 statement (with `collector_epoch`), which the audit collector
witnesses. The collector is mandatory: there is no "no collector" escape.

**Crash-window recovery** (`recover apply --owner-chain`): the owner's chain replaces the chain from
peers. The owner's v2 statement must name `collector_epoch <= tip epoch`: an epoch BELOW the tip is
accepted (an old collector export still verifies), and only an epoch ABOVE the tip is a refusal
(a revocation was withheld). A collector that is behind still bounds nothing the nodes did in between:
fetch its current export during the operation.

**Re-anchor** (`reanchor --owner-chain`): under a single-node tip the owner's chain alone is a valid
source. It goes through the same floor, records and extends-disk checks but skips the "may authorize"
check (the owner is not a node). No `--bundle` with it.

**Recount** (`recount --owner-statement`): the owner's v2 recount statement (purpose `recount`, with
`collector_sequence`) is a floor source beside the heartbeats. The owner makes it with
`owner sign-recovery --purpose recount --chain CHAIN.json --root-key KEY --record signing-record.jsonl
--witness EXPORT.json:RECEIPT.json --stream site-a.sync --receipt-keys KEYS.json --collector-identity ID
--node-id a --session SESSION --session-issued ISSUED --module MODULE.so --serial SERIAL
--out ST.json` (single-node tip only: the collector is mandatory there, and the `collector_sequence` is
derived from the same verified witness, never taken from the operator). The floor is the max of the old
counter, the prior floor, every held heartbeat, the statement's `collector_sequence` (an integer from 0
to 2^63 - 1, the counter's own range; out of range is refused before anything is carried or deleted),
and — under single-node —
the node's own beat signing counter (the node signs its own heartbeats on the same TPM). With neither a
verified heartbeat nor the statement, the recount is refused. Whatever the outcome, the counter's lock
(`heartbeat-counter.lock`) is given back to the owner of the state directory; exit status 4 means the
recount is done but the lock could not be given back: do what the command printed before starting
`regalia-sync`.

**What this path loses, per design 4.7:** the two-node quorum that bounds a re-anchor from below. The
owner's chain is the sole source; the collector's witness (its `collector_epoch` and, for recount,
`collector_sequence`) is the substitute. A collector that has not seen the latest epoch cannot witness
it, and the statement is refused.

### What is tested

- `tests/test_baremetal_convergence.py` (`OwnerChain`): `agreed` accepts the owner chain under a
  single-node tip and refuses it under a multi-node tip; the chain must reach the anchored epoch; a
  forged link is refused; an empty `owner_chain` is refused; a node named `"owner"` in the `sources`
  dict gains nothing (it is not the owner chain); a caller-supplied `__owner__` key in `sources` is
  refused as not a node ID (the owner's exemption is by identity, not by name); `recover` with the owner
  chain as the sole source under single-node; `recover` in the crash window with minimum 1 (no record)
  and the owner chain.
- `tests/test_baremetal_recover.py` (`SingleNodeStatement`): the v2 statement has `collector_epoch`
  and the v2 prefix; a recount statement has `collector_sequence` (refused without it);
  `verify_owner` under `single_node=True` requires v2 (v1 refused) and refuses a collector above the
  tip; a multi-node tip accepts v1 as before.
  (`SingleNodeCommand`): at the command, `--owner-chain` loads its `--owner-statement` without
  `--one-source`; `apply()` with the owner chain restores a crash-window store (minimum 1, the
  source named `owner-chain` in the trail, the phrase names the collector's epoch) and is refused
  under a multi-node tip (the refusal is a Refused, recorded in the trail: the v1 statement is never
  read).
  (`Witness`): `witness_sequence` returns the highest beat-propose ALLOW sequence of the witnessed
  stream; an export whose receipt does not hold for it is refused; a stream with no beat-propose ALLOW
  returns 0.
- `tests/test_baremetal_reanchor.py` (`OwnerChainReanchor`): `plan` with `sources={}` and
  `owner_chain` under a single-node tip; a node source alongside the owner chain is refused;
  the owner chain is refused under a multi-node tip; the full `reanchor()` call writes the anchor and
  names `"owner-chain"` as the source in the audit events.
- `tests/test_baremetal_recount.py` (`SingleNodeRecount`): the owner statement is a floor source
  (the floor rises to `collector_sequence` with no heartbeat); a `collector_sequence` outside the
  counter's range (0 to 2^63 - 1) is refused before anything is carried or deleted; the statement is
  refused under a multi-node manifest; the liveness floor must not go below the signing counter (max
  of all sources, no margin); with neither heartbeat nor statement the recount is refused; the floor
  is the max of all sources (old counter, prior, held heartbeats, `collector_sequence`, signing
  counter).
  (`CommandLine`): at the command, `--owner-statement` is a floor source on a single-node host whose
  counter is unusable (the node's own beat signing counter is read for the liveness floor, the new
  counter reads the max); a statement given against a multi-node manifest is refused before anything
  is changed.
- `tests/test_baremetal_owner.py` (`SingleNodeRecovery`): under a single-node tip the collector is
  mandatory (no witness, no statement); the v2 statement carries `collector_epoch`; a recount
  statement under single-node derives `collector_sequence` from the witness (never from the operator:
  `witness_sequence` is the source); a multi-node tip keeps v1 and the "no collector" escape.

## What is tested, and what is not

- A record write cut at every byte is repaired by the next load; cuts all the way through a restore
  never strand the node; the newest valid slot is never the one written
  (`tests/test_baremetal_membership.py`, `TornWrites`).
- Re-anchoring (`tests/test_baremetal_reanchor.py`): each refusal, with the TPM and the file untouched;
  a record slot that still reads binds the chain when the counter is gone; a TPM that does not answer
  is refused; **power lost at every single TPM command of the redefinition**, from no valid record and
  from two valid ones with the counter gone, after each of which the TPM still holds at least the epoch
  it held, every record it holds is the chain's, the node refuses an older chain and a fork, and the
  command run again completes; the audit lines, `INCOMPLETE` included (also when that line cannot be
  written); a `TPM2TOOLS_TCTI` in the environment is refused and the TPM used is named in the log. One
  run on a software TPM.
- One other node and the owner (`tests/test_baremetal_recover.py`, and `--one-source` in
  `tests/test_baremetal_reanchor.py`): the statement's domain; each refusal of the node (another node,
  operation, purpose, tip, an expired statement, a key not in the tip's `owner_keys`, a forged signature, a
  fork of the disk's manifest, another boot's session, a second node answering); each refusal of the owner's
  tool (below the signing record, another manifest at its epoch, below the counter, the collector above the
  tip, a tampered or foreign witness, a mistyped line, a key not in `owner_keys`), with nothing signed. The
  whole operation on three nodes is not run in CI yet (#391).
- **A damaged newest slot leaves no trace.** If the newer slot is unreadable, the node falls back to
  the older one and repairs from the disk, as after a crash. Nothing records that it happened.
- **Not tested: a physical TPM.** Whether a real TPM can leave a half-written NV index after a power
  cut is not known for these hosts, and a software TPM cannot show it. The two slots are the protection
  whatever the answer is. The drill (cut power to a DL360 during record writes, many times, and read
  both slots back) is still to run.
- **Who can rewrite the anchor.** Every index of the anchor is written with the TPM's owner
  authorization only (an index that also takes its own authorization, or a policy, is refused). With
  the empty owner authorization a TPM has from the factory, that is anyone who can open the TPM device
  (root, the tss group), and this software itself relies on that today. So the anchor protects against
  a restored or substituted disk, not against code running as root on the host. That is the decided
  trust boundary, not an oversight: owner and endorsement authorization stay empty, and access to
  `/dev/tpmrm0` is limited to root and a `tss` group that holds only these units (decision on #190,
  https://github.com/Digital-Frontier-LDA/regalia-kms/issues/190#issuecomment-5969483031). A non-empty
  owner authorization would have to sit on disk for the service to advance the counter, and would
  protect nothing against root. `host_probe.py` checking the `tss` group is part of #190.
- Nothing fetches the chains for the operator; the transport is #80.
- **No migration from the first layout** (#146: one 40-byte record). Nothing was commissioned with it.
  A node that had been would report `record index … is 40 bytes, not 48` and would be re-anchored,
  with its counter as the floor and its old record not read.
