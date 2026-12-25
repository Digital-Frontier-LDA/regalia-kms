# Multi-node etcd enrolment

**Status: slices 1–2 are built (enrolment's half of the files, §9; the render step, `enrol render`); slices 3–5 are not.** The bead is regalia-kms-ykxg.

Production runs on three nodes, and in the end state every node keeps its operational state in etcd
(ADR-0002 D32). That is the design, not today: after this bead's slices the three-member etcd cluster
forms and runs, but the daemon still serves on `FileState` (`cmd/regalia-kms/main.go:303-317` opens
`policy.OpenFileState`), the `EtcdState` it would serve on is wired nowhere
(`internal/opstate/reserve.go:53`), and the lease's state epoch stays at 0 as `LIMITATIONS.md:249`
(item (j)) says. The daemon's move to the shared state is separate work, tracked separately.
Today `enrol commit` ends with `enrol_etcd` under the production schemas (v4 and later, slice 1, §9): under the
single-node profile the four files its etcd starts on, for a multi-node member its half — the sealed peer key,
its certificate and the binding in the journal. A manifest before v4 carries no signing key for its members,
and its commit makes no etcd files, as before slice 1. The bundle and the configuration are the render
step's (`enrol render`, §9 slice 2), from the owner's pairs and the measured round trip. The rejoin of a returning node still rewrites
`etcd.conf.yml` (`deploy/baremetal/rejoin.py:210`). This page designs what each member makes, what is
exchanged, in what order, and what stays with the owner.

## 1. What exists today

- `enrol.enrol_etcd` (`deploy/baremetal/enrol.py:2678`): a P-256 peer key made in memory and written only sealed,
  its self-signed certificate, and one binding signed by the node's TPM signing key; under the single-node profile
  the trusted bundle and `etcd.conf.yml` written LAST, so etcd never starts on a part of a set. A multi-node member
  makes that half; a node that is not a member of the manifest is refused, and so is a member the manifest names
  without a signing key (no manifest before schema v4 carries one); renewal of a multi-node member is refused
  until slice 4.
- `seal_to_host` (`deploy/baremetal/enrol.py:2613`): seals the key as a systemd credential to the
  node's own host key and its own TPM (PCR 7 directly, PCR 11 through the system-phase key), reads
  the credential's type back, and opens it once, on the boot it was sealed on, before writing.
- `_etcd_certificate` (`deploy/baremetal/enrol.py:2646`): the ten-year self-signed certificate; nothing trusts
  it for its signature or its name — the binding is the trust. `etcd_again` (`deploy/baremetal/enrol.py:2769`) is `enrol etcd [--renew]`.
- The binding (`deploy/baremetal/etcdconf.py:102-118`): `{"schema", "node_id", cert_sha256, issued_at}`
  signed once under the key the root signed into the manifest — `signkey.sign` signs it
  (`deploy/baremetal/signkey.py:309`), `etcdconf.verify` checks it.
- `etcdconf.choose` (`deploy/baremetal/etcdconf.py:138`): for every member, the latest binding that
  verifies under the current manifest; refuses a member with none; never goes back to an older one
  than it rendered before (`seen`).
- `etcdconf.timings` (`deploy/baremetal/etcdconf.py:165`): the p99 (99th percentile) round trip
  becomes the heartbeat and the election timeout; above `MAX_RTT_MS` (500 ms,
  `deploy/baremetal/etcdconf.py:64`) it is a commissioning failure, refused, not tuned around.
- `etcdconf.render` / `etcdconf.check` (`deploy/baremetal/etcdconf.py:192,255`): the configuration
  and the bundle from the manifest, the members' certificates, the round trip, and a profile. The
  multi-node shape is already there — every member on the mesh over TLS, timings measured. What is
  missing is only the enrolment around the renderer.
- The journal (`deploy/baremetal/enrol.py:138`): one state and facts per step, written atomically.
  The etcd step records the files' digests before the first is written, so a cut run finishes on re-run.
- Rejoin (`deploy/baremetal/rejoin.py:197,210`): the only multi-node writer of the configuration today (a
  member's half — the sealed key and its certificate — is made by `enrol commit`, §9 slice 1). A returning
  node rewrites its own checked configuration with the initial cluster the survivor told it.
- The three-node e2e (`e2e/lib/threenode.py:1171`): three nodes on the mesh, software TPMs, real
  sync. The daemon's etcd state is a stand-in file rewritten every 3 s
  (`e2e/lib/threenode.py:2461`); no etcd process runs there.
- The gap on record: `LIMITATIONS.md:169-173` and `deploy/baremetal/ETCD.md:184` — "the bindings travelling by sync",
  "the renewal of a multi-node member", and "where the measured round trip comes from (an input today)" (the render
  step itself is built now: `LIMITATIONS.md:165-168`).

## 2. What each member makes and seals

At `enrol commit`, as today's last step, every multi-node member:

1. **The peer key.** P-256, made in memory. Written only sealed: `seal_to_host` makes it the
   credential `etcd-peer.key`, sealed to the node's own host key and its own TPM, opened once on the
   boot it was sealed on. No other file on the node holds it, and nothing carries it off the node.
2. **The certificate.** Self-signed, ten years, for the key. It is public: it goes to disk
   (`/etc/regalia/etcd/peer.crt`, 0644) and it is what the other members receive.
3. **The binding.** The body above, signed once under the node's own TPM signing key. That one
   signature is the trust: a peer is trusted because the node's TPM key bound this certificate.

They go where the single-node ones go: the "etcd" step's facts in the journal (the files' digests,
the binding envelope, the `issued_at`); a second run finds the digests held and makes no TPM call.

What the member does **not** make at `commit`: `peers.pem` and `etcd.conf.yml`. The bundle is exactly the
bound certificates of every member (`deploy/baremetal/etcdconf.py:138-162`), and the configuration is
rendered from the bundle and the round trip. Neither can exist before the other two members have
enrolled. The unit stays skipped until `etcd.conf.yml` is there, as today.

## 3. What is exchanged, and how it is authenticated

Each member hands out one small public file: its certificate and its binding envelope. Nothing else
moves; no key moves. The channel is a dumb pipe: the owner carries the file between the three
consoles (a USB stick, a transfer over the out-of-band console, scp).

Authentication is the binding, not the channel. On receipt, a node verifies each pair under its own
verified manifest: `etcdconf.verify` checks the schema, the signature under the manifest's signing
key for that node, and that the certificate's SHA-256 is the one the binding names. A node the root
did not add cannot be bound; a node the root quarantines or revokes is no longer a member
(`deploy/baremetal/etcdconf.py:49`) and is never rendered. A sender that lies or withholds can only
delay a node — the same rule sync already lives by (`deploy/baremetal/sync.py` module docstring).

The one thing that is not self-authenticating is the **round trip**. The owner measures p99 between
every pair of sites over the mesh (`deploy/baremetal/ETCD.md:177`), takes the worst p99, and hands
the number to each node. `etcdconf.timings` turns it into the heartbeat and the election timeout,
and refuses it above `MAX_RTT_MS` (`deploy/baremetal/etcdconf.py:165,64`).

## 4. The order

The owner is at the console of each node in turn.

1. **Enrol all three.** `enrol commit` on each. Each ends with its own etcd step: sealed key,
   certificate, binding. No node waits for the others.
2. **Collect.** The owner reads the three (certificate, binding) pairs — the certificate on disk at
   each node, the binding in the journal — and makes one file holding all three.
3. **Measure.** The owner measures the round trip and records the worst p99.
4. **Render each.** On each node, a new step (slice 2) reads the file and the number, verifies every
   pair under the node's own verified manifest, runs `choose` + `render` + `check` under the
   multi-node profile, and writes `peers.pem`, then `etcd.conf.yml` last. Journaled as today:
   digests first, configuration last, a cut run finished on re-run.
5. **Start each.** Each node reboots; `regalia-etcd.service` finds the configuration and starts, and
   the three form the cluster: the same epoch, the same initial cluster (the manifest's members at
   their mesh URLs), the same token (`regalia-` + the genesis digest, fixed at epoch 1),
   `initial-cluster-state: new`.

The rule for step 4: **all three nodes render from the same manifest epoch.** The initial cluster
comes from that epoch's members; two nodes rendering from two epochs would name two different
clusters. The owner compares the rendered `initial-cluster` line on the three consoles before any of
them starts etcd; the render step records the epoch it rendered from (slice 2), so the comparison
is a read, not a guess.

## 5. Failures and aborts

- **A member's binding missing or not verifying.** `choose` refuses the render and names the member;
  the node writes nothing, and the cluster cannot form until the owner fixes that member (renew it,
  or correct the manifest). A member in a non-member state is never asked for (`deploy/baremetal/etcdconf.py:49`).
- **A node on an old manifest.** Old bindings still pass (the signing key did not move), and
  `choose` under the old manifest misses nothing: it loops only over the members of the manifest it
  was given (`deploy/baremetal/etcdconf.py:146`) and refuses only a member of that manifest missing
  from the offer (`deploy/baremetal/etcdconf.py:155`). The refusal that catches the case is the
  render step's verify of every pair under the node's own manifest: a pair for a node the manifest
  does not name is refused by `etcdconf.verify` ("has no signing key in the manifest",
  `deploy/baremetal/etcdconf.py:126`), and the owner's comparison of the recorded render epochs
  (step 4) names a node that rendered from an old one. The node must take the new epoch first.
- **The round trip is too big.** `timings` refuses above 500 ms: fix the network, or record the
  waiver on #432; never tune around it (`deploy/baremetal/ETCD.md:177`).
- **A cut render.** The digests are journaled before the first file; a half set has no
  `etcd.conf.yml`, so the unit is skipped, and the next run finishes it, as in the single-node step.
- **Two nodes starting on different clusters.** The owner's comparison in step 5 prevents it;
  `strict-reconfig-check` (rendered on) refuses a reconfiguration that would split the trust.
- **A node's key unreadable at boot** (the Secure Boot keys changed, PCR 7 moved): the unit fails on
  its credential, the node gets no lease, and the owner runs the renewal (section 6;
  `deploy/baremetal/ETCD.md:129-130` documents the same failure).

## 6. Replacing a peer key

The triggers are the single-node ones (`deploy/baremetal/ETCD.md:128-132`). Multi-node adds one rule:
**every other member must trust the new certificate before the replaced node presents it.** The
bundle holds exactly one certificate per member — the latest binding — so the moment the other
members' bundles name the new one, the old one is trusted nowhere, and a node that still presents
it is cut off from the cluster.

The order, with the owner at the consoles:

1. **On the node to be replaced:** `enrol etcd --renew` makes the new key and certificate, signs a new
   binding (its `issued_at` after the last one rendered — `choose` never goes back), and journals them. Under
   multi-node it stops there — the pending set is journaled, the running files untouched. The swap is
   `enrol etcd --swap` (step 3).
2. **On the other two members:** the owner carries the new (certificate, binding) to each and runs
   the slice-2 render step at each console. Each verifies the pair, re-renders its bundle from
   `choose` (which takes the new one, the latest that verifies), and writes the new `peers.pem`, its
   configuration re-written with its content unchanged: it names the bundle's path, not its content.
3. **On the replaced node:** `enrol etcd --swap` takes its old configuration away first, then writes its
   journaled set: the new key, the new certificate, a bundle that includes its own new certificate, the
   configuration.
4. **On the other two members:** the owner restarts their etcd; they load the new bundle; the cluster is whole.

The cost of this order: between step 3 and step 4, the other members' running etcd still trusts the
old certificate, and the replaced node presents the new one. The replaced node reaches no quorum;
its leases fail closed (`applied.json` ages out, `deploy/baremetal/lease.py`) until the other two
restart. The other two keep serving: two of three is a quorum, and the single-node page documents
the same short stop for its renewal (`deploy/baremetal/ETCD.md:145-153`). The reverse order — the
replaced node swaps first and the others catch up — leaves the same partition running for as long
as it takes to reach the other consoles. This order bounds it to the last two restarts.

## 7. What stays with the owner

- **The ceremony.** The order above is a human procedure: the owner is at each console in turn,
  carries the public files, compares the three rendered initial clusters, and decides when each node
  starts. Nothing new does it alone: a node cannot pull a binding from a member that has not
  enrolled, and an automatic render step needs a cluster that is not up yet. Sync carries the
  envelopes once the cluster runs — that is for members added later, not for the first set.
- **The sealing.** Each node seals its own key to its own host key and its own TPM, by itself, on
  its own boot. No key crosses a console, in the clear or otherwise. The owner holds no etcd secret
  and signs nothing new: the only signatures in the ceremony are the root's on the manifest and each
  node's own TPM signing key on its own binding.

## 8. Test plan

- **Unit, this bead's red test** (`tests/test_baremetal_enrol_multinode_etcd.py`): `enrol_etcd` on a
  three-node manifest makes and seals the member's key, writes its certificate, and journals a
  binding that verifies under the manifest — instead of refusing. No bundle, no configuration. A
  second run makes no TPM call. It failed on the refusal at `deploy/baremetal/enrol.py:2694`, which slice 1 removed.
- **Unit, slice 2:** from a file of three (certificate, binding) pairs and the round trip, the
  render step writes the bundle (all three certificates, member order) and the configuration last;
  the configuration passes `check` under the multi-node profile, names the three at their mesh URLs,
  and takes its timings from the round trip. Refused: a member missing, a binding that does not
  verify, a pair for a node the node's manifest does not name, a round trip above the cap, a file
  the step did not write, a cut run finished on re-run.
- **Unit, slice 4:** `enrol etcd --renew` under multi-node journals the new set and touches no
  running file; the other members' bundles re-render with the new certificate, their configurations
  re-written with their content unchanged; `enrol etcd --swap` on the replaced node writes the new set
  with its old configuration gone first.
- **e2e, slice 5:** the three-node harness renders three member configurations from one manifest and
  runs three etcd processes under the image's binaries and unit — peer TLS on the mesh, the socket's
  group, the data directory — to a leader; stopping one holds the quorum at two of three; a rejoin
  (`deploy/baremetal/rejoin.py`) then runs on that real cluster. This is what `e2e/etcd-unit-sandbox.sh`
  is for today, one member at a time (`LIMITATIONS.md:172`); as each slice lands, the doc pages are updated.

## 9. Slices for PRs

1. **Enrolment's half of the files.** The red test goes green: `enrol_etcd` under the multi-node
   profile makes and seals the key, makes the certificate, signs and journals the binding; writes
   the credential and the certificate, no bundle, no configuration; a node that is not a member is refused.
   `enrol commit`'s single-node-only guard (pre-slice-1, `deploy/baremetal/enrol.py:2886-2888` at a26fa558) becomes a
   guard on the production schemas (`deploy/baremetal/enrol.py:3036-3037`): v4 and later, where the members carry a signing
   key — a multi-node member ends its commit with the etcd step, a manifest before v4 makes no etcd files, as
   before slice 1, and `enrol etcd --renew` under the multi-node profile is refused until slice 4. The old refusal test
   (`tests/test_baremetal_enrol_etcd.py`, `test_multi_node_is_refused_and_writes_nothing`) is replaced; the
   multi-node stand-in for `enrol_etcd` in `tests/test_baremetal_enrol_commit_order.py` (an
   `AssertionError`, "a multi-node commit renders no etcd configuration") is replaced; the multi-node
   `enrol.commit` runs in `tests/test_baremetal_enrol.py`, which stand no `enrol_etcd` in, then reach
   the real `seal_to_host` (`deploy/baremetal/enrol.py:2613`). The doc lines that say the multi-node
   files are not made yet — `deploy/baremetal/ETCD.md:40`, `deploy/baremetal/ETCD.md:184`,
   `LIMITATIONS.md:167-173`, and `deploy/baremetal/enrol.py`'s module docstring
   (`deploy/baremetal/enrol.py:34`) — are revised.
2. **The render step.** The command takes the owner's file and the round trip, verifies under the
   node's verified manifest, and writes the bundle and the configuration last, journaled: the epoch
   it rendered from, and the rendered bindings' `issued_at` per member — the `seen` set `choose`
   consumes (the single-node step journals the same facts, `deploy/baremetal/enrol.py:2747-2749`).
3. **The bindings by sync.** A sync operation carries the envelopes between running members, so a
   member added by a new epoch gets the others' certificates without a stick. Pull-only, verified
   like everything sync already carries.
4. **The renewal under multi-node.** `enrol etcd --renew` makes the new set without swapping: the new
   key, certificate and binding, journaled. The owner runs the slice-2 render step at the other
   members' consoles with the carried pair; each re-renders its bundle. The replaced node swaps last,
   with `enrol etcd --swap`.
5. **The run.** The e2e above: three members, real etcd, the unit, the mesh. `LIMITATIONS.md` and
   `ETCD.md` take the "Not built yet" lines off.
