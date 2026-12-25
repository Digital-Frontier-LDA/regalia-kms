# etcd on the KMS servers

ADR-0002 D32 (regalia#571): every server serves, and the three servers keep their **operational state** in etcd. That state is the leases, key state, spent approvals and per-key high-water marks. etcd holds **no secrets** and is not the authority to serve; the TPM-attested lease is. The design is on regalia-kms#432. This page covers what's in the image, how it runs, and how its disks are measured.

## Which etcd: upstream v3.6.15, built from source (decided 2026-10-05, regalia-kms-d9 for #432)

`deploy/baremetal/image/etcd.pin` names:
- the tag (`v3.6.15`);
- the commit the tag must point to (`a3346427…`). A tag moved upstream is refused, never followed;
- the Go release upstream builds it with (`go1.26.8`, from its `.go-version` and `server/go.mod`).

`build-rootfs.sh` fetches the tag outside the build tree, checks the commit, and downloads the modules of `server`, `etcdctl` and `etcdutl`, verified by etcd's `go.sum` and the Go checksum database. It then builds them inside the build tree with no network, the way upstream's `scripts/build_lib.sh` does: `CGO_ENABLED=0`, `-trimpath`, and the GitSHA stamped. They go to `/usr/bin/etcd`, `/usr/bin/etcdctl` and `/usr/bin/etcdutl`. The record (`rootfs-build.json`, `etcd`) names the tag, the commit, the Go release and each program's sha256. The rootfs reproducibility job builds it twice like everything else.

**Why not Debian 13's `etcd-server` (3.5.16-4):**
- **Security fixes.** 3.5.16 (Sept 2024) predates two 2026 RBAC-bypass fixes in nested transactions: CVE-2026-33343, and CVE-2026-44283 (fixed in 3.5.30 and 3.6.11, May 2026; [etcd blog](https://etcd.io/blog/2026/may-patch-release/), [GHSA-x35m-3gp4-4fh5](https://github.com/advisories/GHSA-x35m-3gp4-4fh5)). D32 relies on etcd's mutual TLS and its own authorization between members, so those fixes matter here more than in Kubernetes, which doesn't use etcd's RBAC.
- **Debian's security support for Go packages is limited.** Static linking means a fix in a library needs every dependant rebuilt, and Debian's release notes warn that such updates may lag.
- **Upstream patches every month or so on 3.6** (3.6.15, September 2026), and 3.6 is the line Kubernetes runs.
- **The rest of our build works this way already.** The KMS daemon is built from source with a pinned Go release and verified modules; etcd is built the same way, from a reviewed commit.

**Updating:** change `etcd.pin` (the tag, its commit, upstream's Go release) in a pull request that names the changelog entries it brings. The build refuses a mismatch on any of the three.

## How it runs: `deploy/baremetal/units/regalia-etcd.service`
- **User `regalia-etcd`** (sysusers), with no capability, `NoNewPrivileges`, `ProtectSystem=strict` and `MemoryDenyWriteExecute`. The system-call filter is `@system-service` minus `@privileged @resources`, and a denied call fails with `EPERM` rather than killing etcd (Go's runtime may call setrlimit). `systemd-analyze security` scores it 1.2.
- **Starting:** `Type=notify` with `TimeoutStartSec=infinity`. etcd only reports ready once a majority has a leader, so a lone survivor waits rather than restart-looping, and its clients connect lazily.
- **Data:** `/var/lib/regalia-etcd` (StateDirectory, 0700), holding the WAL and the snapshots. Under the dm-verity design (#61) `/var` is the only persistent filesystem, the encrypted volume.
- **Network:** peers on the WireGuard mesh only (`IPAddressAllow=fd72:6567:6c61::/48`, mutual TLS).
- **Local clients use a unix socket, `/run/regalia-etcd/client.sock:0`.**
  - etcd takes no absolute unix path, so it's `unix://client.sock:0` with the directory as the working directory.
  - The directory is a tmpfiles line, `2750 regalia-etcd:regalia-etcd-client`, not a `RuntimeDirectory=`, which would take the unit's own group. The setgid bit gives the socket the client group, and `UMask=0007` makes it 0770. Only members of `regalia-etcd-client` connect; a client's unit joins the group with `SupplementaryGroups=`.
  - **Measured with v3.6.15 under umask 0007:**
    - the db, the WAL and every directory are 0600/0700;
    - the Raft `.snap` files are 0660, but group `regalia-etcd` has no other member and they sit in 0700 directories;
    - a socket left by a killed etcd is replaced at the next start.
  - **CI** (`e2e/etcd-unit-sandbox.sh`, in the rootfs job) runs the image's own etcd under the image's own unit. It checks:
    - a start that reaches ready with no restart and no killed system call;
    - the socket's mode and group;
    - a client in the group served, and one outside it refused;
    - nothing in the data directory open to others.
- **Keys:** one, the peer TLS key, `LoadCredentialEncrypted` (sealed to the host's TPM), read from `/run/credentials/regalia-etcd.service/`. Clients have no TLS: etcd ignores client TLS and `client-cert-auth` on a `unix://` URL (measured with v3.6.15, #491), so the socket's group is the client's admission. The renderer's `check()` refuses a client TLS block.
- **Configuration:** `/etc/regalia/etcd.conf.yml`. Under the single-node profile, `enrol commit` renders and writes it (below). For a multi-node cluster `enrol commit` writes the member's half of the files — its sealed peer key and its certificate, with the binding in the journal — and `enrol render` (the render step) writes the bundle and the configuration: the owner's file of the members' (certificate, binding) pairs and the measured round trip in, every pair verified under the node's own verified manifest, the configuration checked under the multi-node profile, and the bundle written, then the configuration LAST, so etcd never starts on part of a set. It holds the member name, the initial cluster from the root-signed manifest, the certificate paths, and the heartbeat and election timeout from the measured round trip (D32 item 5). Until it exists the unit is **skipped**, not failed. A returning node's rejoin still rewrites the configuration.

## One member, under the single-node profile (regalia-kms-dx7.6)

A v5 manifest of topology single-node has one node, and its etcd is a cluster of one (docs/design/single-node.md 4.8):
the same opstate, Reserve, watch cache and state epoch as three nodes, with no replication.

- **`enrol commit` makes the files it starts on** (`enrol.enrol_etcd`, regalia-kms-2kmi), as its last step and in this order:

  | File | What it is |
  |---|---|
  | `/etc/credstore.encrypted/regalia-etcd-peer.key` | the peer key, P-256, made in memory and written only sealed |
  | `/etc/regalia/etcd/peer.crt` | its self-signed certificate, valid for ten years, bound once by the node's TPM signing key |
  | `/etc/regalia/etcd/peers.pem` | the trusted bundle: that certificate alone |
  | `/etc/regalia/etcd.conf.yml` | the configuration, last: the unit is skipped until it is there, so etcd never starts on part of a set |

  - **The seal** is the PINs' (PIN-CUSTODY.md): the host key and the TPM, PCR 7 directly, and PCR 11 through the image's
    system-phase key. It opens only after `systemd-pcrphase.service`, so the unit starts after that one. Enrolment reads the
    credential's type back and opens it once before it writes anything.
  - **A commit that was cut** finishes the step when it is run again: the files' digests are journalled before the first is
    written. A file there that enrolment did not write is refused and left.
  - **`enrol etcd`** does the same on a host enrolled before `commit` made these files. What to set and start afterwards is in
    README.md, section 9a.
- `etcdconf.render` gives that member `https://127.0.0.1:2380` (`LOOPBACK_PEER_URL`) as its only peer URL, etcd's default
  timings (100 ms, 1000 ms: there is no round trip to measure, and none is taken), and the initial cluster of itself alone.
  Peer TLS stays on, against its own bound certificate.
- `etcdconf.check(text, profile)` takes that shape only when the caller passes the single-node profile it read from the
  verified manifest. Every other caller, and every multi-node configuration, still requires each peer URL on the service
  mesh's prefix.
- `e2e/etcd-unit-sandbox.sh` starts this rendered configuration under the image's own `regalia-etcd.service` (test keys
  only). The unit is unchanged: one member dials no peer, and `IPAddressDeny=` drops traffic, it does not stop a bind.
- **Restore** (`deploy/baremetal/restore.py`). With one disk, a restored snapshot is an older history: a spend or a
  sequence used since the snapshot could be used again. The owner's tool issues a restore statement (`sign-statement`) whose
  state epoch is above the collector's highest recorded one and above every epoch its ledger has issued, each issued once.
  On the node, `restore.py run` restores the snapshot into a staging directory, runs etcd on it under a `/run` drop-in, writes
  the state-epoch entry carrying the statement (`opstate.verify_restore`, in Python and Go), and exchanges the staging and
  live member directories in one `renameat2(RENAME_EXCHANGE)`. The daemon starts only once the live store holds the raised
  epoch. A statement that does not raise the store's epoch is refused, and the daemon stays stopped.
  - **Two outcomes of the swap**, which the run says on stdout: "the store it replaced is kept in
    /var/lib/regalia-etcd/restore/member" when a live member directory existed (the two were exchanged: the old store
    is kept for the operator to inspect, then remove), or "there was no live store to replace" when it did not (a
    replacement disk: the staging directory was renamed into place, and nothing is kept).
  - The statement must raise the **live** store's epoch too, read before anything stops. If etcd is stopped, it is started
    on the live store for the read, and a store it will not start on is refused. Only when the live member directory is
    gone (the lost disk) is no live epoch read. The statement's floor then stands for it, and nothing on the node
    enforces single use. The restored entry keeps the signed statement, so deleting the input file enforces nothing.
    Single use is the **owner's procedure**: a statement handed to the node is consumed whatever happens next. After a
    restore whose outcome is unknown (interrupted, crashed, refused after the services stopped), the owner signs a new
    statement (the ledger issues the next epoch) before any retry, and never gives the same one again. Its window is
    at most a day. Beyond that there is only partial detection: the collector's spend audit flags an approval spent
    twice in the streams it receives. It does not detect every replayed history, and the collector is not yet running
    (LIMITATIONS.md).
  - A refusal before the swap leaves the live store untouched. With no live store, etcd is never restarted onto the
    empty directory. The verified copy of the snapshot (`/var/lib/regalia-etcd/restore.snapshot`) is removed on an early
    refusal, best-effort; the snapshot itself is never touched. If that removal fails, or a failed `etcdutl` leaves
    `restore/` behind, the next run refuses until the operator has looked at the artifact and moved it aside. The
    refusal names it. One restore runs at a time, under `/run/lock/regalia-restore.lock`. Before etcd ran on staging, both units are started again
    as they were. After that, etcd is put back on its live store and the daemon is left stopped. In both cases the staging
    directory is kept for inspection, and a new run refuses until it is moved away.
  - **The boot guard: `/etc/regalia/restore-pending`** (regalia-kms-dx7.26). Etcd's configuration says
    `initial-cluster-state: new` under single-node, so etcd started on an empty data directory forms a new, empty
    one-member cluster, and the daemon would serve on it at state epoch 0. While the marker exists, neither
    `regalia-etcd.service` nor `regalia-kms.service` starts, at any boot (`10-restore-pending.conf` in each unit's
    drop-in directory: `ConditionPathExists=!`, so the units read skipped, not failed). It persists: `/etc/regalia`
    links to `/var`, and every writer writes its `/var` name.
    - **Written** by `enrol commit` under single-node for a replacement past epoch 1, as its first persistent write,
      before `node.json`; by `restore.py run` when there is no live store, before it stops anything; and by hand with
      `restore.py mark-pending` (root, at the console).
    - **Lifted for etcd alone** by the restore's `/run` drop-in, whose empty `ConditionPathExists=` resets the
      conditions before it and lists the unit's own two gates again. systemd reads drop-ins in file-name order whatever their
      directory, so `10-restore-pending.conf` sorts before `50-restore.conf`. The order is pinned by a test.
    - **Removed** only by `restore.py run`, once the restored store is exchanged into place and before etcd's restart.
      The daemon then starts only on the raised epoch read back. Every refusal keeps it. When the exchange's fsync failed,
      the refusal says when it may be removed by hand: only once the live etcd reads the raised epoch.
    - **`--bootstrap` is refused when the verified chain proves non-genesis.** `enrol commit --bootstrap` is the
      network's genesis: epoch 1, no replacement, and this node a **genesis member** — first named at epoch 1 of the
      verified chain (`is_genesis_member`, enrol.py). When the chain proves otherwise — a later epoch (heartbeats were
      issued), a replacement (`--replace`, or the sole node's revocation), or a node not first named at epoch 1 — the
      commit is refused before anything is written. A node no manifest names is refused too (it fails closed: a signing
      KMS never treats "unknown" as genesis), though `check_manifest` already refuses that earlier (enrol.py:954).
      For a lost disk, the refusal points to revoking and replacing the node (#76).
    - **Epoch-1 single-node lost-disk re-enrolment is refused.** Revocation and replacement (#76) is the intended
      path. On a surviving TPM it requires a retire/re-anchor step that is not yet proven (regalia-kms-s6fu).
      Use `--bootstrap` only for first bring-up, before any etcd history exists.
- A take-over and a rejoin are refused under single-node (dx7.3), and a restore statement is refused under multi-node.

### Replacing the peer key

Replace it when:
- **the Secure Boot keys changed.** From the next boot PCR 7 has another value and the sealed key no longer opens:
  `regalia-etcd.service` fails with `243/CREDENTIALS`, and the node gets no lease. Plan it with the change;
- the key was exposed, or one of the four files is gone. (A file that was changed is refused: remove it by hand first.)
- the certificate is near its end, ten years after it was made. Nothing warns of that date (LIMITATIONS.md).

As root on the node, booted on the approved image:

```
(cd /usr/lib/regalia-kms && sudo python3 -Es -m deploy.baremetal.enrol etcd --renew) &&
    sudo systemctl restart regalia-etcd.service
```

- It takes the old configuration away first and writes the new one last, with a new key and certificate. Cut in between, it
  leaves no configuration, so etcd is skipped rather than started on a mixed set. Run it again.
- The data directory and the cluster stay as they are: one member dials no peer.
- The daemon reads none of these files, and connects again once etcd is back.
- **The node can stop serving for a short time,** after this or any other restart of etcd under a running daemon. The watch
  may go unanswered after the restart. The daemon then lists the store again, and writes `applied.json` only after that. A
  lease renewal that falls due while the file is more than 10 s old is refused (`lease.py:226-228`), and admission writes "not
  serving" at once, even with time left on the lease it holds (`admission.py:342-343`). This fails closed. Admission asks
  again at its next round, with no backoff.
  - **For how long: about 6 s, plus the time etcd is down. This is an estimate from the constants, not a measurement.** It
    adds one `stateProgressEvery` (5 s) before the daemon asks, another without an answer, `stateRetry` (1 s)
    (`cmd/regalia-kms/main.go:932-934`) and one admission round (`interval`, 5 s, `admission.py:449`), less the 10 s the file
    may age (`MAX_LIFETIME // 3`). After a crash, etcd is down for at least its unit's `RestartSec=` (5 s).
- **While etcd is down, the daemon's log may not say so.** Its line `KMS operational state not watched` can be missing until
  etcd is back: the daemon's question to etcd waits for the connection, with no deadline
  (`internal/opstate/cache.go:275-280`). Look at `systemctl status regalia-etcd.service` and at the reason admission gives.
  Safety does not depend on that line: `applied.json` goes stale, and the lease is refused as above.
- Multi-node has no such command yet: every other member must trust the new certificate first.

## The disks: an fdatasync measurement plan for the DL360s (before production)
etcd commits each Raft entry with an `fdatasync` of its WAL. etcd's hardware guidance asks for a **99th percentile WAL fdatasync under 10 ms**. A slow disk shows as leader elections and slow stateful operations (D32: about 10–40 ms each at 5–20 ms RTT, plus this).

**On each of the three servers, on the disk and filesystem that will hold `/var/lib/regalia-etcd`** (the LUKS2 volume, ext4), with the Smart Array's write cache in its production setting (battery or flash-backed write-back, which must be confirmed healthy in iLO first):

```
mkdir /var/lib/regalia-etcd-fio && cd /var/lib/regalia-etcd-fio
fio --name=etcd-wal --rw=write --ioengine=sync --fdatasync=1 --size=22m --bs=2300 --directory=. --output-format=json > fio-$(hostname).json
cd / && rm -r /var/lib/regalia-etcd-fio
```
(This is etcd's documented test: 2300-byte writes, each followed by `fdatasync`.)

**Record** `sync.lat_ns.percentile["99.000000"]` and `["99.900000"]` from the JSON, per server, on #432, with the controller model, the cache setting and the firmware.
- **Pass:** p99 < 10 ms on all three.
- **Fail:** no server runs etcd with a p99 ≥ 10 ms. Fix the cache or controller first, or record the waiver and its tuning on #432.

**Also measure, and record on #432:**
- **The round trip between every pair of sites** over the mesh: `ping -c 1000 -i 0.2` p50, p99 and max. The heartbeat interval and election timeout are set from the worst p99 (D32 item 5).
- **A 10-minute run of `etcdctl check perf --load=s`** on the assembled cluster before the ceremony, which must report PASS.

## Limitations (also in LIMITATIONS.md)
- **Built and pinned, not yet run on a host.** No multi-node cluster has been formed: member add/remove from the manifest and the netem scenario are #432's build (48 leads). The one-node test in CI runs etcd under this unit on the files enrolment made, with a software TPM.
- **etcd tolerates crashes, not malicious members (D32).** Every entry carries its own authorization and is verified before it's applied.
- **The TLS trust has no CA** (regalia-kms-ed on #484, agreed). Each member's certificate is self-signed at enrolment and pinned by its SHA-256 in the root-signed manifest. The trusted bundle each member loads is rendered from the manifest, so a member the root didn't approve can't join. The manifest field is to be agreed with 48 and 95 on #432.
- **Not built yet, for a multi-node cluster:** what carries the certificates and bindings between the members (the render step takes them from the owner's file today), and the renewal of a member's peer key — the new certificate, the other members' re-render of it, and the replaced node's swap.
- **The peer certificate lasts ten years, and nothing watches its end.** Replace the key before then (above).
- **The disk measurement above hasn't been made.** It needs the DL360s.
