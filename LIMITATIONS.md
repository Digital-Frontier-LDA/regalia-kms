# Current limitations

What Regalia KMS does **not** do yet, what has not been measured, and the risks accepted on purpose.
This file says what is true **today** on `main`. An entry is added as soon as a limitation is found,
and is removed only by the PR that closes it, which cites its number. The per-component docs carry
the detail. This is the index.

Status words: **not built** (no code yet), **not measured** (code exists, but nothing has shown it on
the real hardware or in the real setting), **accepted** (a risk taken on purpose, with its reason).

## Overall

- **Neither this software nor a key ceremony has run on the production hardware.** No key ceremony has
  been held, and no Shamir share set exists yet. The three production hosts (HPE DL360 Gen9 with TPM
  2.0) have not run this software (#253). **EK certificates: measured on one of the three (2026-11-03),
  with standard tooling (tpm2-tools and openssl), not this software; unknown on the other two** (#190).
  The first host's TPM 2.0 (Infineon, manufacturer `IFX`, firmware 5.62) carries both an RSA EK
  certificate (NV 0x1c00002) and an ECC one (NV 0x1c0000a). Each verifies against the issuing CA named
  in its AIA, Infineon OPTIGA(TM) RSA / ECC Manufacturing CA 029; the EK certificates are valid to 2032.
  The drill verified them with `openssl verify -partial_chain` against that issuing CA. Since
  regalia-kms-x6x, intake (`deploy/baremetal/ekchain.py`) verifies each server's EK certificates with
  `openssl verify -x509_strict`, no partial chain, up to Infineon's OPTIGA RSA and ECC roots, which
  `deploy/baremetal/ekroots/PINS` pins (three public sources agree: `ekroots/SOURCES.md`), with the CA 029
  keys pinned too. The first host's certificates, re-checked from the drill's captures, pass:
  `ekroots/servers/server-1.json`, with its ek_name. **The other two are open** (`server-2.json`,
  `server-3.json`). On the same TPM, the RSA EK's public key equals the RSA certificate's, and an AK
  under the EK quoted sha256 PCRs 0-7 over a fresh nonce: `tpm2_checkquote` passed, and the same quote
  against a different nonce was refused. Evidence (both EK certificates, both issuing CAs as fetched,
  the verbatim command transcript with exit codes, SHA256SUMS): the private regalia repository,
  `doc/drills/2026-11-03-first-dl360-tpm-ek-and-quote.md` (regalia#595, merged 26a2adbb). The other two
  hosts' TPMs have not been read. Every three-node scenario so far runs on a software TPM (swtpm) in CI.
- **Hardware qualification is open**: Nitrokey HSM 2 for production; the Pico HSM is supported but
  not qualified ([`CONFIGURATIONS.md`](CONFIGURATIONS.md)).

## Membership, heartbeats and recovery (deploy/baremetal)

- **etcd (ADR-0002 D32) is in the image, but no cluster has run** (`deploy/baremetal/ETCD.md`).
  Upstream v3.6.15 is built from a pinned commit, and `regalia-etcd.service` is hardened and skipped
  until enrolment renders its configuration. Not built yet: that renderer, the enrolment-issued
  certificates, member changes driven by the manifest, and the netem scenario (#432). The DL360s' WAL
  fdatasync p99 (< 10 ms) and the inter-site round trips are unmeasured; the plan is in ETCD.md.
  The unit has run only in CI's sandbox (`e2e/etcd-unit-sandbox.sh`): the image's binary and unit, one member, its peer
  on an http loopback URL and its own small configuration, not etcdconf's. So the unit's hardening, its socket and its
  data directory are shown, but **peer TLS on the mesh, `IPAddressAllow` on the mesh prefix and a multi-member cluster
  have not run under the unit** (05's read of #484).
- **The root's permissive epochs reach the cluster by hand** (#386 retired the authority host).
  An image approval, or a replacement, signed by the root on the offline laptop, is given to ONE
  running node with `deliver` (root, at its console), and the others pull it. Nothing carries them
  automatically. In the three-node scenarios, an owner-signed epoch is committed by the harness into
  the seed's store with its services stopped (`advance(signer="owner")`). On a host, the owner's
  revocation goes through `revoke.py import`, which the scenarios exercise separately
  (`revoke_by_owner`).
- **The lone survivor (ADR-0002 D32 item 6): the owner's authorization and directive only** (#432 item (e);
  `deploy/baremetal/survivor.py`, `owner.py sign-survivor` and `sign-directive`). Built:
  - one owner authorization, held only at the quarantine epoch (any new epoch ends it), with every other server stopped
    and the owner's typed fencing attestation, for at most 7 days;
  - the owner's directive, which only disables a key: never enables one and never destroys one (d9: one stolen owner
    token must not destroy keys irreversibly with no approver able to intervene);
  - the survivor's append-only store of the signed directives it applied. Each is verified before it is written, and
    a corrupt file refuses every key. It lives in `/var/lib/regalia-survivor` (root's, 0700, on the disk), so it
    outlives a reboot; a store directory that is missing, a link, or open to others also refuses every key (regalia-kds).
    The store is never cleared by the tool: until the majority commits the directives on its return (not built), the
    keys stay disabled on that survivor across later outages, the safe side.
  - no authorization when every other node is RETIRED or REVOKED_STOLEN (regalia-4rt): with nothing left to fence and
    none able to count again, that is a one-node membership, commissioned by a new manifest, not an outage.
    `sign-survivor` refuses it up front and says so. Whether such a node may instead serve alone under an empty fence is
    not decided, so it stays refused.
  - **the owner's one-server decision (2026-10-05): scope `full`.** Stateful operations continue on the lone survivor from
    the owner's attestation plus 900 s plus 60 s (every request the fenced far side could have spent has expired), plus
    600 s more when the fence is only typed rather than an iLO power readback.
  Not built yet:
  - the full scope's machinery:
    - the iLO Redfish client (`deploy/baremetal/redfish.py`, regalia-kms-d9's, from #501) has not run against a
      DL360's iLO 4. It is shared by the drills' power faults and the fence. It is tested against a stand-in Redfish
      service, and its certificate pin against a loopback TLS server, on every path the drills and the fence use. The
      ResetTypes it expects (no GracefulRestart on iLO 4), the firmware string's form and the power timings are to be
      measured at commissioning, from the discovery it records. It uses Basic authentication over the pinned TLS, with no
      Redfish session tokens. Its firmware floor (2.30, where Redfish begins) is not the security minimum: commissioning
      pins the current iLO 4 release. Its own command (the drills') reads the iLO password from a pipe or a sealed
      memfd (`--password-fd`, through `keyfd.read`, as the fence reads its credentials, #520), so the owner-card-encrypted
      credentials are decrypted straight into it and never to a file; a 0600 file or a typed password remain for
      commissioning. The bytes it reads are zeroed, but the password is then a Python str (and part of the Basic
      header), which cannot be zeroed: it stays in the process's memory until the process ends, by whichever path it
      came. The tpm-* verbs (tpm-status, tpm-clear, tpm-proof; regalia-kms-dx7.40) are built and tested against the
      stand-in only, as the power paths are: the attribute's name and values, whether the iLO's BIOS-settings PATCH
      asks for physical presence (a TPM-PPI-type attribute, which the first dry run's registry read would show, and
      which nothing here sets silently), and the consumption's timing are measured on the first staging dry run, from
      the discovery tpm-status prints;
    - the fence on real iLOs. `deploy/baremetal/fence.py` (`owner.py fence`) exists. It runs from the owner's machine
      on the management network, never a node, and does, in order:
      1. TLS pinned to each iLO's certificate before any credential is sent;
      2. refuses an account with more than login and power/reset;
      3. matches the box's serial and UUID to the commissioning inventory;
      4. ForceOff;
      5. reads Off twice, at least 10 s apart.

      It records the power-restore policy, and `sign-survivor` checks the evidence against the same inventory. It is
      tested against a local Redfish stand-in over real TLS, never an iLO 4. Not yet:
      - the commissioning step that records each iLO's certificate, serial and UUID in the inventory;
      - the fence-only iLO accounts. Whether iLO 4 lets such an account read its own Accounts record, which the
        fence's privilege check reads, is unmeasured. If it does not, every correct account is refused and the fence is
        the typed fallback;
      - the credentials encrypted to the owner cards' decryption keys (the tool reads them decrypted, from a pipe);
      - whether a management VPN reaches all three sites' iLOs is the owner's to say. Without it, the fence is the owner
        at each iLO in turn, or the typed fallback;
      - anyone with an iLO's power right, or a power-restore policy of "always on" after a power cut, can turn a fenced
        server back on. It then holds an older epoch and its peers halt it (G4, not built yet). The evidence records
        the policy; nothing enforces it;
    - the take-over on a real host. `deploy/baremetal/takeover.py` exists: a graceful etcd stop, the revision
      check, force-new-cluster through a /run drop-in, then the state-epoch entry (`opstate.verify_state_epoch`) as
      its first write, and the drop-in read back gone. It is tested on a scripted host and, in CI, against a real
      etcd 3.6.15 with systemctl played by the test. The daemon's cache verifies that entry (`opstate.VerifyStateEpoch`,
      #526): `applied.json` carries the verified state epoch, 0 while there is none, and an entry it cannot judge
      publishes nothing, so the state gate refuses. Not yet:
      - regalia-etcd.service (#484), so it has never run under systemd;
      - the take-over has never signed with a real TPM signing key;
      - the daemon's rule that a stateful operation in recovery needs the store at the authorization's own epoch;
      - an arrival-time freshness check on the entry. A replaced signing key can still sign an entry dated before the
        replacement, inside the owner's authorization window;
    - the rejoin on a real host. `deploy/baremetal/rejoin.py` exists. Both returning nodes come back as etcd learners at
      once, never a third (admit, join, promote, finish), and its old data directory is kept, renamed, with its revision and
      db SHA-256. It is tested on a scripted host and, in CI, against a real etcd 3.6.15. That test plays systemctl,
      and localhost URLs stand in for the mesh URLs. Not yet:
      - the divergent tail is kept but nothing reads it: the reconciliation of its spends (RECOVERY-RECONCILIATION.md)
        and its shipment to the external audit collector are not built;
      - regalia-etcd.service (#484): never run under systemd;
      - etcd promotes a learner at 90% of the leader's index, so the survivor's commits can wait briefly after a
        promotion while the newcomer catches up;
      - from the first returner's promotion until the second's, the cluster is two voting members. Losing either stops
        every commit until the other returner is promoted, or another take-over. Both returners are admitted as
        learners before either promotion (etcd's max-learners 2, #519, #528), but the two promotions are separate
        commands run by hand, so the window lasts until the second one;
    - the survivor trail (G6). takeover.py and rejoin.py write each step to /var/log/regalia/survivor.jsonl, shipped by
      regalia-audit-ship@survivor. Each step writes a REQUEST before it acts, then ALLOW (the cluster, the revisions, the
      state epoch, the divergent tail's digest) or DENY. Not yet:
      - the collector does not compare a take-over's state epoch with the leases the nodes ask for afterwards;
      - the fence runs off the nodes and writes no trail. Its evidence lives only in the signed authorization;
      - a step that finished but whose ALLOW could not be written (a full disk) says "DONE" and exits 3. It is never
        to be re-run (a take-over's force would run twice), and the operator writes the line by hand. Nothing writes
        it later by itself;
    - the daemon's halts (a peer heard below the quarantine epoch).
    Until they land, `full` is a recorded intent the daemon does not act on;
  - the daemon serving stateless operations only in that mode, and refusing keys under a directive (ed);
  - the majority committing a directive as a key-state change on its return;
  - the cap coming from the manifest's `recovery_authorization_max_s` (#459, stacked on #438; it is a constant here).
  **Accepted** (D28.6 amendment 5, D32.6):
  - A false fencing attestation holds for the authorization's life. While it holds, the survivor uses key state that
    may be up to that old, except what a directive disabled.
  - The directives live on the survivor alone until the majority returns. If its disk is lost, they are lost there, so
    the owner keeps every directive file the tool wrote and gives them again to a rebuilt survivor and to the majority.
- **etcd's configuration from the manifest: the renderer, and the render step under the multi-node profile** (#432, ADR-0002 D32; `deploy/baremetal/etcdconf.py`).
  Built:
  - who is a member (the manifest's ACTIVE, MAINTENANCE and DRAINING nodes);
  - each member's certificate bound once by the signing key the manifest pins for it (no CA). The latest binding that
    verifies wins, and a rendered one is never gone back on;
  - the timings from the measured p99 round trip (a commissioning failure above 500 ms);
  - the configuration and a check of each of its settings:
    - clients over the unix socket only, with no client TLS, which etcd ignores on a socket (d9, measured). The client
      boundary is the socket's group;
    - peers on the mesh over TLS 1.3, with certificates both ways, the key from the unit's credentials, and trust that is
      the rendered bundle only;
    - periodic compaction (1 h) and an explicit 2 GiB quota;
    - the corruption checks (feature gates);
    - `max-learners: 2`, so after a survivor's take-over both fenced servers rejoin as learners at once and are promoted
      back to back. This shrinks the two-of-two window to about the time between the two promotions. Measured on v3.6.15:
      etcd reads the key from the config file, and admits a second learner only with it. The rejoin admits
      the two returners as learners together, never a third (rejoin.admit). Their promotions are still two commands
      run by hand, so the window is as short as the operator makes the gap between them.
  - under the single-node profile, the files themselves: `enrol commit` makes the sealed peer key, its certificate and binding,
    the bundle and the configuration (`enrol.enrol_etcd`, regalia-kms-2kmi), and the one-node test runs etcd on them; under the
    multi-node profile the render step (`enrol render`, regalia-kms-ykxg): the owner's file of the members' (certificate, binding) pairs
    and the measured round trip, every pair verified under the node's own verified manifest, the bundle written, then the configuration last.
  Not built yet:
  - the bindings travelling by sync (the render step takes them from the owner's file today) and the renewal of a multi-node member (every other member re-renders the new certificate first, then the replaced node swaps: ETCD.md, Replacing the peer key);
  - defragmentation and the alerts on the backend's size and the corruption checks;
  - a run of a multi-node configuration under the image's etcd (`e2e/etcd-unit-sandbox.sh` runs the single-node one),
    the reconciler that adds or removes a running member after a root-signed epoch, and where the measured round trip comes from (an input today).
  **Accepted:** the peer certificate is valid for ten years, and nothing warns before it ends. A single member dials no peer,
  so the certificate protects no traffic there; `enrol etcd --renew` replaces it (ETCD.md, "Replacing the peer key"). A change
  of the Secure Boot keys makes the sealed key unreadable, as it does the PINs: etcd does not start, and the node stops
  serving until that command is run.
  **Accepted:** a member re-enrolled on the same TPM keeps its signing key, so an older binding still verifies. Renderers
  that have seen the newer one refuse to go back, but a renderer starting fresh takes the newest binding it is shown.
- **The shared operational state, `opstate/v1`: format only** (#432, ADR-0002 D32; `deploy/baremetal/opstate.py`,
  `tests/vectors/opstate-v1.json`). Built:
  - the entries (spend, sequence, quota, key-state), the etcd key each lives under, their verification, each kind's
    transition rule, and one Reserve's transaction rule, as a library with a vector for the Go side.
  Not built yet:
  - the daemon's transactions: it watches etcd, but nothing writes these entries there yet (regalia-kms-ed);
  - nothing yet writes the session entries (`sessions/<node>/<boot_id>/<key>`, signed by the node's signing key at each
    daemon start), nor the spend's approvals into the signer's audit line, which the collector re-verifies against
    `approvals_sha256` (`check_approvals`); the daemon calls `may_sign` at sign (ed);
  - the D25 approver sets are the caller's, not yet read from the policy;
  - garbage collection by hour-bucketed etcd leases.
  - the etcd role that grants the daemons put, never delete, under `/regalia/v1/` (ed's daemon). Until it exists, a
    client of the etcd socket could delete a key. A reader that has seen a key-state refuses its absence, but a reader
    starting fresh cannot tell a deleted key from a new one.
  - **The collector's D25 check is a library, not yet a running collector** (`deploy/baremetal/spendaudit.py`,
    `tests/vectors/spendaudit-v1.json` for the Go side). It pairs every approval-gated signature with exactly one
    spend, verified from the audit line alone (the line carries the spend and its session entry, since etcd collects
    both), and cross-checks etcd's commit only where the collector watched it. Nothing writes those audit lines yet (the
    daemon's side is regalia-kms-ed's lane), and the external collector that would run it isn't chosen. It is
    detection, not prevention: a root on a server can still sign outside the gate, and this is how that is found.
  **Accepted:**
  - **An approval is for one node** (#432 G3, `regalia-approval-v3`): the binding names the signer, and each node
    verifies approvals for itself only. If that node is lost before it signs, the request must be approved again for
    another node: a lost node costs a re-approval, never a double spend (even under a full-scope survivor whose
    fencing attestation is wrong). Approvers and their tools must sign v3 bindings; a v2 approval no longer counts.
    So an approval-gated request is node-pinned: its client must choose the signing node BEFORE collecting approvals,
    and a client's failover to another node needs fresh approvals for that node (API.md; regalia-kms-48).
  - etcd isn't Byzantine-tolerant. A member with root can withhold entries or serve old ones. It cannot forge an
    entry, because every entry carries its own signatures. A whole-cluster rollback is caught by the revision in the
    signed heartbeats (planned, #432).
  - A transaction that loses a race is retried at most three times, one round trip each, then refused.
  - A request stays spendable at most 900 s after it is spent (`MAX_REQUEST_LIFE_S`, enforced on every spend). A lone
    survivor's full scope waits that long, plus 60 s, from the owner's attestation that the others are fenced, so
    nothing the far side spent before it was fenced can be spent again (regalia-kms-1e).
  - A spend's key is collected by an etcd lease of `(expires_at - at) + 60 s`, on the etcd leader's clock. A leader whose
    clock runs more than 60 s ahead of the signer's could collect it before the request expires, and the nonce could
    then be spent again. Authenticated time (NTS) on every server bounds that, and `may_sign` refuses a request that
    expires within 60 s.
  - A node's session key vouches only until the node's signing key is replaced (its window ends at the replacing
    manifest's issued_at). A node still running the old key between then and its adoption of the new epoch writes
    nothing that verifies. That fails closed.
  - An entry's `at` is judged on arrival (`fresh`, within 60 s of the reader's clock). A reader that only lists
    entries later can't tell a backdated entry inside a session's window; the collector judges `at` against when it
    saw the entry's create revision.
  - Session entries are never deleted, so every old spend stays verifiable. They are about 300 bytes each, one per
    daemon start.
  - Quota days are UTC days.
- **The survivor's admission mode** (ADR-0002 D32.6, #432 item (e) part 2): admission's v3 document says whether the
  node serves under a peer's lease (`mode: lease`) or alone under the owner's survivor authorization (`mode: recovery`).
  - Recovery is entered only while no normal lease holds, is left at the first one, and is bounded by one lease
    lifetime and by the authorization's end.
  - It is recorded on the admission trail and raises `RegaliaSurvivorRecoveryActive` for as long as it holds.
  - The authorization is installed by root at the node's console (`survivor.py install`, verified against the node's
    manifest on its authenticated clock), and read again by admission every round: only a root-owned file only root
    may write. `survivor.py remove` takes it away, and `survivor.py directive` applies an owner's disable.
  **The daemon serves nothing in recovery yet:** it refuses `mode: recovery` until its stateless-only gate exists
  (ed). The directives applied on the node are not yet read by the daemon either.
- **Activation by quorum: partly built** (#432). D28.6 as first written (2 of {a, b, c, owner}) is
  refined by #432; see the ADR. Built (step 1, `deploy/baremetal/activation.py`): the activation lease,
  its verification under the current manifest's `activation_signers`, each node's grant record and
  signer, and the co-signer's and proposer's checks, as a library with unit tests. **Nothing issues or
  enforces an activation in the running system yet:** no `nv_activation` index is defined at
  enrolment, sync has no activation ops, there is no `owner.py sign-activation`, and the Go Gate still
  takes `regalia-fence`'s single key. By the rule, a new cluster's first activation waits about 12 minutes
  (`RECOVERY_WAIT_S`): every node starts with no grant record, so each is busy for that long after it
  starts. Expected at first bring-up, not a fault. A grant whose record cannot be written after the activation counter
  moved, or a record lost while the node runs, has that node sign no activation for the same wait, counted from its last
  attempted grant: neither its own nor a co-signature, the same site's renewal included (regalia-kms-5df). With 3 nodes it
  signs again by itself once the wait is over and the record can be written: repair the disk; a restart only starts the
  wait again. One node alone stays stopped (see Single-node deployments). **The runtime lease (`lease.py`) is the one serving lease under D32: 30 s, renewed at a third (every 10 s)**, issued by **one** peer over the subject's re-attested TPM. A node cut off from both peers stops within 30 s, less the 5 s admission margin. Each renewal is a re-attestation and a quote on two TPMs (no NV write), so a node's TPM does one or two quotes every 10 s. While renewals fail they back off 2 s doubling to 10 s, so a healed node is serving again within about 10 s. Each connection of a renewal may take `admission.RENEW_TIMEOUT` (3 s), so a round with both peers silent ends within 12 s, before the margin (3e's #473 finding: about 110 s at sync's 10 s deadline). Serving stops at `serve_until` on the daemon's own clock whatever the lease service is doing. A lapse watcher beside the rounds writes "not serving" to the file and the trail within half a second of the bound, even while a round waits on a peer (#486). A peer that needs more than 3 s per ask (a slow TPM, a congested link) is treated as silent. A peer whose authenticated time is more than 5 s fast issues leases the others refuse (`FUTURE_SKEW`). **Runtime-lease v2 carries the subject's etcd state and session key** (95's part of D32, with 48, d9 and ed): the request states `{cluster_id, state_epoch, state_revision, session_key}`, the subject's re-attestation quote binds them (`lease.request_binding`), the issuer refuses a revision below what it had applied one lease ago (`lease.RevisionFloor`, failing closed for one lease after the issuer starts), and the lease names all four. Revisions are compared only within one **state epoch** (`/regalia/v1/state-epoch`, #432 item (e)): etcd's `--force-new-cluster` keeps the cluster ID and the revision (measured on v3.6.15), so the epoch, not `cluster_id`, tells a survivor's new history from a lost tail. A subject of another epoch is refused, an epoch never goes back, and a rise of the issuer's own epoch drops its floor's history and fails closed for one lease. Limits of v2: (a) **The two inputs come from the daemon**, so a node whose daemon doesn't run asks for no lease. regalia-kms's etcd watch writes `/run/regalia-state/applied.json` and its session key `/run/regalia-kms/session-key.json`, as user `regalia-kms`, mode 0644 (ed's #490, `internal/opstate`). The multi-node e2e fixture runs no daemon and writes both as that user would. The one-node test runs the real daemon, which writes them itself from etcd (regalia-kms-2kmi). (b) The Gate's checks (the lease's `state_epoch` its own watch's, its watch at least `state_revision`, the lease's `session_key` its own) are the Go side's: ed's state gate in #490, stated in FENCING.md (#482). (c) The issuer pins the first `cluster_id` it reads (trust on first use) until the manifest or the enrolment record names the cluster (d9). (d) A node whose daemon is down has no floor and issues no lease to its peers, which then renew through the third node (48, accepted). (e) The floor is in memory: an issuer restart refuses leases for one lease (30 s). It issues again at most **serving + one lease + one sample interval (5 s)** after it is back: the floor is sampled every 5 s between pull rounds (`Sync.FLOOR_SAMPLE_S`, #525), each sample a local read of `applied.json` (no peer request, no lease budget), and that file is fresh before the node serves, since its own lease request carries it. (f) An etcd restored from a snapshot goes back in revision: every issuer's floor then refuses ("went back") until its `regalia-sync` restarts, so a restore must restart `regalia-sync` on every node (fail closed by design). (g) The daemon writes both files only with `operational_state_endpoint` set (#490): a node without it requests no lease. (h) A cold cluster's first leases come at least one lease (30 s) after `regalia-sync` starts on the issuers, by the floor's fail-closed start. (i) No host issues a lease until etcd is formed from the manifest and the daemon writes both files (#484, #490; regalia-kms-48). Enrolment does the first for a single node only. (j) **Nothing writes a non-zero state epoch yet.** ed's #490 reports `state_epoch` in `applied.json`, 0 until its cache verifies the signed `/regalia/v1/state-epoch` entry (a signed opstate entry that only rises). 48's survivor take-over is to write it as its first write after `--force-new-cluster`, and genesis writes 0. Until the take-over exists, every node is at epoch 0. Refusing a lower or deleted epoch as a fault (d9) is the watch's; checking that a non-zero epoch matches a full-scope survivor authorization (d9) is survivor.py's and the daemon's. The lease layer trusts the epoch the subject's TPM binds and the issuer's own watch reports. Runtime leases are issued by **one** active peer, and `regalia-fence` is still
  the authority for which site signs ([`FENCING.md`](FENCING.md)). **Since 2026-10-05 (ADR-0002 D32)
  every server serves**, decided but not yet built. Until #432's rework lands, the single-active rules in this entry
  (the grant record, the busy window, the 12-minute first activation) still describe the activation library's
  behaviour; they go with that rework. FENCING.md states both: the decided contract, and the current one kept until it
  is replaced.
  **A lease costs no TPM NV write** (D32, #432; 30 s leases renewed every 10 s): `lease.TpmSigner` signs by a quote of
  the issuer's AK, reading its public area and quoting, nothing else, held by a unit test and on swtpm (NV state
  unchanged across ten signatures). TPM NV endures a bounded number of writes and a TPM throttles them, so nothing on
  the lease path may bump a counter per lease. Limit: the TPM saves its clock to NV at an interval of its own (an
  occasional write, not per lease), not measured on the DL360.
  **Accepted in the design:**
  - The normal path is 2 of the 3 nodes, which always overlap. ({a, b} and {c, owner} share no signer.)
  - Activation by the owner plus one node is a recovery step behind three conditions, and every renewal
    on that path repeats all three:
    1. a quarantine epoch for the other nodes;
    2. a typed hard-fencing attestation, which holds until the fenced nodes hold that epoch;
    3. a wait counted from the latest lease expiry any record shows, plus the skew margin.
  - The owner alone never activates.
  - Two active sites remain possible only if a fencing attestation is false when it is made, or if an
    operator rejoins a fenced node before it holds the quarantine epoch.
  - **Availability cost:** with one node dead and not yet quarantined, an unplanned reboot of a second
    node stops lease renewals until the owner quarantines the dead one, because of the boot rule. An
    alert after a set number of minutes unreachable prompts the owner.
- **The fencing gate's process assumptions (FENCING.md):** one fencing gate per journal per
  process — the standby opens it once and caches it — and the journal's standing is process-wide,
  so a failed append refuses until the process restarts; a restart re-verifies the whole journal
  but does not remember a previous establishment, so a journal replaced or rolled back on disk
  between restarts by someone with write access to the state directory is not detected.
- **Recovery with only one surviving peer: built (#387), not measured.** `recover apply --one-source`
  and `reanchor --one-source` take one peer's chain, in a bundle that peer and the owner's bundle key signed, and a short-lived statement that the owner signs off
  the nodes (`owner.py sign-recovery`). They are unit-tested only: no three-node scenario runs the one-source path yet (#391 rehearsed
  the total-outage re-anchor; the one-source case follows this PR), and nothing has run with a real YubiKey or on
  a DL360 TPM. With **both** peers gone, recovery is a new
  root ceremony, by design.
- **Accepted:** a one-peer recovery cannot see a revocation that two nodes signed after the signing
  laptop's last record if the surviving peer withholds it and the audit collector holds no receipt
  for it (`no collector` typed). Only the operator's answer guards it. A stale collector export still
  verifies (#398). A node whose own tunnel is down cannot tell a dead peer from an unreachable one.
  ([`deploy/baremetal/MEMBERSHIP-RECOVERY.md`](deploy/baremetal/MEMBERSHIP-RECOVERY.md), "One other
  node and the owner".)
- **Under a v4 chain the anchor is written by policy only (#242 B3), with these limits.** An owner-written counter
  or slot is Unusable under a v4 tip. load, commit, restore and the ESP advance all judge it by the tip of the chain
  they hold, fetch or anchor, and refuse it before the disk or the ESP is written. The Go initrd reader
  (`membership.Anchored`) judges alike, by the tip of the chain it reads, held to the same vectors.
  - **A node whose anchor is owner-written stops advancing under v4 until it is re-anchored by policy.** Such an
    anchor is a lab node's, or one laid down before B2b. sync refuses the next chain, and the ESP advance reports
    `regalia_esp_advance_ok 0`. The repair is `reanchor` (MEMBERSHIP-RECOVERY.md), which needs two peer chains,
    or one and the owner's statement (`--one-source`, above).
  - **The v3 → v4 step is refused on such a node, with nothing moved.** This concerns lab nodes only: production
    starts at a v4 genesis, and every v4 enrolment defines its anchor by policy (#419), so no production node has an
    owner-written anchor. A lab fleet moving to v4 is re-anchored by policy node by node first; no tool checks the
    whole fleet's layout beforehand (not needed for production: regalia-kms-24 and 95, 2026-10-05), and each node's
    refusal names the fix.
  - Under a v1–v3 (lab) chain both layouts still read, by design: lab images write with the owner authorization.
  - Anyone holding the owner authorization can still undefine the indices. That is a denial (Unusable), which a
    re-anchor repairs; it cannot write them under v4.
- **TPM owner authorization: built (#242 step C), with these limits.**
  - On the TPM bus (#414, measured): the owner authorization itself is never sent. Owner calls use tpm2-tools'
    own HMAC sessions. Setting it uses a session salted to the enrolled EK (its Name checked) with parameter
    encryption. The proof is an owner createprimary. Residual: an owner call's own parameters (NV attributes and
    policies, record epochs and digests, none secret) cross in clear, because tpm2-tools' automatic sessions are
    unsalted. A bus probe on the DL360 sees those, not the value.
  - The value cannot be zeroed in Python memory. While an owner-authorized call runs, the value is readable through
    /proc by root (a memfd; `seal-hsm-pin.sh` uses a root-only file on /run).
  - `enrol commit` under v4 with a set owner authorization runs on a software TPM (#420, `InitOnSwtpm`), from
    `enrol ownerauth`'s salted set to epoch 1. Its regalia-sync steps run in-process there, not through `runuser`
    as that user (that needs root and the user, a CI e2e).
  - Under v4 the owner authorization never enters a process of regalia-sync (#419): `enrol commit` makes every
    owner-authorized definition itself, as root, and its regalia-sync steps commit by policy. With a lab chain
    (v1–v3, owner-written) the value is still handed to them (a memfd, refused while another process of that uid
    runs). Under v4 the node is fresh at its sync's first pull (10–60 s after enrolment), not at once: the heartbeat
    counter is defined one below the highest heartbeat the root parent verified.
  - `enrol init` takes no owner authorization (it runs before `enrol ownerauth`). `attest.py node-init` (the lab
    CLI) keeps an empty one.
  - **Rotating a set owner authorization: built, with these limits** (`enrol ownerauth --rotate-from`).
    - The ceremony's rotation run, which makes the fresh values and the new record, is regalia-ceremony#135 (51; built as regalia-ceremony#137, in review), not
      yet built. Until then no new record exists to rotate to.
    - Dictionary attack, measured on swtpm: a wrong owner value through the proof (`holds`, tpm2-tools' unsalted HMAC
      session) is TPM_RC_BAD_AUTH and raises nothing; the same value as the auth of the EK-salted changeauth is
      TPM_RC_AUTH_FAIL and raises `TPM_PT_LOCKOUT_COUNTER`. So the rotation proves the current value first, and makes
      the changeauth only with `min(3, max)` tries left (at the max, the node's DA-protected keys lock out). Until the
      DL360's TPM is measured, each failed owner check is treated as a possible strike.
    - The node holds which record it is on (`/var/lib/regalia-enrol/ownerauth.json`). A rotation from another is
      refused, and so is any other record given to `enrol commit`, `reanchor` or `recount` (`--ownerauth`), by name and
      before the TPM (#460). A node that holds none (set up before #456) refuses them all until
      `enrol ownerauth --check --adopt` records the one its TPM answers to. A held file that can't be trusted (not
      root's 0600, a link, malformed) is refused the same way, with that recovery named. After the TPM has answered,
      adopt (or a set from empty) replaces it and keeps the old one for inspection under the first free name
      (`ownerauth.json.untrusted`, then `.untrusted.2`, …), never over an earlier one (regalia-kms-d9). **`seal-hsm-pin.sh` still takes the value
      alone** (`--ownerauth-stdin`, no record), so a stale value there is refused by the TPM, not before it.
    - The rollback guard orders records by their root-signed `at`, the laptop's clock. Ordering by the card record the
      owner-authorization record encrypted to (a ceremony schema change, after #438) is #461.
    - Measured on swtpm with tpm2-tools 5.7, not on the DL360's TPM.
  - **Break-glass custody is decided, not yet produced** (owner, 2026-10-05; 24 on rc#111). One binary SOPS file per
    node, `ownerauth-<node>.bg.sops`, replaces the ceremony's `.bg.age` envelope. It is encrypted to the post-quantum
    "ownerauth-recovery" identity in offline-keys' D28 key map, under the same SLIP-39 shares. That is
    regalia-ceremony#111's change; until it lands, the ceremony writes `.bg.age`. The record keeps `bg_sha256` as that
    file's digest, so `ownerauth.verify` is unchanged. The drill's check (`python3 -Es -m deploy.baremetal.ownerauth check`)
    is built. With sops 3.13.1, age 1.3.2 and the test vector it was run by hand without a TPM: the post-quantum
    recipient (an mlkem768x25519 stanza) decrypts byte for byte, and another node's value is refused. That hand run
    split the key with ssss as a stand-in for offline-keys' opening, which rc#111 is building.
- **The total-outage re-anchor is rehearsed on software TPMs only** (#391, `e2e/three-node-reanchor.py`). It covers one
  kind of damage, uses cryptsetup and a pty rather than a console, and doesn't run the operator's source checks.
  The one-peer and both-peers-destroyed cases aren't rehearsed (MEMBERSHIP-RECOVERY.md, "What the rehearsal does
  not show").
- **The ESP advance (#410, #66): what it does not cover.** `regalia-sync` no longer moves the TPM anchor;
  the root oneshot `regalia-esp-advance` writes the published chain to the ESP, then anchors it.
  - **Not measured** on a host: shown by unit tests, a real-systemd e2e on a plain `/efi` directory, the
    three-node fixture (an ESP directory per node) and QEMU boots 10-12, whose ESP the test writes.
  - Only the chain is written. A site change (the measured `regalia.site.cred`) is `regalia-node site-advance`'s
    (#615), with no re-enrolment: it writes the new document only when the anchored manifest's measurement
    document already lists the booted set with only PCR 12 replaced. Rehearsed on the three-node fixture with
    PCR 12 measured (`e2e/three-node-site-advance.py`): the move changes a field the fixture's network does not
    read (`boot_mesh.nic_mac`), not the addresses, and that every peer has anchored the approving epoch is the
    operator's check, not site-advance's. The node-move runbook is in the private repository.
  - Until a run succeeds the node acts on a chain ahead of its anchor, and rollback protection stands at
    the anchor's epoch. `RegaliaMembershipAnchorBehind` and `RegaliaEspAdvanceFailing` warn after 15 min;
    an operator fixes the ESP and restarts the unit (deploy/baremetal/README.md §7). Nothing repairs it alone.
  - A compromised `regalia-sync` that stops publishing is not caught by that node's own alerts (the
    advance never runs, and sync's file can say anything). It is caught ACROSS the nodes:
    `RegaliaMembershipBehindFleet` (its held epoch) and `RegaliaAnchorBehindFleet` (its anchor, as root
    reads it) warn after 30 min below the highest epoch its peers hold (a node whose metrics flap away more often
    than that resets the `for:` and never fires; the `*MetricsMissing` rules see a file that stays away). **Accepted:** that needs the peers'
    metrics to be scraped together (one job per cluster) and at least one honest peer ahead; a node retired
    or revoked lags by design and must leave the scrape.
  - Each run is in its own hash-chained trail (`/var/log/regalia-esp-advance/esp-advances.jsonl`, shipped
    as `esp-advances`): a request line before the ESP or the anchor changes, an ALLOW line after the anchor is
    checked, a DENY line for a refusal; a crash in between leaves a request with no outcome. **Accepted:** the
    DENY line is best effort (a run that cannot write its trail is still refused, and says so in the journal
    and in `regalia_esp_advance_ok`); a refusal by systemd before the unit runs (`/efi` not mounted) writes
    no line, only the unit's failure.
  - **Fail closed on the request line, at a cost (accepted pending the owner's decision).** A request that
    cannot be written (a full or unwritable `/var/log/regalia-esp-advance`) refuses the advance: nothing is done
    unrecorded (#278). The cost: while it lasts, that node's TPM anchor stays at the epoch it holds, so its
    rollback protection does not advance with the fleet, and a boot chain down to that epoch stays acceptable on
    it. `RegaliaEspAdvanceFailing` (15 min) and `RegaliaAnchorBehindFleet` (30 min) alert. The alternative,
    advancing and recording the missing request only in the journal, keeps rollback protection current but
    makes an anchor move with no trail line.
  - An ALLOW line that cannot be written AFTER the anchor moved is not a refusal: the advance happened, no
    DENY is written for it (that would record as refused a move that took place), the run exits 3
    ("INCOMPLETE: advanced to epoch N…") with `regalia_esp_advance_ok` 1, and the trail holds the request with
    no outcome; the unit's next run records the state it finds.
  - Its anchor lock is its own (`/run/regalia-esp-advance/`), distinct from enrolment's. `reanchor` (#391) refuses
    while `regalia-esp-advance` (or its path unit, sync or admission) runs, by `systemctl is-active`, and holds the
    advance's lock for its whole run. On a machine with no `systemctl` it skips the unit check, and the three-node
    rehearsal can't show it (its units have other names): unit tests only. When the advance's RuntimeDirectory is not
    there, no lock is taken: a `regalia-esp-advance.service` an operator starts by hand during the re-anchor would run
    unserialized (the unit check refuses one that already runs). Enrolment takes neither: run it only with the node's
    units stopped.
  - `reanchor` writes the ESP before the anchor (#391), as the advance does, but does not try the initrd's render first
    as the advance does (`boot_renderable`): a chain this node could not boot under is written and anchored without
    that warning.
  - A first enrolment (`enrol commit`) writes the ESP before it defines the anchor, the site document first
    (regalia-kms-u3zp). Nothing more is written to the ESP, and nothing is defined in the TPM, before that document, its
    name and the directories above it are synced to the disk. A crash or a refusal then leaves a host that boots: the
    pre-genesis boot until the site document is in place, then the disk it names, with the recovery key asked for at
    the console, as at every boot until `enrol paths` is done. The way on is the same `enrol commit` again.
    **Accepted:**
    - on FAT a renamed file is an empty one on the disk until it is synced under its new name. A power cut between the
      site document's rename and the sync right after it can leave it empty: the next boot is then refused before any
      prompt. The TPM holds no anchor yet. The way out is by hand, from a rescue system: remove
      `loader/credentials/regalia.site.cred` from the ESP, boot (the pre-genesis boot), run `enrol commit` again. The
      same cut on a sealed credential leaves the recovery-key boot, and the rerun names the empty file to remove;
    - until the anchor is defined, the ESP holds a chain no anchor vouches for. It is verified under the typed root key
      only, and the initrd renders nothing from it until the anchor is there;
    - a cut between the TPM calls that define one anchor or counter still leaves it half defined, and the rerun
      refuses it, as before: the host boots with the recovery key, but its enrolment does not finish by a rerun;
    - a TPM that already holds an anchor, with no site document on the ESP (an enrolment cut short by the earlier
      order, or an ESP made again), still has its boot refused before any prompt, on purpose. A commit refused there
      says not to reboot, and what to run.
    Shown by unit tests on a fake TPM and by the initrd's own decision code (`tests/vectors/enrol-boot-v1.json`),
    not by a boot in QEMU or on a physical host. The syncs are tested for their order, on a model of FAT and not on
    a FAT disk that lost its power.
- **The ESP advance's trigger is edge-triggered.** `regalia-esp-advance.path` uses `PathChanged=`, and systemd folds
  a publication that lands during a run into that run, starting nothing afterwards. `esp_advance_settled` (#471)
  therefore re-reads the published chain after each run and runs again while it changed (at most 5 runs, then a
  refusal that the unit's `Restart=` retries). A publication that lands between a run's last read and its exit is the
  remaining window: the next publication, or the unit's next start, catches it up. `RegaliaMembershipAnchorBehind`
  warns if that window ever holds for 15 minutes.
- **One transient TPM error fails an anchor read, except the boot render's.** In the initrd, `regalia-unlock -render`
  asks a TPM that is busy or does not answer again, at most five times and for at most 10 s, then refuses
  (`cmd/regalia-unlock/tpmretry.go`). Its check for a host not yet enrolled (`-render-check`) asks once, and an error
  there refuses the boot render. On the running host `HighWater` reads the anchor's NV indices with one
  `tpm2_nvread` each and refuses on any failure, with no retry inside the tool. The services' units restart
  (the ESP advance every 15 s; sync and admission on their own schedules) and the next run reads again. CI's
  three-node fixture showed it intermittently on its shared software TPMs (#448). The refusal ends with the last
  line the tool printed, as `(TPM: …)` (#450), and the journal its last 400 characters; if that names a transient TPM code
  (`TPM_RC_RETRY`, `TPM_RC_YIELDED`, `TPM_RC_TESTING`, a busy socket), a small bounded retry on those codes alone is
  the next step. `HighWater` retries nothing, `TPM_RC_SESSION_MEMORY` (0x903) included: until #592, a software TPM's
  0x903 was flushed and asked once more (#512), because the three-node fixture reached each swtpm through its raw
  socket, where a call that died connected kept its session slot. The fixture now reaches each node's TPM through its
  own tpm2-abrmd (#605, #607), which ends a dead connection's sessions as a host's `/dev/tpmrm0` does, so a 0x903 is a
  failure there too. `e2e/abrmd-probe.sh` is the regression for the exhaustion itself.
- **Rotating the system-phase PCR key: not built.** The anchor's write policy names one key, and
  PolicyOR(old, new) is deferred (#242 follow-up). Rotating that key today makes every anchor
  Unusable until each node is re-anchored.
- **The operational state (ADR-0002 D32, #432): watched, judged and gated on, not yet written by the daemon.** When
  `operational_state_endpoint`, `operational_state_dir` and `session_key_dir` are configured, the daemon
  (`internal/opstate`):
  - watches the local etcd member through its unix socket;
  - publishes the revision it has applied (`/run/regalia-state/applied.json`);
  - makes a session key at each start and publishes its public half (`/run/regalia-kms/session-key.json`);
  - judges every entry it reads (`opstate.Judge`), the state epoch against the published membership chain;
  - serves only while the state gate (`opstate.StateGate`) agrees with the lease: it names this daemon's session key,
    cluster and state epoch, the cache has applied its `state_revision`, and the last confirmation is within one
    lease. A refusal is audited as `not-admitted`, like a missing lease; the daemon's log says which it was, and for a
    stale state epoch names both epochs.

  Limits, and what is not done yet:
  - **This wiring has no end-to-end run of a restore yet.** The accepted restore entry is tested in Go over a store held
    in memory. Against a real etcd, the test covers only an entry refused for naming another cluster.
  - **The daemon reads the state epoch, but doesn't use `EtcdState` or the other entries yet.**
    - `VerifyValue`, `Transition`, `Batch`, `VerifySession`, `CheckApprovals`, `MaySign` and `Fresh` match
      `opstate.py` decision for decision on `tests/vectors/opstate-v1.json`.
    - The cache's `Judge` refuses a regression against the last good entry, and a key state deleted after it was
      seen.
    - `EtcdState` (one Reserve, one majority transaction before the HSM) is tested against a real etcd.
    - Still missing: the daemon doesn't use `EtcdState` as its `policy.State` (the journal is still
      `policy.FileState`), and doesn't check `MaySign` before the HSM. Its `Judge` knows no sessions and no approver
      sets, so it refuses every entry a node or an approver set signed. Nothing in the daemon reads those entries yet.
    - Those need the lease's digest and expiry from the admission file (#489), a sessions resolver that reads the
      verified `sessions/` entries from the cache, and the coordinator handing the Reservation the approver set's
      digest and the counted approvals' digest (`internal/approval` returns IDs only today).
    - `Reservation.Epoch` (#428) is still stamped. It goes with that wiring.
    - **A rollback cannot read a newer journal.** `Evaluate` now fills a reservation's `purpose`, `environment`,
      `payload_sha256`, `approvers` and `expires_at`, so `FileState`'s journal events carry them. A build from before
      these fields decodes the journal with `DisallowUnknownFields` and refuses it. That fails closed (the state is
      unavailable, nothing is signed), but such a daemon does not start until it runs a build that knows the fields.
    - **Every rule takes only the next Cosmos sequence, but the first value is unconstrained.** `FileState`,
      `EtcdState` (which also holds its own reservation to the opstate transition before it commits) and the opstate
      transition (`opstate.py` and its Go twin) refuse a repeat, a lower value and a gap (9 after 7). No server yet
      holds another's entries to it: without a sessions resolver the daemon's `opstate.Judge` refuses every
      reservation, good or bad, so peer-side enforcement is planned, not running. A key's FIRST reservation, at first
      use or after a reset or migration, is taken at any value: nothing yet ties it to the chain's account sequence.
    - **An ambiguous commit burns the approval.** A Reserve whose transaction answers an error may still have
      committed. It isn't retried, the HSM never signs, and the request is approved again. That fails closed.
      For a Cosmos sequence it can also stop that key's signing: if the commit did store S, S is refused as a repeat,
      and S+1 is refused by the chain, which still wants S. The only way out is a re-seed, the unconstrained first
      value above, so the two are decided together. (The earlier any-higher rule stopped there the same way.)
  - The lone survivor's stateless serving under the owner's authorization (D32 item 6) has no gate path yet.
  - The session key's private half lives in the Go heap. It is never written, but it isn't locked against
    swap: the hosts are expected to run without swap, and nothing checks that.
  - **The state epoch is judged against the published chain.** `opstate.Judge` verifies
    `/regalia/v1/state-epoch` with `VerifyStateEpoch`, against the membership chain and bound to where it was read (the
    cluster and its mod_revision). Once an entry has verified, the key may only rise and may not go absent. The cache
    reports the verified epoch, 0 while the store holds no entry and none has verified since the daemon started, and -1
    (unusable) for an entry that does not verify or goes back, and for a verified one that is deleted. At -1 the
    publisher writes nothing (readers refuse the stale file) and the state gate refuses by name.
    - An entry refused because the chain isn't published yet, or is behind the entry's manifest, is judged again every
      5 s without a restart. One that goes back stays refused.
    - What a deleted entry reads as depends on what this daemon has verified since it started:
      - **An entry had verified:** the key is refused (-1) until that entry is put back or a higher one verifies.
      - **None had verified** (the chain was not published yet, for example): the refusal goes with the entry, and the
        key reads as 0, as at genesis.
      - **After a restart:** what had verified is forgotten. With no entry in the store the daemon reports 0, and an
        older entry that verifies is reported at its own epoch.
    - In the last two cases only an issuer that has already seen the higher epoch refuses the lower one, and its floor is
      in memory too. So an etcd put back by hand from an older snapshot, without `restore.py` (which writes the raised
      epoch), can't be told from the live history by a restarted daemon.
  - **Production must set the three settings, and `membership_chain_path` with them.** Without the three the daemon
    writes neither file, so its node requests no lease and stops serving. With the three and no chain it refuses to
    start: a state-epoch entry could never be judged. The host probe's `kms_runtime_admission_required` fails a host
    without them, one whose etcd is not configured or not active, and one whose running daemon is not in
    `regalia-etcd-client`.
  - **Restoring etcd from a snapshot moves its revision back.** The cache refuses a store that went backwards
    and publishes nothing, so the file goes stale. Every issuer's revision floor refuses too (#489). Both
    fail closed. The recovery step after a restore is to restart `regalia-kms` and `regalia-sync` on every
    node: a fresh cache, a fresh floor, then one lease of fail-closed. It belongs in the etcd recovery runbook
    when that is written.

## The chain an admission is judged against (#432)

- **With `membership_chain_path` set, an admission is good only for the epoch it was judged under.** The daemon
  verifies regalia-sync's `chain.json` from the pinned root (cached on the file's identity) and refuses an
  admission whose epoch and manifest digest aren't the chain's tip.
- **A chain briefly ahead of the admission refuses too.** This happens when sync has published epoch N+1 and
  admission hasn't judged it yet. It lasts until admission's next round: seconds, with #494's lapse watcher and
  publish-at-start. That's fail closed, on purpose.
- **Without the setting**, an admission from the previous epoch can serve until its own lease runs out (at most
  30 s). The shipped example sets it, and production must too.

## Tokens and the HSM gate (#72)

- **The physical pull-and-reinsert drill has not been run** (G3). The script is merged
  (`e2e/hsm-gate-drill.py`) and needs a person at the bench. Reader names and slot flags were checked
  on the Nitrokeys and a YubiKey. **The Pico has not been tested** for any part of G3.
- **The production daemon must be the `-tags piv` build.** The bare-metal image builder builds it
  with that tag and installs it at `/usr/sbin/regalia-kms`. A daemon built without the tag refuses
  to start when admission is required and a removable token is configured.

## The owner's and the release cards (ADR D30)

- **Not measured**: the owner-card layout (D30.7: its own OWNER pair, owner-main and owner-backup; the
  developer cards hold no KMS key and appear in no KMS record) has not been shown on a staging YubiKey.
  The layout is the owner key in OpenPGP SIG, owner-auth in DEC, and an SSH signing key in AUT. The
  three checks still to run are a raw Ed25519 signature from SIG through OpenSC, an OpenPGP certificate
  built on the existing card key with DEC bound to it, and SSH signing from AUT. If the first fails, the
  owner key moves to PIV.
- **Not measured: the two-pair ceremony.** The card record's roles, ownerauth's recipients and the SSH
  signers name the owner pair, and the vectors and the writer's output are regenerated by
  regalia-ceremony's writer (#634, regalia-86f), but no ceremony has yet run with two pairs.
- **The owner authorization's recipients are not compared here with the card record's owner cards**
  (regalia-kms-d9). Both records are root-signed, so only a ceremony mistake can make them differ, for
  example step a encrypting to an export that is not the two owner cards the card record names. D30.7
  makes that likely at the first ceremony, because the export used to be the developer cards'. `enrol
  ownerauth` does not take the card record. regalia-ceremony's ownerauth step refuses unless its
  `--yk-keys` DEC subkeys equal the root-signed card record's `ownerauth_recipients` (rc#133, 210f06b).
- **Not measured: touch-required behaviour** on the owner and release keys. It needs the owner at
  the bench.
- **Accepted:** a release card stolen together with its PIN can sign a release. Mitigations: touch is
  fixed, and three wrong PINs lock the card. Recovery is a new release key, published as a rotation.
- **Not decided:** whether the owner must also approve a release when the release specialist is
  someone else (to be settled when the company has staff). Whether a technical director gets
  recovery-only cards is awaiting the owner.

## Ceremony inputs (`manifest propose --genesis`, `enrol`, the card record, build provenance)

- **Not measured**: `propose`/`sign --genesis`, the card-record verifier and build provenance have run
  only with software keys, software TPMs and in CI.
- **Genesis node identities are bound to each node's TPM, not to its hardware** (#399). `propose
  --genesis` takes each node's bundle, kept challenge and activation and proves them itself: the AK is
  in the TPM its EK names, and the AK quoted every identity field (both WireGuard keys, the signing
  key, the token serials, the SSH host key) bound to that very challenge, booted on PCR 11 the genesis
  measurements accept (system phase). What it cannot show: that the TPM is a genuine vendor TPM, which
  rests on the EK certificate or, without one, the EK Name copied by hand (#190; the first DL360's TPM
  carries RSA and ECC EK certificates from Infineon's Manufacturing CA 029, measured 2026-11-03, chain
  not pinned to Infineon's root, so genuineness is still not shown; the other two are unread); that
  the node was not compromised when it enrolled (enrolment trusts the host at its own
  console); and PCR 7 is only compared across the nodes where the measurements give no expected value.
  The quote covers bundle.json as the node holds it at `activate`; the enrolment directory is checked
  to be root's (0700, trusted ancestors), and root on the node at enrolment is trusted. The PCR 11
  judgement assumes the host had finished booting (systemd-pcrphase "ready" extended) when `activate`
  ran, which a software TPM cannot show: a bench item (#297), and the refusal says to re-run once
  `systemctl is-system-running` reports running. Run only on software TPMs so far.
- **K_A and the card record are pinned in the v4 manifest, and nothing uses K_A yet** (#361, #405).
  `anchor_policy_key` is set at genesis and no signer, the root included, changes it: every node's
  anchor, counters and signing key will be defined under it, so losing or replacing K_A means a new
  genesis and re-enrolling every node (its Shamir backup, D28, guards the loss). No node defines or
  uses an object under K_A until #361's PR C. `card_record` pins the card ceremony record's sequence
  and digest, never the record itself: a node cannot read a card record (it has no laptop signing
  record to judge it by), so it holds only that the root moved to a later one whenever owner_keys
  changed, not what that record says.
- **K_A is taken from the sealed set's generation record** (`--offline-keys-record`, regalia-kms-95 on
  #438). It is verified under the pinned root, over the offline-keys record's own domain
  (`regalia.offline-keys-record/v1`, regalia-avz: the retired shared domain is refused), and its published key must
  equal the entry. Its private
  half is shown only by the record's `operation_proof` ("verified": the generating tool's own check of a
  challenge signature, vouched for by the root's signature on the record). It is not re-proven at
  genesis: a sealed file damaged after generation is found only at the first approval K_A signs.
- **Card attestation: not built** (#400). Nothing yet produces the YubiKeys' OpenPGP attestation
  certificates (`ykman openpgp keys attest`). The card record's `attestation_sha256` values are
  placeholders in the test vectors, so "attested" has no certificate behind it anywhere yet. When it is
  built, the attestation will show the touch policy ("fixed"), the key source, the serial and the
  fingerprint. OpenPGP has **no PIN-policy attestation**, so "PIN always" stays a recorded setting.
- **Card-record freshness is per laptop** (#403, #408). A record is accepted only if it is the newest
  card record on the ceremony laptop's root signing record (`signing-record.jsonl`, in the state
  directory marked `regalia-signing-state.json`). That is newest on THIS laptop, not newest of the
  root: a Shamir root rebuilt elsewhere with a fresh state directory signs a valid "sequence 1". The
  card ceremony's `--first-card-record` makes that visible (regalia-ceremony#111). `propose --genesis`
  prints `card record N of M` with its digests, for the operator to check against the ceremony sheet.
- **Nothing writes the state-directory marker yet.** `manifest sign` refuses a directory without it and
  never writes one; the card ceremony's writer (regalia-ceremony#111) is not built. Until it lands, no
  real laptop can sign. The marker and log path is unit-tested only until the first-ceremony rehearsal.
- **The laptop's signing record is not hash-chained** (#405). A deleted line, a cut tail or a state
  directory restored from an older backup is not detected; #405 would anchor the newest card-record
  digest in the root-signed manifest.
- **A lost state directory is rebuilt from a baseline, not from its history** (#406). regalia-ceremony's
  rebuild (rc#131) writes ONE `card-record-baseline` line standing for card records 1..N, the root-signed
  rebuild record, and record N+1. This reader checks all three. What it cannot check: before genesis
  the baseline is only as true as the ceremony sheet it was typed from ("sheet"), and nothing arbitrates
  a fork. A Shamir root reconstructed elsewhere can sign a later record this laptop never sees. After
  genesis, the chain's `card_record` pin (#405) decides, given as `pin` to `cardrecord.verify`. Nothing
  in this repository passes it yet: the one reader here, `propose --genesis`, runs before any chain. The
  lost manifest-signing lines are not rebuilt: their evidence is the chain and the ceremony log.
- **The bench-token lists are kept by hand** (`membership.BENCH_NITROKEYS`, `BENCH_PICOS`,
  `BENCH_YUBIKEYS`). A new bench token must be added there. A test keeps the drills' staging list equal
  to it, and nothing ties it to the operators' staging registry.
- **Build provenance** hashes only the files in `REPO_FILES`. It compares the Go release by **name**
  with `go.mod`, not the toolchain binary, which the builder verifies through the Go checksum database.
  `build-initrd.sh` runs git as the checkout's owner with no global or system configuration (#384), and
  so does `uki.py`'s own checkout (#404): repo-git.sh's exact environment, no file under the signer's
  HOME. `uki.py` also refuses any untracked file but `__pycache__` bytecode, ignore rules included
  (`build-initrd.sh` to follow). The build record is unsigned; two builders' records must agree. The
  signer's clone must be writable by the signer alone: a `.pyc` planted by another writer would run.

## Audit and monitoring

- The external audit collector and the monitoring service are **contracts only**
  ([`deploy/baremetal/AUDIT-COLLECTOR.md`](deploy/baremetal/AUDIT-COLLECTOR.md),
  [`deploy/baremetal/MONITORING.md`](deploy/baremetal/MONITORING.md)). The real service has not been
  chosen or deployed. The audit collector's conformance suite runs against the reference collector in
  CI. **Monitoring has no conformance command** (MONITORING.md section 5: not built).
- **Audit completeness is checked in some scenarios only.** `audit_complete` runs in the theft, rolling and
  recovery scenarios (#402). Outage, leases and replace are not covered. The time trail and the update trail
  are never checked end to end in a three-node scenario. In recovery, "each node's change to serving" is not
  tied to a step, and the victims' not-serving lines are not checked.
- **`regalia-sync`'s journal is a summary; the trail is the record** (#470). Each pull round now writes one
  line per peer to the journal: an epoch applied, nothing newer, `DENY <event> from <peer>: <reason>` (the
  trail's reason, word for word), or the peer did not answer, with the error class. Each peer's line is
  rate-bounded: it is written when the outcome changes, and the same outcome repeats at most every 15 minutes.
  What the journal does not say:
  - A refused round names only its last DENY. If a round applies an epoch and the heartbeat after it is then
    refused, the line says `DENY sync-heartbeat`, and the new epoch shows up in the next round's line.
  - A taken heartbeat is not reported, and neither is its freshness.
  - Unlock, enrolment and beat-sign answers given to peers are not reported.
  - A DENY that repeats inside the 15-minute window is written once. Repeats are matched with digit runs
    ignored, so a reason that carries a count, a time or a sequence doesn't write a line every round. A DENY
    whose reason differs only in its numbers therefore stays hidden for up to 15 minutes.
  - The journal lines aren't hash-chained or shipped. Anyone who can write the journal can edit or drop
    them. The trail is the evidence.

  For any of these, read the trail. In the three-node fixture, `advance()` prints the puller's trail when a
  node doesn't take an epoch (#469).
- **Collector receipts carry no signed time** (#398), so a stale receipt still verifies. This matters
  for the one-peer recovery witness (#387).
- **A collector that is empty, or lost events it had confirmed, needs the owner**
  ([`AUDIT-COLLECTOR.md`](deploy/baremetal/AUDIT-COLLECTOR.md), 4.3; regalia-kms-l7kx). What that step does not cover:
  - It decides from this host's `.shipped` mark. Whoever can write the state directory can lower or remove the mark, and
    a collector that lost events then looks like one that is only behind.
  - If the daemon fails to write that mark, it neither logs nor counts the failure (regalia-kms-fcu9). Until a later write
    succeeds, the mark says less than the collector confirmed, and a collector that loses just those events also looks like
    one that is only behind.
  - Root on the node holds the client key, so it can send events to an empty collector without the owner.
  - The statement's hour is the node's clock. A host and a collector put back to exactly the signed positions within that
    hour could use it again.
  - Someone who restores the host and the collector to matching points is not detected (POLICY-ANCHOR.md, "Residuals").
  - A host with no membership chain (a lab host) has no such step: configure its collector before its first start.
  - If the client certificate changed, the old one is gone and the collector lost the old stream too, there is no
    procedure.
  - The first difference between two histories is named only if the collector gives receipts. This repository's collector
    gives them only when started with `-receipt-key`.
  - The node's trail shippers (`regalia-audit-ship`) refuse a collector that is behind the trail's own mark and need
    the same owner step ([`AUDIT-COLLECTOR.md`](deploy/baremetal/AUDIT-COLLECTOR.md), 4.4); that mark is the shipper's
    head file, and whoever can write the state directory can lower or remove it, so a collector that lost lines then
    looks like one that is only behind. The head file is validated as the shipper's own for its trail and stream, and
    a corrupt or foreign one stops the shipper with its bytes kept, beside a trail file that holds fewer complete
    lines than its mark (host-side loss, an incident). The owner's signed step is checked against the owner's own copy
    of the membership chain and pinned to the collector's certificate; nothing about the authorization is written to
    the collector or the trail: the signed file is the operator's record, and the collector holds the re-shipped
    lines and, when the shipper's report was admitted, the alarm it raised — the collector may hold no alarm record:
    the report was refused (the collector answered, and wrote nothing), or it failed on the wire or lost its
    answer, and a report without its 204 says nothing — the alarm may be in the collector's log even though the
    shipper reports it unraised; the shipper's error and the collector's alarm log then say what was recorded.
    A step stays good for its hour while the trail's mark is unchanged, so a second rollback to the same
    position within the hour is covered by the same signed file, and leaves no further record than that; a recovery
    that went on advanced the mark, and a step naming the older one is refused. The stop writes a prune hold
    beside the head file (`<head>.held`), and the daily prune removes nothing while it stands, so it cannot take
    the host's only copy of the lines a rolled-back collector no longer holds; the shipper's first successful
    pass removes the hold, and the prune resumes. The hold's publication and the prune's removals stand under
    one lock — the exclusive flock on the head file's parent directory (the shipper's state directory, `0755`),
    opened read-only by both: the shipper takes it around the hold's write and sync, and the prune takes it
    from its hold check through its last unlink and the marker install, re-checking the hold under it
    (trails.py's `_prune_lock`) — so a hold published after a prune's first check either stands when that
    prune re-checks, and the prune removes nothing, or the prune finished its removals before the hold stood.
    A rollback the shipper has not yet seen (before its next pass) is not covered by the hold: a prune that
    runs in that window still works from the receipts as they stand.
    The hold's own writing can fail in its turn (the state directory's file system full or unwritable): the
    stop then retries only the write, on the shipper's pass interval, the metric meanwhile saying the trail is
    stopped, and a run that ends before the hold stands exits 1 — the exit the unit restarts — so a hold that
    can never be written keeps the shipper restarting, stopping again and retrying the hold on every run; the
    prune is not held in the window from the stop until the hold is written.
  - The trail shippers' zero position is the same answer for two states, and no endpoint of the contract tells
    them apart: a hand-over that has not happened (the collector knows nothing for the new certificate) and a
    hand-over that has, with the collector's stream for the site empty (it lost everything, or an empty stream
    file loaded: the collector accepts one). The shipper refuses the pending way in both — shipping would start
    the new certificate's own stream, and a recovery request would have to name a position it cannot prove —
    and raises a distinct alarm at the collector naming the state — once, after the state has been pending
    for an hour, measured from the first time this shipper saw it, kept on disk beside the head file, so a
    restart continues the same hour, and a restart after the alarm raises no second one — the shipper's word
    for what it sent, not a count the collector's log is held to: a report that keeps failing can leave no
    alarm there at all, and a recorded report whose response was lost, or a crash before the record is saved,
    can give a second, so the operator checks both the shipper's error and the collector's alarm log. The
    state: the stream is empty
    at the collector while the head records another client certificate, and the way out needs no owner — if
    the hand-over is pending, run `regalia-audit-ship handover`; if the stream was lost, restore it from the
    collector's backup, or set the head file to this certificate with committed 0, as
    [`AUDIT-COLLECTOR.md`](deploy/baremetal/AUDIT-COLLECTOR.md) 4.4 says. The operator distinguishes the two on
    the collector's host (handovers.jsonl and the alarm log). Closing the gap needs a new endpoint in the
    collector's contract — one that reports the hand-over state — which the reference collector does not serve.

## Single-node deployments

One node is a supported topology beside three nodes (regalia-kms-dx7,
[`docs/design/single-node.md`](docs/design/single-node.md)). Some guarantees do not exist on one node, on purpose.

**Status on `main`: a one-node deployment is built. A newly enrolled node gets its runtime lease once the steps after
enrolment are done, and serves once an audit collector is configured. A replacement does neither yet: it is held until a
restore, and the restore's run end to end has never happened (below). None of this has run on production hardware.** CI runs one node on a
software TPM and a software token (`e2e/one-node.py`): the genesis with its typed acknowledgement, the owner's boot unlock,
serving under a self-issued lease, a planned-outage update, recovery from the owner's chain, and the owner's revocation.

How an installed node comes to serve (regalia-kms-2kmi; the steps are in
[the bare-metal README](deploy/baremetal/README.md#9a-after-enrolment-on-a-single-node-etcd-the-operational-state-and-the-first-lease), section 9a):

- `enrol commit` writes the files etcd starts on: its configuration, the sealed peer key, the certificate and the peer
  bundle. `regalia-etcd.service` starts on them at the next boot;
- the operator writes the daemon's configuration, with `operational_state_endpoint` and its two companion settings. The
  daemon's unit is in `regalia-etcd-client`, so the daemon can open etcd's socket. It watches etcd and writes the two state
  files that a lease request needs;
- with an audit collector configured, the node requests its lease and serves. Without one, it still gets its lease, but
  the daemon is never ready and refuses every operation.

The one-node test runs this chain with the shipped etcd unit and the real daemon, and it fails if one of its steps writes a
file that only the product writes. It is not a whole host: it calls enrolment's etcd step instead of `enrol commit`, and the
top of the test lists what else stands in for a host.

Still missing for the whole profile:

- the run on production hardware, with a real owner card and a timed restore (dx7.13);
- a run of the restore end to end: the daemon judges the raised state epoch against the chain and serves only on the
  state its lease names (regalia-kms-gpg8), but the sequence, a replacement's restore included, has never run;
- operational state in etcd: the daemon records its spends in its own policy journal on the node's disk, not in etcd yet
  (see "The operational state" above);
- the result store's recovery path: the store and identical-retry release are built (`cmd/regalia-kms/main.go`
  installs the store via `CheckResultStorePath` and `SetResultStore` and wires `SetStateEpochSource`;
  `cmd/regalia-kms/serving.go` calls `SetReleaseLeaseReader` in `newCoordinator`; `Coordinator.Execute` in
  `internal/operations/coordinator.go` runs `tryReleaseStoredResult` before policy evaluation). A verified
  non-secret result — the signatures of `sign` and `certificate-sign`, the ciphertext of `wrap`, the envelope of
  `seal-envelope` — is persisted beside the policy journal the moment it is verified, keyed by the reservation's
  match key (object, operation, principal, nonce, payload digest, sequence, purpose, environment, content type;
  the seal's nonce and ciphertext for `seal-envelope`; the wrap's envelope AAD; and the reservation's `ExpiresAt`,
  which is the entry's validity bound), with the reservation's fencing epoch and the state epoch its lease named
  at the read before the commit, under the journal's lock and with its own durability discipline (a temporary file, an
  fsync, a rename, an fsync of the directory): a `pending` marker is written first, then the entry, then the
  durable `created` marker (non-secret, the entry's key facts, nothing of the result, retained past collection;
  legacy markers without `state` are read as `created` and never voidable), surviving refusals and restarts.
  The operations whose result is the secret (`release-secret`, `unwrap`, `key-agreement`) write no entry and no
  marker on any path — the store refuses them by name; an empty result writes neither; a failed write refuses the
  operation (a retryable 503) with the result zeroed and no "success": a known initial `pending`-marker write failure
  records nothing (an ambiguous one may leave it alone); a known entry failure leaves `pending` standing (an ambiguous
  one beside an entry that may stand); a failed `created`-marker rewrite leaves the entry standing (`internal/policy/result_store.go:402-404`). The write is a conditional commit on the
  reservation's state record: under the state's lock it re-checks that no void stands, so a late write from a timed-out
  sign (the executor's goroutine outlives its timeout, `internal/executor/executor.go:63-84`) cannot land beside a
  committed void. What remains unbuilt: a journal void event and void tooling (`FileState.VoidPendingResult` in
  `internal/policy/result_store.go` has no journal record or production caller yet); a production caller for
  expired-result collection (`FileState.CollectExpiredResults` in `internal/policy/result_store.go` has no daemon
  loop or CLI caller yet); a production caller for release-trail verification (`operations.VerifyReleaseTrail` in
  `internal/operations/result_store.go`; `-verify-audit` and preflight still run `audit.VerifyIntegrity` only);
  and the three-node shared-state form in `internal/opstate` (the store is single-node `FileState` only). Where
  the store stands: preflight verifies an existing journal by its path, unlocked; the writer then opens the journal
  relative to its directory without following a final symlink, locks it before its replay, and keeps the directory
  of its successful open for the life of the state. Store reads and writes go through that directory; a later check
  of the configured path can refuse access, never redirect it. The daemon refuses to start with a store when
  `policy_state_path` is not absolute, not clean, or has a symlink in any part, and the store refuses a journal
  with more than one link. The store assumes a stable host filesystem layout: a mount over the state directory or
  another view of it is outside it; moving `.results` during a run can hide earlier writes; each start opens the
  configured directory anew, so moving it between starts can hide earlier entries or stop the start; the
  high-water sidecar uses its name;
- under the implemented release contract, a stored-result release requires live admission, non-expiry, and both the fencing epoch and the state epoch to match the live lease, and a standing
  entry or created marker is never voided: with site fencing on, a lease renewal comes at least every 10 minutes with
  a higher epoch, so a client must ask again at once after a lost answer (after a renewal only the operator's manual
  sequence re-anchor is left); without fencing, only a restore or a take-over ends it;
- activation in the running system: nothing issues or enforces one yet (see "Activation by quorum" above).

Each row marked degraded or not supported has a status entry below the table.

The table is copied from [`docs/single-node-limits.md`](docs/single-node-limits.md), the text the operator
acknowledges at genesis; `tests/test_single_node_limits.py` holds this copy and the README's equal to it.

Every operation, the stateless ones included, is refused unless a reachable audit collector acknowledges its
record, on one node or three alike, and a stateful one earlier still while none is configured
([AUDIT-COLLECTOR.md](deploy/baremetal/AUDIT-COLLECTOR.md), section 4.1).

| Feature or guarantee | 1 node | 3 nodes | Consequence with 1 node |
|---|---|---|---|
| Signing and decryption (stateless operations) | supported | supported | One HSM per node holds the keys either way. Built: the daemon serves signs and decrypts under its runtime lease. |
| Stateful operations (approval spend-once, Cosmos sequence, key state) | degraded | supported | One disk holds the state, with no replica: a lost disk loses the latest spends. Built: the daemon reserves each spend in its own policy journal on that disk, refuses the operation while no audit collector is configured, reconciles the journal against the collector's acknowledged stream at startup, and a snapshot restore raises the state epoch that the daemon judges against the chain: it starts only once the store holds it, and serves only on the state its lease names. Not built: the collector's spend audit that detects a re-spend (a library, no daemon writes it and no running collector runs it), the spends committed to the installed single-member etcd, and a run of the restore end to end, a replacement included: the pieces are in the code, the run is not. |
| Activation (who may serve) | degraded | supported | Built: the manifest's 1-of-1 activation rule and the library that verifies it. Not built, in the running system, for one node and three alike: nothing issues or enforces an activation yet; what gates serving is the runtime lease, below. No second signer can refuse a root-compromised node. |
| Activation after a crash during a grant | degraded | supported | In the built library, a grant whose record cannot be written after the counter's raise stops the node's activations, the same site's renewals included: with 3 nodes a co-signer names the last grant, with one the node stays stopped until the owner restores the floor. Not built: the owner's floor restore, and, in the running system, any activation (above). |
| Runtime lease (a revoked or cut-off node stops within 30 s) | degraded | supported | Built: the node issues its own 30 s lease, bound to its measured boot and its current state, and the daemon serves under it in admission mode single. The daemon judges the state epoch the lease names against the membership chain it verifies, and serves a key operation only while the lease and the state it holds agree: the joined gate is asked before the token, and again after the audit record is acknowledged, and a refusal there withholds the result. Self-issued: nobody outside the node can withhold it. Not built: a run of this gate over a restore end to end (the daemon's half is in the code and tested, the run is not), and the state entries a node or an approver set signs: the daemon's judge knows neither, and refuses them all. |
| Survives the loss of a node | not supported | supported | Inherent to one node; nothing to build. Any node failure, reboot or maintenance is a full outage of the KMS. |
| Survives a site, provider or network-path outage | not supported | supported | Inherent to one site; nothing to build. One site is a single failure domain. |
| Unattended reboot | not supported | supported | Built: the owner's machine is the node's one unlock peer, so every boot needs the owner's card, or the disk recovery key. A power cut means downtime until the owner acts. |
| Theft of a powered-off node | supported | supported | Built: the disk opens only with the owner's contribution (3 nodes: a peer's), so a stolen box does not unlock. |
| Theft of a running node (hot theft) | degraded | supported | Built: no peer stops leasing it: it serves until it loses power or the owner's revocation is imported on that node, so a revocation does not reach a stolen node that is no longer reachable. |
| Root compromise of the node | not supported | degraded | Inherent to one signer; nothing to build. The node is its only signer (3 nodes: no lease without two co-signers). |
| Retiring an old signed boot image | supported | supported | Built: the owner's unlock tool verifies the node's quote and refuses an image the manifest no longer lists (3 nodes: the peers). |
| Revocation | degraded | supported | Built: the owner alone revokes, and revoking or quarantining the only node is typed as a shutdown of the KMS before it is committed. |
| Heartbeats | degraded | supported | Built: the node signs its own heartbeat, one of one, with no peer and no owner co-signature: it proves only the node's own freshness, with no peer bound to stop helping a revoked node. |
| Rolling measured-boot update | degraded | supported | Built: each reboot is a planned outage, refused by the owner's tool without the flag; the owner unlocks the node on the new image, and its state is the retire evidence. |
| Site advance (PCR 12) | degraded | supported | Built: the same planned outage, and the owner judges the new site configuration in the quote its unlock verifies. |
| Rollback protection of the membership (TPM anchor) | supported | supported | Built: the TPM counter and record work on one node. |
| Re-anchor after anchor damage | degraded | supported | Built: from the owner's copy of the chain, cross-checked against the audit collector, instead of two independent nodes. A compromised owner laptop can roll the node back, but not below what the collector saw. A compromised laptop and a compromised collector together are not bounded. |
| Recovery after a total outage | degraded | supported | Built: one owner-attended boot on the node's own disk, and a lost disk or a replacement stays held at every boot until its restore. There is no rest of the cluster to restore from, and anchor damage is the re-anchor row above. |
| Lone-survivor mode, fencing, take-over, rejoin | not supported | supported | Built: nothing to survive or fence: a survivor authorization, a fence, a take-over and a rejoin are each refused, naming the profile. |
| Cross-node detection (fleet alerts, a withheld chain) | not supported | supported | No fleet to compare with. Built in part: two alerts compare the node with the audit collector's witness of its own streams, and they fire only while the monitoring service scrapes the collector, which is a contract with a reference implementation, not a deployed service. |
| Audit trail | supported | supported | Built: every operation, the stateless ones included, is refused unless a reachable audit collector acknowledges its record, and a stateful one earlier still while none is configured. The collector is a contract with a reference implementation in this repository: no production service is chosen or deployed. |
| Operation approvals (m-of-n card holders) | supported | supported | Built: not bound to nodes. An approval names the one node, with no failover. |
| Key backup and restore (DKEK, Shamir) | supported | supported | Built: the encrypted envelope format, whose unit tests open an envelope rewrapped to a new KEK on a second simulated device; and the restore drill, which seals to a real card's KEK and, after the card's wipe, opens the same envelope only once the KEK is restored from its DKEK-wrapped backup, under the same pinned public key. The drill needs a disposable real card, a ceremony checkout and sc-hsm-tool's destructive steps, and runs on the bench, not in CI. Not built: the Shamir-protected KEK material, the production ceremony that restores the KEK into a replacement token, blocked and in conflict with the on-token-origin guard, and a restored node, a replacement included, getting its lease and serving. The design's recovery path, not a working one today. |
| Latency of stateful operations | supported | supported | Built: no majority round trip; the spend goes to the journal on the same disk, faster than 3 nodes. |

Each row marked not supported or degraded is an accepted risk of the one-node profile:

- **Stateful operations (approval spend-once, Cosmos sequence, key state)** (degraded): **accepted** (regalia-kms-dx7), because one disk holds the state, and a restore that raises the state epoch plus detection by the collector is the accepted bound (Q4). Built (dx7.6): single-member etcd on loopback (`etcdconf`, under the single-node profile only) and the epoch-raising restore (`restore.py`: the owner's signed statement names a state epoch above the collector's and its own ledger's, and the daemon starts only once the restored store holds it). Built (dx7.9): the daemon refuses a stateful operation while no audit collector is configured. Enrolment makes etcd's files (regalia-kms-2kmi). Not built: the daemon does not commit its spends to that etcd yet (they are in its own policy journal on the node's disk), the collector's spend audit that detects a re-spend (a library, nothing runs it), and a run of the restore end to end, a replacement included: the daemon judges the raised state epoch against the chain and serves only on the state its lease names (regalia-kms-gpg8), but the sequence has never run.
- **Activation after a crash during a grant** (degraded): **accepted** (regalia-kms-dx7), because a grant record that does not stand cannot prove the last activation epoch on one node (an activation is not bound to its genesis, and no co-signer can name the last grant), so the node fails closed rather than risk granting an epoch twice or overlapping a live lease (#736; the owner's decision of 2026-11-18). Built in dx7.3. Not built: the owner's floor restore (regalia-kms-dx7.24); until it is, a node in that state does not activate again on that TPM, and no tool (recount.py redefines the heartbeat counter, not the activation one) brings it back.
- **Activation (who may serve)** (degraded): **accepted** (regalia-kms-dx7), because with one node there is no second signer to ask. 1-of-1 activation is built in dx7.3 (#736), and `activation.py` collects threshold - 1 co-signatures from the manifest's rule (none here) in dx7.4, but nothing in the running system issues or enforces one yet.
- **Runtime lease (a revoked or cut-off node stops within 30 s)** (degraded): **accepted** (regalia-kms-dx7), because the self-issued lease keeps every binding but the outside vouch. Built (dx7.3): the node issues its own lease (`issue_self` in `lease.py`), under the single-node profile only, and the daemon serves under it in admission mode `single`. Built (regalia-kms-gpg8): the daemon judges the state epoch the lease names against the membership chain it verifies, and serves a key operation only while the lease and the state agree, asked before the token and again after the audit record is acknowledged. The other two modes, `lease` and `recovery`, are refused under this profile. Built (regalia-kms-2kmi, above): enrolment makes etcd's files and the daemon writes the two state files, so an installed node gets this lease. Not run on production hardware (dx7.13), and the gate's run over a restore has never run (above).
- **Survives the loss of a node** (not supported): **accepted** (regalia-kms-dx7), because inherent to one node: nothing to build.
- **Survives a site, provider or network-path outage** (not supported): **accepted** (regalia-kms-dx7), because inherent to one site: nothing to build.
- **Unattended reboot** (not supported): **accepted** (regalia-kms-dx7), because the price of keeping theft resistance and image retirement (Q1). The owner unlock is built (dx7.5): the owner's machine is the one unlock peer (`owner.py unlock`, the response signed by an owner key the single-node boot configuration holds), and enrolment makes one owner path beside the recovery keyslot. The boot mesh with the owner as its only WireGuard peer is built too (dx7.6, `bootnet.py`). Not measured: the run with a real owner card (dx7.13).
- **Theft of a running node (hot theft)** (degraded): **accepted** (regalia-kms-dx7), because a server is normally powered off to be moved, and then the owner unlock holds (Q7). Owner-only revocation is built in dx7.4, and the owner unlock in dx7.5.
- **Root compromise of the node** (not supported): **accepted** (regalia-kms-dx7), because inherent to one signer: nothing to build.
- **Revocation** (degraded): **accepted** (regalia-kms-dx7), because the owner is the only other party. Built in dx7.4: the owner alone revokes (`revoke.py export`, then `import`), and a revocation of the only node is said to be a shutdown of the KMS, is committed only once the phrase `shut down the KMS on <node>` is typed at the console, and is recorded with that phrase in the sync trail.
- **Heartbeats** (degraded): **accepted** (regalia-kms-dx7), because there is no peer for a heartbeat to bound (Q2). Built in dx7.4: `beat.py` collects threshold - 1 co-signatures from `heartbeat_signers`, so the node signs its own heartbeat on its NV sequence counter, and `owner.py beat` is refused (dx7.1).
- **Rolling measured-boot update** (degraded): **accepted** (regalia-kms-dx7), because no peer can keep serving during the reboot. Built (dx7.8): `--planned-outage` on `rollout may-reboot` and `update apply`, and the retire evidence from the owner's tool (`owner.py attest-booted`). The runbook is in [`KERNEL-UPDATE.md`](KERNEL-UPDATE.md). Not measured on production hardware (dx7.13).
- **Site advance (PCR 12)** (degraded): **accepted** (regalia-kms-dx7), because as the rolling update. Built (dx7.8): it is the same planned outage, and the owner's unlock tool refuses a PCR 12 that the manifest no longer lists. Unit-tested only: the one-node CI run does no site advance.
- **Re-anchor after anchor damage** (degraded): **accepted** (regalia-kms-dx7), because a new genesis for every damaged NV index would rotate K_A for a fault, not an attack (Q5). Built (dx7.7): `reanchor --owner-chain` takes the owner's chain alone, with a statement the owner signs that names the epoch the collector has seen. Unit-tested only: the one-node CI run does `recover` from the owner's chain and `recount` from the owner's signed statement, not `reanchor`.
- **Recovery after a total outage** (degraded): **accepted** (regalia-kms-dx7), because every boot of one node is attended anyway. The owner unlock is built (dx7.5), and so is recovery from the owner's chain (dx7.7: `recover apply --owner-chain` and `recount --owner-statement`, in [`MEMBERSHIP-RECOVERY.md`](deploy/baremetal/MEMBERSHIP-RECOVERY.md)).
- **Lone-survivor mode, fencing, take-over, rejoin** (not supported): **accepted** (regalia-kms-dx7), because nothing to survive or fence. Built: `survivor.py` refuses a node that counts alone (regalia-4rt), and a survivor authorization, `owner.py fence`, a take-over and a rejoin are each refused, naming the profile (dx7.3).
- **Cross-node detection (fleet alerts, a withheld chain)** (not supported): **accepted** (regalia-kms-dx7), because no fleet to compare with. Built (dx7.9): the alerts that replace it, `RegaliaMembershipBehindCollector` and `RegaliaAnchorBehindCollector`, compare the node with the audit collector. They work only if the monitoring service scrapes the collector ([`MONITORING.md`](deploy/baremetal/MONITORING.md), section 4.1).

## Products on the roadmap

- **No OpenBao plugin** ([`OPENBAO-COMPATIBILITY.md`](OPENBAO-COMPATIBILITY.md)).
- **No release-signing tool for the card-held release key** (planned).
- **No Kubernetes KMS provider** (planned).

## The PIN import key's certification (#702)

- `seal-hsm-pin.sh --init-import-key` opens the verifier's credential to the
  EK and AK, makes the import key and has the AK certify it; `deploy/baremetal/importkey.py verify` checks the
  certification with no TPM. Commissioning verifies the proof in
  `host.pin_import_key_certification` against the independently kept current challenge and the intake EK Name.
  `e2e/import-key-certify-swtpm.sh`, `e2e/import-key-certify-mutants.sh`. No physical TPM has run it.
- Not enforced by the ceremony yet: regalia-ceremony step 0 still checks the hand-copied fingerprint only. Its
  refusal of a missing or failing certification is regalia-ceremony#182's next round.
- The EK's manufacturer chain is not checked here: `--ek-name` is the intake record (#65 PoC 5.2), trusted.
- `--init-import-key` requires the EK, a noDA AK and a credential from the verifier. A legacy AK requires
  fresh enrolment through the approved replacement process. An existing uncertified import key requires
  `--init-import-key --replace-import-key` with the verifier's credential.
- Commissioning requires evidence v2 with the certification and challenge. Staging must rerun commissioning
  and capture and sign fresh v2 evidence. The software TPM lockout test requires zero dictionary-attack
  increments through commissioning, power cuts and later imports.

## Tests

- `moved_by_sync` (the sync round that moved a node to an epoch) cannot see how many envelopes a round received:
  trail events don't carry it. A node moved other than by its sync, right after a no-op round from the same peer,
  would be credited to that peer. In the scenarios only the seed is moved otherwise, and it is never asked (#393).
- `audit_complete` judges each trail at a snapshot taken when it is called. Lines written after it are checked only
  if the collector already holds them, so a scenario must call it after the events it names (#393, #409).
- The initrd builds verify every package against snapshot.debian.org, and one dropped connection fails the whole
  build: `debverify` doesn't retry a fetch. That fails closed, but it turned main red once (8eb35a6) with no code
  at fault. Retrying fetch errors only, never a verification failure, is #425.
- three-node-wan (#432, the owner's ~500 km requirement) measures **today's** services across a WAN: about 100 ms round
  trip with jitter and 0.5% loss (netem, 50 ms ± 15 ms each way), with leases, sync, failover by a full cut, and an
  epoch. It does not yet measure the multi-active design (short per-node leases, majority commits, stateless signing
  staying local, a leader election under jitter). Those steps are planned on #432 and wait for the design. The
  namespaces share one kernel clock, so clock skew between distant sites isn't tested here. The links are
  symmetric with uncorrelated jitter, not a real WAN's asymmetric routes, bursts or bandwidth limits.
- three-node-outage's step 5 (a node without authenticated time signs nothing) allows **one** signature in flight
  across the switch: a's Proposer reads the authenticated time once per step, so a signature it began before the
  read saw the switch is legitimate. The check is by position in a's trail: after a's first refusal for want of time,
  no signature as proposer or co-signer, and at most one between the switch and that refusal.
