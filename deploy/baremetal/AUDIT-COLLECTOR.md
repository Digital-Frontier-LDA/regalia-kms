# The external audit collector

Every node keeps its audit trails on its own disk, and each trail is shipped, line by line as it is written, to an
**audit collector outside the three servers**: a service the owner chooses (#351; owner's decision of 2026-10-04).
A compromised server can then still lie about what it does next, but it cannot erase or rewrite what it has
already recorded: the collector holds a copy, chained, and refuses anything that does not continue it.

This document is the contract that service must meet. `regalia-audit-ship conformance` checks a candidate against
it (section 5), and CI checks this repository's own `regalia-audit-collector` against the same contract, as the
reference implementation. The monitoring service has its companion document, [MONITORING.md](MONITORING.md), with the
same sections.

## 1. What the external service must provide

**Transport.** HTTPS over mutual TLS 1.3, at one origin, `https://host[:port]`, with no path.
- Its server certificate chains to a CA the owner gives the nodes (`collector-ca.pem`).
- The hand-off: the owner gives the service the CA the nodes' client certificates come from. It verifies each
  node's client certificate against it, and refuses a connection without one before any request is read.
- A client is identified by the SHA-256 of its certificate's DER ("identity"). Streams are keyed by identity plus
  the `X-Regalia-Site` header: `<site>.<trail>`, matching `[A-Za-z0-9._-]{1,64}`.

**Endpoints.** These are the only ones a node uses (`internal/audit/httpsink.go`):

| Request | Answer | Meaning |
|---|---|---|
| `HEAD /v1/health/ready` | `204` | ready to commit |
| `POST /v1/events` (one event, JSON, ≤ 64 KiB, `X-Regalia-Site`) | `204` with `X-Regalia-Audit-Hash: <the event's hash>` | committed **durably** before the answer |
| `GET /v1/stream-position` (`X-Regalia-Site`) | `200 {"sequence": n, "hash": "sha256:…"}` | the committed head of the caller's own stream |
| `GET /v1/receipt?sequence=n` (`X-Regalia-Site`) | `200 {"sequence", "event_hash", "line_sha256", "line_chain", "signature"}` | a signed receipt (below) |
| `POST /v1/alarms` (`{"sequence", "hash", "reason"}`) | `204` | a node reports its own trail no longer holds what was committed |
| `POST /v1/handover` | `204` | a node's client certificate rotated; its streams continue under the new one (#291) |

**The chain rules, which are the point of the service.**
- An event's `hash` must bind its content, and its `previous_hash` must be the committed hash before it.
- **The same event sent again** at a committed sequence is acknowledged, not appended: the node's ack was lost
  and it retries.
- **A different event at a committed sequence** (a rewrite) is refused, as is **an event out of order** (a gap),
  and the head does not move. It SHOULD also keep each refusal as an alarm for its operator; conformance cannot
  verify that, since the contract has no endpoint that reads alarms back.
- It never deletes or rewrites what it committed. There is no endpoint that returns events, only positions.
- **It accepts every field of an event, including optional ones it has not seen before.** The KMS daemon's
  `authorized` record carries two optional fields, `policy_sequence` and `policy_hash`: the policy spend journal's
  head, which the KMS checks against this service's committed head at startup ([POLICY-ANCHOR.md](../../POLICY-ANCHOR.md)).
  A service that refuses an event because of a field it does not know refuses every allowed KMS operation.

**Signed receipts.** Each receipt is Ed25519 over the bytes `ReceiptPreimage`, one field a line:

    regalia.collector.receipt/v1
    <identity>
    <site>
    <sequence>
    <event hash>
    <line sha256>
    <line chain>

- `line chain` is the running digest of every trail line up to this one: `LineChain`, SHA-256 over the previous
  digest's 32 bytes and the line hash's 32 bytes, from 32 zero bytes.
- A receipt is given only for the caller's own stream, and only for a position it holds.
- Its signing key is the service's alone. Its public key, 64 hex, is pinned on every node. The pin is a set, so
  the key can rotate: pin the new key beside the old, then drop the old.

## 2. What each node gives it

- One stream per trail: `<site>.sync`, `<site>.admission`, `<site>.enrol`, `<site>.time` and the operator tools'
  trails (deploy/baremetal/trails.py's registry). Each is shipped by its own `regalia-audit-ship@<trail>`.
- Each trail line is sent as one event, whose detail names the line's SHA-256 (format `regalia.trail/…`). Content
  that carries a key, or is too long, is withheld and only its hash is sent (`internal/audit/trail.go`).
- About one request per new line, a position read every pass (30 s), and a receipt request per archive before it
  is pruned.
- An alarm when a node finds its own trail cut short, rewritten or removed. That shipper then stops (exit 3) and
  is not restarted until an operator looks.

## 3. Configuration on the node

All of it lives under `/etc/regalia/audit-ship/` and `/etc/regalia/audit-ship.env`. No collector host is built in.

| File | Holds |
|---|---|
| `/etc/regalia/audit-ship.env` | `COLLECTOR=https://host[:port]`, `SITE=<site>` |
| `/etc/regalia/audit-ship` | the directory the other rows live in (0755 root:root) |
| `client.crt` | this node's client certificate (0644 root:regalia-audit-ship: a certificate is public, and `regalia-audit-prune@` reads it as the trail's owner with no capability) |
| `client.key` | this node's client key (0640 root:regalia-audit-ship) |
| `collector-ca.pem` | the CA the collector's server certificate must chain to (0644 root:regalia-audit-ship) |
| `collector-receipt.pub` | the pinned receipt key(s), one 64-hex Ed25519 public key a line, `#` comments (0644 root:regalia-audit-ship: prune reads it without capabilities) |

- Before every start, each `regalia-audit-ship@<trail>` runs `regalia-audit-ship check`. That validates all of
  it together: the https origin (no path, query, fragment or user), the site, the certificate and key as a pair
  valid now, a usable CA, and at least one well-formed receipt key. A broken configuration fails the start by
  name.
- **On an update that brings this check, install `collector-receipt.pub` first, then the new unit.** Without the
  pin, every shipper refuses to start, by name, until it is there.
- **On an update that brings the modes this table names:** on a host where the operator installed the files
  earlier, set `client.crt`, `collector-ca.pem` and `collector-receipt.pub` to 0644 (and the directory to 0755)
  before the next prune run: until then `regalia-audit-prune@sync` and `regalia-audit-prune@admission` fail
  (exit 2), unable to read the certificate their command line is given, and their trails keep growing.
- **On an update that brings the policy position (epic #40 `.1.2`), upgrade the collector before the KMS.**
  `regalia-audit-collector` decodes events strictly, so one older than this change refuses the KMS's
  `authorized` record with the new fields, and no allowed operation is served. For an external service, confirm
  it accepts them first (section 1). Then upgrade the KMS daemon. From then on, the KMS refuses to start while
  the collector cannot be reached at startup (`audit collector unreachable at open`), and there is no flag that
  skips this. Restore the collector's reachability and restart the KMS ([POLICY-ANCHOR.md](../../POLICY-ANCHOR.md),
  "Operator recovery").
- `regalia-audit-ship check … -probe -trail sync` also reaches the collector, read-only (readiness and each named
  stream's head), and says which step failed: unreachable, a certificate not from the CA given, or this client
  refused.

## 4. Failure behaviour and alerts

This section has four parts. An outage does two different things: the KMS daemon refuses to work (4.1), and the
node's trails wait (4.2). A collector that lost events, or never had them, needs the owner: the daemon's, at its
start (4.3), and the trail shippers', whenever they run (4.4).

### 4.1 The KMS daemon: no acknowledgement, no operation

The daemon ships its own audit journal (`audit_sink_url` in its configuration). Every operation its policy allows
writes an `authorized` record that the collector must acknowledge before the token is used, and a `success` record
it must acknowledge before the output is returned. That holds for every operation, stateless ones (plain sign,
unwrap, certificate-sign) included, with one node or with several. There is no setting that turns it off.

| Collector | Daemon start | Allowed operations | Their audit events |
|---|---|---|---|
| none configured | it starts, but is never ready | all refused | in the local journal only, queued for nobody |
| configured, unreachable | it refuses to start (`audit collector unreachable at open`) | a daemon already running refuses all of them | in the local journal, and queued |
| reachable again, and it lost nothing | it starts; `regalia-kms.service` tries again every 5 seconds | served again, with no restart of a running daemon | the queued ones ship first, in order. The time between attempts grows to 30 seconds, so allow for that. A start that finds the collector behind adds one `collector-behind` record |
| reachable, but empty or without events it had confirmed | it refuses to start, until the owner step (4.3) | a daemon already running refuses all of them: its next event does not follow the collector's last one | in the local journal, and queued |

- **The refusal** is `DEPENDENCY_UNAVAILABLE` (503, retryable). It normally comes after policy reserved the request's
  nonce and quota, and they stay spent, so retry with a new nonce. A refused Cosmos signature has spent its account
  sequence too: [COSMOS-SUPPORT.md](../../COSMOS-SUPPORT.md), "Procedure: Cosmos sequence recovery". During a long
  outage a refusal can take 30 seconds or more, because it waits for the next attempt to reach the collector and
  overlapping requests wait one after another, so clients need their own timeout.
- **Single-node, none configured: some refusals come earlier.** A stateful operation (wrap, key-agreement,
  release-secret, seal-envelope) is refused before policy, so it spends nothing, and is recorded as
  `collector-not-configured`. A sign that carries a Cosmos transaction (content type
  `application/vnd.cosmos.tx+protobuf`, the one content type a Cosmos policy signs) is refused the same way,
  because it would reserve the account sequence. Plain sign, unwrap and certificate-sign pass this check and are
  refused at the `authorized` record.
- **Lost during an operation.** If the collector stops answering after the `authorized` record, the token may have
  been used. The output is discarded and the caller gets the same 503.
- **Configure the collector before the daemon's first start.** A daemon whose journal holds events refuses to start
  against a collector that holds none of them (`collector holds nothing for this stream`): it cannot tell that from a
  collector that lost its data. Two ordinary histories lead there: a collector configured after the daemon ran
  without one, and a daemon restarted after an outage that began before the collector had acknowledged its first
  event. The owner can lift that refusal (4.3). A lab host with no membership chain has no owner key to check, so
  there it cannot be lifted: start a new audit journal and keep the old one.
- **Alerts** (`deploy/monitoring/regalia-kms.rules.yml`), from the daemon's own metrics, while events wait:
  `RegaliaAuditBacklogGrowing`, `RegaliaAuditOldestUnshippedStale` and `RegaliaAuditShipperStuck`. With no collector
  configured nothing waits, so none of them fires: `regalia_audit_shipping_configured` is 0 and the daemon is not
  ready.

### 4.2 The node's trails

- **Unreachable.** The shipper retries each pass. The trail's writer is never slowed or blocked: the shipper only
  reads the trail file, and a trail rotates into archives (bounded) that are pruned only with a receipt.
- **Behind its own mark.** The shipper records the last line the collector confirmed (its head file, beside the
  prune marker of a pruned trail). A collector that stands behind that record has lost lines it confirmed: it was
  rolled back, or replaced by an older copy. The shipper refuses to re-ship to it, raises an alarm at the
  collector, and exits 3, which the unit does not restart. Only the owner's signed step, naming the position the
  collector stands at, lets it go on (4.4).
- **Alerts** (`deploy/monitoring/regalia-node.rules.yml`), from the shipper's metrics:
  - `RegaliaAuditTrailBehind`: lines not committed for 15 minutes.
  - `RegaliaAuditTrailNeverShipped`: a backlog that has never shipped.
  - `RegaliaAuditTrailTampered`: a trail that no longer holds what was committed. This pages.
  - `RegaliaAuditShipMetricsStale`: the shipper itself not running.
  - `RegaliaAuditShipMetricsMissing`: a trail of the registry whose shipper never wrote its metrics (not enabled,
    or `trails.py exec-ship` refused its path, #580): the trail is not shipping at all.
- **No receipt, no prune.** An archive is removed only with the collector's signed receipt for its last line,
  verified against the pinned key(s), for this node's identity and stream, and with the line chain recomputed
  over the archive (`trails.py prune`). A collector that is down or does not sign means trails grow; nothing is
  lost.
- **Single-node: the collector is the floor.** The collector's own `/metrics` endpoint (scraped by the
  monitoring service, job `regalia-collector`) is the reference the single-node behind rules compare against
  (MONITORING.md, section 4.1). A collector that answers the node but is not being scraped refuses nothing: it is the
  blind state `RegaliaCollectorEpochMissing` / `RegaliaCollectorAnchorEpochMissing`. A witness stream the collector
  cannot read through its committed size withholds that trail's epoch and is named by
  `RegaliaCollectorWitnessUnreadable`; the collector's log line ("witness stream <path> is unreadable through its
  committed size") names the file and the error. Restore the stream from the collector's backup.

### 4.3 The daemon refuses to start: a collector that is empty, or lost events

The daemon compares its journal with the collector at every start. **N** is the journal's last event, **M** the last
event a collector acknowledged (the journal's `.shipped` mark), **C** the collector's last event.

| The refusal says | It means | What to do |
|---|---|---|
| `collector holds nothing for this stream` | C = 0: a new collector, or one that lost everything | the owner step, below |
| `a mark ahead of the collector` | C < M: the collector lost events it had confirmed, or the mark was forged | the owner step, below |
| `the client certificate changed` | the daemon has a new certificate and the collector still files its events under the old one | the hand-over, below. **Never the owner step** |
| `a collector recovery was authorized at event … and is not finished` | the owner step was interrupted | step 5 again, with the same file. If the refusal also says `it lost events again`, that file no longer finishes it: the owner step again, from step 2 |
| `does not match what this site already shipped` | the two hold different histories. It names the first difference, if the collector gives receipts | an incident: nothing is sent, and no statement lifts it |
| `the host holds less history than it already shipped` | C > N: this host's journal is the older one | an incident: find the journal that was replaced |

Where the collector lost confirmed events, or the certificate changed, the daemon also raises an alarm at the collector. It
raises none for an interrupted owner step that the same file can still finish: the owner signed for that loss.

**The certificate changed.** The daemon ships under its own TLS certificate (`tls_certificate_path`), so a renewed one needs
the same hand-over as the shippers' ([README.md](README.md), "Rotating the audit client certificate"), before the daemon
starts with it. Use one of:
- `regalia-audit-ship handover`, with the old certificate and its key. The old certificate must not have expired, and its key
  must be ECDSA or Ed25519.
- If that is not possible: `regalia-audit-collector handover -state … -old <fingerprint> -new <fingerprint> -reason …` on the
  collector's host, with the collector stopped. An external service has no such command in this contract: its operator
  must do the same another way.

Then start the daemon. If the collector has also lost the old stream, do the owner step with the old certificate first, then
the hand-over.

**The owner step.** You need the owner, one of the owner's approval cards, its PIN, and the owner's own copy of the membership
chain. The statement is good for one hour, one collector and one position.

1. **On the node's console, stop the daemon.** Otherwise systemd starts it again every 5 seconds:

       systemctl stop regalia-kms

2. **Write the request**, as the daemon's own user. It sends no event:

       runuser -u regalia-kms -- /usr/sbin/regalia-kms -config /etc/regalia-kms/config.json \
           -collector-recovery-request /var/lib/regalia-kms/collector-request.json

   Any other user is refused, root included: the daemon could not read the files root would leave.
3. **The owner asks the collector's operator**, by another route than the node:
   - What is the fingerprint of the collector's certificate? It must be the request's `collector_cert_sha256`.
   - Which streams does it hold for this site, **under any certificate**, and what is the last sequence and hash of each?
   - What was lost, or restored from which backup?
   - What is in its alarm log?

   **If any stream reaches a higher sequence than the request's `journal_sequence`, stop.** This host's journal is then
   the one that was rolled back.
4. **On the owner's machine, never on a node, the owner signs:**

       python3 -Es -m deploy.baremetal.owner sign-collector-recovery --chain CHAIN.json --root-key ROOT \
           --request collector-request.json --out collector-signed.json --module … --serial … --key-id …

   It checks the request against the owner's chain and shows every field, C and M side by side. The owner types the line it
   prints. It then refuses a card whose key is not one of the manifest's `owner_keys`, before it asks for the PIN.
5. **Back on the node, within the hour**, with the signed file where `regalia-kms` can read it:

       runuser -u regalia-kms -- /usr/sbin/regalia-kms -config /etc/regalia-kms/config.json \
           -recover-collector /var/lib/regalia-kms/collector-signed.json

   It checks everything again, records the statement in the journal (`collector-recovery-authorized`), sends every missing
   event in order, and records the end (`collector-recovered`).
6. **Start the daemon:** `systemctl start regalia-kms`. Remove the two files.

**What step 5 prints when it stops:**
- `collector recovery REFUSED, nothing was sent`: the collector has not changed, and normally the journal has not either. If
  the hour passed, or the collector, its certificate or the manifest changed, go back to step 2. If the error is about
  writing the audit record (`audit record collector-recovery-authorized`), fix the cause and run step 5 again with the same
  file. If that error says `audit event is already durable`, the statement is recorded, and the hour no longer matters.
  Otherwise it may be recorded or not: the next run goes on with it, or records it if the hour has not passed. If the next
  run refuses with `local journal`, the journal itself is damaged, for example by a record written only in part, and this
  procedure does not repair it.
- `collector recovery NOT FINISHED`: the statement is recorded and the sending stopped. Run step 5 again with the same
  file, also after the hour. The daemon does not start until it has finished, whatever else is recorded meanwhile. If only
  the last record, `collector-recovered`, was not sent, starting the daemon is enough. If the file is lost, its content is
  in the journal's last `collector-recovery-authorized` event, under `detail`. If the collector's certificate or the
  manifest has changed since, go back to step 2: the first record stays, and a second one follows it.
- `it lost events again`, after either label: the collector lost events after the owner signed. The signed file does not
  cover that, also when its recovery had finished. Go back to step 2, and ask the operator again.

No event is dropped or rewritten in any of this. The collector's own copy then holds the owner's statement and signature, so
an auditor can check them against the membership chain.

### 4.4 The trail's shipper stops: a collector behind the trail's own mark

Each trail's shipper records, in its head file, the last line the collector confirmed (a pruned trail's prune
marker says the same for the pruned lines). A collector that stands behind that record has lost lines it confirmed:
it was rolled back, or replaced by an older copy. The shipper refuses to re-ship to it, raises an alarm at the
collector, and stops: `regalia-audit-ship@<trail>` exits 3, which the unit does not restart, and a manual start
repeats the same refusal. The stop also holds the trail's prune: the shipper writes a hold file beside its head
file (`<head>.held`), and the daily prune (`regalia-audit-prune@<trail>.timer`, `trails.py prune`) removes
nothing while the hold stands — the shipper's first successful pass removes the hold, and the prune resumes.
The hold's publication and the prune's removals stand under one lock — the exclusive `flock` on the head
file's parent directory (the shipper's state directory, `0755`), opened read-only by both: the shipper takes
it around the hold's write and sync, and the prune takes it from its hold check through its last unlink and
the marker install, re-checking the hold under it (`trails.py`'s `_prune_lock`) — so a hold published after a
prune's first check either stands when that prune re-checks, and the prune removes nothing, or the prune
finished its removals before the hold stood.
Only the owner lifts it, the way the daemon's journal does (4.3): one signed statement,
for one trail, one collector, one position and one hour. Nothing is dropped or rewritten: the re-ship sends every
line after the named position, in order.

**What is recorded, and what is not.** The statement is not written to the trail and not sent to the collector:
it is the signed file the operator carries between the steps, and its signature is checked against the owner's
own copy of the membership chain. What the collector then holds is the re-shipped lines (the stream is unbroken
from the named position on) and, when the shipper's report was admitted, the alarm the shipper raised when it
first refused, which is durable in the collector's alarm log and independent of the stream. The collector may
hold no such alarm: the collector refused it — a client past its share of reported alarms within its window
is answered 429, its later reports with nothing written — and a refusal is an answer, so in that case it
holds none. The report may also have failed on the wire, or the collector may have recorded it and lost the
answer: a report without its 204 says nothing about what the collector wrote, and the alarm may be in its
log even though the shipper reports it unraised. The shipper stops either way, and its error —
`the alarm could not be raised at the collector` — names the outcome as unknown: the operator checks both
sides, the shipper's error and the collector's alarm log, for what was recorded. The head file's mark never
lowers: a pass that would
write it below the mark is refused, so the re-ship is bounded by the lines the owner signed for. The same step
stays valid until its hour runs out, while the trail's mark is unchanged: a second rollback to that same
position within the hour is covered by the same signed file, and leaves no further record than that. The mark
is what the step was signed under: a recovery that went on advances it (the pass writes the head file where the
collector stands now), and a step that names the older mark is then refused, whatever the hour — `the step was
signed under the trail's mark N, which is now M: make a new request`.

| The refusal says | It means | What to do |
|---|---|---|
| `it lost lines it confirmed, and the owner's step is needed` | the collector stands behind the trail's own mark | the owner step, below |
| `names the collector at line N, and it committed M` | the collector does not stand where the owner said it did | ask the operator what moved; the owner step again, from step 2 |
| `the step names the stream …` / `signed under the trail's mark …` / `no longer in force` | the file is for another trail, or is stale | the right file, or a new request (step 2) |
| `its own mark records line N as confirmed, but the file holds only M complete lines` | the host's trail lost lines its mark records as confirmed | an incident: the owner step cannot cover host loss; find the lines |
| `the trail's head file is corrupt` | the head file is not one the shipper wrote | an incident on the host: the shipper is stopped, and the file is kept for looking at |

**An empty stream after a hand-over reads as a pending one, and the shipper says so out loud.** When the
trail's head file still records another client certificate and the collector answers this one with position
zero, the shipper cannot ship — its `hand-over pending` refusal — and it cannot write a recovery request
either, which would have to name a position it cannot prove. It waits, refusing on every pass, and after the
state has been pending for an hour it raises a distinct alarm at the collector — once, on the same path as
the collector-behind alarm. The hour runs from the first time this shipper saw the state, and that first
seen is kept on disk beside the head file, so a shipper that restarts often continues the same hour; a
restart after the alarm raises no second one — the record on disk says the alarm went and was recorded —
and a report that failed is raised again on later passes until it is recorded. The alarm names the state and the way out, and neither needs the owner: the stream is
empty at the collector while the head records another client certificate, so if the hand-over is pending,
run `regalia-audit-ship handover`; if the collector lost the stream, restore it from the collector's
backup, or, having verified that on the collector's host, set the trail's head file to this certificate with
`committed` 0. A zero position has those two readings because the contract (section 1) reports positions
only — no endpoint reports the hand-over state — so the shipper refuses the pending way in both, and
closing the gap needs a new endpoint in the collector's contract. The alarm is meant to reach the
collector's log even when nobody has looked at the shipper's error, but a report that keeps failing can
leave no alarm in that log at all, and a recorded report whose response was lost — or a crash before the
record is saved — can give a second one: the operator checks both the shipper's error and the collector's
alarm log for what was recorded.
- **The hand-over is not recorded** — on the collector's host, by another route than the node: `handovers.jsonl`
  holds no line for this certificate, and the alarm log names no record for it. Make it: 4.3, "The
  certificate changed." The shipper then reads the line's first identity's streams and goes on its own. If
  the old certificate has no stream file at all there, the hand-over is refused (it has nothing to hand
  over): restore the collector's state from its backup first. An empty stream file is still a stream: the
  hand-over is accepted, and the next branch applies.
- **The hand-over is recorded, and the stream for this site is empty or lost:** if a backup of the collector's
  state holds the stream, restore it, and compare the restored position with the mark — and with the trail's
  own complete lines, which the mark records but does not measure: at the mark or past it, with the trail
  still holding the lines, the shipper goes on its own. A restored collector past the trail's actual length
  (the trail holds five complete lines, the collector eight) is host-side loss, not a collector behind the
  mark: the shipper stops with the alarm that the file holds fewer complete lines than the collector
  committed (internal/audit/trail.go:449-450), and the missing lines are to be found, not shipped over.
  Nonzero and below the mark, the shipper still refuses, the collector standing behind the trail's own mark,
  so take the owner step below, provided the trail still holds the lines.
  If there is no backup, the collector truly holds nothing for this certificate: having verified that on
  the collector's host, set the trail's head file to this certificate with `committed` 0 (the state the
  collector actually holds for it), and start the shipper. It re-ships the whole trail, the collector files
  the lines under the handed-over stream, and the head file advances again. That works only while the trail
  still holds its first line: a trail with a prune marker stops instead, with the alarm that lines were
  removed before they shipped, and then only the collector's backup restores the stream. The owner's step cannot cover this
  state today: the request path refuses the zero position it would have to name, and a step for a zero position
  would not distinguish the state from a pending hand-over.

**The owner step.** You need the owner, one of the owner's approval cards, its PIN, and the owner's own copy of the
membership chain. The statement is good for one hour, one trail and one position.

1. **The shipper is already stopped** (it exits 3 and the unit does not restart it). Leave it stopped: starting it
   again repeats the refusal. **Stop the trail's prune timer and a run of the prune already going**
   (`systemctl stop regalia-audit-prune@<trail>.timer regalia-audit-prune@<trail>.service`) while you act: the
   hold file covers the stops the shipper has seen, and a rollback before its next pass is not among them
   (LIMITATIONS.md) — the timer stopped, no prune starts while the recovery is open, and the one that was
   running is stood down with it: `systemctl is-active regalia-audit-prune@<trail>.timer regalia-audit-prune@<trail>.service`
   says `inactive` for both, and no prune runs while the recovery is open.
2. **Write the request**, as the shipper's own user, through the trail's reader group. It sends no event.
   The trail in the commands below is `sync`, the example: substitute the affected trail wherever `sync`
   stands — its reader group in `-G`, its head path in `-head` (and in the request's and signed file's
   names), and its unit instances in step 6's starts.

       runuser -u regalia-audit-ship -g regalia-audit-ship -G regalia-audit-sync -- python3 -Es /usr/lib/regalia-kms/deploy/baremetal/trails.py exec-ship sync \
           -- -collector https://collector.example:8443 -site sitea \
           -tls-cert /etc/regalia/audit-ship/client.crt -tls-key /etc/regalia/audit-ship/client.key \
           -server-ca /etc/regalia/audit-ship/collector-ca.pem -head /var/lib/regalia-audit-ship/sync.head.json \
           -node-id <this host's node ID> -membership-chain /var/lib/regalia-sync/chain.json \
           -trail-recovery-request /var/lib/regalia-audit-ship/sync-request.json

   `trails.py exec-ship` resolves the trail's path from its registry, as the unit does; the collector and the site
   are the unit's own, in `/etc/regalia/audit-ship.env`. The group is the trail's reader group, the unit's own
   (`regalia-audit-ship@sync.service.d/reader.conf`): `regalia-audit-sync` for sync, `regalia-audit` for the
   operator tools' trails. The trails are 0640, and the shipper's user reads them through that group. `-g`
   keeps the shipper's own primary group: with only `-G`, `runuser` takes the first supplementary group as the
   primary, and the user cannot read its `client.key` (0640 root:regalia-audit-ship), and fails before writing
   the request. If the collector is not behind the mark, it writes nothing and says so.
3. **The owner asks the collector's operator**, by another route than the node:
   - What is the fingerprint of the collector's certificate? It must be the request's `collector_cert_sha256`.
   - Which streams does it hold for this site, **under any certificate**, and what is the last sequence and hash of
     each?
   - What was lost, or restored from which backup?
   - What is in its alarm log?

   **If this trail's stream reaches a higher sequence than the request's mark, stop.** This host's record is then
   the one that was rolled back.
4. **On the owner's machine, never on a node, the owner signs:**

       python3 -Es -m deploy.baremetal.owner sign-trail-recovery --chain CHAIN.json --root-key ROOT \
           --request sync-request.json --out sync-signed.json --module … --serial … --key-id …

   It checks the request against the owner's chain and shows the mark and the position side by side. The owner types
   the line it prints, which names the site, the node, the trail and the position. It then refuses a card whose key
   is not one of the manifest's `owner_keys`, before it asks for the PIN.
5. **Back on the node, within the hour**, with the signed file where `regalia-audit-ship` can read it: the same
   command as step 2, with `-owner-step /var/lib/regalia-audit-ship/sync-signed.json` in place of
   `-trail-recovery-request …`. It checks the statement again (the signature under the manifest's owner keys, the
   standing, the hour), and pins the collector to the certificate the step names: a collector that has since
   presented another certificate cannot answer the pass. It then ships every line the collector lacks, from the
   named position. It is one pass. If it stops part-way, the head file is unchanged and the collector stands where
   the sending reached: if the sending reached the trail's mark, the collector no longer stands behind it, and
   starting the shipper (step 6) lets it continue on its own; if the collector remains behind the mark, the same
   file no longer fits (the collector moved), and a new request (step 2) covers the new position. The steps are
   repeated with fresh names: the request is written only where its name is not, and
   `sign-trail-recovery` writes its `--out` the same way, so the files of a stopped send are refused, not
   replaced — remove the old request and choose a new signed-file name, or take fresh names for both. The shipper
   stays stopped until then.
6. **Start the shipper:** `systemctl start regalia-audit-ship@sync` — the trail's own instance, `sync` as the
   example names it. Keep the signed file as the operator's record of the authorization, and remove the
   request. Its first successful pass removes the prune hold: **start the prune timer again**
   (`systemctl start regalia-audit-prune@sync.timer`), and the prune resumes.

## 5. How to check a candidate service

From a node, or a machine with a node's client certificate, run this against the candidate before pinning it:

    regalia-audit-ship conformance -collector https://candidate:8443 -site sitea \
        -tls-cert client.crt -tls-key client.key -server-ca candidate-ca.pem -receipt-keys candidate-receipt.pub

It runs the contract's rules through the shippers' own client, on a fresh stream of its own
(`<site>.conformance-<random>`), and exits 0 only when every one holds:
- readiness over mutual TLS;
- a fresh stream at 0;
- three chained events committed and acknowledged, and the head reported;
- the same event re-sent is acknowledged;
- a rewrite and a gap are each refused, and the head does not move;
- the correct fourth event is still taken afterwards, so the two refusals were about content, not a service that
  fails every request;
- a receipt signed by a pinned key over exactly the identity, stream, event, line and line chain;
- no receipt for a position it does not hold;
- a client with no certificate is refused;
- an alarm is taken.

It writes four synthetic events and ONE alarm to that stream, and nothing of a real trail.
- **The alarm is a test.** Its reason begins `CONFORMANCE RUN (regalia-audit-ship conformance)`, and it comes from
  the node's certificate on the `<site>.conformance-<random>` stream. The service's alarm handling should not page
  on that stream; its operator should expect exactly one such alarm per run.
- **The stream stays.** The contract has no delete, so each run leaves its small stream in the service for good. CI runs it against
`regalia-audit-collector` (`e2e/audit-ship-systemd.py`, step 5; `internal/audit/conformance_test.go`).

## 6. What it never receives

- No key, PIN, share or credential: not a node's, not the root's.
- No trail content that carries a key or exceeds the bound: only its hash.
- No KMS request payloads.

What it holds lets it prove what a node recorded, in order. It cannot be used to act on a node, and it gets no
endpoint on the nodes.
