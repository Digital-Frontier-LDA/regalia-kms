#!/usr/bin/env python3
"""A KMS node's running services, assembled from one configuration file (#80, step 3b).

    python3 -Es -m deploy.baremetal.node --config /etc/regalia/node.json authtime | wg-apply | boot-session | admission | sync
    python3 -Es -m deploy.baremetal.node --config /etc/regalia/node.json esp-advance [--esp /efi]

Six processes, each the smallest one that can do its part. Four are root (authtime, wg-apply, esp-advance,
boot-session), and none of them parses what a peer sends; `sync` and `admission` do, and hold no capability
and are not root:

    authtime   root, CAP_DAC_OVERRIDE   asks chrony whether time is authenticated; writes
                                        /run/regalia/authtime.json (authtime.py)
    wg-apply   root, CAP_NET_ADMIN      makes wg-svc and wg-unlock what the CURRENT manifest says, and
                                        reads the result back (wgsvc.py, bootnet.py); a oneshot, run at
                                        boot and again whenever the published chain changes
    esp-advance   root, no capability, the TPM through its group
                                        a oneshot, whenever the published chain changes: writes it to
                                        the ESP (EFI/regalia/membership.json, the chain the initrd
                                        renders the next boot from, #66 B3), THEN moves the TPM anchor
                                        to it (esp_advance)
    boot-session  root, no capability   a oneshot: on a boot where the unlock client presented no
                                        session (the disk opened with the recovery key), makes one and
                                        leaves the pair in /run/regalia, as the client would have
    admission  its own user (regalia-admission, #191), no capability, the TPM through its group
                                        holds this node's runtime lease, asking peers through the
                                        service tunnel; writes /run/regalia/admission/admission.json
                                        for the KMS daemon (admission.py)
    sync       its own user, no capability, the TPM through its group
                                        answers peers on wg-svc (sync.py) and booting nodes on
                                        wg-unlock (unlock.py), pulls manifests and heartbeats from the
                                        peers, keeps the membership store, and runs the heartbeat watch
                                        (heartbeat_watch.py); under a v4 manifest it also proposes and
                                        co-signs the heartbeats with the
                                        TPM signing key and its signing counter (beat.py, #199)

ONE WRITER OF THE MEMBERSHIP CHAIN. `sync` owns the store (membership.Store: its files are its own, 0600).
After every change it PUBLISHES the verified chain, 0644, beside it (publish()). The other services read
that copy and verify it themselves (published()): every signature and transition from the root key, and
the TPM anchor, which only goes up. A `sync` that is compromised can therefore withhold a newer chain or
publish an older one, and either way the other services see a chain below the anchor and refuse it: the
node stops serving, it does not go on under an old manifest.

`sync` NEVER MOVES THE ANCHOR (#66 B3: membership.Store(anchors=False)). The initrd refuses an ESP chain below
the anchor (ROLLBACK), so the ESP must hold epoch N before the anchor reaches N: `esp-advance`, root, writes
the published chain to the ESP, durably, and only then anchors it. A crash between the two leaves the ESP
ahead of the anchor, which the initrd accepts (up to the jump bound) and the next run completes. Until it
runs, the published chain is ahead of the anchor: the root services act on it (it is verified from the root
key, and is not below the anchor), and sync refuses to run further ahead than the jump bound.

THE BOOT SESSION. A runtime lease is asked for with a quote over this boot's session, and a peer allows
one session per boot of a node's TPM. If the unlock client presented one in the initrd it left
/run/regalia/boot-session (64 hex) and boot-session.pub (hex of the key's DER); `boot-session` is written
last and is the marker. boot_session() uses that pair. With no `boot-session` at all (the disk opened with
the recovery key before any peer was asked) the root oneshot `boot-session` makes a session and writes the
pair, the same way, before `admission` starts; `admission` only reads it, since it is not root and
/run/regalia is root's, and the KMS daemon accepts the session only from root (#191). A `boot-session`
without its key, or either malformed, is a refusal: the right session cannot be guessed, and a wrong one
would be refused by the peer that holds the right one.

THE TRAIL. Each service appends its audit events to its own file (one JSON object per line, fsynced) in
its own state directory. Shipping them off the host is the audit pipeline's job, not this module's.

NOT HERE: the systemd units, the AppArmor profiles and the probes (#80 step 3b, next); enrolment, which
writes the trust anchors this configuration points at (#190).
"""
import argparse
import binascii
import contextlib
import errno
import fcntl
import glob
import hashlib
import json
import os
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

from deploy.baremetal import (admission, hostpaths, trails, attest, authtime, beat, bootnet, convergence, enrolpeer, heartbeat, heartbeat_watch,
                              lease, measurements, membership, metrics, signkey, sitecfg, sync, unlock, wgsvc)

Refused, require = membership.Refused, membership.require


class TrailIncomplete(Exception):
    """The ESP advance HAPPENED (the ESP holds the chain and the TPM anchor moved), but its ALLOW line could not be
    written (#449, df-grafana-b9's read). Not a refusal: main() writes no DENY for it, which would record as refused an
    advance that took place. `result` is what esp_advance returned. Neither OSError nor Refused, so nothing that
    handles a refusal takes it for one."""

    def __init__(self, message, result):
        super().__init__(message)
        self.result = result

SCHEMA = "regalia.node/v1"
KEYS = ("schema", "node_id", "site", "root_key", "tcti", "nv_epoch", "nv_heartbeat", "nv_signing", "state_dir", "admission_dir", "run_dir",
        "admission_log_dir",
        "wg_service_key", "measurements", "pcrs", "time_servers", "pull_interval", "beat_interval_s")
# The owner's offline bundle key (regalia-kms-fvg): the public half, one Ed25519 key in hex, pinned here as the root is. A
# node without it starts and serves; it takes no membership bundle (chainbundle.py), so it cannot be recovered from one.
OWNER_BUNDLE_KEY = "owner_bundle_key"
RESOURCE_MANAGER = "device:/dev/tpmrm0"   # the TCTI a host's node.json names (regalia-afi): the kernel's resource manager
SIMULATOR_SWITCH = membership.SIMULATOR_SWITCH   # the test-only switch for a simulator TCTI (b9 on #596; its reasons there)
PUBLISHED = "chain.json"        # in the state directory: the verified chain, for the root services
OLD_ADMISSION_TRAIL = "audit.jsonl"   # where admission's trail was, in admission_dir, before #349
MAX_BYTES = 64 * 1024


# ---- the configuration ----

def _absolute(value, label):
    require(isinstance(value, str) and value.startswith("/") and "\0" not in value and os.path.normpath(value) == value,
            "%s must be an absolute, normalised path" % label)
    return value


def _index(value, label):
    require(isinstance(value, str) and re.fullmatch(r"0x01[0-9a-f]{6}", value) is not None, "%s must be an NV index, 0x01xxxxxx" % label)
    return value


def validate(doc):
    """The node configuration, checked. Every field but OWNER_BUNDLE_KEY is required and nothing else is allowed."""
    given = isinstance(doc, dict) and OWNER_BUNDLE_KEY in doc
    membership.exact(doc, KEYS + ((OWNER_BUNDLE_KEY,) if given else ()), "node configuration")
    require(doc["schema"] == SCHEMA, "schema must be %s" % SCHEMA)
    require(isinstance(doc["node_id"], str) and re.fullmatch(sitecfg.NODE_ID, doc["node_id"]) is not None, "node_id is not a node ID")
    roots = membership.root_entries(doc["root_key"], "root_key")
    if given:
        membership.hex_field(doc[OWNER_BUNDLE_KEY], 64, OWNER_BUNDLE_KEY)
        membership.typed_key({"alg": "ed25519", "key": doc[OWNER_BUNDLE_KEY]}, OWNER_BUNDLE_KEY, ("ed25519",))
        require(doc[OWNER_BUNDLE_KEY] not in {key for _, key in roots}, "%s is the root key: it must be a key of its own" % OWNER_BUNDLE_KEY)
    # regalia-afi (#592): the kernel's resource manager, named; or a private simulator (the e2e fixtures). Never null: then
    # tpm2-tss's own search order decides, and an operator tool run by hand (no unit's DevicePolicy around it) could reach
    # the raw /dev/tpm0, which has no resource manager, wherever /dev/tpmrm0 is missing. Never another device.
    tcti = doc["tcti"]
    # a test fixture's TPM: a simulator's socket (swtpm, mssim: no hardware root), or tabrmd (the e2e's user-space
    # resource manager in front of a CUSE device; the image does not ship it, and it can front anything). None of them
    # is a device a unit's DevicePolicy constrains
    simulator = isinstance(tcti, str) and re.fullmatch(r"(swtpm|mssim):[A-Za-z0-9/_.,=-]{1,200}|tabrmd(:[A-Za-z0-9/_.,=-]{1,200})?", tcti) is not None
    require(not simulator or os.environ.get(SIMULATOR_SWITCH) == "1",
            "tcti %r is a test fixture's TPM (a simulator's socket, with no hardware root, or tabrmd, which the image does not "
            "ship), which no unit's DevicePolicy constrains: refused on a node (only the e2e fixtures set %s=1)" % (tcti, SIMULATOR_SWITCH))
    require(simulator or (isinstance(tcti, str) and re.fullmatch(r"device:/dev/tpmrm[0-9]+", tcti) is not None),
            "tcti must be %s (the kernel's resource manager; /dev/tpmrm<N> on a host with several TPMs): never null, a raw "
            "/dev/tpm<N>, tabrmd or another path" % RESOURCE_MANAGER)
    # what each really occupies, from the classes that define them (the anchor: counter, base and two record
    # slots; the heartbeat counter and the signing counter (#199): counter and base each), never retyped here
    taken = {"nv_epoch": membership.HighWater(_index(doc["nv_epoch"], "nv_epoch")).indices(),
             "nv_heartbeat": heartbeat.Counter(_index(doc["nv_heartbeat"], "nv_heartbeat")).indices(),
             "nv_signing": heartbeat.Counter(_index(doc["nv_signing"], "nv_signing")).indices()}
    names = list(taken)
    for i, one in enumerate(names):
        for other in names[i + 1:]:
            overlap = taken[one] & taken[other]
            require(not overlap, "%s and %s must not overlap (both take %s): %s takes %s, %s takes %s" % (
                one, other, ", ".join("0x%x" % i for i in sorted(overlap)), one, ", ".join("0x%x" % i for i in sorted(taken[one])),
                other, ", ".join("0x%x" % i for i in sorted(taken[other]))))
    for key in ("site", "state_dir", "admission_dir", "run_dir", "admission_log_dir", "wg_service_key", "measurements"):
        _absolute(doc[key], key)
    # each directory has ONE writer: sync's, admission's (regalia-admission, #191), the run directory (root), and admission's
    # trail's (#349: its own, so that admission_dir lists nothing to others)
    require(len({doc["state_dir"], doc["admission_dir"], doc["run_dir"], doc["admission_log_dir"]}) == 4,
            "state_dir, admission_dir, run_dir and admission_log_dir must be four directories")
    pcrs = doc["pcrs"]
    require(isinstance(pcrs, list) and pcrs and all(isinstance(i, int) and not isinstance(i, bool) and 0 <= i <= 23 for i in pcrs)
            and pcrs == sorted(set(pcrs)), "pcrs must be an ascending list of PCR indices 0-23")
    authtime.servers(doc["time_servers"])
    interval = doc["pull_interval"]
    require(isinstance(interval, int) and not isinstance(interval, bool) and 10 <= interval <= 3600, "pull_interval must be 10 to 3600 seconds")
    # #199: how often the nodes sign a heartbeat (beat.Proposer); 900 in production (#69). Never below
    # heartbeat.MIN_INTERVAL_S: a node's jump allowance grows by one per MIN_INTERVAL_S of issue time, so beating faster
    # would leave a node that was off for about a day refusing every heartbeat as an anomaly (regalia-kms-1e's read)
    beat_every = doc["beat_interval_s"]
    require(isinstance(beat_every, int) and not isinstance(beat_every, bool) and heartbeat.MIN_INTERVAL_S <= beat_every <= 3600,
            "beat_interval_s must be %d to 3600 seconds" % heartbeat.MIN_INTERVAL_S)
    return doc


def load(path):
    with open(path, "rb") as f:
        return validate(membership.load(f.read(MAX_BYTES + 1), MAX_BYTES))


# ---- the published chain ----

def publish(store, path):
    """Write the store's verified chain where the root services read it: complete or not at all, 0644. A file
    that already holds exactly these bytes, 0644, is left as it is: the path units that watch it fire on a
    change of the chain, not on every publication."""
    envelopes = store.envelopes(0)
    encoded = membership.canonical(envelopes)
    with contextlib.suppress(OSError):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644 and info.st_size == len(encoded) \
                    and os.read(fd, len(encoded) + 1) == encoded:
                return envelopes[-1]["manifest"] if envelopes else None
        finally:
            os.close(fd)
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".chain-")
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(encoded)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    return envelopes[-1]["manifest"] if envelopes else None


def published(path, root_key, anchor, reached=False):
    """The current manifest by the published chain, verified here: every envelope from the root key, and the
    chain the TPM anchors (`anchor`, a membership.HighWater): not below its epoch (ROLLBACK), and at that
    epoch the very manifest its record names, so a fork the TPM never recorded is refused (CONFLICT). The
    read takes no lock (these services cannot write regalia-sync's lock directory); a CONFLICT can be a
    commit racing the read, so it is read once more before it stands.

    The anchor accepts a record one epoch below its counter (a commit between the two writes, or a crash there), and then says
    nothing of the epoch above the record. `reached`: the chain must also end at the counter or above, for a caller that gives
    this chain away as the newest this node accepted (recover.export)."""
    envelopes = read_published(path)
    manifest = membership.accept_chain(None, envelopes, root_key)
    manifests = [e["manifest"] for e in envelopes]                       # verified, epoch 1 first

    def digest_of(epoch):
        require(epoch <= len(manifests), "ROLLBACK: the published chain ends at epoch %d, below the TPM anchor %d" % (len(manifests), epoch))
        return membership.digest(manifests[epoch - 1]) if epoch else membership.HighWater.ZERO
    try:
        counter = anchor.verify(digest_of, lock=False)
    except Refused as refused:
        if str(refused).startswith("ROLLBACK"):
            raise
        counter = anchor.verify(digest_of, lock=False)      # a commit may have been racing the read: it stands only if it stays
    require(not reached or len(manifests) >= counter, "ROLLBACK: the published chain ends at epoch %d, below this node's TPM counter %d: its "
            "newest change is not published" % (len(manifests), counter))
    return manifest


def read_published(path):
    """The published chain's envelopes, as written (NOT verified: published() and esp_advance verify them)."""
    # The file is written by a process that parses what other machines send, and read here by root: no
    # symlink is followed, and nothing but a regular file is read (a FIFO would hang the reader).
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as failure:
        raise Refused("the published membership chain cannot be read (%s)" % type(failure).__name__) from None
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "the published membership chain is not a regular file")
        chunks, size = [], 0
        while size <= membership.MAX_CHAIN_BYTES:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    envelopes = membership.load(raw, membership.MAX_CHAIN_BYTES)        # refuses a deeply nested document itself
    require(isinstance(envelopes, list) and envelopes, "the published membership chain is empty")
    return envelopes


# ---- the ESP advance (#66 B3) ----

ESP_LOCK = "/run/regalia-esp-advance/highwater.lock"     # its RuntimeDirectory: the anchor's one run-time writer
# the render is tried as a dry-run check (what the initrd will render); nothing rendered is written, so a
# syntactic canonical UUID placeholder satisfies bootcreds.render without hardcoding a host partlabel.
ESP_RENDER_DEVICE = "/dev/disk/by-uuid/00000000-0000-0000-0000-000000000000"


ESP_TRAIL = "esp-advances"                                 # trails.TRAILS: each run before the anchor moves, each refusal


def esp_advance(node, esp, lock_path=ESP_LOCK, record=None):
    """Bring the boot chain on the ESP (`esp`, its mount point) up to the published chain, THEN move the TPM anchor
    to it: the order that never leaves the initrd an ESP chain below its anchor (a ROLLBACK, refused at boot).

    The chain is read from the published file and verified here as the initrd verifies it (bootcreds.anchored:
    from the root key and against the anchor, a chain ahead of the anchor accepted up to the jump bound). ONLY the
    chain is written (bootcreds.CHAIN_ON_ESP): the measured site credential is the site's, not the manifest's, and
    is left as enrolment wrote it. The render the initrd will do is tried too, and a chain it would refuse (this
    node no longer in the manifest, or left with no peer) is STILL written and anchored, with a warning returned:
    the next boot then goes to the recovery prompt, which is what that manifest means for this node, whereas
    refusing here would freeze the anchor, and rollback protection with it, at the older epoch. The write is enrolment's own, the ESP's one chain writer
    shared with reanchor (enrol.EspChain, #468: a temporary file fsynced and renamed, the directory fsynced, under a
    trusted path), and is read back before the anchor moves. A crash after the write and before the anchor leaves the ESP ahead, which the initrd accepts and
    the next run completes. Returns (epoch, the chain's SHA-256, whether the ESP was rewritten, the render's
    refusal or None).

    `lock_path`: the anchor's lock. regalia-sync's (the state directory's, 0600) cannot be opened by a root without
    CAP_DAC_OVERRIDE; sync no longer writes the anchor, and systemd runs one start of this unit at a time."""
    from deploy.baremetal import bootcreds, enrol
    envelopes = read_published(node.path(PUBLISHED))
    # judged by the chain it anchors (#242 B3, regalia-kms-ed): under a v4 tip an owner-written anchor is Unusable, refused
    # before the ESP is written (the unit's ok=0); a re-anchor repairs it
    require(isinstance(envelopes, list) and envelopes, "the membership chain must be a non-empty list of envelopes")
    tip = membership.accept_chain(None, envelopes, node.cfg["root_key"])
    anchor = node.anchor(lock_path=lock_path, schema=tip["schema"])
    manifest = bootcreds.anchored(envelopes, node.cfg["root_key"], anchor)
    chain = membership.canonical(envelopes)
    require(len(chain) <= membership.MAX_CHAIN_BYTES, "the membership chain is over %d bytes" % membership.MAX_CHAIN_BYTES)
    try:
        bootcreds.render(manifest, node.site, ESP_RENDER_DEVICE)
        unrenderable = None
    except Refused as refused:
        unrenderable = str(refused)
    # the ESP's ONE chain writer (#468, shared with reanchor.write_esp): whether it differs is known here, BEFORE the
    # request line below names it; the write comes after that line
    try:
        on_esp = enrol.EspChain(esp, chain)
    except enrol.Refused as refused:
        raise Refused(str(refused)) from None
    rewritten = on_esp.rewritten
    manifests = [e["manifest"] for e in envelopes]               # verified by bootcreds.anchored
    epoch = manifests[-1]["epoch"]
    facts = {"epoch": epoch, "manifest_digest": membership.digest(manifests[-1]), "chain_sha256": hashlib.sha256(chain).hexdigest(),
             "esp_rewritten": rewritten, "boot_renderable": unrenderable is None}
    # THE REQUEST, before the CHAIN on the ESP or the anchor changes (#278: never done unrecorded; regalia-kms-3e's read;
    # EspChain above may already have created the chain's empty directory on a fresh ESP, not its content): a trail that
    # cannot be written changes nothing. FAIL CLOSED, deliberately, and at a cost: while this node's trail cannot be
    # written, its anchor stays at the epoch it holds, so its rollback protection does not advance with the fleet (a boot
    # chain down to that epoch stays acceptable). RegaliaEspAdvanceFailing (15 min) and RegaliaAnchorBehindFleet (30 min)
    # are what tell an operator; LIMITATIONS.md states the trade (df-grafana-b9's read of #449). The OUTCOME after the
    # anchor is checked: a crash in between leaves a request with no outcome, read as "may or may not have moved; the next
    # run says", never an ALLOW for a move that did not happen; a failed ALLOW is TrailIncomplete, never a refusal
    if record is not None:
        record(dict(facts, event="esp-advance-requested"))
    try:
        on_esp.write()
    except enrol.Refused as refused:
        raise Refused(str(refused)) from None
    anchor.anchor(epoch, membership.Store._digests(manifests))
    anchor.check(epoch)
    result = epoch, hashlib.sha256(chain).hexdigest(), rewritten, unrenderable
    if record is not None:
        try:
            record(dict(facts, event="esp-advance", outcome="ALLOW"))
        except Exception as failure:
            # past this point the advance has happened: a failed ALLOW is a gap in the trail, never a refusal
            raise TrailIncomplete("advanced to epoch %d (the ESP and the TPM anchor moved), but its ALLOW line could not be "
                                  "written: %s: %s" % (epoch, type(failure).__name__, failure), result) from failure
    return result


ESP_SETTLE_RUNS = 5          # runs of esp_advance at most, while the published chain keeps changing under it


def esp_advance_settled(node, esp, lock_path=ESP_LOCK, advance=None, record=None):
    """esp_advance, run again while the published chain changed DURING the run, at most ESP_SETTLE_RUNS times.

    regalia-esp-advance.path's PathChanged= is edge-triggered: a publication that lands while a run is already active
    is folded into that run by systemd and starts nothing afterwards. If that run had read the chain before it changed,
    the ESP and the anchor would stay one epoch behind until the NEXT publication (regalia-kms-24 and 3e on main's
    three-node-recovery; on a host, the unit's boot run beside sync's first publication). So the published file is read
    before and after each run; a run that saw what is published now is the last one. Still changing after the bound (a
    sync publishing faster than a run, not something sync does), it is refused, and the unit's Restart= tries again.
    That cannot strand a node (24): every run that completes has written the ESP and moved the anchor to the chain it
    read, so each run makes progress and the anchor is never more than one publication behind; and the refusal is
    what guarantees ANOTHER run (Restart=on-failure, 15 s later, re-reading the newest), where a success after the
    bound could leave a lost trigger behind it."""
    advance = advance or esp_advance
    # #449: each run is recorded in the ESP-advance trail (`record`), request before the ESP or the anchor moves and
    # ALLOW after: a settled advance that ran twice leaves two pairs, one per run that changed something or not. Passed
    # only when given, so an `advance` stand-in that takes none (the settle tests') is called as before.
    extra = {} if record is None else {"record": record}
    path = node.path(PUBLISHED)
    # the RUN holds `lock_path` (node.ESP_LOCK): the same file reanchor holds for its whole re-anchor (#391), so the unit,
    # a hand-run esp-advance and a re-anchor all serialize on one lock (regalia-kms-24). The anchor's own HighWater lock
    # inside each run is another file beside it: HighWater flocks its lock_path itself, and a second open of the held
    # file in this process would block on itself (regalia-kms-95)
    with _one_run(lock_path):
        for _ in range(ESP_SETTLE_RUNS):
            before = _read_regular(path, membership.MAX_CHAIN_BYTES + 1)
            result = advance(node, esp, lock_path=lock_path + ".anchor", **extra)
            if _read_regular(path, membership.MAX_CHAIN_BYTES + 1) == before:
                return result
    raise Refused("the published membership chain changed during each of %d runs: not settled; the unit tries again"
                  % ESP_SETTLE_RUNS)


SITE_TRAIL = ESP_TRAIL                                     # the ESP's writes share one trail: esp-advances


def site_advance(node, esp, site_path, lock_path=ESP_LOCK, record=None):
    """Write this node's NEW site document to the ESP (#615, the writer), only when the root has already approved the
    boot it gives: the measurement document of the manifest anchored in this node's TPM must list, for this node, the
    set it booted on with only PCR 12 replaced by what the ESP will then measure (siteadvance.target). The new site is
    the operator's file at `site_path`, sitecfg-validated, this node's own (its boot_mesh names this node). Nothing is
    resealed: the sealed files are bound to PCR 7 and 11, not 12 (enrol.seal_credentials).

    The booted set is the accepted set whose PCR 12 is the ESP's credentials as they are now: a node runs only after
    its peers accepted that measurement. The rootfs site configuration is NOT changed here: at the old site it would
    move the live tunnels. regalia-site-check refuses a boot whose rootfs file disagrees with the ESP's document, so
    replacing it at the move is checked (README §7).

    Under the ESP advance's lock (one writer of the ESP at a time, beside esp-advance and reanchor), written by
    enrolment's rendered-file writer (enrol.EspChain: a temporary file fsynced and renamed, the directory fsynced, read
    back), with a request line in the esp-advances trail before the write and ALLOW after. Returns (the label of the
    set the next boot matches, the document's SHA-256, whether the ESP was rewritten)."""
    from deploy.baremetal import bootcreds, enrol, espcreds, siteadvance, uki
    new = sitecfg.load(site_path)
    require(new["boot_mesh"] is not None and new["boot_mesh"]["node_id"] == node.node_id,
            "the site configuration %s is not this node's (%s): its boot_mesh names %s" % (
                site_path, node.node_id, (new["boot_mesh"] or {}).get("node_id")))
    with _one_run(lock_path):
        envelopes = read_published(node.path(PUBLISHED))
        require(isinstance(envelopes, list) and envelopes, "the membership chain must be a non-empty list of envelopes")
        tip = membership.accept_chain(None, envelopes, node.cfg["root_key"])
        manifest = bootcreds.anchored(envelopes, node.cfg["root_key"], node.anchor(lock_path=lock_path + ".anchor", schema=tip["schema"]))
        sets = measurements.held(node.documents(), manifest)["nodes"].get(node.node_id, {}).get("accepted")
        require(sets, "the anchored manifest's measurement document lists no accepted set for %s" % node.node_id)
        files = uki.credential_files(esp)
        now = espcreds.pcr12(files)
        booted = [entry["label"] for entry in sets if entry["pcrs"].get(siteadvance.SITE_PCR) == now]
        require(booted, "no accepted set has the PCR 12 the ESP measures now (%s): this node's boot is not one the root "
                "approved, so a site change cannot be judged from it" % now)
        # FAT finds the document whatever the case of its name, but the stub measures the name as it is spelled, and a
        # rename onto an existing name may keep the old spelling on vfat. So the document is written under the spelling
        # the ESP holds now (credential_files refuses two that FAT would take for one), and predicted with it.
        name = os.path.basename(SITE_ON_ESP)
        spelled = next((k for k in files if k.casefold() == name.casefold()), None)
        require(spelled is not None, "the ESP holds no %s: cannot preserve the root volume LUKS2 UUID" % SITE_ON_ESP)
        # Coordinated UKI/credential cutover (regalia-kms-dc7): site-advance preserves the existing
        # regalia.site.cred device and strictly validates it as /dev/disk/by-uuid/<lowercase uuid>.
        # It does NOT migrate a legacy PARTLABEL credential (bootcreds.read_site refuses it), and the
        # new UKI (PCR 11) refuses a legacy PARTLABEL credential (PCR 12) with no label fallback.
        # Moving an existing host requires changing the UKI (PCR 11) and regalia.site.cred (PCR 12)
        # together under an approved measurement set (see deploy/baremetal/README.md).
        _, device = bootcreds.read_site(files[spelled])
        document = bootcreds.site_document(new, device)
        predicted = espcreds.pcr12(dict(files, **{spelled: document}))
        try:
            label = siteadvance.target(sets, booted[0], predicted)
        except siteadvance.Refused as refused:  # attest's class: main reports node's Refused as a refusal (exit 2)
            raise Refused(str(refused)) from None
        try:
            on_esp = enrol.EspChain(esp, document, relative=os.path.join(os.path.dirname(SITE_ON_ESP), spelled))
        except enrol.Refused as refused:
            raise Refused(str(refused)) from None
        facts = {"epoch": manifest["epoch"], "manifest_digest": membership.digest(manifest), "booted_set": booted[0],
                 "next_set": label, "pcr12": predicted, "site_sha256": hashlib.sha256(document).hexdigest(),
                 "esp_rewritten": on_esp.rewritten}
        if record is not None:
            record(dict(facts, event="site-advance-requested"))
        try:
            on_esp.write()
        except enrol.Refused as refused:
            raise Refused(str(refused)) from None
        result = label, facts["site_sha256"], on_esp.rewritten
        measured = espcreds.pcr12(uki.credential_files(esp))
        if measured != predicted:          # the ESP as written is not what the root approved: no ALLOW, no success
            raise TrailIncomplete("the site document is written, but the ESP now measures PCR 12 %s, not the approved %s "
                                  "(its names as written are not the ones predicted): DO NOT REBOOT this node; restore "
                                  "the previous document or have the root approve this value" % (measured, predicted), result)
        if record is not None:
            try:
                record(dict(facts, event="site-advance", outcome="ALLOW"))
            except Exception as failure:
                raise TrailIncomplete("the site document is written (the next boot matches %s), but its ALLOW line could not "
                                      "be written: %s: %s" % (label, type(failure).__name__, failure), result) from failure
        return result


@contextlib.contextmanager
def _one_run(path):
    """One ESP advance at a time, across the WHOLE run (every rerun: the ESP's write and the anchor's move), on
    node.ESP_LOCK, which reanchor also holds for its whole re-anchor (#391). Without it a hand-run `esp-advance` beside the
    unit could write an OLDER chain to the ESP after the other run anchored a newer one: an ESP below its anchor, a
    ROLLBACK at the next boot (regalia-kms-95 on #471). Its directory is the unit's RuntimeDirectory; a hand-run while the
    unit is stopped makes it (root's, 0700) rather than run unlocked. Opened as reanchor opens it: never through a link, a
    regular file with one name. Held by another run or a re-anchor, it is a refusal, not a wait: the unit's Restart=
    tries again, and an operator is told."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as failure:
        if failure.errno == errno.ELOOP:
            raise Refused("the ESP advance's lock %s is a symbolic link: it is not taken through one" % path) from None
        raise
    try:
        held = os.fstat(fd)
        require(stat.S_ISREG(held.st_mode) and held.st_nlink == 1, "the ESP advance's lock %s is not a regular file with one name" % path)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another regalia-esp-advance run, or a re-anchor, holds %s: one at a time (try again when it has "
                          "finished)" % path) from None
        yield
    finally:
        os.close(fd)


def esp_metrics(node, ok, renderable=None, publish=None):
    """regalia-esp-advance's own metrics (#66 B3), written at every run, success or not, by root: the anchor as IT reads
    it, so a sync that lies in membership.prom does not silence the alerts on these (regalia-kms-48), and whether the
    next boot can render. Never raises: a metric does not change the run's outcome."""
    publish = publish or (lambda samples: metrics.publish("esp-advance", samples))
    samples = [("regalia_esp_advance_ok", {}, 1 if ok else 0), ("regalia_esp_advance_run_timestamp_seconds", {}, int(time.time()))]
    if renderable is not None:
        samples.append(("regalia_esp_boot_renderable", {}, 1 if renderable else 0))
    try:
        samples.append(("regalia_esp_anchor_epoch", {}, node.anchor().value()))
    except Exception:                                   # noqa: BLE001 - a TPM that cannot be read: said by ok=0 already
        pass
    try:
        publish(samples)
    except Exception:                                   # noqa: BLE001 - see above
        pass


SITE_ON_ESP = "loader/credentials/regalia.site.cred"   # bootcreds.CREDENTIALS_DIR: the site document systemd-stub measures


def site_compared():
    """The keys the rootfs site configuration and the measured site document both hold, schema aside: what must agree.
    Taken from both modules' key lists, so a key either gains later is compared without an edit here."""
    from deploy.baremetal import bootcreds
    return tuple(k for k in bootcreds.SITE_KEYS if k in sitecfg.KEYS and k != "schema")


def site_check(node, esp):
    """The rootfs site configuration (node.json's "site", what wg-apply builds the tunnels from) against the site document
    on the ESP (what the initrd booted with, measured into PCR 12 and attested to the peers). After a node moves, its
    site-advance writes only the ESP's document; a rootfs file left from the old site would bring up the old site's
    tunnels. So the two must agree on every key both hold (site_compared), and a document that is missing or cannot be
    read is a refusal, never a pass. A site whose NTS names cannot be resolved (sitecfg.resolver, regalia-kms-r1s.14) is
    refused too, by name. Returns the keys compared."""
    from deploy.baremetal import bootcreds
    # regalia-kms-r1s.14: the NTS servers are names, resolved through this site's outbound "dns" entry (enrolment renders
    # resolv.conf from it). A site with no such entry, or none for TCP port 53 beside UDP, never authenticates time
    try:
        sitecfg.resolver(node.site)
    except sitecfg.InvalidSite as error:
        raise Refused("the site configuration %s is refused: %s" % (node.cfg["site"], error))
    path = os.path.join(esp, SITE_ON_ESP)
    raw = _read_regular(path, bootcreds.SITE_MAX_BYTES + 1)
    require(raw is not None, "the measured site document %s is not there: the site configuration cannot be checked against it" % path)
    measured, _device = bootcreds.read_site(raw)
    keys = site_compared()
    differ = [k for k in keys if membership.canonical(measured.get(k)) != membership.canonical(node.site.get(k))]
    require(not differ, "the site configuration %s and the measured site document %s differ in %s: the rootfs file is not "
            "this boot's site (replace it with the one for the site this node now boots at)" % (node.cfg["site"], path, ", ".join(differ)))
    return keys


def site_check_metrics(ok, publish=None):
    """regalia-site-check's metric, written at every run, success or not. Never raises. Under metrics.RUN_DIR, a tmpfs:
    a unit that never ran this boot leaves no file, never the last boot's value."""
    publish = publish or (lambda samples: metrics.publish("site-check", samples))
    try:
        publish([("regalia_site_check_ok", {}, 1 if ok else 0), ("regalia_site_check_run_timestamp_seconds", {}, int(time.time()))])
    except Exception:                                   # noqa: BLE001 - a metric does not change the run's outcome
        pass


def restore_pending_metrics(publish=None):
    """The restore-pending boot guard's metric (regalia-kms-dx7.26, watched by regalia-kms-dx7.9's
    RegaliaRestorePending), written at every boot by the node and at mark/clear by restore.py.
    1 while the marker exists: etcd and the daemon hold SKIPPED and the node serves nothing,
    silently (skipped, not failed). Never raises: a metric does not change the run's outcome."""
    publish = publish or (lambda samples: metrics.publish("restore", samples))
    # The marker's /var name: computed here from hostpaths (a host module), not imported from
    # etcdconf ([not-on-host]: it renders the etcd configuration, a host tool). etcdconf.STORED_RESTORE_PENDING
    # is the same value; the test that checks the path holds them together.
    try:
        pending = os.path.lexists(hostpaths.persistent("/etc/regalia/restore-pending"))
        publish([("regalia_restore_pending", {}, 1 if pending else 0)])
    except Exception:                                   # noqa: BLE001 - see above
        pass


def _read_regular(path, limit):
    """The bytes of the regular file `path` (up to `limit`), never through a link; None if it is not there."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:                        # ELOOP: a link
        raise Refused("%s cannot be read as a regular file (%s): it is not followed" % (path, error.strerror)) from None
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "%s is not a regular file" % path)
        chunks, size = [], 0
        while size < limit:
            chunk = os.read(fd, min(1 << 20, limit - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


# ---- the boot session ----

def boot_session(run_dir, rand=os.urandom, make=False):
    """(session ID, the key's DER) of this boot: the unlock client's, or, with `make` (the root oneshot
    only), one made now. Without `make`, no session is a refusal. See the module."""
    marker, key = os.path.join(run_dir, "boot-session"), os.path.join(run_dir, "boot-session.pub")

    def read(path, label, pattern):
        with open(path, "rb") as f:
            text = f.read(2048).decode("ascii", "replace")
        require(re.fullmatch(pattern, text) is not None, "%s is malformed" % label)
        return text.strip()
    if os.path.exists(marker):
        session = read(marker, "boot-session", r"[0-9a-f]{64}\n")
        require(os.path.exists(key), "boot-session names a session whose key is missing: it cannot be presented again")
        public = bytes.fromhex(read(key, "boot-session.pub", r"([0-9a-f]{2}){1,512}\n"))
        return session, public
    require(make, "this boot has no session in %s: regalia-boot-session.service makes one before the lease service starts" % run_dir)
    session, public = rand(32).hex(), b"regalia-kms runtime session " + rand(32)
    for path, text in ((key, public.hex()), (marker, session)):      # the key first: the marker says both are there
        fd, tmp = tempfile.mkstemp(dir=run_dir, prefix=".boot-session-")
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "w") as f:
                f.write(text + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise
    return session, public


# ---- the trail ----

class Trail:
    """Audit events, one JSON object a line, hash-chained, appended and fsynced (trails.append, #278).
    Raises if it cannot write: callers that must not act unrecorded (sync.Server) refuse to answer then."""

    def __init__(self, path, trail=None):
        """`trail` names it in trails.TRAILS, so the file takes that trail's reader group (#286)."""
        self.path, self.lock = path, threading.Lock()
        self.group = trails.TRAILS[trail][3] if trail else None

    def __call__(self, event):
        with self.lock:
            trails.append(self.path, dict(event, at=int(time.time())), group=self.group)


def signing_counter(cfg, run=subprocess.run):
    """This node's signing counter (#199): the highest heartbeat sequence it has signed, as proposer or co-signer
    (beat.Signer). Its own index, never the heartbeat counter's: a node's co-signature must not make the heartbeat a
    replay to itself. Written by policy like the heartbeat counter (#242): the service advances it with no owner
    authorization; enrolment defines it."""
    return heartbeat.Counter(cfg["nv_signing"], cfg["tcti"], run, lock_path=os.path.join(cfg["state_dir"], "signing-counter.lock"),
                             policy=lambda: image_policy(cfg), image_key=lambda: image_key(cfg))


def node_beat_signer(node, pem_path=None):
    """`node`'s beat.Signer (#199): its signing counter, and its TPM signing key under the running image's system-phase
    PCR key (systemd-stub's copy of the image's .pcrpkey, signkey.PCR_PUBLIC_KEY_PATH: a key the signing key's policy
    does not name signs nothing, and identity() says so before any number is reserved)."""
    path = pem_path or signkey.PCR_PUBLIC_KEY_PATH
    try:
        with open(path, "rb") as f:
            pem = f.read(65536)
    except FileNotFoundError:
        raise Refused("no system-phase PCR public key at %s: this boot is not a UKI with a signed PCR policy" % path) from None
    tcti, run = node.tcti, node.run
    point = signkey.identity(signkey.public(tcti, run), pem)[1]
    return beat.Signer(node.node_id, signing_counter(node.cfg, run), lambda message: signkey.sign(message, pem, tcti, run), point)


def image_policy(cfg, pem_path=None, manifest=None):
    """This node's approved-image write policy (#242), from root-signed sources only: the chain in the state
    directory (sync's store, else the chain it publishes for the other services), verified under the pinned
    root; the measurements document its newest manifest commits to, from the node's store by digest
    (measurements.held, #332: never the retired cfg["measurements"] file); and the running image's system-phase
    PCR key (signkey.PCR_PUBLIC_KEY_PATH), which that document must approve for this node
    (measurements.approved_image_policy). HighWater calls it only when it meets an index written by policy.
    Anything missing is a refusal, never a fallback to an unsigned value.
    The chain is NOT checked against the TPM here, and need not be: a restored older chain yields at most a key
    the root once approved for this node, and the anchor's own verify refuses the rollback itself. This names
    only the key the anchor's indices must have been defined under.
    `manifest`: an already verified manifest to judge by instead of the state directory's chain (enrolment, which
    defines the anchor before its first commit)."""
    return _image(cfg, pem_path, manifest)[0]


def define_policy(cfg, manifest=None, pem_path=None):
    """The policy a DEFINER (enrolment, a re-anchor, a recount) lays this node's anchor and heartbeat counter indices
    down under (#242): the node's approved-image write policy when the signed measurements its manifest commits to name
    a system-phase PCR key for it (its images are signed UKIs), and then the running image's key must be one of them
    (image_policy refuses otherwise); None when they name none: a node whose approved images are not signed has no
    policy to write by, and its indices are owner-written. The signed document decides, never a missing file."""
    if manifest is None:
        manifest = _chain_tip(cfg)
    document = measurements.held(os.path.join(cfg["state_dir"], measurements.STORE_DIR), manifest)
    if not measurements.system_keys(manifest, document, cfg["node_id"]):
        # Owner-written is for unsigned LAB images only. Production is a v4 manifest (#199): there a definer never lays
        # down the weaker layout; measurements that name no system key for the node fail loudly here (24, #242)
        require(manifest["schema"] not in membership.QUORUM_SCHEMAS, "the measurements epoch %d commits to name no system-phase PCR key "
                "for %s: under %s the anchor is defined only in the policy-written layout, and the owner-written one is "
                "refused (a lab image under v1-v3 may have it)" % (manifest["epoch"], cfg["node_id"], membership.SCHEMA_V4))
        return None
    return image_policy(cfg, pem_path, manifest)


def image_key(cfg, pem_path=None, manifest=None):
    """The running image's system-phase PCR public key (PEM), once the same check as image_policy has approved it:
    the key the anchor's and the heartbeat counter's run-time writes open their policy sessions with (#242)."""
    return _image(cfg, pem_path, manifest)[1]


def _image(cfg, pem_path=None, manifest=None):
    """(policy hex, PEM): image_policy and image_key."""
    try:
        with open(pem_path or signkey.PCR_PUBLIC_KEY_PATH, "rb") as f:
            pem = f.read(65536)
    except OSError as error:
        raise Refused("this node's approved-image write policy cannot be established: %s" % error) from None
    if manifest is None:
        manifest = _chain_tip(cfg)
    document = measurements.held(os.path.join(cfg["state_dir"], measurements.STORE_DIR), manifest)
    return measurements.approved_image_policy(manifest, document, cfg["node_id"], pem), pem


def _chain_tip(cfg):
    """The newest manifest of the chain in the state directory (sync's store, else the published chain), verified
    under the pinned root."""
    envelopes = None
    for name in ("membership.json", PUBLISHED):
        try:
            with open(os.path.join(cfg["state_dir"], name), "rb") as f:
                envelopes = membership.load(f.read(membership.MAX_CHAIN_BYTES + 1), limit=membership.MAX_CHAIN_BYTES)
            break
        except (FileNotFoundError, PermissionError):
            continue
    require(isinstance(envelopes, list) and envelopes, "this node's approved-image write policy cannot be established: no verified "
            "chain in %s" % cfg["state_dir"])
    return membership.accept_chain(None, envelopes, cfg["root_key"])


def _tip_schema(cfg):
    """The schema of the verified chain tip this node holds (_chain_tip), which its anchor and heartbeat counter are judged
    by (#242 B3); None before it holds any chain (an anchor defined at enrolment, before its first commit: the Store then
    judges by the chain it commits). A chain that is held but does not verify is refused, never None."""
    if not any(os.path.lexists(os.path.join(cfg["state_dir"], name)) for name in ("membership.json", PUBLISHED)):
        return None
    return _chain_tip(cfg)["schema"]


def heartbeat_counter(cfg, run=subprocess.run, owner_auth=None):
    """This node's heartbeat sequence counter, with the lock its users take: the one construction the
    services and the recovery command (recount.py) share. Written by policy like the anchor (#242)."""
    return heartbeat.Counter(cfg["nv_heartbeat"], cfg["tcti"], run, lock_path=os.path.join(cfg["state_dir"], "heartbeat-counter.lock"),
                             policy=lambda: image_policy(cfg), image_key=lambda: image_key(cfg),
                             # its one definition, define_at (a first heartbeat, a replacement's, recount's floor), is
                             # laid down under the node's policy when its signed images name one (define_policy)
                             define_policy=lambda: define_policy(cfg), owner_auth=owner_auth,
                             schema=lambda: _tip_schema(cfg))


# ---- the node ----

class Node:
    """The configured node's parts. `run` is subprocess.run (or a fake): every TPM, chrony, wg and ip call
    goes through it."""

    def __init__(self, cfg, run=subprocess.run):
        self.cfg, self.run, self.node_id = validate(cfg), run, cfg["node_id"]
        self.site = sitecfg.load(cfg["site"])
        # dx7.6: a single-node host has a boot mesh (to the owner) and no service mesh (no wg-svc, no peer to sync with)
        require(self.site["boot_mesh"] is not None and (self.site["service_mesh"] is not None
                                                        or sitecfg.profile(self.site) == sitecfg.SINGLE_NODE),
                "the site configuration has no boot_mesh or no service_mesh: this is not a node of a three-site cluster, nor a "
                "single-node host")
        require(self.site["boot_mesh"]["node_id"] == self.node_id, "the site configuration is %s's, not %s's" % (self.site["boot_mesh"]["node_id"], self.node_id))
        self.state, self.runtime, self.tcti = cfg["state_dir"], cfg["run_dir"], cfg["tcti"]

    def path(self, name):
        """A file of `sync`'s state directory (the membership store, the published chain, freshness...)."""
        return os.path.join(self.state, name)

    def held(self, name):
        """A file of the admission service's own directory (its lease and the lease's lock)."""
        return os.path.join(self.cfg["admission_dir"], name)

    def admission_trail(self):
        """The admission trail's path, from the registry: admission_log_dir/audit.jsonl (#349), a directory of its own, so
        that admission_dir can be 0700. REFUSED while a trail with lines, or an archive of one, is still at the old path
        (admission_dir/audit.jsonl): a fresh chain at the new path would begin at seq 1 under a collector stream already
        further on, and strand the old file's unshipped lines. No node has run an image yet (#61), so this guards; it
        does not move."""
        old = self.held(OLD_ADMISSION_TRAIL)
        try:
            lines = os.lstat(old).st_size > 0
        except FileNotFoundError:
            lines = False
        archived = sorted(glob.glob(glob.escape(old) + ".*"))
        new = trails.where("admission", self.cfg)
        require(not lines and not archived, "the admission trail still has lines at %s: move it, with its archives, to %s (#349) "
                "before the admission service starts" % (old, os.path.dirname(new)))
        return new

    # the shared view of time
    def clock(self):
        return authtime.clock(os.path.join(self.runtime, "authtime.json"))

    def tpm_clock(self):
        return heartbeat.TpmClock(self.tcti, self.run)

    def anchor(self, lock_path=None, schema=None):
        """The membership epoch anchor: membership.HighWater on its own index (and the pair and slots after it),
        with this node's approved-image write policy (image_policy) for an index written by policy (#242), judged by the
        schema of the chain tip this node holds (_tip_schema, #242 B3).
        `lock_path`: the writer's lock. The run-time writer is esp_advance: its run holds ESP_LOCK, and this lock is ESP_LOCK + ".anchor"; the default, in
        the state directory, is for the hand tools that build an anchoring store (enrolment). sync only reads.
        `schema`: the schema of the chain this anchor is judged by, for a caller holding another chain than the node's
        (esp_advance: the published one it anchors); default, the chain tip this node holds."""
        return membership.HighWater(self.cfg["nv_epoch"], self.tcti, self.run, lock_path=lock_path or self.path("highwater.lock"),
                                    policy=lambda: image_policy(self.cfg), image_key=lambda: image_key(self.cfg),
                                    schema=schema or (lambda: _tip_schema(self.cfg)))

    def manifest(self, patience=2.0, step=0.25, reached=False):
        """The current manifest, by the published chain, verified (the root services' view).

        `sync` commits a manifest (the TPM anchor moves) and publishes it a moment later. A reader in
        between sees a chain below the anchor. It waits up to `patience` seconds for the publication
        before it refuses: long enough for an honest `sync`, far too short to matter if `sync` withholds.
        `reached`: the chain must reach the anchor's counter too (published())."""
        anchor, deadline = self.anchor(), time.monotonic() + patience
        while True:
            try:
                return published(self.path(PUBLISHED), self.cfg["root_key"], anchor, reached)
            except Refused as refused:
                if not str(refused).startswith("ROLLBACK") or time.monotonic() >= deadline:
                    raise
            time.sleep(step)

    # sync's parts
    def documents(self):
        """The measurement documents this node holds, by digest (#332), in its state directory."""
        return measurements.Documents(self.path(measurements.STORE_DIR))

    def store(self):
        # an epoch is committed only with the measurements it commits to held (#332). Sync never moves the TPM anchor
        # (#66 B3): the root ESP advance writes the boot chain to the ESP first, then anchors (esp_advance)
        return membership.Store(self.path("membership.json"), self.cfg["root_key"], self.anchor(), documents=self.documents().require_for,
                                anchors=False)

    def freshness(self, owner_auth=None):
        """`owner_auth`: for a definition of the counter (enrolment's first heartbeat); the services give none."""
        counter = heartbeat_counter(self.cfg, self.run, owner_auth)
        return heartbeat.Freshness(counter, self.clock(), self.tpm_clock(), self.path("freshness.json"))

    def self_attester(self, manifest):
        """dx7.3: this node's verifier of its OWN quotes, under the single-node profile only (lease.issue_self): the policy
        names this node (measurements.self_attest_policy, from the document the manifest commits to), and its AK is
        enrolled by the same credential activation a peer runs (enrolpeer.challenge, then this TPM's activation), so only
        the manifest's AK in the manifest's EK's TPM is taken. Its state is its own file, apart from a peer's verifier, in
        sync's state directory: regalia-sync builds it, for its local lease listener (regalia-kms-41n, sync.LocalServer)."""
        document = measurements.held(self.documents(), manifest)
        attester = attest.Verifier(measurements.self_attest_policy(manifest, document, self.node_id), self.path("attest-self.json"),
                                   run=self.run)
        credential = enrolpeer.challenge(attester, manifest, self.node_id, *enrolpeer.tpm_identity(self.tcti, self.run)())
        if credential is not None:
            attester.enroll(self.node_id, enrolpeer.tpm_activate(self.tcti, self.run)(credential),
                            ak_name=membership.validate(manifest)[self.node_id]["ak_name"])
        return attester

    def attester_for(self, manifest):
        # the document THIS manifest commits to, by digest, and no other (#332): refused when it is not held
        document = measurements.held(self.documents(), manifest)
        policy = measurements.attest_policy(manifest, document, self.node_id)
        return attest.Verifier(policy, self.path("attest.json"), run=self.run)

    def peers(self, manifest):
        """{node ID: its service-tunnel address} for every other node this one may talk to."""
        return {n["node_id"]: wgsvc.address(n["wg_service_pub"]) for n in manifest["nodes"]
                if n["node_id"] != self.node_id and n["state"] not in membership.TERMINAL}

    def sources(self, manifest, timeout=sync.DEADLINE):
        """sync.Client transports: the peers (the nodes of the manifest; #199 retired the revocation authority). None on a
        single-node host (dx7.6): it has no peer, and no service tunnel to reach one."""
        if self.site["service_mesh"] is None:
            return {}
        mine, port = self.own_address(manifest), self.site["service_mesh"]["sync_port"]
        return {node: sync.tcp_transport(where, port, mine, timeout) for node, where in self.peers(manifest).items()}

    def self_source(self, timeout=sync.DEADLINE):
        """sync.Client transports under single-node (regalia-kms-41n): this node's own regalia-sync, at its local lease
        listener (sync.LEASE_SOCKET in sync's state directory). The only lease source a single-node host has."""
        return {self.node_id: sync.unix_transport(self.path(sync.LEASE_SOCKET), timeout)}

    def own_address(self, manifest):
        entries = {n["node_id"]: n for n in manifest["nodes"]}
        require(self.node_id in entries, "%s is not in the manifest" % self.node_id)
        return wgsvc.address(entries[self.node_id]["wg_service_pub"])

    def private_key(self):
        with open(self.cfg["wg_service_key"]) as f:
            return f.read(200).strip()

    def quote(self, session_id, ephemeral_public):
        """A `quote(nonce hex, manifest)` for sync.Client.renewer: this node's TPM quote over its boot
        session, the manifest's epoch and the peer's nonce."""
        def evidence(nonce, manifest, binding=None):
            with tempfile.TemporaryDirectory(prefix="regalia-quote-") as d:
                paths = (os.path.join(d, "quote"), os.path.join(d, "signature"))
                old = os.environ.get("TPM2TOOLS_TCTI")
                if self.tcti:
                    os.environ["TPM2TOOLS_TCTI"] = self.tcti
                try:
                    attest.node_quote(self.node_id, manifest["epoch"], bytes.fromhex(session_id), ephemeral_public, bytes.fromhex(nonce),
                                      self.cfg["pcrs"], *paths, run=self.run, binding=binding)
                finally:
                    if self.tcti:
                        os.environ.pop("TPM2TOOLS_TCTI") if old is None else os.environ.__setitem__("TPM2TOOLS_TCTI", old)
                quote, signature = (open(p, "rb").read().hex() for p in paths)
            return {"ephemeral_public": ephemeral_public.hex(), "nonce": nonce, "quote": quote, "signature": signature}
        return evidence


# ---- the four services ----

def wg_apply(node):
    """Make wg-svc and wg-unlock what the current manifest says, and read both back. ANY refusal, the
    manifest's own included (a chain that does not verify, or is below the TPM anchor), leaves BOTH
    interfaces down: a peer list that is not the current manifest's is not one to answer on. An interrupt
    stays an interrupt, with an interface that could not be taken down noted on it."""
    mesh, svc = node.site["boot_mesh"], node.site["service_mesh"]
    if sitecfg.profile(node.site) == sitecfg.SINGLE_NODE:
        # dx7.6: no wg-svc and no wg-unlock on a single-node host (its boot mesh is its initrd's, to the owner); the site's
        # shape only under a single-node manifest
        manifest = node.manifest()
        try:
            sitecfg.require_profile(node.site, membership.profile(manifest))
        except sitecfg.InvalidSite as invalid:
            raise Refused(str(invalid)) from None
        return manifest["epoch"]
    names = (svc["interface"], mesh["interface"])
    try:
        manifest = node.manifest()
        underlays = {p["node_id"]: p["underlay"] for p in mesh["peers"]}
        key = node.private_key()
        wgsvc.reconcile(manifest, node.node_id, underlays, key, svc["listen_port"], svc["interface"], node.run)
        name, text = mesh["interface"], bootnet.peer_wg_conf(node.site, manifest)
        # as wgsvc.reconcile: nothing is carried until the peers are applied and read back
        present = node.run(["ip", "link", "show", "dev", name], capture_output=True, timeout=10).returncode == 0
        steps = ([] if present else [["ip", "link", "add", "dev", name, "type", "wireguard"]]) + [
            ["ip", "address", "replace", mesh["address"] + "/32", "dev", name]]
        for argv in steps:
            require(node.run(argv, capture_output=True, timeout=10).returncode == 0, "%s failed" % " ".join(argv[:4]))
        done = node.run(["wg", "syncconf", name, "/dev/stdin"], capture_output=True, timeout=10, input=bootnet.with_key(text, key).encode())
        require(done.returncode == 0, "the unlock tunnel's configuration could not be applied")
        wgsvc.verify(text, name, node.run)
        for argv in [["ip", "link", "set", "dev", name, "up"]] + [["ip", "route", "replace", p["address"] + "/32", "dev", name] for p in mesh["peers"]]:
            require(node.run(argv, capture_output=True, timeout=10).returncode == 0, "%s failed" % " ".join(argv[:4]))
    except BaseException as failure:
        stuck = []
        for name in names:
            try:
                wgsvc.down(name, node.run)
            except Refused as refused:
                stuck.append(str(refused))
        if stuck and not isinstance(failure, Exception):
            for note in stuck:
                failure.add_note(note)
            raise failure from None
        if stuck:
            raise Refused("%s; and %s" % (failure, "; ".join(stuck))) from None
        raise
    return manifest["epoch"]


def admission_file(run_dir):
    """Where the lease service writes and the daemon reads: a directory of the lease service's own user
    inside root's run directory (regalia.tmpfiles.conf), so it can replace the file and nothing else there."""
    return os.path.join(run_dir, "admission", "admission.json")


class QuietRefusals:
    """The admission trail's renewal refusals, bounded (48 on #347): the FIRST refusal of each kind (an epoch, a peer,
    and its reason with the numbers and long hex taken out) is recorded whole; later ones of a kind already recorded are
    counted, and the counts written as one line at most once a PERIOD; a success first writes what is still counted,
    then itself, and makes the next failure news again. A node cut off from its peers then writes tens of lines a
    day, not thousands, and the trail still says what happened and how often. `trail(event)` raises if it cannot
    write: a refusal the trail did not take is the caller's to count again; a success it did not take is not used."""
    PERIOD = 60

    def __init__(self, trail, clock=time.monotonic):
        self.trail, self.clock, self.seen, self.pending, self.since = trail, clock, set(), {}, None

    @staticmethod
    def kind(reason):
        return re.sub(r"[0-9]+", "N", re.sub(r"[0-9a-fA-F]{8,}", "H", reason))[:160]

    def deny(self, event):
        key = (event["epoch"], event["peer"], self.kind(event["reason"]))
        if key not in self.seen:
            self.trail(event)
            self.seen.add(key)
            return
        self.pending[key] = self.pending.get(key, 0) + 1
        self.since = self.clock() if self.since is None else self.since
        self.flush(event)

    def flush(self, template, now=False):
        if not self.pending or (not now and self.clock() - self.since < self.PERIOD):
            return
        total = sum(self.pending.values())
        parts = "; ".join("epoch %d %s x%d: %s" % (epoch, peer or "no peer gave a lease", n, kind)
                          for (epoch, peer, kind), n in sorted(self.pending.items()))
        self.trail(dict(template, peer="", outcome="DENY", repeated=total,
                        reason=convergence._printable("%d more refused renewal attempts, each of a kind already recorded: %s" % (total, parts),
                                                      membership.REASON_LIMIT)))
        self.pending, self.since = {}, None

    def allow(self, event):
        self.flush(event, now=True)
        self.trail(event)
        self.seen.clear()


def admission_service(node, daemon_started=None, rand=os.urandom):
    """The lease holder and the admission file, asking peers in turn for a lease over the service tunnel."""
    session, public = boot_session(node.runtime, rand)
    holder = lease.Holder(node.node_id, session, node.clock(), node.tpm_clock(), node.held("lease.json"), run=node.run)
    trail = Trail(node.admission_trail(), "admission")
    quiet = QuietRefusals(trail)

    class Manifest:
        load = staticmethod(node.manifest)
    order = []

    def renew(request):
        manifest = node.manifest()
        # regalia-kms-41n: under single-node this node's own regalia-sync issues its lease (lease.issue_self, sync's own
        # heartbeat state, TPM signer and RevisionFloor), asked for over its local lease listener as a peer is over the
        # tunnel. Admission makes no issuer part of its own: it cannot write sync's state (its sandbox is unchanged).
        if membership.profile(manifest) == membership.SINGLE_NODE:
            sources = node.self_source(timeout=admission.RENEW_TIMEOUT)
        else:
            sources = node.sources(manifest, timeout=admission.RENEW_TIMEOUT)    # a silent peer costs seconds, not a lease
        peers = sorted(sources)
        require(peers, "no peer to ask for a lease")
        order[:] = order[1:] + order[:1] if order and set(order) == set(peers) else peers
        failures = []
        event = {"event": "admission-renew", "epoch": manifest["epoch"], "manifest_digest": membership.digest(manifest), "subject": node.node_id}
        for name in list(order):
            client = sync.Client(node.node_id, Manifest, None, sources, trail)
            try:
                got = client.renewer(name, node.quote(session, public))(request)
            except Refused as refused:
                failures.append("%s: %s" % (name, refused))
                quiet.deny(dict(event, peer=name, outcome="DENY", reason=convergence._printable(refused, membership.REASON_LIMIT)))
                continue
            # each attempt on the node's own trail (#340): ALLOW names the peer that issued the lease. A record that
            # cannot be written fails the attempt: a lease nobody recorded is not used.
            quiet.allow(dict(event, peer=name, outcome="ALLOW", reason=""))
            return got
        reason = "no peer gave a lease (%d asked: %s)" % (len(failures), "; ".join(sorted(failures)))     # by peer: one kind, whatever the rotation
        quiet.deny(dict(event, peer="", outcome="DENY", reason=convergence._printable(reason, membership.REASON_LIMIT)))
        raise Refused(reason)
    from deploy.baremetal import survivor
    clock = node.clock()
    return admission.Service(holder, node.manifest, renew, admission_file(node.runtime),
                             daemon_started=daemon_started or admission.unit_started(),
                             metrics=lambda samples: metrics.publish("admission", samples),      # #305
                             record=trail,                                                     # #340: serving and not, on its trail
                             # D32.6: the owner's survivor authorization root installed (survivor.py install), read every
                             # round; consulted by the service only with no unexpired normal lease (#494)
                             survivor=lambda manifest: survivor.seconds_left(os.path.join(node.runtime, survivor.AUTH_FILE), manifest,
                                                                             node.node_id, clock))


class RoundLog:
    """#470: one journal line per source per pull round, saying what happened: an epoch applied, nothing newer, a DENY
    with the reason the trail records, or a peer that did not answer. The trail (sync-audit.jsonl) stays the record;
    this is what an operator reads in `journalctl -u regalia-sync`. Rate-bounded per source: a line when the outcome
    changes, and the same outcome again at most once every REPEAT_S seconds. Nothing in it the trail does not hold
    already (source names, epochs, the bounded reason), so no secrets."""

    REPEAT_S = 900

    def __init__(self, clock=time.monotonic, out=None):
        self.clock = clock
        self.out = out or (lambda line: print("sync: " + line, file=sys.stderr, flush=True))
        self.last = {}                          # source -> (outcome key, when it was last said)

    def _say(self, source, key, line):
        now, prev = self.clock(), self.last.get(source)
        if prev is not None and prev[0] == key and now - prev[1] < self.REPEAT_S:
            return
        try:
            self.out(line)
        except OSError:                         # the journal is best-effort: a closed stderr never stops a round
            return
        self.last[source] = (key, now)

    def pulled(self, source, held, epoch):
        if held is None or epoch > held:
            self._say(source, ("applied", epoch), "applied epoch %d from %s (held %s before)" % (epoch, source, "none" if held is None else held))
        else:
            self._say(source, ("nothing", epoch), "nothing newer from %s: epoch %d held" % (source, epoch))

    def refused(self, source, refusal, event):
        text = convergence._printable(refusal, membership.REASON_LIMIT)
        if text.startswith("%s did not answer (" % source):            # the error class is the whole key
            self._say(source, ("silent", text), "peer " + text)
            return
        kind, reason = (event["event"], event["reason"]) if event is not None else ("pull", text)
        # printable again, though audited() made them so: a sink event written raw later must not reach the journal
        kind, reason = convergence._printable(kind, 64), convergence._printable(reason, membership.REASON_LIMIT)
        # keyed with digit runs collapsed: a reason that carries a count, a time or a sequence is the same outcome
        self._say(source, ("deny", kind, re.sub(r"[0-9]+", "#", reason)), "DENY %s from %s: %s" % (kind, source, reason))


class Sync:
    """The `sync` process: the two listeners, the pull loop and the heartbeat watch, on one store."""

    def __init__(self, node):
        # #332: the single document of before (node.json's `measurements`) goes into the store by digest, once
        measurements.migrate(node.documents(), node.cfg["measurements"], log=lambda line: print("sync: " + line, file=sys.stderr))
        self.node, self.store, self.freshness = node, node.store(), node.freshness()
        self.trail = Trail(node.path("sync-audit.jsonl"), "sync")
        self.signer = lease.TpmSigner(node.tcti, node.run)
        self.floor = lease.RevisionFloor()  # D32 (#432): fed every few seconds (observe_state); fails closed for one lease after start
        # regalia-kms-131: single-node wake gate (immutable for the chain's lifetime, bound to the verified manifest at
        # Sync.run startup) and the (epoch, digest) key the proposer last stepped on
        self._sole = sitecfg.profile(node.site) == sitecfg.SINGLE_NODE
        self._beat_key = None
        self.beat_unable = None         # the last refusal the proposer could not even start under (the round's and the wake's)
        self._beat_signer = None        # beat.Signer, made at the first heartbeat signed (beat_signer())
        self.published = None
        self.rounds = RoundLog()                # #470: each pull round's outcome, in the journal
        # the unlock listener's refusals, by cause (#317), in regalia-sync's metrics directory
        self.refusals = metrics.Counter("sync", "regalia_unlock_refused_total", "unlock.prom", metrics.UNLOCK_CAUSES)

    def membership_metrics(self):
        """The verified topology's designed size, held epoch and TPM anchor (#66 B3: sync never anchors): a gap
        that lasts is an ESP advance that keeps failing, and rollback protection frozen at the anchor (regalia-kms-48's
        read; RegaliaMembershipAnchorBehind). Never raises: metrics do not stop sync; a file that stops moving alerts."""
        try:
            manifest = self.manifest()
            metrics.publish("sync", [("regalia_membership_epoch", {}, manifest["epoch"]),
                                     ("regalia_topology_nodes", {}, membership.designed_nodes(manifest)),
                                     ("regalia_membership_anchor_epoch", {}, self.node.anchor().value())],
                            metrics.path("sync", "membership.prom"))
        except Exception:                       # noqa: BLE001 - see above
            pass

    def manifest(self):
        return self.store.load()

    def local_server(self):
        """regalia-kms-41n: this node's own lease, on its local lease listener (sync.LocalServer), with the same heartbeat
        state, TPM signer and RevisionFloor a peer's lease is issued with under multi-node, and the self-attest verifier."""
        return sync.LocalServer(self.node.node_id, self.store, self.freshness, self.node.self_attester, self.signer, self.trail,
                                admission_uid=pwd.getpwnam(sync.ADMISSION_USER).pw_uid, floor=self.floor, applied=lease.read_applied)

    def server(self):
        # the enrolment operations (#190): the same contribution store the unlock peer serves paths from
        enrol = enrolpeer.Peer(unlock.Contributions(self.node.path("contributions.json")), enrolpeer.Wraps(self.node.path("enrol-wraps.json")),
                               enrolpeer.tpm_identity(self.node.tcti, self.node.run), enrolpeer.tpm_activate(self.node.tcti, self.node.run))
        # attester_for itself: each request is judged under the manifest held then, by that manifest's document (#332)
        return sync.Server(self.node.node_id, self.store, self.freshness, self.node.attester_for, self.signer,
                           wgsvc.key_at, self.trail, enrol=enrol, documents=self.node.documents(), cosigner=self.cosign,
                           floor=self.floor, applied=lease.read_applied)

    FLOOR_SAMPLE_S = 5

    def between_rounds(self, stop, interval, clock=time.monotonic, sleep=time.sleep, proposer=None):
        """The wait until the next pull round (`interval` s, or until `stop()`), feeding the RevisionFloor every
        FLOOR_SAMPLE_S meanwhile. The floor issues only once it holds a sample a lease old, so sampling once a pull round
        (60 s on a host) could keep a restarted issuer closed for up to a pull interval past "serving + one lease",
        which the runbook's wait (KERNEL-UPDATE 3.5) and the drills rely on (62's read of c4's #504). Sampled every few
        seconds, its warm-up ends at most FLOOR_SAMPLE_S after one lease from its watch's first fresh applied.json,
        and the node serves only after that file is fresh (its own lease request carries it).

        regalia-kms-131: on a single-node host (`self._sole`, set from sitecfg.profile in __init__ and bound to the
        verified manifest at Sync.run startup), each FLOOR_SAMPLE_S tick also wakes `proposer` when the committed
        manifest's (epoch, digest) differs from `self._beat_key`. Multi-node hosts never read the manifest store here."""
        deadline, sample = clock() + interval, clock() + self.FLOOR_SAMPLE_S
        while not stop() and clock() < deadline:
            sleep(1)
            if clock() >= sample:
                self.observe_state()
                sample = clock() + self.FLOOR_SAMPLE_S
                if proposer is not None and self._sole:
                    self.beat_wake(proposer)

    def beat_deny(self, refused):
        """A refusal before any proposal (an unreadable manifest, no authenticated time, not a UKI boot: no PCR key
        to sign under): written once per cause, so a node that can never sign is not silent (regalia-kms-1e's read).
        The pull round and the between-rounds wake share it (regalia-kms-131): the same cause is not written twice,
        and once cleared it is written again."""
        if str(refused) != self.beat_unable:
            self.beat_unable = str(refused)
            with contextlib.suppress(Exception):
                self.trail({"event": "beat-propose", "outcome": "DENY", "reason": str(refused)[:240]})

    def beat_step(self, proposer, manifest=None):
        """One step of the proposer under the manifest held then: the pull round's step and the between-rounds
        wake's (regalia-kms-131). Reads `self.manifest()` once when `manifest` is None and passes that exact manifest
        into `proposer.step(manifest=manifest)` so Sync and Proposer never split across two store loads. Records
        `self._beat_key = (epoch, digest)` only when `step()` returns normally; a pre-proposal Refused/OSError leaves
        `self._beat_key` unchanged (audit-deduplicated by `beat_deny`), so the sole signer retries every
        FLOOR_SAMPLE_S. A proposal refusal is handled inside `proposer.step` (trails DENY, sets `not_before` backoff,
        returns None)."""
        if manifest is None:
            try:
                manifest = self.manifest()
            except (Refused, OSError) as refused:
                self.beat_deny(refused)
                return
        if manifest["schema"] not in membership.QUORUM_SCHEMAS:
            self.beat_unable = None
            return
        try:
            proposer.step(manifest=manifest)
        except (Refused, OSError) as refused:
            self.beat_deny(refused)
        else:
            self.beat_unable = None
            self._beat_key = (manifest["epoch"], membership.digest(manifest))

    def beat_wake(self, proposer):
        """One wake of the between-rounds fast step on a single-node host (regalia-kms-131): reads the committed
        manifest once; if it is a single-node quorum manifest whose (epoch, digest) differs from `self._beat_key`,
        steps `proposer` with that already-read manifest (zero extra store reads). A Refused/OSError reading the
        store is reported through `beat_deny` (deduplicated per cause) and skips this tick only without altering
        `self._beat_key` or `self._sole`."""
        try:
            manifest = self.manifest()
        except (Refused, OSError) as refused:
            self.beat_deny(refused)
            return
        if manifest["schema"] not in membership.QUORUM_SCHEMAS or beat.cosigners_needed(manifest) != 0:
            return
        key = (manifest["epoch"], membership.digest(manifest))
        if key == self._beat_key:
            return
        self.beat_step(proposer, manifest=manifest)

    def observe_state(self):
        """D32 (#432): this issuer's RevisionFloor fed from its etcd watch's file, each round and every FLOOR_SAMPLE_S. A refusal here (a stale,
        absent or regressed file: a revision or state epoch gone back) records nothing; it is not lost, because each
        lease request reads the file again (sync.Server.observe_state) and that read refuses the lease (fail closed;
        regalia-kms-48)."""
        try:
            self.floor.applied(*lease.read_applied())
        except (Refused, OSError):          # an I/O error too (an EIO, /proc): a missed sample, never the end of Sync.run (c4)
            pass

    # ---- heartbeats signed by the nodes (#199, beat.py) ----

    def beat_signer(self):
        """This node's beat.Signer (node_beat_signer), made once."""
        if self._beat_signer is None:
            self._beat_signer = node_beat_signer(self.node)
        return self._beat_signer

    def cosign(self, manifest, caller, body, signature):
        """sync.Server's cosigner: beat.cosign with this node's parts."""
        return beat.cosign(manifest, self.node.node_id, caller, body, signature, self.freshness, self.node.clock(), self.beat_signer())

    def proposer(self):
        def ask(peer, body, signature):
            sources = self.node.sources(self.manifest())
            return sync.Client(self.node.node_id, self.store, self.freshness, sources, self.trail).beat_sign(peer, body, signature)
        sync_ = self

        class Lazy:
            """The Signer, made when a heartbeat is first signed: a node that is not under v4 (or not a UKI) still starts."""
            def signed(self):
                return sync_.beat_signer().signed()

            def __call__(self, body, manifest):
                return sync_.beat_signer()(body, manifest)
        return beat.Proposer(self.node.node_id, self.manifest, self.freshness, self.node.clock(), Lazy(), ask, self.trail,
                             interval=self.node.cfg["beat_interval_s"])

    def unlock_peer(self):
        return unlock.Peer(self.node.node_id, self.store, self.freshness, self.node.attester_for,
                           unlock.Contributions(self.node.path("contributions.json")), self.signer, self.trail, run=self.node.run,
                           refused=self.refusals)

    def caller(self, address):
        """unlock.serve's `caller`: the node a boot-tunnel address belongs to, by the manifest held NOW."""
        try:
            return bootnet.caller_of(self.node.site, self.manifest())(address)
        except Refused:
            return None

    def publish(self):
        """Publish the chain if it changed. Returns whether it did (wg-apply's path unit then runs)."""
        current = convergence.summary(self.store)
        if current == self.published:
            return False
        publish(self.store, self.node.path(PUBLISHED))
        self.published = current
        return True

    def pull_round(self):
        """Ask every source once. A source that refuses or does not answer is recorded and skipped. The
        chain is published after EACH source, not after all of them: a commit moves the TPM anchor, and
        the root services refuse the published chain until it catches up (Node.manifest)."""
        sources = self.node.sources(self.manifest())
        seen = []

        def sink(event):
            self.trail(event)                   # the trail first: it is the record, and a sink that fails still stops the round
            seen.append(event)
        client = sync.Client(self.node.node_id, self.store, self.freshness, sources, sink, documents=self.node.documents())
        changed = False
        for name in sorted(sources):
            del seen[:]
            try:
                now_at, _ = client.pull(name)
            except Refused as refused:
                denied = [e for e in seen if e.get("outcome") == "DENY"]
                self.rounds.refused(name, refused, denied[-1] if denied else None)
            else:
                # the epoch held when this source's pull began: its first sync-apply event was filed under it (no
                # second store load, and no TPM read, per round: 3e's read)
                applies = [e["epoch"] for e in seen if e.get("event") == "sync-apply"]
                self.rounds.pulled(name, applies[0] if applies and applies[0] else None, now_at["epoch"])
            changed = self.publish() or changed
        if not sources:
            # dx7.6: a single-node host pulls from no peer; its chain is still published each round, so an epoch committed
            # by hand (revoke import, deliver) whose publication failed is published again here, not only at a restart
            changed = self.publish() or changed
        return changed

    def watch(self):
        return heartbeat_watch.Watch(self.freshness, self.manifest, self.trail, metrics.path("sync", "heartbeat.prom"),      # #305: node_exporter's
                                     self.node.path("heartbeat-watch.json"))

    def run(self, stop):
        """Until `stop()`: the listeners in threads, then the pull loop and the watch in this one. Refused, before anything is
        published or bound, when the site's shape is not for the verified manifest's profile (dx7.6: a single-node boot mesh
        only under single-node, node peers only under multi-node)."""
        try:
            sitecfg.require_profile(self.node.site, membership.profile(self.manifest()))
        except sitecfg.InvalidSite as invalid:
            raise Refused(str(invalid)) from None
        self.publish()
        mesh, svc = self.node.site["boot_mesh"], self.node.site["service_mesh"]
        listeners, threads = [], []
        if svc is not None:
            # dx7.6: a single-node host (no service_mesh) serves no peer and is nobody's unlock peer: no tunnel listener
            service = bind_when_up((self.node.own_address(self.manifest()), svc["sync_port"]), stop, family=socket.AF_INET6)
            service.settimeout(1)
            listeners.append(service)
            unlocking = bind_when_up((mesh["address"], mesh["unlock_port"]), stop)
            listeners.append(unlocking)
            threads = [threading.Thread(target=sync.serve, args=(self.server(), service, stop), daemon=True),
                       threading.Thread(target=unlock.serve, args=(self.unlock_peer(), unlocking), kwargs={"caller": self.caller}, daemon=True)]
        else:
            # regalia-kms-41n: its one listener is local, this node's own lease to its own admission service (sync.LocalServer)
            local = sync.bind_local(self.node.path(sync.LEASE_SOCKET), pwd.getpwnam(sync.SYNC_USER).pw_uid)
            listeners.append(local)
            threads = [threading.Thread(target=sync.serve, args=(self.local_server(), local, stop), kwargs={"source_of": sync.peer_source},
                                        daemon=True)]
        for thread in threads:
            thread.start()
        watch, proposer = self.watch(), self.proposer()
        self.refusals.flush()                   # its zeros from the start, then every round (refusals only count)
        restore_pending_metrics()               # the boot guard's state, from the start (regalia-kms-dx7.9)
        try:
            while not stop():
                self.observe_state()
                self.pull_round()
                # #199: under v4 the nodes sign the heartbeats; this node proposes when it is its turn (beat.Proposer).
                # A refusal before any proposal (no authenticated time, not a UKI boot: no PCR key to sign under) is
                # written once per cause, so a node that can never sign is not silent (regalia-kms-1e's read); the
                # between-rounds wake steps through the same guards, and the step's manifest is its baseline (regalia-kms-131)
                self.beat_step(proposer)
                with contextlib.suppress(Refused, OSError):
                    watch.step()
                self.refusals.flush()
                self.membership_metrics()
                self.between_rounds(stop, self.node.cfg["pull_interval"], proposer=proposer)
        finally:
            for listener in listeners:
                listener.close()


def bind_when_up(where, stop, family=socket.AF_INET, create=socket.create_server, sleep=time.sleep):
    """A listener on a tunnel address, once the tunnel has it. On a host's first start the tunnels do not
    exist yet: regalia-wg-apply makes them from the chain this process has just published. Waiting here,
    rather than exiting, keeps the service from restarting in a loop until they appear."""
    while True:
        try:
            return create(where, family=family)
        except OSError as failure:
            if failure.errno != errno.EADDRNOTAVAIL or stop():
                raise
        sleep(1)


def authtime_service(cfg):
    """Takes the configuration only: it reads nothing else (not the site configuration, not a key), and
    its unit hides the rest of /etc and all of /var from it."""
    return authtime.service(cfg["run_dir"], cfg["time_servers"])     # the one entry point


# ---- command line ----

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default="/etc/regalia/node.json")
    parser.add_argument("service", choices=("authtime", "wg-apply", "boot-session", "admission", "sync", "check", "time-clear", "esp-advance", "site-advance", "site-check"))
    parser.add_argument("--esp", default="/efi", help="esp-advance, site-advance and site-check: the ESP's mount point")
    parser.add_argument("--site", help="site-advance only: the NEW site configuration (sitecfg), this node's, from the move "
                        "sheet. Run only after the root's epoch lists this node's new PCR 12 (README §7, the move)")
    parser.add_argument("--esp-trail", help="esp-advance only: its trail (default: the registry's, %s; the three-node fixture "
                        "gives each node its own)" % "trails.where(%r)" % ESP_TRAIL)
    parser.add_argument("--esp-lock", default=ESP_LOCK, help="esp-advance only: the anchor's writer lock (default: the unit's "
                        "RuntimeDirectory; the three-node fixture gives each node its own)")
    parser.add_argument("--reason", help="time-clear only: why chronyd may run again. FIRST compare the declared NTS servers "
                        "with an independent clock (another site's, a GNSS receiver, a phone on the mobile network): chronyd "
                        "stopped because two of them agreed on a jump, and a restarted chronyd steps to what they agree on")
    args = parser.parse_args(argv)
    try:
        if args.service == "time-clear":
            # #303: the latch the chrony drop-in leaves when chronyd stops abnormally; root's, recorded first
            require(os.geteuid() == 0, "time-clear is root's: the latch is in root's %s" % authtime.LATCH_DIR)
            event = authtime.clear_latch(args.reason or "", Trail(trails.where(authtime.TRAIL), authtime.TRAIL))
            print("CLEARED the time latch (recorded in the time trail: %s). Start chronyd: systemctl start chrony" % event["chrony_said"][:120])
            return 0
        if args.service == "authtime":
            authtime_service(load(args.config)).run(lambda: False)
            return 0
        if args.service == "boot-session":
            # takes the configuration only, like authtime: it needs the run directory and nothing else
            run_dir = load(args.config)["run_dir"]
            had = os.path.exists(os.path.join(run_dir, "boot-session"))
            session, _ = boot_session(run_dir, make=True)
            print("boot session %s…, %s" % (session[:16], "the unlock client's" if had else "made now: the unlock client presented none"))
            return 0
        node = Node(load(args.config))
        if args.service == "check":
            # the anchor beside it (#66 B3): below the epoch while regalia-esp-advance has not yet run, or keeps failing
            print(json.dumps({"node_id": node.node_id, "epoch": node.manifest()["epoch"], "anchor": node.anchor().value()}))
        elif args.service == "wg-apply":
            if node.site["service_mesh"] is None:
                print("single-node host: no wg-svc and no %s to apply under epoch %d" % (node.site["boot_mesh"]["interface"], wg_apply(node)))
            else:
                print("wg-svc and %s applied under epoch %d" % (node.site["boot_mesh"]["interface"], wg_apply(node)))
        elif args.service == "esp-advance":
            trail = Trail(args.esp_trail or trails.where(ESP_TRAIL), ESP_TRAIL)
            try:
                epoch, sha, rewritten, unrenderable = esp_advance_settled(node, args.esp, lock_path=args.esp_lock, record=trail)
            except TrailIncomplete as gap:
                # the advance happened: its metrics say so, and no DENY line is written for it; the trail holds its
                # request with no outcome, and the exit (3, neither success nor a refusal) fails the unit for an operator
                esp_metrics(node, ok=True, renderable=gap.result[3] is None)
                print("INCOMPLETE: %s" % gap, file=sys.stderr)
                return 3
            except BaseException as failure:
                esp_metrics(node, ok=False)
                with contextlib.suppress(Exception):      # the refusal recorded too, best effort: it is also in the journal
                    trail({"event": "esp-advance", "outcome": "DENY", "reason": ("%s: %s" % (type(failure).__name__, failure))[:240]})
                raise
            esp_metrics(node, ok=True, renderable=unrenderable is None)
            print("the ESP's membership chain is epoch %d (sha256 %s%s), and the TPM anchor with it"
                  % (epoch, sha, ", written now" if rewritten else ", already there"))
            if unrenderable:
                print("WARNING: the initrd cannot render a boot configuration under epoch %d (%s): the next boot asks for "
                      "the recovery key" % (epoch, unrenderable), file=sys.stderr)
        elif args.service == "site-advance":
            require(args.site, "site-advance takes --site: the new site configuration")
            trail = Trail(args.esp_trail or trails.where(ESP_TRAIL), ESP_TRAIL)
            try:
                label, sha, rewritten = site_advance(node, args.esp, args.site, lock_path=args.esp_lock, record=trail)
            except TrailIncomplete as gap:
                print("INCOMPLETE: %s" % gap, file=sys.stderr)
                return 3
            except BaseException as failure:
                with contextlib.suppress(Exception):      # best effort: it is also in the journal
                    trail({"event": "site-advance", "outcome": "DENY", "reason": ("%s: %s" % (type(failure).__name__, failure))[:240]})
                raise
            print("the ESP's site document is %s (sha256 %s%s): the next boot matches the accepted set %r. Replace the rootfs "
                  "site configuration at the move; regalia-site-check refuses a boot where the two differ"
                  % (args.site, sha, ", written now" if rewritten else ", already there", label))
        elif args.service == "site-check":
            try:
                keys = site_check(node, args.esp)
            except BaseException:
                site_check_metrics(ok=False)
                raise
            site_check_metrics(ok=True)
            print("the site configuration agrees with the measured site document in %s" % ", ".join(keys))
        elif args.service == "admission":
            admission_service(node).run(lambda: False)
        else:
            Sync(node).run(lambda: False)
    except (OSError, Refused, sitecfg.InvalidSite, binascii.Error) as failure:
        print("REFUSED: %s" % failure, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
