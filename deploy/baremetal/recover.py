#!/usr/bin/env python3
"""Membership recovery as a command (#387; MEMBERSHIP-RECOVERY.md is the procedure), and the owner as the second
source when only one other node is left (#199: 2 of {a, b, c, owner}).

    on the node, root at its console:
        python3 -Es -m deploy.baremetal.recover session --config /etc/regalia/node.json
            (prints this operation's session: a fresh nonce and the kernel's boot ID; good for SESSION_TTL seconds)
    on each other node, root at its console, with what that printed:
        python3 -Es -m deploy.baremetal.recover export --config /etc/regalia/node.json --site SITE --node-id b --purpose recover \\
            --session SESSION --session-issued ISSUED --out A.export.json
    on the owner's machine or the offline laptop: owner.py countersign, once for each export; it writes A.json and C.json
    back on the node, root at its console:
        python3 -Es -m deploy.baremetal.recover apply --config /etc/regalia/node.json --bundle A.json --bundle C.json
            (or, with one other node left: --bundle A.json --one-source --owner-statement STATEMENT.json)
    on the owner's machine or the offline laptop (owner.py sign-recovery): the owner's statement for --one-source

WHAT IT DOES. convergence.recover, through this node's own Store, as regalia-sync (runuser, as enrol's anchor step):
a node whose store refuses (ROLLBACK, CONFLICT, or the crash window between counter and record) installs a whole
chain its peers give, each in a bundle its giver and the owner's offline bundle key signed for this one operation
(chainbundle.py, regalia-kms-fvg). It takes a majority of the cluster's designed nodes, also while the TPM record still
names the anchored manifest. A bare chain is not taken: nothing in it says who gave it.

ONE SOURCE (--one-source) only when one other node is left, and only with the OWNER as the second source: that node's
bundle, AND a statement the owner signed with an approval key, off the nodes (owner.py sign-recovery), over

    PREFIX[purpose] + canonical({"purpose", "node_id", "peer", "epoch", "tip_digest", "session", "expires"})

with PREFIX "regalia-recover/v3\\0" or "regalia-reanchor/v3\\0" (never a membership or heartbeat signing input). `peer` is the
node that gave the bundle; an older statement, which names none, is refused. The bundle's own owner signature does not stand
in for the statement, nor the statement for it. The node checks, before anything is changed:
  * the peer's chain verifies from the pinned root, and its tip is the statement's (epoch AND digest);
  * where this node's last known manifest survives on its disk, the chain EXTENDS it: the chain's manifest at that
    epoch has that manifest's exact digest (no fork; owner keys may still have rotated legitimately in between);
  * the owner's key is one of the TIP manifest's owner_keys (root-approved through the chain), the signature
    verifies, and the statement names THIS node, THIS operation's session (the nonce `session` printed, and this
    boot's ID: no replay into another operation or boot) and expires within SESSION_TTL, by authenticated time;
  * no second node that may authorize answers over the service tunnel (else: use two nodes);
  * the operator types the phrase naming the node, the epoch, the digest and the source(s) ("from b and the owner"),
    at this console's terminal, after typing the fingerprint of the owner's bundle key from the owner's paper record.
THE SESSION is used once: after the phrase and before the first change (chainbundle.consume), on the owner-chain path too.
Interrupted after that, the operation starts again from a new session and newly signed bundles.
Each decision is one event in the node's sync trail (recover), ALLOW or DENY with the reason, written as regalia-sync: a
refusal apply() makes as root is handed over to be recorded, as the restore is. A one-source event carries the owner's
key and the statement's SHA-256 (`one_source`).
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

from deploy.baremetal import membership

Refused, require = membership.Refused, membership.require

PURPOSES = ("recover", "reanchor", "recount")
PREFIX_V1 = {"recover": b"regalia-recover/v1\0", "reanchor": b"regalia-reanchor/v1\0"}
PREFIX_V2 = {
    "recover":  b"regalia-recover/v2\0",
    "reanchor": b"regalia-reanchor/v2\0",
    "recount":  b"regalia-recount/v2\0",
}
STATEMENT_KEYS_V1 = ("purpose", "node_id", "epoch", "tip_digest", "session", "expires")
# v2 binds the collector's witness into the owner's statement (docs/design/single-node.md 4.7, decision Q4):
# for recover/reanchor, the collector's highest witnessed epoch; for recount, both that and the collector's
# highest witnessed beat-propose sequence (the recount floor).
STATEMENT_KEYS_V2 = STATEMENT_KEYS_V1 + ("collector_epoch",)
STATEMENT_KEYS_V2_RECOUNT = STATEMENT_KEYS_V2 + ("collector_sequence",)
# v3 names the one peer whose bundle it goes with (--one-source, #387; regalia-kms-fvg). It is the only form a multi-node
# recover or reanchor takes. Its own prefix: no signature over another form can be read as one over this.
PREFIX_V3 = {"recover": b"regalia-recover/v3\0", "reanchor": b"regalia-reanchor/v3\0"}
STATEMENT_KEYS_V3 = STATEMENT_KEYS_V1 + ("peer",)
SESSION_TTL = 900                      # seconds: a statement is good for this one operation, for minutes
SESSION_FILE = "recovery-session.json"
SYNC_USER = "regalia-sync"
PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAX_CHAIN_BYTES = membership.MAX_CHAIN_BYTES


# ---- the statement ----

def _statement_keys(purpose, collector_epoch=None, collector_sequence=None):
    """The exact keys a statement of `purpose` must hold: v2 keys for single-node (with collector fields),
    v1 keys for multi-node. The collector fields are always present in v2 (design 4.7: the collector is
    mandatory under single-node)."""
    if purpose == "recount":
        return STATEMENT_KEYS_V2_RECOUNT
    if collector_epoch is not None or collector_sequence is not None:
        return STATEMENT_KEYS_V2
    return STATEMENT_KEYS_V1


def message(statement):
    """What the owner signs: the purpose's own prefix and the canonical statement."""
    # a malformed document (not a mapping, no purpose) is a REFUSAL, never a traceback (council 2026-11-24 on
    # PR #778, M1): the caller (verify_owner, through exact(signed, ...)) has already required the outer
    # shape, and this is the inner shape's own check
    require(isinstance(statement, dict), "the recovery statement is not a mapping")
    purpose = statement.get("purpose")
    require(purpose in PURPOSES, "the purpose is one of %s" % ", ".join(PURPOSES))
    # v3: has peer; v2: has collector_epoch; v1: neither
    if "peer" in statement:
        require(purpose in PREFIX_V3, "a %s statement names no peer" % purpose)
        keys, prefix = STATEMENT_KEYS_V3, PREFIX_V3[purpose]
    elif "collector_epoch" in statement:
        keys = STATEMENT_KEYS_V2_RECOUNT if purpose == "recount" else STATEMENT_KEYS_V2
        prefix = PREFIX_V2[purpose]
    else:
        # v1 has no collector_epoch: recount is v2-only (its collector's witnessed sequence is the point), so a
        # recount mapping without collector_epoch is a REFUSAL, not the KeyError PREFIX_V1[purpose] would raise
        # (council 2026-11-24 on PR #778, M1b): recount.main catches (Refused, OSError, ValueError) only, and an
        # unrecorded traceback would look like a crash, not a refusal
        require(purpose in PREFIX_V1, "a %s statement must be v2 (with collector_epoch)" % purpose)
        keys = STATEMENT_KEYS_V1
        prefix = PREFIX_V1[purpose]
    membership.exact(statement, keys, "the recovery statement")
    return prefix + membership.canonical(statement)


def statement(purpose, node_id, tip, session, expires, collector_epoch=None, collector_sequence=None, peer=None):
    st = {"purpose": purpose, "node_id": node_id, "epoch": tip["epoch"], "tip_digest": membership.digest(tip),
          "session": session, "expires": int(expires)}
    if peer is not None:
        require(purpose in PREFIX_V3 and collector_epoch is None and collector_sequence is None,
                "only a multi-node recover or reanchor statement names a peer")
        st["peer"] = peer
    if purpose == "recount":
        # v2: the collector's highest witnessed sequence (the heartbeat sequence, not the epoch)
        require(collector_epoch is not None, "a recount statement needs collector_epoch")
        require(collector_sequence is not None, "a recount statement needs collector_sequence")
        st["collector_epoch"] = collector_epoch
        st["collector_sequence"] = collector_sequence
    elif collector_epoch is not None:
        # v2 for recover/reanchor: the collector's highest witnessed epoch
        st["collector_epoch"] = collector_epoch
    return st


def session_id(session):
    """The session as the statement names it: the node's fresh nonce and its kernel boot ID."""
    return "%s:%s" % (session["nonce"], session["boot_id"])


def verify_chain(chain, root_key, last_known=None):
    """The tip manifest of `chain`, verified from the pinned root; where `last_known` (the node's last known manifest)
    is given, the chain must hold that manifest's exact digest at its epoch."""
    require(isinstance(chain, list) and chain, "the peer's chain is a non-empty list of signed envelopes")
    tip = membership.accept_chain(None, chain, root_key)
    if last_known is not None:
        epoch, digest = last_known["epoch"], membership.digest(last_known)
        require(1 <= epoch <= len(chain) and membership.digest(chain[epoch - 1]["manifest"]) == digest,
                "the peer's chain does not extend this node's last known manifest (epoch %d, %s...): a fork, not a recovery" % (epoch, digest[:16]))
    return tip


def verify_owner(tip, signed, purpose, node_id, session, now, single_node=False, peer=None):
    """The owner's statement `signed` ({"statement", "key", "sig"}), if it is over this tip, for this node, this
    operation and purpose, unexpired, by one of the tip's owner_keys. Returns the statement.

    Under `single_node` (the tip's topology profile is SINGLE_NODE), the statement must be v2: it must name
    `collector_epoch`, and `collector_epoch <= tip["epoch"]` (a collector that saw a higher epoch is a
    refusal, docs/design/single-node.md 4.7). Under a multi-node tip a recover or reanchor statement must name `peer`,
    the node that gave this tip (v3)."""
    membership.exact(signed, ("statement", "key", "sig"), "the owner's statement")
    st = signed["statement"]
    raw = message(st)
    multi = not single_node and purpose in PREFIX_V3
    require(not multi or "peer" in st, "the statement names no peer: have the owner sign one over this peer's bundle")
    require(st["purpose"] == purpose, "the statement is for %s, not %s" % (st["purpose"], purpose))
    require(st["node_id"] == node_id, "the statement is for node %s, not this node (%s)" % (st["node_id"], node_id))
    require(not multi or (peer is not None and st["peer"] == peer), "the statement is for the chain %s gave, not %s's" % (st.get("peer"), peer))
    require(st["session"] == session, "the statement is for another operation (session %s): sign this one's" % st["session"])
    require((st["epoch"], st["tip_digest"]) == (tip["epoch"], membership.digest(tip)),
            "the statement is over epoch %s (%s...), not the peer's tip, epoch %d" % (st["epoch"], str(st["tip_digest"])[:16], tip["epoch"]))
    require(isinstance(st["expires"], int) and not isinstance(st["expires"], bool) and now < st["expires"] <= now + SESSION_TTL,
            "the statement has expired, or expires further ahead than %d s" % SESSION_TTL)
    if single_node:
        require("collector_epoch" in st,
                "under single-node the statement must be v2 (with collector_epoch): the collector is mandatory "
                "(docs/design/single-node.md 4.7, decision Q4)")
        require(isinstance(st["collector_epoch"], int) and not isinstance(st["collector_epoch"], bool),
                "collector_epoch must be an integer")
        require(st["collector_epoch"] <= tip["epoch"],
                "the collector's witnessed epoch %d is above the tip's epoch %d: a revocation was withheld"
                % (st["collector_epoch"], tip["epoch"]))
    owners = {e["key"]: e["alg"] for e in tip.get("owner_keys", [])}
    require(signed["key"] in owners, "the statement's key is not one of the tip manifest's owner_keys")
    membership.verify_revocation(owners[signed["key"]], signed["key"], raw, signed["sig"], "owner statement")
    return st


# ---- the witness: the external audit collector (#365) ----

def witness_epoch(export, receipt, keys, identity, stream):
    """The highest epoch the collector holds for one node's sync stream, from an export of its committed events
    (`export`: the stream's lines, each the collector's event with its trail line in detail) and the collector's
    signed receipt for its last one, verified against the pinned receipt `keys`. Refused if the export is not what
    the receipt signs (its line chain, its length, its last line)."""
    from deploy.baremetal import trails
    require(isinstance(export, list) and export, "the witness export holds no event")
    chain, top = trails.LINE_CHAIN_START, 0
    for i, event in enumerate(export):
        line = ((event.get("detail") or {}).get("line") or "").encode() + b"\n"
        require((event.get("detail") or {}).get("line_sha256") == hashlib.sha256(line).hexdigest(),
                "witness event %d does not hold the line it names" % (i + 1))
        chain = trails.line_chain(chain, line)
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and value.get("outcome") == "ALLOW" and isinstance(value.get("epoch"), int) and not isinstance(value.get("epoch"), bool):
            top = max(top, value["epoch"])
    require(receipt.get("sequence") == len(export) and receipt.get("line_chain") == chain and receipt.get("line_sha256") == hashlib.sha256(line).hexdigest(),
            "the collector's receipt is not for this export (its length, its line chain or its last line)")
    require(trails._receipt_signed(receipt, keys, identity, stream), "the collector's receipt does not verify under the pinned receipt keys")
    return top


def witness_sequence(export, receipt, keys, identity, stream):
    """The highest beat-propose ALLOW sequence in the collector's export of one node's sync stream, from the
    same export and receipt as `witness_epoch`. Returns 0 if no beat-propose ALLOW event is present. Used for
    the recount floor under single-node (docs/design/single-node.md 4.7)."""
    from deploy.baremetal import trails
    require(isinstance(export, list) and export, "the witness export holds no event")
    chain, top, last = trails.LINE_CHAIN_START, 0, b""
    for i, event in enumerate(export):
        line = ((event.get("detail") or {}).get("line") or "").encode() + b"\n"
        require((event.get("detail") or {}).get("line_sha256") == hashlib.sha256(line).hexdigest(),
                "witness event %d does not hold the line it names" % (i + 1))
        chain = trails.line_chain(chain, line)
        last = line
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if (isinstance(value, dict) and value.get("event") == "beat-propose" and value.get("outcome") == "ALLOW"
                and isinstance(value.get("sequence"), int) and not isinstance(value.get("sequence"), bool)):
            top = max(top, value["sequence"])
    require(receipt.get("sequence") == len(export) and receipt.get("line_chain") == chain
            and receipt.get("line_sha256") == hashlib.sha256(last).hexdigest(),
            "the collector's receipt is not for this export (its length, its line chain or its last line)")
    require(trails._receipt_signed(receipt, keys, identity, stream), "the collector's receipt does not verify under the pinned receipt keys")
    return top


# ---- the node ----

def new_session(path, boot_id, rand=os.urandom, now=time.time):
    """This operation's session: a fresh nonce beside the boot ID, written root-only. Returns it. Written under the lock
    chainbundle.held and consume take: never read half-written, never removed in place of the one that was used."""
    session = {"nonce": rand(16).hex(), "boot_id": boot_id, "issued": int(now())}
    with membership._exclusive(path + ".lock"):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(session, f)
    return session


def held_session(path, boot_id, now=time.time):
    try:
        with open(path) as f:
            session = membership.load(f.read(4096))
    except FileNotFoundError:
        raise Refused("no recovery session on this node: run `recover session` first, and sign that one") from None
    membership.exact(session, ("nonce", "boot_id", "issued"), "the recovery session")
    require(session["boot_id"] == boot_id, "the recovery session is from another boot: make a new one")
    require(now() - session["issued"] <= SESSION_TTL, "the recovery session is older than %d s: make a new one" % SESSION_TTL)
    return session


def last_known(path, root_key):
    """The newest manifest this node's own disk still holds that verifies from the root, or None."""
    try:
        with open(path, "rb") as f:
            chain = membership.load(f.read(MAX_CHAIN_BYTES + 1), MAX_CHAIN_BYTES)
        return membership.accept_chain(None, chain, root_key)
    except (OSError, Refused, ValueError, KeyError, TypeError):
        return None


def owner_record(signed):
    """What the trail keeps of the owner's statement for a one-source recovery: its key and the statement's digest."""
    return {"owner_key": signed["key"], "statement": hashlib.sha256(membership.canonical(signed["statement"])).hexdigest()}


def handed(node, given, trail):
    """_restore's half, as regalia-sync: `given` is what apply() hands over. A refusal apply() made as root comes as
    `refused` and is only recorded (the trail is regalia-sync's: one writer); anything else is a restore."""
    sources = given.get("sources", {})
    # a refusal before the bundles were checked names their nodes with a mark (chainbundle.unverified)
    event_sources = (sorted(sources) or given.get("unverified", [])) + (["owner-chain"] if given.get("owner_chain") is not None else [])
    event = {"event": "recover", "sources": event_sources, "minimum": given["minimum"]}
    if given.get("one_source"):
        event["one_source"] = given["one_source"]
    if given.get("refused"):
        trail(dict(event, outcome="DENY", reason=str(given["refused"])[:240]))
        return {"recorded": True}
    return {"epoch": restore(node, sources, given["minimum"], trail, event,
                              owner_chain=given.get("owner_chain"))}


def restore(node, sources, minimum, trail, event=None, owner_chain=None):
    """As regalia-sync: convergence.recover through the node's Store. Returns the epoch it is at.
    It checks NO owner statement and takes `minimum` as given: every check of --one-source is apply()'s, as root,
    before the hand-over. That is no weaker than regalia-sync already is (it can call convergence.recover with any
    minimum from its own process); against a compromised regalia-sync the boundary is the TPM anchor, not this
    entry point (d9's read)."""
    from deploy.baremetal import convergence, node as node_module
    event = event or {"event": "recover", "sources": sorted(sources) + (["owner-chain"] if owner_chain is not None else []), "minimum": minimum}
    try:
        now = convergence.recover(node.store(), sources, minimum=minimum, owner_chain=owner_chain)
    except Refused as refusal:
        trail(dict(event, outcome="DENY", reason=str(refusal)[:240]))
        raise
    node_module.publish(node.store(), node.path(node_module.PUBLISHED))
    trail(dict(event, outcome="ALLOW", epoch=now["epoch"]))
    return now["epoch"]


def second_node_answers(node, tip, peer):
    """Whether a node the tip lets authorize, other than `peer` and this one, answers a pull over the service tunnel."""
    from deploy.baremetal import convergence, sync
    others = [n["node_id"] for n in tip["nodes"] if n["node_id"] not in (node.node_id, peer) and membership.may(tip, n["node_id"], "authorize")]
    try:
        transports = node.sources(tip, timeout=5)
    except Exception:      # noqa: BLE001 - this node cannot even reach its tunnel: nobody answers it
        return []
    answered = []
    for name in others:
        if name in transports:
            try:
                sync.Client(node.node_id, None, None, {name: transports[name]}, lambda event: None)._ask(
                    name, "pull", summary={"epoch": 0, "digest": "00" * 32}, sequence=0)
                answered.append(name)
            except (Refused, OSError, ValueError):
                continue
    return answered


def owner_check(node, signed, purpose, peer, now=None, boot_id=None):
    """The checks this node makes of the owner's statement for a one-source `purpose` from `peer`, as a callable given
    the peer's tip (refuses, or returns the statement): this boot's session, unexpired by authenticated time, the
    statement over that tip by one of its owner_keys, and no second node that may authorize answering.

    Under a single-node tip (the owner-chain path, docs/design/single-node.md 4.7), `second_node_answers` is
    not consulted (there are no other nodes) and the statement must be v2 (with collector_epoch)."""
    def check(tip, single_node=None):
        if single_node is None:
            single_node = membership.profile(tip) == membership.SINGLE_NODE
        if boot_id is None:
            with open("/proc/sys/kernel/random/boot_id") as f:
                booted = f.read().strip()
        else:
            booted = boot_id
        seconds = now() if now else _authenticated_now(node)          # one authenticated time for the session and the statement
        session = held_session(os.path.join(node.cfg["run_dir"], SESSION_FILE), booted, now=lambda: seconds)
        st = verify_owner(tip, signed, purpose, node.node_id, session_id(session), seconds, single_node=single_node, peer=peer)
        if not single_node:
            # under multi-node, check that no second node answers (the owner is the second source)
            answered = second_node_answers(node, tip, peer)
            require(not answered, "%s answers over the service tunnel: %s from two nodes, not with the owner" % (", ".join(answered), purpose))
        return st
    return check


def export(node, site_id, target, purpose, session, issued, sign=None, now=None):
    """This node's published chain for `target`'s recovery, signed with this node's TPM signing key (chainbundle.export): the
    bytes of the export. `site_id`, `session` and `issued` are what the recovering node's `recover session` printed; its age is
    judged by this node's own authenticated time. It reads, and changes nothing here."""
    from deploy.baremetal import chainbundle, node as node_module
    wanted = chainbundle.session_of(session, issued)
    manifest = node.manifest(reached=True)               # the published chain, judged against this node's TPM anchor and up to its counter
    chain = node_module.read_published(node.path(node_module.PUBLISHED))
    root_key = node.cfg["root_key"]
    require(membership.digest(verify_chain(chain, root_key)) == membership.digest(manifest),
            "the published chain changed while it was read: export again")
    seconds = now() if now else _authenticated_now(node)
    return chainbundle.export(chain, root_key=root_key, site_id=site_id, exporter=node.node_id, target=target, purpose=purpose,
                              session=wanted, now=seconds, sign=sign or node_module.node_beat_signer(node)._sign)


def remains(node):
    """What this node's TPM still holds of its anchor (membership.HighWater.remains), read as root: a lock that made is given
    back to the owner of the state directory, or the node's own sync could not take it (#388). One that cannot be given back
    is a refusal, which apply() records."""
    try:
        return node.anchor().remains()
    finally:
        try:
            membership.hand_back(node.path("membership.json"))
        except OSError as failure:                          # ELOOP: a link, never followed
            raise Refused("the membership file or a lock could not be given back to the owner of the state directory: %s" % failure) from failure


def apply(config_path, bundles=(), one_source=None, typed=None, run=subprocess.run, now=None,
          owner_chain=None, boot_id=None):
    """Root at the node's console: check everything, take the operator's typed phrase, use up the session, then restore as
    regalia-sync. `bundles` the bytes of each bundle (chainbundle.py); `one_source` the owner's signed statement (or None);
    `typed(prompt)` reads the console. Every decision is a line in the sync trail: a refusal here is handed over to
    regalia-sync to record, as the restore is (#387).

    `owner_chain` (the owner's whole chain, as a list of envelopes) and `one_source` (the owner's signed
    v2 statement) together form the single-node owner-chain recovery path (docs/design/single-node.md 4.7):
    `--owner-chain CHAIN.json --owner-statement ST.json` with no `--bundle`."""
    from deploy.baremetal import chainbundle, keyfd, node as node_module
    node = node_module.Node(node_module.load(config_path), run)
    owner = owner_record(one_source) if one_source is not None else None
    operation = chainbundle.Operation(node, "recover", now, boot_id)
    sources = {}                                        # who gave the chain: named only once its bundle has verified
    approved = None                                     # the owner's statement, once checked

    def hand_over(given):
        return run(["runuser", "-u", SYNC_USER, "-g", SYNC_USER, "-G", "tss", "--", "env", "-i", *membership.handover_env(),
                     sys.executable, "-Es", "-m", "deploy.baremetal.recover", "_restore", "--config", config_path],
                   cwd=PACKAGE_ROOT, capture_output=True, text=True, input=json.dumps(dict(given, sources=sources, one_source=owner)))

    # what the restore asks for again, as regalia-sync: one source with the owner, else the quorum the bundles had to meet
    minimum = None if one_source is None else 1
    try:
        require(bundles or owner_chain or one_source is not None, "at least one --bundle FILE or --owner-chain CHAIN.json")
        root_key = node.cfg["root_key"]
        known = last_known(node.path("membership.json"), root_key)
        operation.begin()
        if owner_chain is not None:
            require(not bundles, "--owner-chain does not take --bundle: give the owner's chain alone (single-node, docs/design/single-node.md 4.7)")
            tip = verify_chain(owner_chain, root_key, known)
            # under single-node, the owner's statement must be v2 (with collector_epoch); under a multi-node
            # tip the owner chain is refused here, before the statement is read (a v1 statement has no
            # collector_epoch: reading it would be an unrecorded KeyError, not a Refused -- review defcc750)
            is_single = membership.profile(tip) == membership.SINGLE_NODE
            require(is_single,
                    "owner_chain is refused under a %s tip: only a single-node manifest accepts it as the sole source"
                    % membership.profile(tip))
            approved = owner_check(node, one_source, "recover", "owner-chain", now, boot_id=boot_id)(tip, single_node=is_single)
            phrase = "recover %s to epoch %d %s from owner-chain collector at epoch %d" % (
                node.node_id, tip["epoch"], membership.digest(tip)[:8], one_source["statement"]["collector_epoch"])
        else:
            counter, records = remains(node)
            agreed = operation.take(list(bundles), root_key=root_key, last_known=known, counter=counter, records=records,
                                    one_source=one_source is not None)
            sources.update((name, agreed.chain) for name in agreed.exporters)
            if one_source is not None:
                approved = owner_check(node, one_source, "recover", agreed.exporters[0], now, boot_id=boot_id)(agreed.tip)
            else:
                minimum = len(sources)
            phrase = "recover %s to epoch %d %s from %s%s" % (node.node_id, agreed.epoch, agreed.tip_digest[:8],
                                                              "+".join(sorted(sources)), " and the owner" if one_source is not None else "")
        operation.compare(typed or keyfd.tty_line)
        said = (typed or keyfd.tty_line)("%sType exactly: %s\n> " % (operation.shown(), phrase))
        require(said.strip() == phrase, "the phrase typed is not this recovery's: nothing was changed")
        operation.consume(approved)
    except Refused as refusal:
        refusal_payload = {"minimum": minimum, "refused": str(refusal)}
        if not sources and (bundles or owner_chain is None):
            refusal_payload["unverified"] = chainbundle.unverified(bundles)
        if owner_chain is not None:
            refusal_payload["owner_chain"] = True
        done = hand_over(refusal_payload)
        if done.returncode != 0:
            raise Refused("%s; and the refusal could not be recorded in the sync trail: %s"
                          % (refusal, (done.stderr or done.stdout).strip()[-400:])) from refusal
        raise
    done = hand_over({"minimum": minimum, "owner_chain": owner_chain, "one_source": one_source})
    require(done.returncode == 0, "the restore, as %s, did not finish: %s" % (SYNC_USER, (done.stderr or done.stdout).strip()[-400:]))
    return json.loads(done.stdout.strip().splitlines()[-1])["epoch"]


def _authenticated_now(node):
    from deploy.baremetal import heartbeat
    return heartbeat.authenticated_now(node.clock(), node.tpm_clock(), None)[0]


def main(argv=None):
    from deploy.baremetal import node as node_module
    parser = argparse.ArgumentParser(prog="recover", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="op", required=True)
    s = sub.add_parser("session", help="(root, on the node) a fresh session for this operation")
    s.add_argument("--config", required=True)
    x = sub.add_parser("export", help="(root, on another node) this node's chain for a node that recovers, signed with this node's key")
    x.add_argument("--config", required=True)
    x.add_argument("--site", required=True, help="the recovering node's SITE, as `recover session` printed it there")
    x.add_argument("--node-id", required=True, help="the node being recovered")
    x.add_argument("--purpose", required=True, choices=("recover", "reanchor"), help="the command the bundle is for")
    x.add_argument("--session", required=True, help="the SESSION it printed")
    x.add_argument("--session-issued", type=int, required=True, help="the ISSUED time it printed")
    x.add_argument("--out", required=True, help="a new file: carry it to the owner, who countersigns it (owner.py countersign)")
    a = sub.add_parser("apply", help="(root, at the node's console) recover this node's membership from its peers")
    a.add_argument("--config", required=True)
    a.add_argument("--bundle", action="append", default=[], metavar="BUNDLE.json",
                   help="one other node's chain, signed for this session by that node and by the owner's bundle key; one from each")
    a.add_argument("--one-source", action="store_true", help="one --bundle, the owner the second source (needs --owner-statement)")
    a.add_argument("--owner-statement",
                   help="the owner's signed statement: the second source with --one-source, or the v2 statement over "
                        "--owner-chain (single-node, docs/design/single-node.md 4.7: with collector_epoch)")
    a.add_argument("--owner-chain", help="the owner's whole chain (single-node: docs/design/single-node.md 4.7; "
                    "refused under a multi-node tip; needs --owner-statement)")
    r = sub.add_parser("_restore")
    r.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    try:
        if args.op == "_restore":
            import pwd
            require(os.geteuid() == pwd.getpwnam(SYNC_USER).pw_uid, "_restore runs as %s only (apply hands over to it with runuser)" % SYNC_USER)
            node = node_module.Node(node_module.load(args.config))
            given = membership.load(sys.stdin.read(4 * MAX_CHAIN_BYTES + 1).encode(), 4 * MAX_CHAIN_BYTES)
            trail = node_module.Trail(node.path("sync-audit.jsonl"), "sync")
            print(json.dumps(handed(node, given, trail)))
            return 0
        if os.geteuid() != 0:
            print("REFUSED: run as root, at the node's console", file=sys.stderr)
            return 2
        cfg = node_module.load(args.config)
        if args.op == "session":
            with open("/proc/sys/kernel/random/boot_id") as f:
                # issued by the same authenticated time the statement is later checked by
                node = node_module.Node(cfg)
                seconds = _authenticated_now(node)
                session = new_session(os.path.join(cfg["run_dir"], SESSION_FILE), f.read().strip(), now=lambda: seconds)
            print("SESSION %s ISSUED %d SITE %s (good for %d s: give THESE to `recover export` on each other node as --session, "
                  "--session-issued and --site, and the first two to the owner's countersign and sign-recovery)"
                  % (session_id(session), session["issued"], node.site["site"], SESSION_TTL))
            return 0
        if args.op == "export":
            from deploy.baremetal import chainbundle
            raw = export(node_module.Node(cfg), args.site, args.node_id, args.purpose, args.session, args.session_issued)
            chainbundle.write(args.out, raw)
            print("WRITTEN: %s, this node's chain for %s's %s; the owner must countersign it (owner.py countersign) before %s takes it"
                  % (args.out, args.node_id, args.purpose, args.node_id))
            return 0
        from deploy.baremetal import chainbundle
        bundles = [chainbundle.read(path) for path in args.bundle]
        statement_doc = None
        if args.one_source or args.owner_chain:
            require(args.owner_statement, "--one-source and --owner-chain need --owner-statement")
            with open(args.owner_statement, "rb") as f:
                statement_doc = membership.load(f.read(65536))
        owner_chain_doc = None
        if args.owner_chain:
            with open(args.owner_chain, "rb") as f:
                owner_chain_doc = membership.load(f.read(MAX_CHAIN_BYTES + 1), MAX_CHAIN_BYTES)
        print("RECOVERED: this node is at epoch %d" % apply(args.config, bundles, statement_doc,
                                                            owner_chain=owner_chain_doc))
    except (Refused, OSError, ValueError, KeyError) as refusal:
        print("REFUSED: %s" % refusal, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
