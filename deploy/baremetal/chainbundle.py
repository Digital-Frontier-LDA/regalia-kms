"""A peer's whole membership chain, carried by hand to a node that recovers without SSH (regalia-kms-fvg).

A node whose membership does not load takes whole chains from its peers (recover.py, reanchor.py). Each chain used to
come over SSH, and that channel was what said WHICH peer gave it. A bundle says it itself:

    {"schema": "regalia-chain-bundle/v1", "statement": {...}, "chain": [<signed envelopes>], "peer_sig": "<hex>", "owner_sig": "<hex>"}

    statement = {"site_id": the recovering node's site (its site configuration's `site`), "exporter": the peer that gives
                 the chain, "target": the recovering node, "purpose": "recover" | "reanchor", "boot_id", "nonce", "issued":
                 the recovering node's session (`recover session`), "epoch", "tip_digest": the chain's newest manifest,
                 "chain_sha256": SHA-256 of the chain's canonical JSON}

TWO SIGNATURES over the same canonical statement, each in its own domain, both required:
  peer_sig   by the exporter's `signing_key`, as the chain's own newest manifest names it: which node gave the chain.
  owner_sig  by the owner's offline bundle key, whose public half the node is given: the owner let this bundle through.
             It never counts as a peer, and it is not the owner's statement of `--one-source` (recover.verify_owner):
             the bundle key may not be any key the manifest or the root has.

HOW ONE IS MADE. On the peer, `recover export` writes an export: the same statement and chain with peer_sig alone, under its own
schema, so it never passes for a bundle. Off the nodes, `owner.py countersign` judges it as the recovering node will, as far as
that can be judged there, and adds owner_sig.

THE QUORUM is a majority of the DESIGNED nodes (membership.node_floor), so both other nodes of three: never of the bundles
given, the nodes that answered or the nodes still live. A node and a signing key count once. Every bundle ends at the same
epoch and manifest, which extends what this node's disk, TPM counter and record slots still hold. One bundle is never
enough here. A tip of schema v1 to v3 is refused, and so is a single-node one (its source is the owner's chain).

THE SESSION is used once. `held` gives it, `consume` takes it after the operator confirmed and before the first change,
checking it and its window again. Consuming makes a used mark of its own for that session, which can be made only once and
stays until the reboot that ends every session, and then removes the session. So a copy of any session used in this boot,
put back, is refused by its mark; and were a mark lost, its session is gone too. A doubt of any kind is a refusal.

WHAT THIS DOES NOT SHOW: that the tip is the newest one. `issued` is the session's time, not the chain's. One compromised
exporter can withhold a newer revocation, and where the other peer has not received it either, both agree on the older tip.

This module reads and judges, and uses up the session. It holds no key and changes no membership: recover.py and reanchor.py
do, through Operation.
"""
import collections
import hashlib
import os
import re
import stat

from deploy.baremetal import membership, recover

Refused, require = membership.Refused, membership.require

SCHEMA = "regalia-chain-bundle/v1"
DOMAINS = {"peer": b"regalia-chain-bundle-peer/v1\0", "owner": b"regalia-chain-bundle-owner/v1\0"}
PURPOSES = ("recover", "reanchor")
BUNDLE_KEYS = ("schema", "statement", "chain", "peer_sig", "owner_sig")
EXPORT_SCHEMA = "regalia-chain-export/v1"                    # what a peer hands to the owner: no owner_sig yet
EXPORT_KEYS = ("schema", "statement", "chain", "peer_sig")
STATEMENT_KEYS = ("site_id", "exporter", "target", "purpose", "boot_id", "nonce", "issued", "epoch", "tip_digest", "chain_sha256")
SESSION_KEYS = ("nonce", "boot_id", "issued")
MAX_BUNDLE_BYTES = membership.MAX_CHAIN_BYTES + 4096         # the chain, and room for the statement and the signatures
MAX_SESSION_BYTES = 4096
USED = ".used"                                               # a used session's mark: the session's path, this and its nonce
NODE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
SITE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
BOOT_ID = re.compile(r"[A-Za-z0-9-]{1,64}")

# one bundle that verified, and what a quorum of them agreed on
Verified = collections.namedtuple("Verified", "exporter signing_key epoch tip chain digests")
Agreed = collections.namedtuple("Agreed", "epoch tip_digest tip chain exporters")


# ---- the document ----

def chain_digest(chain):
    return hashlib.sha256(membership.canonical(chain)).hexdigest()


def _text(value, pattern, label):
    require(isinstance(value, str) and pattern.fullmatch(value) is not None, "%s is malformed" % label)


def _session_fields(session, label):
    membership.hex_field(session["nonce"], 32, "%s's nonce" % label)
    _text(session["boot_id"], BOOT_ID, "%s's boot_id" % label)
    require(type(session["issued"]) is int and session["issued"] >= 0, "%s's issued must be a time in seconds" % label)


def checked(st):
    """The statement `st`, if it has exactly its fields and each has its form."""
    membership.exact(st, STATEMENT_KEYS, "the bundle's statement")
    _text(st["site_id"], SITE_ID, "the bundle's site_id")
    _text(st["exporter"], NODE_ID, "the bundle's exporter")
    _text(st["target"], NODE_ID, "the bundle's target")
    require(st["purpose"] in PURPOSES, "the bundle's purpose is one of %s" % ", ".join(PURPOSES))
    _session_fields(st, "the bundle")
    require(type(st["epoch"]) is int and st["epoch"] >= 1, "the bundle's epoch must be an integer from 1")
    membership.hex_field(st["tip_digest"], 64, "the bundle's tip_digest")
    membership.hex_field(st["chain_sha256"], 64, "the bundle's chain_sha256")
    return st


def statement(site_id, exporter, target, purpose, session, chain):
    """What a bundle of `chain` says. The caller has verified the chain: this only names its end."""
    tip = chain[-1]["manifest"]
    return checked({"site_id": site_id, "exporter": exporter, "target": target, "purpose": purpose, "boot_id": session["boot_id"],
                    "nonce": session["nonce"], "issued": session["issued"], "epoch": tip["epoch"],
                    "tip_digest": membership.digest(tip), "chain_sha256": chain_digest(chain)})


def message(role, st):
    """The bytes `role` ("peer" or "owner") signs: its own domain and the canonical statement."""
    require(role in DOMAINS, "a bundle is signed as one of %s" % ", ".join(sorted(DOMAINS)))
    return DOMAINS[role] + membership.canonical(checked(st))


def encode(st, chain, peer_sig, owner_sig):
    return membership.canonical({"schema": SCHEMA, "statement": st, "chain": chain, "peer_sig": peer_sig, "owner_sig": owner_sig})


def parse(raw, schema=SCHEMA, keys=BUNDLE_KEYS):
    """The bundle (or the export) in the bytes `raw`: its size first, then one document in its one form, exact fields."""
    require(isinstance(raw, bytes), "a bundle is bytes")
    doc = membership.load(raw, MAX_BUNDLE_BYTES)
    membership.exact(doc, keys, "the bundle")
    require(raw == membership.canonical(doc), "the bundle is not in its canonical form")
    require(doc["schema"] == schema, "the bundle's schema must be %s" % schema)
    require(isinstance(doc["chain"], list) and doc["chain"], "the bundle's chain is a non-empty list of signed envelopes")
    checked(doc["statement"])
    return doc


def session_of(text, issued):
    """The session `recover session` printed as NONCE:BOOT_ID and ISSUED, as someone carried it to another machine."""
    nonce, colon, boot_id = text.partition(":")
    require(colon, "the session is NONCE:BOOT_ID, as `recover session` printed it")
    session = {"nonce": nonce, "boot_id": boot_id, "issued": issued}
    _session_fields(session, "the session")
    return session


def write(path, raw):
    """A new file at `path`, on disk: on a stick that is pulled next, too. One that is there already is left as it is."""
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    _sync(os.path.dirname(os.path.abspath(path)))


# ---- one bundle, and a quorum of them ----

def _in_window(session, now):
    require(0 <= now - session["issued"] <= recover.SESSION_TTL,
            "the recovery session is older than %d s, or from the future: make a new one" % recover.SESSION_TTL)


def _made_for(st, field, want):
    require(st[field] == want, "the bundle's %s is %s, not this operation's (%s)" % (field, st[field], want))


def no_other_role(owner_hex, tip, root_key):
    """The owner's bundle key is no key the root or the manifest `tip` has for anything else."""
    taken = {hexkey for _, hexkey in membership.root_entries(root_key)}
    taken |= {entry["key"] for entry in tip["owner_keys"]} | {tip["anchor_policy_key"]["key"]}
    taken |= {node["signing_key"]["key"] for node in tip["nodes"] if "signing_key" in node}
    require(owner_hex not in taken, "the owner's bundle key already has another role in this cluster")


def _from_peer(doc, root_key, last_known, counter, records):
    """The chain in `doc`, if it verifies, reaches the floors given, and its exporter may authorize under its tip and signed for
    it. The part of verify() that needs no word from the owner."""
    st, chain, target = doc["statement"], doc["chain"], doc["statement"]["target"]
    require(st["exporter"] != target, "%s cannot be a source for its own recovery" % target)
    require(st["chain_sha256"] == chain_digest(chain), "the bundle's statement is not over the chain it carries")
    try:
        tip = recover.verify_chain(chain, root_key, last_known)
        digests = [membership.digest(envelope["manifest"]) for envelope in chain]
    except (KeyError, TypeError, ValueError, AttributeError) as malformed:
        raise Refused("the bundle's chain is malformed (%s)" % type(malformed).__name__) from malformed
    require(len(chain) == tip["epoch"], "the bundle's chain repeats an epoch")
    require((st["epoch"], st["tip_digest"]) == (tip["epoch"], digests[-1]), "the bundle names epoch %d, %s..., not its chain's tip (epoch %d)"
            % (st["epoch"], st["tip_digest"][:16], tip["epoch"]))
    require(counter is None or tip["epoch"] >= counter, "the bundle's chain ends at epoch %d, below the TPM counter (%s)" % (tip["epoch"], counter))
    for epoch, recorded in records:
        if epoch:                                            # a slot as it was defined, epoch 0, names no manifest
            require(epoch <= len(digests) and digests[epoch - 1] == recorded, "a record slot of the TPM holds another manifest at "
                    "epoch %d, or a later one than the bundle's chain" % epoch)
    require(tip["schema"] in membership.QUORUM_SCHEMAS, "the bundle's tip is %s: a chain of schema v1 to v3 names no signing key "
            "for its nodes, and is not taken" % tip["schema"])
    require(membership.profile(tip) != membership.SINGLE_NODE, "a single-node chain has no peer: recover it from the owner's chain")
    nodes = membership.validate(tip)
    require(target in nodes, "%s is not a node of the bundle's chain" % target)
    require(membership.may(tip, st["exporter"], "authorize"), "%s may not authorize under the bundle's tip: it is no source" % st["exporter"])
    alg, key = membership.typed_key(nodes[st["exporter"]].get("signing_key"), "%s's signing_key" % st["exporter"], membership.SIGNING_KEY_ALGS)
    membership.verify_revocation(alg, key, message("peer", st), doc["peer_sig"], "peer bundle")
    return Verified(st["exporter"], key, tip["epoch"], tip, chain, digests)


def export(chain, *, root_key, site_id, exporter, target, purpose, session, now, sign):
    """What `exporter` hands to the owner for `target`'s recovery: `chain`, its own published one, and its signature over the
    statement. `sign(message)` gives r || s in hex. The result is judged here as the owner's machine and the recovering node
    will judge it, so one they would refuse is not written."""
    _in_window(session, now)
    st = statement(site_id, exporter, target, purpose, session, chain)
    doc = {"schema": EXPORT_SCHEMA, "statement": st, "chain": chain, "peer_sig": sign(message("peer", st))}
    _from_peer(doc, root_key, None, None, ())
    return membership.canonical(doc)


def opened(raw, *, root_key, target, purpose, session):
    """(the export `raw`, what it holds) on the owner's machine, for the operation the recovering node's console showed. This
    machine knows no floor of that node's, and its clock proves nothing: the node judges both."""
    doc = parse(raw, EXPORT_SCHEMA, EXPORT_KEYS)
    for field, want in [("target", target), ("purpose", purpose)] + [(field, session[field]) for field in SESSION_KEYS]:
        _made_for(doc["statement"], field, want)
    return doc, _from_peer(doc, root_key, None, None, ())


def verify(raw, *, owner_key, root_key, site_id, target, purpose, session, now, last_known, counter, records):
    """The bundle `raw`, if it was made for this operation by a peer the chain lets authorize and passed by the owner.

    `owner_key`: the owner's bundle key, a typed entry ({"alg", "key"}). `site_id`, `target`, `purpose`: this node's site,
    its node ID and the command. `session`: what `held` gave. `now`: authenticated time, in seconds. `last_known`: the
    newest manifest this node's disk still holds, or None. `counter`: the TPM counter's epoch, or None where it cannot be
    read. `records`: the (epoch, manifest digest) of every record slot that still holds a valid record. None of these has a
    default: a caller that has no floor says so."""
    doc = parse(raw)
    st = doc["statement"]
    for field, want in (
            ("site_id", site_id),
            ("target", target),
            ("purpose", purpose),
            ("boot_id", session["boot_id"]),
            ("nonce", session["nonce"]),
            ("issued", session["issued"])):
        _made_for(st, field, want)
    _in_window(session, now)
    one = _from_peer(doc, root_key, last_known, counter, records)
    owner_alg, owner_hex = membership.typed_key(owner_key, "the owner's bundle key", membership.OWNER_KEY_ALGS)
    no_other_role(owner_hex, one.tip, root_key)
    membership.verify_revocation(owner_alg, owner_hex, message("owner", st), doc["owner_sig"], "owner bundle")
    return one


def quorum(verified):
    """What the `verified` bundles agree on, if a majority of the designed nodes gave them."""
    require(verified, "at least one bundle is needed")
    verified = sorted(verified, key=lambda one: one.exporter)
    first = verified[0]
    for other in verified[1:]:
        for epoch, (ours, theirs) in enumerate(zip(first.digests, other.digests), 1):
            require(ours == theirs, "CONFLICT: the bundles' chains differ at epoch %d: two manifests were signed for one epoch; "
                    "nothing is taken; record an incident" % epoch)
    require(len({one.epoch for one in verified}) == 1, "the bundles end at different epochs (%s): let the nodes sync, and export again"
            % ", ".join("%s at %d" % (one.exporter, one.epoch) for one in verified))
    need = membership.node_floor(first.tip)
    have = min(len({one.exporter for one in verified}), len({one.signing_key for one in verified}))
    require(have >= need, "bundles from %d of the %d other nodes this needs: a majority of the cluster's designed nodes, each "
            "counted once" % (have, need))
    return Agreed(first.epoch, first.digests[-1], first.tip, first.chain, tuple(sorted({one.exporter for one in verified})))


def verify_set(raws, **operation):
    """verify() of every bundle in `raws` for one operation, then quorum()."""
    return quorum([verify(raw, **operation) for raw in raws])


# ---- the session, used once ----

def _read(path):
    """The session document at `path`: a regular file with one name, this user's alone, never through a link."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        held = os.fstat(f.fileno())
        require(stat.S_ISREG(held.st_mode) and held.st_nlink == 1 and held.st_uid == os.geteuid() and held.st_mode & 0o077 == 0,
                "%s is not a private file of this user's" % path)
        session = membership.load(f.read(MAX_SESSION_BYTES + 1), MAX_SESSION_BYTES)
    membership.exact(session, SESSION_KEYS, "the recovery session")
    _session_fields(session, "the recovery session")
    return session


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _owned_directory(path):
    where = os.stat(os.path.dirname(path), follow_symlinks=False)
    require(stat.S_ISDIR(where.st_mode) and where.st_uid == os.geteuid() and where.st_mode & 0o022 == 0,
            "the directory of %s can be changed by another user" % path)


def _mark(path, nonce):
    return "%s%s.%s" % (path, USED, nonce)


def _spent(path, nonce):
    """Whether the session `nonce` has its used mark, whatever that holds. Only "no such file" says it has none."""
    try:
        os.lstat(_mark(path, nonce))
    except FileNotFoundError:
        return False
    except OSError as failure:
        raise Refused("the recovery session cannot be shown unused, so it counts as used: %s" % failure) from failure
    return True


def _make_mark(mark, session):
    """The used mark of `session`, on disk. It is made once: one that is there already is an error, and is left as it is."""
    fd = os.open(mark, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(membership.canonical(session))
        f.flush()
        os.fsync(f.fileno())
    _sync(os.path.dirname(mark))


def _held(path, boot_id, now):
    """The unused session at `path`, of this boot and inside its window. The caller holds the session's lock."""
    try:
        session = _read(path)
    except FileNotFoundError:
        raise Refused("no recovery session on this node (none was made, or it was already used): run `recover session`, and have "
                      "new bundles signed") from None
    require(not _spent(path, session["nonce"]), "the recovery session was already used: run `recover session` again, and have new "
            "bundles signed")
    require(session["boot_id"] == boot_id, "the recovery session is from another boot: make a new one")
    _in_window(session, now)
    return session


def held(path, boot_id, now):
    """This operation's unused session, checked before anything is asked. `now` gives authenticated time, in seconds."""
    path = os.path.abspath(path)
    try:
        _owned_directory(path)
        with membership._exclusive(path + ".lock"):
            return _held(path, boot_id, now())
    except OSError as failure:
        raise Refused("the recovery session cannot be read: %s" % failure) from failure


def consume(path, session, boot_id, now, statement=None):
    """Uses up `session`, which `held` gave: after the operator confirmed, before the first change. It returns only when the
    session has its mark and is gone from `path`, both synced; on a refusal nothing may be changed. A process killed once the
    mark is there leaves a used session: the operation starts again from a new one. `statement` is the owner's, where there is
    one: it was checked before the prompt and runs out before the session does. Both are judged by one time, read once the
    lock is held: the prompt may have stood open, and the lock may have been waited for."""
    path = os.path.abspath(path)
    try:
        _owned_directory(path)
        with membership._exclusive(path + ".lock"):
            seconds = now()
            current = _held(path, boot_id, seconds)
            require(current == session, "the recovery session is another session than the one this operation checked")
            require(statement is None or seconds < statement["expires"], "the owner's statement expired before the session was used: "
                    "nothing was changed; make a new session and have a new one signed")
            mark = _mark(path, session["nonce"])
            _make_mark(mark, session)
            # `recover session` takes this lock too; a writer that does not is still caught here, before the removal
            require(_read(path) == session, "another session took this one's place while it was consumed")
            os.unlink(path)
            _sync(os.path.dirname(path))
            require(_read(mark) == session, "the used mark does not hold the session it was made for")
    except OSError as failure:
        raise Refused("the recovery session cannot be marked as used (%s): nothing was changed; make a new one" % failure) from failure


# ---- one recovery at this node's console, for recover.py and reanchor.py ----

def read(path):
    """A bundle file's bytes, no more than one may hold (parse() refuses the byte above)."""
    with open(path, "rb") as f:
        return f.read(MAX_BUNDLE_BYTES + 1)


UNVERIFIED = "unverified:"                                    # no node ID holds a colon


def unverified(raws):
    """Who the bundles `raws` say gave them, for the trail line of a refusal made before they were checked: each name behind
    UNVERIFIED, so that no reader takes it for a source that held. Never empty: a file that names no node is there too."""
    names = set()
    for raw in raws:
        try:
            name = membership.load(raw, MAX_BUNDLE_BYTES)["statement"]["exporter"]
        except (Refused, KeyError, TypeError):
            name = None
        names.add(UNVERIFIED + (name if isinstance(name, str) and NODE_ID.fullmatch(name) else "(no name)"))
    return sorted(names) or [UNVERIFIED + "(no bundle)"]


class Operation:
    """One `purpose` ("recover" or "reanchor") on this node: its session, what its bundles say, and the session used up.

    begin() before anything else, so a used session is refused before any prompt; take() for the bundles; compare() once
    everything else has passed; consume() after the typed phrase and before the first change. `now` and `boot_id` stand in for
    authenticated time and the kernel's."""

    def __init__(self, node, purpose, now=None, boot_id=None):
        self.node, self.purpose = node, purpose
        self.path = os.path.join(node.cfg["run_dir"], recover.SESSION_FILE)
        self.now = now or (lambda: recover._authenticated_now(node))
        self.boot_id, self.session, self.fingerprint = boot_id, None, None

    def begin(self):
        if self.boot_id is None:
            with open("/proc/sys/kernel/random/boot_id") as f:
                self.boot_id = f.read().strip()
        self.session = held(self.path, self.boot_id, self.now)
        return self

    def take(self, raws, *, root_key, last_known, counter, records, one_source):
        """What the bundles `raws` agree on. `one_source`: exactly one is enough, because the caller then checks the owner's
        own statement over its tip and its exporter (recover.owner_check, #387); otherwise it takes a quorum()."""
        key = self.node.cfg.get("owner_bundle_key")
        require(key is not None, "node.json has no owner_bundle_key, so this node takes no bundle: it comes with the node's "
                "configuration (enrolment, or a configuration change), never at a recovery")
        require(not one_source or len(raws) == 1, "--one-source takes exactly one --bundle (%d given): with two, %s from both"
                % (len(raws), self.purpose))
        verified = [verify(raw, owner_key={"alg": "ed25519", "key": key}, root_key=root_key, site_id=self.node.site["site"],
                           target=self.node.node_id, purpose=self.purpose, session=self.session, now=self.now(),
                           last_known=last_known, counter=counter, records=records) for raw in raws]
        self.fingerprint = hashlib.sha256(bytes.fromhex(key)).hexdigest()
        if one_source:
            (one,) = verified
            return Agreed(one.epoch, one.digests[-1], one.tip, one.chain, (one.exporter,))
        return quorum(verified)

    def compare(self, ask):
        """The bundle key's fingerprint, typed from the owner's paper record, must be node.json's. Whoever can change that
        file can countersign with the key they put there, and then nothing the node holds tells the two apart. It is asked for
        before the node shows its own, and a refusal does not say it: copied from the screen it would prove nothing. Nothing
        is asked where no bundle was taken (the owner's chain)."""
        if self.fingerprint is None:
            return
        typed = ask("Type the SHA-256 of the owner's bundle key, 64 hex digits, from the owner's PAPER record. This node does "
                    "not show it first.\n> ")
        require(re.sub(r"[\s:]", "", typed or "").lower() == self.fingerprint, "the bundle key in node.json is not the one typed: "
                "either it was mistyped, or someone changed node.json. Nothing was changed")

    def shown(self):
        """The fingerprint as the confirmation shows it, or nothing where no bundle was taken."""
        return "" if self.fingerprint is None else "The owner's bundle key, SHA-256 %s, is the one typed.\n" % self.fingerprint

    def consume(self, statement=None):
        """Uses up the session, under the owner's `statement` where there is one."""
        consume(self.path, self.session, self.boot_id, self.now, statement)
