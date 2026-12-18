#!/usr/bin/env python3
"""Re-anchor: give a KMS node a new TPM anchor for its membership, when the anchor itself is unusable
(#68; MEMBERSHIP-RECOVERY.md is the procedure).

A node's TPM holds the epoch it has accepted and which manifest that was (membership.HighWater). A chain
that is rolled back, lost or substituted is restored UNDER that anchor (membership.Store.restore,
convergence.recover): the anchor decides. This command is for the other case, where the anchor cannot
decide anything: neither record slot is valid, an index is gone, the counter and the record are out of
step, or the TPM was replaced. Then every load and every restore is refused, by design, and no peer can
help. The way back is a new anchor.

A NEW ANCHOR FORGETS WHAT THE TPM KNEW. It is the one operation that resets a node's rollback protection,
so it is the one an attacker would want, and it is fenced accordingly:

  * AN OPERATOR, ON THE HOST. It is this command, run by hand. Nothing calls reanchor() from a service, and
    the code that talks to peers (convergence.py) has no re-anchor in it.
  * TWO OTHER NODES. Whole chains from at least two other nodes, each in a bundle that node and the owner's offline
    bundle key signed for this one operation (chainbundle.py, regalia-kms-fvg), each one the newest manifest lets
    authorize, agreeing at every epoch, and ALL ending at the same epoch: a node that is ahead of the others
    is refused, since its newest epochs would rest on that node alone. Two nodes are the quorum everything
    else in the cluster rests on (#199: there is no authority host any more; two compromised nodes could
    already sign heartbeats and revocations, which is the accepted trade-off on #199). None may be the node
    being re-anchored.
    ONE OTHER NODE AND THE OWNER (--one-source, #387): when only one other node is left, the owner is the
    second source, by a statement signed off the nodes (owner.py sign-recovery --purpose reanchor) beside that node's
    bundle, naming that node and its tip, for this node and this operation's session, for minutes (recover.py says what
    is checked). The
    TPM no longer bounds a re-anchor from below, so the owner's tool does: it refuses a tip below what the
    owner's machine signed, or below what the audit collector saw. The chain must extend the manifest this
    node's disk still holds, and no second node that may authorize may answer (else: use two).
    THE OWNER'S CHAIN ALONE (--owner-chain, single-node, docs/design/single-node.md 4.7): under a single-node
    tip, the owner's whole chain is the sole source: it goes through the same floor, records and extends-disk
    checks but skips the "may authorize" check (the owner is not a node). The owner's v2 statement (with
    collector_epoch) is checked over the chain's tip, and second_node_answers is not consulted (there are no
    other nodes). Refused under a multi-node tip; no --bundle with it.
  * ONE SESSION, USED ONCE. After the phrase and before the first change the operation's session is used up, so the same
    bundles or statement never run twice in one boot. Interrupted after that, run it again from a new session (`recover
    session`), with newly signed bundles of the same chains.
  * A USABLE ANCHOR IS NEVER RESET. If the counter reads and the record is valid and in step, this refuses.
  * A TPM THAT DOES NOT ANSWER IS NOT RE-ANCHORED. "The index is not defined", said by the TPM, is an
    unusable anchor. A TPM or a tool that fails says nothing about the anchor, and this refuses.
  * NOTHING THE TPM STILL HOLDS IS FORGOTTEN. The chain must reach the old counter's epoch while it reads,
    reach the epoch of every record slot that still holds a valid record, and carry that slot's manifest.
  * NEVER LESS THAN IT HELD, NEVER AN EMPTY ANCHOR. The new record is written into a record slot before the
    old counter is touched, and the new counter is defined AT the chain's epoch. No valid record slot is
    deleted. Interrupted anywhere, the node holds what it held before, or the new record beside a counter
    out of step with it (unusable), or the finished anchor: never less than it held, and never an anchor
    that would accept another chain.
  * VERIFIED FIRST. All of the above is checked before anything is changed; a refusal changes nothing.
  * TYPED, AT A TERMINAL. The operator types a phrase naming the node, the epoch and the manifest digest
    being anchored. It is a deliberate act, not a secret: what authorizes the change is the TPM's owner
    authorization.
  * RECORDED. The request, naming the epoch and manifest, is appended to the audit log before anything is
    asked or changed (without a writable log nothing is done); then the outcome: ALLOW, DENY (nothing
    changed), or INCOMPLETE (the anchor was being replaced and it did not finish: run it again).
  * GIVEN BACK. Run as root, it writes the membership file as root; done (or INCOMPLETE), it gives that file and any
    lock it made back to the owner of the state directory (regalia-sync's, enrol._hand_over), or the node's own sync
    could not read its chain (#388). Its lock on the anchor is the node's own (highwater.lock in the state directory).

    python3 -Es -m deploy.baremetal.reanchor --membership /var/lib/regalia-sync/membership.json --root-key HEX \\
        --tpm-index 0x1500016 --tcti device:/dev/tpmrm0 --node-id b --node-config /etc/regalia/node.json \\
        --bundle a-bundle.json --bundle c-bundle.json

It needs the TPM's owner authorization, as defining the anchor did at commissioning.
"""
import argparse
import contextlib
import errno
import fcntl
import os
import re
import stat
import subprocess
import sys
import time

from deploy.baremetal import convergence, membership, ownerauth, trails

Refused, require = membership.Refused, membership.require


class Incomplete(Exception):
    """The anchor was being replaced and the operation did not finish. Not a refusal: something changed.
    Run the command again, from a new session."""


class Unrecorded(Exception):
    """The re-anchor is done and its outcome could not be written to the audit log."""

    def __init__(self, summary, failure):
        super().__init__(str(failure))
        self.summary = summary


def _unusable(store):
    """Why the anchor is unusable. Refused where it is usable, and where the TPM does not answer."""
    reason = store.hw.unusable()
    require(reason is not None, "the TPM anchor is usable: it is not reset. A chain that is rolled back, lost or substituted is "
            "restored under the anchor it has (convergence.recover)")
    return reason


def plan(store, sources, node_id, owner=None, owner_chain=None, owner_chain_check=None):
    """What a re-anchor would do, having verified everything that can be verified without changing anything:
    {"reason": why the anchor is unusable, "counter": the old counter's epoch or None, "records": the record
    slots that still hold a valid record, "epoch", "manifest_digest" and "manifest": the newest manifest of
    the chain to anchor, "chain": that chain (every source's), "sources": who gave one}.

    `owner_chain` (the owner's whole chain, a separate argument so a node can never be named "owner") is the
    single-node re-anchor (docs/design/single-node.md 4.7): sufficient alone under a single-node tip, refused
    under a multi-node tip. `sources` must be empty when it is given (a single-node manifest has no other
    node to give a chain). The floor, the records and the extends-disk checks are the same as from peers.

    `owner_chain_check` (a callable given the chain's NEWEST manifest: refuses, or returns) is the checked
    owner statement over that tip -- `recover.owner_check` from this node's node.json and the statement file
    (main builds it), called on `newest` with `single_node` judged from the tip. The owner chain is not a
    source until the statement is checked (council 2026-11-24 on PR #778, B1): under single-node the
    statement must be v2 (with collector_epoch), and a bad or expired statement is a refusal, not a
    re-anchor.

    `sources` may also be a callable: given the old counter, the records and the newest manifest this node's disk still
    holds, it verifies the bundles and returns the mapping (main's way, chainbundle.Operation.take)."""
    require(isinstance(node_id, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", node_id) is not None, "node_id must be a node ID")
    if callable(sources):
        from deploy.baremetal import recover
        _unusable(store)                                 # before the bundles: a usable anchor is refused whatever they say
        sources = sources(*store.hw.remains(), recover.last_known(store.path, store.root_key))
    require(isinstance(sources, dict), "sources must map each source to the chain it gave")
    if owner_chain is not None:
        require(not sources, "--owner-chain takes the owner's chain alone, with no --bundle (single-node re-anchor)")
        require(owner is None, "--owner-chain and --one-source are mutually exclusive")
        require(owner_chain_check is not None,
                "--owner-chain takes a checked owner statement (its owner-check, from --owner-statement and --node-config): "
                "the chain is not a source before it is checked")
        minimum = 1
    elif owner is None:
        require(len(sources) >= 2, "re-anchoring needs whole chains from at least two other nodes (%d source given)" % len(sources))
        minimum = 2
    else:
        require(len(sources) == 1, "--one-source takes exactly one other node's chain (%d given): with two, re-anchor from both" % len(sources))
        minimum = 1
    require(node_id not in sources, "%s cannot be a source for its own re-anchor: the peer's chain comes from another node" % node_id)
    reason = _unusable(store)
    counter, records = store.hw.remains()
    floor = max([counter or 0] + [epoch for epoch, _ in records])
    longest, newest = convergence.agreed(store.root_key, sources, minimum, floor, owner_chain=owner_chain)
    # Every source gave the same whole chain: one AHEAD of the others would have its newest epochs vouched
    # for by that node alone.
    all_sources = dict(sources)
    if owner_chain is not None:
        all_sources["__owner__"] = owner_chain
    ends = {source: len(chain) for source, chain in all_sources.items()}
    require(len(set(ends.values())) == 1, "the nodes' chains end at different epochs (%s): every source must give the same whole chain; "
            "fetch each node's current chain" % ", ".join("%s at %d" % (k, v) for k, v in sorted(ends.items())))
    require(node_id in membership.validate(newest), "%s is not a node of the chain being anchored" % node_id)
    planned = {"reason": reason, "counter": counter, "records": records, "epoch": newest["epoch"], "manifest_digest": membership.digest(newest),
               "manifest": newest, "chain": longest, "sources": sorted(sources)}
    if owner is not None:
        from deploy.baremetal import recover
        recover.verify_chain(longest, store.root_key, recover.last_known(store.path, store.root_key))     # no fork of what the disk holds
        owner(newest)
        planned["sources"] = sorted(sources) + ["owner"]
    elif owner_chain is not None:
        from deploy.baremetal import recover
        recover.verify_chain(longest, store.root_key, recover.last_known(store.path, store.root_key))     # no fork of what the disk holds
        owner_chain_check(newest, single_node=membership.profile(newest) == membership.SINGLE_NODE)
        planned["sources"] = sorted(sources) + ["owner-chain"]
    return planned


def phrase(node_id, planned):
    return "re-anchor %s at epoch %d %s" % (node_id, planned["epoch"], planned["manifest_digest"][:8])


def refused_before_plan(node_id, sources, refusal, owner=False, owner_chain=False):
    """The DENY main() records when it refuses before reanchor() plans (#340): something else may be touching the anchor
    (the node's units running, regalia-esp-advance holding its lock). reanchor()'s own events' shape, with no plan behind
    it: epoch 0, no manifest, the sources the operator named."""
    listed = sorted(map(str, sources))
    if owner:
        listed.append("owner")
    if owner_chain:
        listed.append("owner-chain")
    return {"event": "reanchor", "subject": convergence._printable(node_id), "peer": "operator", "epoch": 0, "manifest_digest": "",
            "sources": listed, "anchor_was": "", "outcome": "DENY", "reason": convergence._printable(refusal)}


def reanchor(store, sources, node_id, typed, sink, owner=None, owner_chain=None, owner_chain_check=None, prepare=None, before_anchor=None):
    """Plan, record the request, check what the operator typed, re-anchor, record the outcome. Returns
    {"epoch", "manifest_digest"} of what the node now holds.

    `sink` gets: one DENY if the plan is refused; otherwise a `reanchor-requested` event naming the epoch
    and manifest BEFORE anything is asked or changed (if that cannot be written, nothing is done), then the
    outcome: ALLOW; DENY (refused, nothing changed); or INCOMPLETE (the anchor was being replaced and it
    did not finish: Incomplete is raised, and the command is run again). `typed` is a callable given the
    plan and returning what the operator typed, so nothing is asked before the plan exists. `prepare(planned)`, if
    given, runs once the plan exists and before anything is recorded as requested, asked or changed (the define policy
    from the manifest being anchored, NodePolicies.prepare): a refusal there is a DENY with nothing changed.
    `before_anchor(planned)`, if given, runs once the phrase is confirmed and BEFORE the anchor is touched (the chain
    written to the ESP, write_esp: #410's order, the ESP first): a failure there is a DENY with the anchor unchanged.
    `owner_chain_check` (with `owner_chain`, the owner-check callable: refuses, or returns, given the
    chain's newest manifest) is called by plan() on that tip; a refusal there is a DENY with nothing
    changed (council 2026-11-24 on PR #778, B1)."""
    def event(kind, planned, **more):
        default_sources = sorted(map(str, sources)) if isinstance(sources, dict) else []
        if owner is not None:
            default_sources = default_sources + ["owner"]
        if owner_chain is not None:
            default_sources = default_sources + ["owner-chain"]
        return dict({"event": kind, "subject": convergence._printable(node_id), "peer": "operator",
                     "epoch": planned.get("epoch", 0), "manifest_digest": planned.get("manifest_digest", ""),
                     "sources": planned.get("sources", default_sources),
                     "anchor_was": convergence._printable(planned.get("reason", ""))}, **more)

    try:
        planned = plan(store, sources, node_id, owner, owner_chain=owner_chain, owner_chain_check=owner_chain_check)
    except Refused as refusal:
        sink(event("reanchor", {}, outcome="DENY", reason=convergence._printable(refusal)))
        raise
    if prepare is not None:
        try:
            prepare(planned)
        except (Refused, OSError, ValueError, KeyError) as refusal:     # a held document unreadable, an odd config: a DENY
            sink(event("reanchor", planned, outcome="DENY", reason=convergence._printable(refusal)))
            if isinstance(refusal, Refused):
                raise
            raise Refused("the re-anchor's define policy cannot be established: %s" % refusal) from refusal
    sink(event("reanchor-requested", planned))
    store.reanchor_began = False
    try:
        require(typed(dict(planned)) == phrase(node_id, planned), "not confirmed: the phrase typed is not %r" % phrase(node_id, planned))
        if before_anchor is not None:
            before_anchor(planned)
        store.reanchor(planned["chain"])
    except BaseException as failure:
        began = store.reanchor_began
        reason = convergence._printable(failure) or type(failure).__name__
        if not began:
            sink(event("reanchor", planned, outcome="DENY", reason=reason))
            raise
        try:
            sink(event("reanchor", planned, outcome="INCOMPLETE", reason=reason))
        except OSError as unlogged:                 # the anchor changed: say so, logged or not
            raise Incomplete("%s (and this could not be written to the audit log: %s)" % (reason, unlogged)) from failure
        raise Incomplete(reason) from failure
    summary = {"epoch": planned["epoch"], "manifest_digest": planned["manifest_digest"]}
    try:
        sink(event("reanchor", planned, outcome="ALLOW", reason=""))
    except OSError as failure:
        raise Unrecorded(summary, failure) from failure
    return summary


def _chain(path):
    with open(path, "rb") as f:
        return membership.load(f.read(membership.MAX_CHAIN_BYTES + 1), limit=membership.MAX_CHAIN_BYTES)


def _highwater(index, tcti, policy=None, define_policy=None, owner_auth=None, lock_path=None):
    return membership.HighWater(index, tcti=tcti, policy=policy, define_policy=define_policy, owner_auth=owner_auth,
                                lock_path=lock_path)


def anchor_lock(membership_path):
    """The anchor's lock, where the node's own services take it (node.Node.anchor: highwater.lock in the state directory,
    which holds the membership file): a re-anchor and the node's sync then serialize on the same file."""
    return os.path.join(os.path.dirname(os.path.abspath(membership_path)), "highwater.lock")


def hand_back(membership_path, euid=os.geteuid, chown=os.fchown):
    """The membership file and the locks a re-anchor run as root may have made, given back to the owner of the directory
    that holds them (regalia-sync's state directory, enrol._hand_over): written by root, mkstemp's 0600 would leave the
    node's own sync unable to read its chain (#388). Each is opened without following a link and must be a regular file
    with one name (a hard link could name another file: regalia-sync controls the directory's entries), owned by root or
    by the directory's owner already, never a third user's; only one whose owner is not the directory's is changed, and
    only when root runs this and the directory is not root's. Returns the paths changed."""
    directory = os.path.dirname(os.path.abspath(membership_path))
    try:
        owner = os.stat(directory)
    except FileNotFoundError:                       # refused before anything was made: nothing to give back
        return []
    if euid() != 0 or owner.st_uid == 0:
        return []
    changed = []
    for path in (os.path.abspath(membership_path), os.path.abspath(membership_path) + ".lock", anchor_lock(membership_path)):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        try:
            held = os.fstat(fd)
            require(stat.S_ISREG(held.st_mode) and held.st_nlink == 1, "%s is not a regular file with one name: it is not given back" % path)
            require(held.st_uid in (0, owner.st_uid), "%s belongs to uid %d, neither root nor the owner of %s: it is not given back"
                    % (path, held.st_uid, directory))
            if (held.st_uid, held.st_gid) != (owner.st_uid, owner.st_gid):
                chown(fd, owner.st_uid, owner.st_gid)
                changed.append(path)
        finally:
            os.close(fd)
    return changed


# The node's one run-time writer of the anchor (#410) and what starts it, with the services that read it: reanchor runs only
# with all of them stopped (MEMBERSHIP-RECOVERY.md, step 5), and holds regalia-esp-advance's own lock while it runs, so the
# two can never interleave (regalia-kms-24 on #391). node.ESP_LOCK; tests/test_baremetal_reanchor.py holds the two equal.
ESP_LOCK = "/run/regalia-esp-advance/highwater.lock"
ANCHOR_UNITS = ("regalia-esp-advance.path", "regalia-esp-advance.service", "regalia-sync.service", "regalia-admission.service")


UNIT_STATES = ("active", "activating", "reloading", "refreshing", "deactivating", "inactive", "failed", "maintenance")


def active_units(run=subprocess.run):
    """Which of ANCHOR_UNITS systemd says are running (or starting, or stopping). No systemctl at all (a machine that is
    not a node, as the unit tests run on): none. A systemctl that cannot answer ("Failed to connect to bus" on a
    recovery boot, in a chroot) is a refusal, never "none running" (regalia-kms-1e on #391): exactly one known state per
    unit, and is-active's own status (0 all active, 3 some not, 4 some not loaded at all: it still prints "inactive"
    for those, as on a machine where they are not installed), or nothing is assumed. Status 4 is taken only when EVERY
    unit reads inactive or failed (regalia-kms-24): a missing unit beside a running one is a refusal too."""
    try:
        done = run(["systemctl", "is-active"] + list(ANCHOR_UNITS), capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return []
    states = done.stdout.split()
    if done.returncode not in (0, 3, 4) or len(states) != len(ANCHOR_UNITS) or any(state not in UNIT_STATES for state in states) \
            or (done.returncode == 4 and any(state not in ("inactive", "failed") for state in states)):
        raise Refused("cannot ask systemd which of %s run (status %s: %s): stop them and run this on the booted node"
                      % (", ".join(ANCHOR_UNITS), done.returncode, " ".join(((done.stderr or "") + " " + (done.stdout or "")).split())[:200]))
    return [unit for unit, state in zip(ANCHOR_UNITS, states) if state in ("active", "activating", "reloading", "refreshing", "deactivating")]


@contextlib.contextmanager
def esp_lock_held(path):
    """regalia-esp-advance's lock (node.ESP_LOCK), taken for the whole re-anchor, without waiting: held by a running
    advance, the re-anchor is refused. Its directory is that unit's RuntimeDirectory, which exists only while it runs or
    after it ran; when it does not exist, nothing is taken (and the unit check above has found it stopped). The lock is
    opened as membership._exclusive opens one: never through a link, a regular file with one name."""
    if not os.path.isdir(os.path.dirname(path)):
        yield False
        return
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as failure:
        if failure.errno == errno.ELOOP:
            raise Refused("regalia-esp-advance's lock %s is a symbolic link: it is not taken through one" % path) from None
        raise
    try:
        held = os.fstat(fd)
        require(stat.S_ISREG(held.st_mode) and held.st_nlink == 1, "regalia-esp-advance's lock %s is not a regular file with one name" % path)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("regalia-esp-advance holds the anchor's lock %s: it is running. Stop regalia-esp-advance.path and "
                          "regalia-esp-advance, then run this again" % path) from None
        yield True
    finally:
        os.close(fd)


def esp_chain_path(esp):
    """Where the boot chain lies on the ESP mounted at `esp` (bootcreds.CHAIN_ON_ESP, confined as enrolment confines it)."""
    from deploy.baremetal import bootcreds, enrol
    return os.path.join(esp, enrol._rendered_path(bootcreds.CHAIN_ON_ESP))


def check_esp(esp, root_key):
    """Before anything is asked: the ESP is there, as enrolment left it, and it is THIS network's. Every enrolled node
    has a chain on it; none at `esp` is an ESP not mounted there (a write would go to the root file system, and the next
    boot would still read the old chain below the new anchor: a ROLLBACK). What is there must verify as a chain under the
    pinned root (regalia-kms-1e on #391): a stray file on an unmounted /efi, or another network's ESP, is refused by name."""
    path = esp_chain_path(esp)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise Refused("%s holds no boot chain (%s): is the ESP mounted there? Give it with --esp" % (esp, path)) from None
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "%s is not a regular file: is the ESP mounted at %s?" % (path, esp))
        data = os.read(fd, membership.MAX_CHAIN_BYTES + 1)
    finally:
        os.close(fd)
    try:
        membership.accept_chain(None, membership.load(data, membership.MAX_CHAIN_BYTES), root_key)
    except (Refused, ValueError, KeyError, TypeError) as refused:
        raise Refused("the chain on %s does not verify under --root-key (%s): not this network's ESP, or not an ESP" % (esp, refused)) from None


def write_esp(esp, envelopes):
    """The chain being anchored written to the ESP BEFORE the anchor moves (#410's order: the initrd accepts an ESP chain
    ahead of its anchor, never one below it; regalia-kms-24 on #391), through enrolment's confined writer, as
    regalia-esp-advance writes it (node.esp_advance), by the same writer (enrol.EspChain, #468): a trusted directory, a
    temporary file fsynced and renamed, read back. Only the chain. Returns whether the ESP was rewritten."""
    from deploy.baremetal import enrol
    try:
        return enrol.EspChain(esp, membership.canonical(envelopes)).write()
    except enrol.Refused as refused:
        raise Refused(str(refused)) from None


def node_policy(path, node_id):
    """The approved-image write policy (#242) a policy-written anchor index is read with: from this node's own
    configuration (node.image_policy: its signed chain, the measurements document the chain commits to, and the
    running image's PCR key), resolved only if an index is written by policy. Without --node-config that is a
    refusal that says what to give, not an Unusable anchor: re-anchoring an anchor that is fine would be wrong."""
    def policy():
        require(path is not None, "this node's anchor is written by its approved-image policy (#242): give --node-config, this "
                "node's node.json, so that the policy can be established")
        from deploy.baremetal import node                  # here: node imports the services, which a re-anchor does not need
        cfg = node.load(path)
        require(cfg["node_id"] == node_id, "--node-config is %s's, not %s's" % (cfg["node_id"], node_id))
        return node.image_policy(cfg)
    return policy


class NodePolicies:
    """The policies a re-anchor reads and defines the anchor by (#242), from --node-config. The configuration is loaded
    and checked to be this node's UP FRONT (a typo, an unreadable file, another node's: refused with nothing changed).
    The define policy is resolved by `prepare`, which reanchor() calls once the plan exists and before anything is
    asked or changed, from the MANIFEST BEING ANCHORED (node.define_policy(cfg, manifest=planned tip)), never from the
    chain on disk: a node re-anchored because its state was lost has none, and an old chain on disk may commit to
    another document (regalia-kms-48 on #416). Its measurements document must be held (measurements.held): refused
    cleanly, with nothing changed, otherwise. Without --node-config: node_policy's lazy refusal for a policy-written
    index, and owner-written new indices (as before #242)."""

    def __init__(self, path, node_id):
        self.path, self.node_id, self.cfg, self.defined, self.prepared = path, node_id, None, None, False
        if path is not None:
            from deploy.baremetal import node                  # here: node imports the services, which a re-anchor does not need
            try:
                self.cfg = node.load(path)
            except (OSError, ValueError) as error:
                raise Refused("--node-config %s cannot be loaded: %s" % (path, error)) from None
            require(self.cfg["node_id"] == node_id, "--node-config is %s's, not %s's" % (self.cfg["node_id"], node_id))

    def prepare(self, planned):
        if self.cfg is not None:
            from deploy.baremetal import node
            self.defined = node.define_policy(self.cfg, manifest=planned["manifest"])
        self.prepared = True

    def define(self):
        """HighWater's define_policy: what prepare resolved (None: owner-written new indices)."""
        require(self.prepared, "the define policy is asked for before the re-anchor's plan: nothing is defined before it")
        return self.defined

    def reader(self):
        """HighWater's policy, for a HighWater that has not resolved its reader yet (it resolves it once): the planned one
        once prepare has run; before that (the plan reading a policy-written old anchor), the node's image policy from
        the chain it holds, as node_policy does, and then that value stays (after the redefinition the new indices are
        read by the define policy's own check; see the PR's limitations)."""
        if self.prepared and self.defined is not None:
            return self.defined
        return node_policy(self.path, self.node_id)()


def _owner_check(config_path, node_id, statement_path, peer, boot_id=None):
    """recover.owner_check for this node, from its node.json, and the owner's statement file."""
    from deploy.baremetal import node, recover
    cfg = node.load(config_path)
    require(cfg["node_id"] == node_id, "--node-config is %s's, not %s's" % (cfg["node_id"], node_id))
    with open(statement_path, "rb") as f:
        signed = membership.load(f.read(65536))
    return recover.owner_check(node.Node(cfg), signed, "reanchor", peer, boot_id=boot_id)


def _operation(config_path, node_id):
    """This re-anchor's session and bundles (chainbundle.Operation), from this node's node.json."""
    from deploy.baremetal import chainbundle, node
    require(config_path, "--bundle needs --node-config: this node's session and the owner's bundle key are found by it")
    cfg = node.load(config_path)
    require(cfg["node_id"] == node_id, "--node-config is %s's, not %s's" % (cfg["node_id"], node_id))
    return chainbundle.Operation(node.Node(cfg), "reanchor")


def main(argv=None, ask=None, highwater=_highwater, tty=None, owner_check=_owner_check, active=active_units, operation=_operation):
    """Exit status: 0 done; 1 refused, nothing changed; 2 usage; 3 INCOMPLETE, the anchor was being replaced:
    run it again, from a new session; 4 done, but the outcome could not be written to the audit log; 5 done, but the membership
    file could not be given back to the owner of its directory (hand_back: the command to run is printed)."""
    ap = argparse.ArgumentParser(prog="python3 -Es -m deploy.baremetal.reanchor", description=__doc__.splitlines()[0])
    ap.add_argument("--membership", required=True, help="this node's membership file")
    ap.add_argument("--root-key", required=True, help="the pinned membership root key, 64 hex")
    ap.add_argument("--tpm-index", required=True, help="the NV index of this node's epoch counter (0x1500016)")
    ap.add_argument("--node-id", required=True, help="this node's ID")
    ap.add_argument("--bundle", action="append", default=[], metavar="BUNDLE.json", help="the whole chain ANOTHER node gave, signed "
                    "for this session by that node and by the owner's bundle key; at least two (needs --node-config)")
    ap.add_argument("--audit-log", default=trails.where("reanchor"),
                    help="the audit trail (default %(default)s, its place in trails.py's registry)")
    ap.add_argument("--tcti", help="the TPM to re-anchor, as a TCTI (e.g. device:/dev/tpmrm0); default: tpm2-tools' default TPM")
    ap.add_argument("--esp", default="/efi", help="the ESP's mount point (default %(default)s): the chain is written there "
                    "before the anchor moves, as regalia-esp-advance does")
    ap.add_argument("--esp-lock", default=ESP_LOCK, help="regalia-esp-advance's lock, held for the whole re-anchor "
                    "(default %(default)s, its RuntimeDirectory's; the three-node fixture gives each node its own)")
    ap.add_argument("--node-config", help="this node's node.json: its session, the owner's bundle key, and the approved-image "
                    "policy its anchor is written by (#242)")
    ownerauth.add_arguments(ap)
    ap.add_argument("--one-source", action="store_true", help="ONE --bundle, the owner the second source (needs --owner-statement, --node-config)")
    ap.add_argument("--owner-statement", help="the owner's statement (owner.py sign-recovery --purpose reanchor)")
    ap.add_argument("--owner-chain", help="the owner's whole chain (single-node re-anchor, docs/design/single-node.md 4.7; "
                    "refused under a multi-node tip; no --bundle with it; needs --owner-statement and --node-config)")
    args = ap.parse_args(argv)
    # The TPM is named on the command line or is the default, never taken from the environment: a
    # TPM2TOOLS_TCTI left over in the shell would re-anchor ANOTHER TPM, which would truthfully say that the
    # indices are missing, and the audit log would record an ALLOW that did nothing to this host's anchor.
    tpm = args.tcti or "the default TPM"

    def record(event):                 # hash-chained, whole or not at all, never through a link (trails.py, #278)
        try:
            trails.append(args.audit_log, dict(event, tpm=tpm, time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
        except trails.Refused as refused:  # an unwritable trail, as an OSError from the file would be
            raise OSError(str(refused)) from refused

    begun = []                         # this operation, once its session was found unused

    def begin():
        begun.append(operation(args.node_config, args.node_id))
        begun[-1].begin()
        return begun[-1]

    def typed(planned):
        def answered(prompt):
            try:
                return (ask or input)(prompt)
            except EOFError:
                return None
        begun[-1].compare(answered)
        print("TPM: %s, NV index %s." % (tpm, args.tpm_index))
        print("This node's TPM anchor is unusable: %s" % planned["reason"])
        print("The old epoch counter %s." % ("cannot be read" if planned["counter"] is None else "reads epoch %d" % planned["counter"]))
        for epoch, held in planned["records"]:
            print("A record slot still holds epoch %d, manifest %s: the chain carries that manifest at that epoch." % (epoch, held))
        print("Sources that agree: %s." % ", ".join(planned["sources"]))
        print("The chain ends at epoch %d, manifest %s:" % (planned["epoch"], planned["manifest_digest"]))
        for node in planned["manifest"]["nodes"]:
            print("    %-32s %s" % (node["node_id"], node["state"]))
        print("Re-anchoring DELETES this node's membership anchor and defines a new one on this chain.")
        print("Before you type anything: MEMBERSHIP-RECOVERY.md, \"Deciding that the sources are right\".")
        print(begun[-1].shown(), end="")
        return answered("Type exactly: %s\n> " % phrase(args.node_id, planned))

    try:
        require(re.fullmatch(r"0x[0-9a-fA-F]{1,8}", args.tpm_index) is not None, "--tpm-index must be 0x and up to 8 hex digits")
        require("TPM2TOOLS_TCTI" not in os.environ, "TPM2TOOLS_TCTI is set in the environment: name the TPM with --tcti instead, or unset it")
        membership.hex_field(args.root_key, 64, "--root-key")
        # The phrase is a deliberate act at this host's terminal, not a line in a script or a pipe. (It is not a
        # secret: what authorizes the change is the TPM's owner authorization.)
        # the owner authorization re-anchoring deletes and defines with (#242), from the node's envelope on standard
        # input, judged now; the phrase is then typed at the terminal itself
        owner_auth = ownerauth.from_arguments(args, args.root_key, args.node_id)
        if owner_auth is not None:
            ownerauth.measured_once()             # the value stays off the TPM bus only on measured tools (#414)
        if owner_auth is not None and ask is None:
            ask = ownerauth.console
        require(ask is not None or (tty or sys.stdin.isatty)(), "the phrase must be typed at a terminal: standard input is not one")
        from deploy.baremetal import chainbundle
        raws = [chainbundle.read(path) for path in args.bundle]
        exporters, approved = [], []                     # who gave the chain, and the owner's statement once checked

        def sources(counter, records, last_known):
            """The bundles' chains, judged once the plan has read what the TPM and the disk still hold."""
            agreed = begin().take(raws, root_key=args.root_key, last_known=last_known, counter=counter, records=records,
                                  one_source=args.one_source)
            exporters.extend(agreed.exporters)
            return {name: agreed.chain for name in agreed.exporters}
        owner = None
        owner_chain_doc = None
        owner_chain_check = None
        if args.owner_chain:
            require(not args.one_source, "--owner-chain and --one-source are mutually exclusive")
            require(not raws, "--owner-chain takes the owner's chain alone, with no --bundle (single-node re-anchor)")
            require(args.owner_statement and args.node_config, "--owner-chain needs --owner-statement and --node-config (single-node)")
            owner_chain_doc = _chain(args.owner_chain)
            sources = {}
            # the owner's statement is checked over the chain's own tip, by the SAME owner-check callable
            # plan() calls (council 2026-11-24 on PR #778, B1): this node, this boot's session, by
            # authenticated time, with purpose reanchor; under single-node the statement must be v2
            # (with collector_epoch) and second_node_answers is not consulted (there are no other nodes).
            # A bad or expired statement is a refusal the re-anchor records, not an anchor reset.
            check = owner_check(args.node_config, args.node_id, args.owner_statement, "owner-chain")

            def owner_chain_check(tip, single_node=None):
                begin()
                approved.append(check(tip, single_node=single_node))
                return approved[-1]
        if args.one_source:
            require(args.owner_statement and args.node_config, "--one-source needs --owner-statement and --node-config")

            def owner(tip):                              # called once the bundle has said which node gave this tip
                approved.append(owner_check(args.node_config, args.node_id, args.owner_statement, exporters[0])(tip))
                return approved[-1]

        def first_change(planned):
            begun[-1].consume(approved[-1] if approved else None)     # after the phrase and before the first change, the ESP
            write_esp(args.esp, planned["chain"])
        # a node configuration that cannot be loaded, or another node's, refuses here; its define policy is resolved
        # from the manifest being anchored, after the plan and before anything changes (NodePolicies.prepare)
        policies = NodePolicies(args.node_config, args.node_id)
        # nothing else may touch the anchor while it is replaced: the node's units stopped (the procedure's step 5), and
        # regalia-esp-advance's own lock held from here to the end (it writes the anchor under that lock, not the node's)
        check_esp(args.esp, args.root_key)
        extra = {} if owner_auth is None else {"owner_auth": owner_auth}
        with contextlib.ExitStack() as held:
            # something else may be touching the anchor: refused before any plan, and RECORDED (#340: an operator's attempt
            # on the anchor is an audit event; three-node-reanchor found it unrecorded). A refused argument is not.
            try:
                running = active()
                require(not running, "%s %s running: stop %s first (MEMBERSHIP-RECOVERY.md, step 5), so that nothing but this "
                        "command touches the anchor" % (", ".join(running), "is" if len(running) == 1 else "are", " ".join(running)))
                held.enter_context(esp_lock_held(args.esp_lock))
            except Refused as contended:
                try:
                    record(refused_before_plan(args.node_id, (), contended,
                                               owner=owner is not None, owner_chain=owner_chain_doc is not None))
                except OSError as unwritten:
                    raise Refused("%s; and the refusal could not be recorded in the audit log: %s" % (contended, unwritten)) from contended
                raise
            store = membership.Store(args.membership, args.root_key, highwater(args.tpm_index, args.tcti, policy=policies.reader,
                                                                              define_policy=policies.define,
                                                                              lock_path=anchor_lock(args.membership), **extra))
            now_at = reanchor(store, sources, args.node_id, typed, record, owner=owner, owner_chain=owner_chain_doc,
                              owner_chain_check=owner_chain_check,
                              prepare=policies.prepare,
                              before_anchor=first_change)
    except Incomplete as failure:
        print("reanchor: INCOMPLETE: the anchor was being replaced and it did not finish: %s\nRun this command again with the same "
              "chains: its session is used, so make a new one (`recover session`) and have new bundles signed. Until it completes, "
              "this node's membership does not load." % failure, file=sys.stderr)
        _give_back(args.membership)
        return 3
    except Unrecorded as failure:
        print("reanchor: DONE, but the outcome could not be written to the audit log (%s). %s now holds epoch %d, manifest %s. "
              "Record it by hand." % (failure, args.node_id, failure.summary["epoch"], failure.summary["manifest_digest"]), file=sys.stderr)
        _give_back(args.membership)
        return 4
    except (OSError, Refused) as failure:
        print("reanchor: NOT DONE, nothing was changed: %s" % failure, file=sys.stderr)
        # the plan took the node's anchor lock (and the store its own) as root: one that did not exist was made 0600 by
        # root, and the node's sync could not take it (regalia-kms-1e on #391)
        _give_back(args.membership, done=False)
        return 1
    if not _give_back(args.membership):
        return 5
    print("reanchor: done. %s now holds epoch %d, manifest %s, under a new anchor." % (args.node_id, now_at["epoch"], now_at["manifest_digest"]))
    return 0


def _give_back(membership_path, done=True):
    """hand_back, said: True when every file is its directory owner's (or nothing needed it); else False, with what to do.
    A file refused for what it IS (a link, a second name, a third user's: Refused, or ELOOP from O_NOFOLLOW) gets no
    command: regalia-sync controls those entries, and a chown, even with -h, is not what a planted file needs. Any other
    failure prints the chown, with -h (never through a link) and after `--`."""
    try:
        for path in hand_back(membership_path):
            print("reanchor: %s given back to the owner of its directory" % path)
        return True
    except (OSError, Refused) as failure:
        directory = os.path.dirname(os.path.abspath(membership_path))
        what = ("the anchor is written, but the membership file or a lock" if done else
                "nothing was changed, but a lock or file this run made as root")
        if isinstance(failure, Refused) or getattr(failure, "errno", None) == errno.ELOOP:
            print("reanchor: %s could not be given back to the owner of %s: %s. It is not a regular file of root's or of the "
                  "directory's owner with one name: do NOT chown it. Look at it (ls -l %s), find out what made it, remove the "
                  "entry by name if it is not this node's, and run the command again." % (what, directory, failure, directory),
                  file=sys.stderr)
            return False
        print("reanchor: %s could not be given back to the owner of %s (%s): the node's sync cannot use it until it is. "
              "Run:  chown -h --reference=%s -- %s %s.lock %s" % (
                  what, directory, failure, directory, membership_path, membership_path, anchor_lock(membership_path)), file=sys.stderr)
        return False


if __name__ == "__main__":
    sys.exit(main())
