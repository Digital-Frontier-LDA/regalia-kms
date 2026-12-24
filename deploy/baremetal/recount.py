#!/usr/bin/env python3
"""Recount: give a node's heartbeat sequence counter (heartbeat.Counter, nv_heartbeat) a new TPM definition
when it is unusable (#244). The membership anchor has reanchor.py; this is its counterpart for the counter
that has no record. (#199 retired the revocation authority and its own sequence counter.)

A sequence counter refuses a heartbeat at or below what it holds (a replay). Since #182 a counter or base
whose NV attributes are not exactly this software's is refused as Unusable, and so is a counter whose
index is gone: every heartbeat is then refused, by design, and nothing a peer sends can repair it.

A NEW COUNTER FORGETS WHAT THE TPM KNEW, so it is fenced as reanchor.py is:

  * AN OPERATOR, ON THE HOST, by hand, from the HOST'S OWN CONFIGURATION (node.json): the TPM, the
    counter's index (nv_heartbeat), the membership anchor's (nv_epoch) and the chain all come from it. There is no free index: the counter can never be pointed at the anchor.
  * THE TPM AND THE CHAIN ARE PROVEN THE HOST'S: before anything, the chain on disk is verified from the
    root key AND against the membership anchor on the same TPM (#182's lock-free check). A wrong TPM, or a
    stale or forked chain (whose old revocation key could otherwise sign its way to a floor), is refused.
  * NOTHING ELSE TOUCHES THE COUNTER MEANWHILE: regalia-sync (the service that advances it) must be
    stopped, and recount takes the counter's own lock, built by the same code the service uses.
  * A USABLE COUNTER IS NEVER RESET (judged by the counter's own read: a counter keeps no record).
  * A TPM THAT DOES NOT ANSWER IS NOT RECOUNTED: only an index the TPM says is missing or wrong is.
  * NEVER BELOW WHAT IS KNOWN, EVEN ACROSS A CUT. The new counter is defined AT a floor: the highest of
    what the old counter still reads (whatever its attributes), every given heartbeat that verifies
    against the current manifest (heartbeat.signed; a stranger's raises nothing; at least one is needed),
    and every floor an earlier run planned for this index. That last is written, and fsynced, to a
    root-only file in the state directory BEFORE the first index is deleted: a run cut after deleting
    the old counter (which then reads nothing) cannot let the rerun plan lower. Floors only rise.
  * VERIFIED FIRST, TYPED, RECORDED: everything is checked before anything changes; the operator types a
    phrase naming the index and the floor; the request is appended to the audit log before anything is
    asked or changed, then the outcome (ALLOW, DENY, or INCOMPLETE: run it again).
  * THE COUNTER'S LOCK GOES BACK TO REGALIA-SYNC: root runs this, and a lock root made (0600) would stop the
    service from accepting any heartbeat. It is given back each time it was taken, before the operator is
    asked and again at the end, whatever the outcome (_give_back).

The heartbeats a floor is taken from: the node's own freshness state (by default). If it is lost, the nodes'
latest heartbeat is in any other node's freshness state: give that file with --heartbeat.

When the membership anchor is unusable too (a replaced TPM), the chain cannot be proven and this refuses:
re-anchor first (reanchor.py), then recount.

    python3 -Es -m deploy.baremetal.recount --config /etc/regalia/node.json --audit-log /var/log/regalia/recount.jsonl

It needs the TPM's owner authorization, as defining the counter did.
"""
import argparse
import errno
import json
import os
import re
import sys
import time

from deploy.baremetal import heartbeat, membership, ownerauth, trails

Refused, require = membership.Refused, membership.require


class Incomplete(Exception):
    """The counter was being replaced and the operation did not finish: run the command again."""


class NotGivenBack(Exception):
    """The counter was replaced (`value` is what it reads), but its lock is not regalia-sync's: running the command
    again does not help, since the counter is usable now. _give_back has said what to do."""

    def __init__(self, value):
        super().__init__("the counter's lock was not given back")
        self.value = value


def _give_back(lock_path):
    """The counter's lock, given back to the owner of the state directory (membership.hand_back and its checks). True when
    it is the owner's or nothing needed it; else False, with what to do on standard error. It never raises a refusal of its
    own, so in a `finally` it hides no earlier failure. A file refused for what it IS (a link, a second name, a third
    user's) gets no command to run: regalia-sync controls the directory's entries, and a planted file is not chowned."""
    try:
        membership.hand_back(lock_path, files=(lock_path,))
        return True
    except (OSError, Refused) as failure:
        directory = os.path.dirname(os.path.abspath(lock_path))
        said = "recount: the counter's lock could not be given back to the owner of %s: %s. " % (directory, failure)
        if isinstance(failure, Refused) or failure.errno == errno.ELOOP:
            said += ("It is not a regular file of root's or of the directory's owner with one name: do NOT chown it. Look at it "
                     "(ls -l %s), find out what made it, and remove the entry by name if it is not this node's" % lock_path)
        else:
            said += ("regalia-sync cannot take it until it is. Before starting the service, run:  chown -h --reference=%s -- %s"
                     % (directory, lock_path))
        print(said, file=sys.stderr)
        return False


def envelopes_in(document):
    """The heartbeat envelopes a file holds: a bare envelope, or a node's freshness state ({"envelope": ...})."""
    if isinstance(document, dict) and "heartbeat" in document:
        return [document]
    if isinstance(document, dict) and isinstance(document.get("envelope"), dict):
        return [document["envelope"]]
    return []


def carried(path):
    """The floor earlier runs planned for this counter (0 if none): floors only rise. Refused if the file
    exists and cannot be read: a lost floor is exactly what it guards against."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return 0
    try:
        document = membership.load(os.read(fd, 4096), 4096)
    finally:
        os.close(fd)
    require(isinstance(document, dict) and isinstance(document.get("floor"), int) and document["floor"] >= 0, "%s is not a recount floor" % path)
    return document["floor"]


def carry(path, floor):
    """Write the planned floor, durably, before anything is deleted (0600, atomically)."""
    import tempfile
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".recount-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps({"floor": floor}).encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    entry = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(entry)
    finally:
        os.close(entry)


def current(chain, root_key, anchor):
    """The current manifest: the chain verified from the root key AND against the membership anchor on
    this TPM, so the TPM is proven the host's and the chain the one it anchored (not stale, not a fork)."""
    manifest = membership.accept_chain(None, chain, root_key)
    manifests = [e["manifest"] for e in chain]

    def digest_of(epoch):
        require(epoch <= len(manifests), "the chain ends at epoch %d, below this TPM's anchor %d: not the current chain" % (len(manifests), epoch))
        return membership.digest(manifests[epoch - 1]) if epoch else membership.HighWater.ZERO
    anchor.verify(digest_of, lock=False)
    return manifest


def plan(counter, manifest, documents, prior=0, owner_statement=None, signer=None):
    """What a recount would do, verified without changing anything: {"reason": why the counter is unusable,
    "old": what the old counter still reads or None, "held": [(sequence, epoch), ...] of the verified
    heartbeats, "prior": the floor an earlier run planned, "floor": the new counter's value}.

    Under a single-node manifest (docs/design/single-node.md 4.7), where the node signs its own heartbeats
    on the SAME TPM's beat signing counter (nv_signing):
      * `owner_statement` (the owner's v2 statement of purpose recount, checked by the caller: over this
        manifest, for this node, this session, with `collector_sequence`) is a FLOOR SOURCE, beside the
        heartbeats: its `collector_sequence` (the collector's highest beat-propose ALLOW) raises the floor.
        With neither a verified heartbeat nor the statement, the recount is refused (the floor cannot be known).
      * LIVENESS: the node will sign its next heartbeat on its beat signing counter. The floor is the max of
        everything named above AND the signing counter's current value: a floor below what the node has
        already signed would make the next heartbeat a replay. No margin is added: the counter moves one
        heartbeat at a time."""
    # A counter keeps no record, so HighWater.unusable() (which judges the record too) is not the test: the
    # counter's own read is. Unusable means the counter itself is wrong; any other refusal (a TPM that does
    # not answer) says nothing about it and is raised.
    try:
        counter.value()
        reason = None
    except membership.Unusable as unusable:
        reason = str(unusable)
    require(reason is not None, "the counter is usable: it is not reset")
    single = membership.profile(manifest) == membership.SINGLE_NODE
    if owner_statement is not None:
        require(single, "an owner statement of purpose recount is refused under a %s manifest: the owner is not a floor "
                "source for a multi-node recount (the heartbeats are)" % membership.profile(manifest))
        st = owner_statement["statement"] if isinstance(owner_statement, dict) and "statement" in owner_statement else owner_statement
        require(st.get("purpose") == "recount", "the owner statement is for %r, not recount" % st.get("purpose"))
        # the counter's own range (heartbeat.Counter._define_at: 0 <= sequence < 2^63): a statement outside it
        # is refused HERE, before the floor is carried and the counter deleted, or every retry would retain a
        # floor the TPM cannot define (review PR #778 thread PRRT_kwDOUcLtQM67UKHy)
        require(isinstance(st.get("collector_sequence"), int) and not isinstance(st["collector_sequence"], bool),
                "the recount statement must name collector_sequence (an integer)")
        require(0 <= st["collector_sequence"] < 2 ** 63,
                "the recount statement's collector_sequence %d is outside the counter's range (an integer from 0 to 2^63 - 1): "
                "refused here, before the floor is carried and the counter deleted" % st["collector_sequence"])
    else:
        st = None
    try:
        old, _ = counter.remains()                # takes the counter's lock, and makes it if it is not there
    finally:
        # now, not at the end: a run killed while it waits for the operator's phrase runs no `finally`
        given = _give_back(counter.lock_path)
    require(given, "the counter's lock %s could not be given back to the owner of its directory: nothing was changed" % counter.lock_path)
    held = []
    for document in documents:
        for envelope in envelopes_in(document):
            try:
                body, _, _ = heartbeat.signed(envelope, manifest)
            except Refused:
                continue                          # signed by nobody the manifest names: it raises nothing
            held.append((body["sequence"], body["epoch"]))
    if st is None:
        require(held, "no heartbeat given verifies against the current manifest: the floor cannot be known. Give the node's "
                "freshness state, or another node's")
    floor = [old or 0, prior] + [sequence for sequence, _ in held]
    if st is not None:
        floor.append(st["collector_sequence"])
    # liveness: under single-node the node signs its own heartbeats on its beat signing counter (nv_signing,
    # the SAME TPM): the floor must not go below what it has already signed, else the next heartbeat is a
    # replay. No margin: the counter moves one sequence per heartbeat.
    if single:
        require(signer is not None,
                "under single-node recount needs the beat signing counter (signer): "
                "without it the floor could be set below what the node has already signed")
        signed = signer()
        require(isinstance(signed, int) and not isinstance(signed, bool) and signed >= 0,
                "the beat signing counter's value must be a non-negative integer")
        floor.append(signed)
    floor = max(floor)
    return {"reason": reason, "old": old, "held": sorted(held), "prior": prior, "floor": floor}


def phrase(index, planned):
    return "recount %s at %d" % (index, planned["floor"])


def recount(counter, manifest, documents, typed, sink, floor_path, owner_statement=None, signer=None):
    """Plan, record the request, check what the operator typed, carry the floor, redefine the counter at the
    floor, record the outcome. Returns the new counter's value.

    `owner_statement` (the owner's v2 recount statement, checked by the caller) and `signer` (a callable that
    returns the beat signing counter's current value, under single-node) are passed to plan()."""
    def event(kind, planned, **more):
        return dict({"event": kind, "peer": "operator", "index": counter.index, "floor": planned.get("floor", 0),
                     "old": planned.get("old"), "held": planned.get("held", []), "counter_was": planned.get("reason", ""),
                     "owner_sequence": (owner_statement["statement"]["collector_sequence"]
                                        if owner_statement is not None and isinstance(owner_statement, dict)
                                        and "statement" in owner_statement and isinstance(owner_statement.get("statement"), dict)
                                        and isinstance(owner_statement["statement"].get("collector_sequence"), int)
                                        else None)}, **more)

    try:
        planned = plan(counter, manifest, documents, carried(floor_path), owner_statement=owner_statement, signer=signer)
    except BaseException as refusal:              # any failure to plan is recorded, an OSError on the floor file too
        sink(event("recount", {}, outcome="DENY", reason=str(refusal)[:240] or type(refusal).__name__))
        raise
    sink(event("recount-requested", planned))
    began, given = [], True
    try:
        require(typed(dict(planned)) == phrase(counter.index, planned), "not confirmed: the phrase typed is not %r" % phrase(counter.index, planned))
        carry(floor_path, planned["floor"])           # durable BEFORE anything is deleted: a cut cannot lower it
        try:
            with membership._exclusive(counter.lock_path):
                defined = counter._defined()
                for index in counter._indices():
                    if int(index, 16) in defined:
                        began.append(index)
                        require(counter._owner("nvundefine", index).returncode == 0, "cannot delete NV index %s" % index)
                began.append("define")
                counter._define_at(planned["floor"])       # under the same lock; no increment loop up to the floor
                # read back BEFORE the lock goes to a waiting service (#244, from draft #373): after it, a legitimate
                # advance by regalia-sync made a recovery that worked read as INCOMPLETE. value() takes no lock of its own
                value = counter.value()
                require(value == planned["floor"], "the new counter reads %d, not the floor %d" % (value, planned["floor"]))
        finally:
            given = _give_back(counter.lock_path)          # the lock may have been removed, and made again, since the plan
    except BaseException as failure:
        if not began:
            sink(event("recount", planned, outcome="DENY", reason=str(failure)[:240] or type(failure).__name__))
            raise
        sink(event("recount", planned, outcome="INCOMPLETE", reason=str(failure)[:240] or type(failure).__name__))
        raise Incomplete(str(failure) or type(failure).__name__) from failure
    sink(event("recount", planned, outcome="ALLOW", reason=""))
    if not given:
        raise NotGivenBack(value)
    return value


def _read_json(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return membership.load(os.read(fd, limit + 1), limit)
    finally:
        os.close(fd)


def main(argv=None, ask=None, run=None):
    """Exit status: 0 done; 1 refused, nothing changed; 2 usage; 3 INCOMPLETE: run it again; 4 done, but the counter's
    lock could not be given back to regalia-sync: do what was printed before starting the service."""
    from deploy.baremetal import node as node_module
    ap = argparse.ArgumentParser(prog="python3 -Es -m deploy.baremetal.recount", description=__doc__.splitlines()[0])
    ap.add_argument("--config", required=True, help="this host's node.json")
    ap.add_argument("--heartbeat", action="append", default=[], metavar="FILE",
                    help="another heartbeat to take the floor from (e.g. another node's freshness state); repeatable")
    ap.add_argument("--owner-statement",
                    help="the owner's v2 statement of purpose recount (single-node: docs/design/single-node.md 4.7): "
                         "a floor source beside the heartbeats (its collector_sequence)")
    ap.add_argument("--audit-log", default=trails.where("recount"),
                    help="the audit trail (default %(default)s, its place in trails.py's registry)")
    ownerauth.add_arguments(ap)
    args = ap.parse_args(argv)

    def record(event):                 # hash-chained, whole or not at all, never through a link (trails.py, #278)
        try:
            trails.append(args.audit_log, dict(event, time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
        except trails.Refused as refused:  # an unwritable trail, as an OSError from the file would be
            raise OSError(str(refused)) from refused

    try:
        require("TPM2TOOLS_TCTI" not in os.environ, "TPM2TOOLS_TCTI is set in the environment: the TPM is the configuration's; unset it")
        raw = _read_json(args.config, 64 * 1024)
        require(isinstance(raw, dict) and raw.get("schema") == node_module.SCHEMA, "--config must be a node configuration")
        import subprocess
        run = run or subprocess.run
        cfg = node_module.validate(raw)
        index, defaults = cfg["nv_heartbeat"], [os.path.join(cfg["state_dir"], "freshness.json")]
        # the owner authorization the recount deletes and defines with (#242), from the node's envelope on standard
        # input, judged now; the phrase is then typed at the terminal itself
        owner_auth = ownerauth.from_arguments(args, cfg["root_key"], cfg["node_id"])
        if owner_auth is not None:
            ownerauth.measured_once()               # the value stays off the TPM bus only on measured tools (#414)
        if owner_auth is not None and ask is None:
            ask = ownerauth.console
        counter = node_module.heartbeat_counter(cfg, run, owner_auth)    # the service's own construction and lock
        active = run(["systemctl", "is-active", "regalia-sync.service"], capture_output=True, timeout=10)
        status = active.stdout.decode(errors="replace").strip()
        # only a stopped service passes: "activating", "deactivating", "reloading" or a systemctl that failed
        # (no answer) count as running
        require(status in ("inactive", "failed"), "regalia-sync is not stopped (%s): it advances this counter; stop it first "
                "(systemctl stop regalia-sync)" % (status or "no answer from systemctl"))
        state = cfg["state_dir"]
        missing = [path for path in args.heartbeat if not os.path.exists(path)]
        require(not missing, "--heartbeat %s does not exist" % ", ".join(missing))
        # a node's anchor may be written by policy (#242): read it with the node's approved-image policy
        anchor = membership.HighWater(cfg["nv_epoch"], cfg["tcti"], run, lock_path=os.path.join(state, "highwater.lock"),
                                      policy=lambda: node_module.image_policy(cfg))
        chain = _read_json(os.path.join(state, "membership.json"), membership.MAX_CHAIN_BYTES)
        require(isinstance(chain, list) and chain, "the host holds no membership chain")
        manifest = current(chain, cfg["root_key"], anchor)
        owner_statement = None
        if args.owner_statement:
            owner_statement = _read_json(args.owner_statement, 65536)
            # the statement is checked like the heartbeats: by recover.verify_owner, over this node's manifest,
            # for this node, this boot's session, by authenticated time, with purpose recount (its v2 keys carry
            # collector_sequence). Under a multi-node tip it is refused by plan(). Every refusal on this path --
            # the boot's session (held_session: another boot, or older than the TTL), the node's clock, or the
            # statement itself -- is an audit event, not just a printed refusal (independent review of PR #778,
            # 2026-11-24, and its re-read: the first version recorded only the verify_owner refusal, and the
            # session/boot/now refusals before it were printed, not written, though the command says every
            # decision is a line there): the whole check is one recorded DENY, with nothing defined or changed
            from deploy.baremetal import recover
            try:
                node = node_module.Node(cfg, run)
                try:
                    with open("/proc/sys/kernel/random/boot_id") as f:
                        boot_id = f.read().strip()
                except OSError as exc:
                    raise Refused("cannot read /proc/sys/kernel/random/boot_id: %s" % exc) from exc
                seconds = heartbeat.authenticated_now(node.clock(), node.tpm_clock(), None)[0]
                session = recover.held_session(os.path.join(cfg["run_dir"], recover.SESSION_FILE), boot_id, now=lambda: seconds)
                recover.verify_owner(manifest, owner_statement, "recount", cfg["node_id"],
                                     recover.session_id(session), seconds,
                                     single_node=membership.profile(manifest) == membership.SINGLE_NODE)
            except Refused as refusal:
                record({"event": "recount", "outcome": "DENY", "reason": str(refusal)[:240],
                        "index": index, "phase": "owner-statement"})
                raise
        # liveness (docs/design/single-node.md 4.7): the node signs its own heartbeats on its beat signing
        # counter (nv_signing, the same TPM): the floor must not go below what it has already signed.
        signer = node_module.signing_counter(cfg, run).value if membership.profile(manifest) == membership.SINGLE_NODE else None
        documents = [_read_json(path, heartbeat.MAX_BYTES * 2) for path in [p for p in defaults if os.path.exists(p)] + args.heartbeat]
        tpm = cfg["tcti"] or "the default TPM"

        def typed(planned):
            print("TPM: %s, the counter's NV index %s (from %s)." % (tpm, index, args.config))
            print("The sequence counter is unusable: %s" % planned["reason"])
            print("The old counter %s." % ("cannot be read" if planned["old"] is None else "reads %d" % planned["old"]))
            if planned["prior"]:
                print("An earlier run planned a floor of %d." % planned["prior"])
            for sequence, epoch in planned["held"]:
                print("A verified heartbeat: sequence %d, epoch %d." % (sequence, epoch))
            if owner_statement is not None and isinstance(owner_statement, dict) and isinstance(owner_statement.get("statement"), dict):
                print("The owner's statement (purpose recount) witnessed collector sequence %d." % owner_statement["statement"]["collector_sequence"])
            print("Recounting DELETES this counter and defines a new one reading %d: nothing at or below it is accepted again." % planned["floor"])
            try:
                return (ask or input)("Type exactly: %s\n> " % phrase(index, planned))
            except EOFError:
                return None
        value = recount(counter, manifest, documents, typed, record, os.path.join(state, "recount-floor-%s.json" % index),
                        owner_statement=owner_statement, signer=signer)
    except Incomplete as failure:
        print("INCOMPLETE: %s: run it again" % failure, file=sys.stderr)
        return 3
    except NotGivenBack as failure:
        print("the counter %s now reads %d, but its lock is not regalia-sync's: see above before starting the service" % (index, failure.value),
              file=sys.stderr)
        return 4
    except (Refused, OSError, ValueError) as failure:
        print("REFUSED: %s" % failure, file=sys.stderr)
        return 1
    print("the counter %s now reads %d" % (index, value))
    return 0


if __name__ == "__main__":
    sys.exit(main())
