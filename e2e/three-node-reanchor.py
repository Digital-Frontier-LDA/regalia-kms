#!/usr/bin/env python3
"""#388: a re-anchor in a total outage, rehearsed on three nodes (e2e/lib/threenode.py, v4: each node its real services in
its own namespace against its own TPM, the nodes signing their own heartbeats; no authority host).

    REGALIA_UNLOCK_BIN=<built cmd/regalia-unlock> sudo --preserve-env=RUNNER_ENVIRONMENT,REGALIA_UNLOCK_BIN python3 -Es e2e/three-node-reanchor.py

IT CHANGES THE MACHINE (namespaces, interfaces, loop devices, dm-crypt mappings, transient units), so it runs
only on a GitHub-hosted runner, or on a throwaway host whose /etc/machine-id is in REGALIA_THREE_NODE_HOST_OK.

The procedure it holds to (deploy/baremetal/MEMBERSHIP-RECOVERY.md, "In a total outage"): every server is down and b's
TPM anchor is unusable. Without an authority host, `reanchor` needs whole chains from two OTHER nodes, so the other two
are opened by hand too, each with its own recovery key, and run. b's console prints this operation's session; a and c each
export their chain for it, signed with their own key (`recover export`); the owner countersigns both off the nodes
(`owner.py countersign`); `reanchor --bundle … --bundle …` runs on b, as root at b's console, the bundle key's fingerprint
and the phrase typed at the terminal; then the three start and b serves again. A server whose two peers are both destroyed
has no such path: that is a root ceremony.

  1  three nodes, a second epoch delivered by the root (deliver.py, to a running node), every node leased on it
  1b b down; a third epoch to a and c: b's store, anchor and ESP stay at epoch 2 (so the re-anchor gives it a chain
     newer than its ESP)
  2  the total outage: all three powered off
  3  b's anchor made unusable: its epoch counter undefined in its TPM (a record slot still holds epoch 2): b's own
     membership no longer loads, and says why
  4  a and c opened by hand with their recovery keys, and started
  5  b opened by hand; its services, started by its boot, refuse its membership and are stopped; its session; one bundle
     from each of a and c for it; the refusals, each changing nothing (b's files, its TPM's NV indices, their public areas
     and contents): one peer only; an export the owner did not countersign; the phrase mistyped; regalia-esp-advance running (its lock held), refused before the phrase
  6  the re-anchor from a's and c's bundles: typed at the terminal, done, recorded ALLOW; b's anchor at epoch 3 and its
     ESP both at 3 as it ends (the chain written to the ESP before the anchor moved: never a ROLLBACK window); b's
     membership loads at epoch 3
     under the new anchor, and the file is regalia-sync's again (#388: written by root, given back); run again, it is
     refused, since the anchor is usable
  7  the three start: b's regalia-esp-advance runs and finds its ESP and anchor at epoch 3; b holds a heartbeat the
     nodes signed and a lease, and issues one: it serves again
  8  #340: every line of every node's sync, admission and ESP-advance trail, and b's re-anchor trail, is in the audit
     collector (the nodes' real shippers, Cluster(audit=True); the re-anchor's as regalia-audit-ship@reanchor ships it),
     and b's re-anchor decisions are there by name in b's reanchor stream: every refusal of step 5 (one peer only, an
     export without the owner's signature, the phrase mistyped, regalia-esp-advance's lock held: refused before any plan, and recorded
     since #340 found it was not), the request at epoch 3 and its ALLOW, and the refusal of a run on a usable anchor

NOT SHOWN HERE (MEMBERSHIP-RECOVERY.md, "What the rehearsal does not show"):
  * a physical TPM: these are software TPMs, and power is never cut during the redefinition here;
  * other kinds of damage: one only, the epoch counter undefined with a record slot still valid;
  * a real console: "by hand" is the fixture's cryptsetup with the recovery key, and the terminal is a pty;
  * the operator's checks: the files are passed on one machine, not carried by hand, and the peers' `rollout epoch` is not
    compared; the owner's bundle key is a software key here, and its paper record a variable;
  * a set TPM owner authorization: the software TPMs keep an empty one, so reanchor runs without --ownerauth;
  * one peer left (the owner as the second source, #387) and both peers destroyed (a root ceremony).
"""
import fcntl
import hashlib
import json
import os
import pathlib
import pty
import pwd
import re
import select
import subprocess
import sys
import tempfile
import time
import types

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "lib"))
import threenode                                     # noqa: E402
from threenode import sh, until                      # noqa: E402
from deploy.baremetal import membership, node, owner  # noqa: E402

passed, failed = 0, 0
SERVICES = ("sync", "wg-apply", "admission")


def ok(condition, text, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print("  \033[32mPASS\033[0m %s" % text)
    else:
        failed += 1
        print("  \033[31mFAIL\033[0m %s%s" % (text, (": %s" % (detail,)) if detail != "" else ""))
    sys.stdout.flush()


def header(text):
    print("\n\033[1m### %s\033[0m" % text)
    sys.stdout.flush()


def refusal(fn):
    try:
        fn()
    except membership.Refused as refused:
        return str(refused)
    return None


def at_console(cluster, name, argv, answer=None, paper=None, timeout=180):
    """`argv` run as root at `name`'s console: a transient unit in its namespace, with what a booted host's systemd-stub
    gives (the node's PCR signatures and system-phase key, bound where the node's own services read them), on a terminal
    (systemd-run --pty, itself driven through a pty here). `answer`: what the operator types at the "Type exactly:" prompt
    (True: the phrase as printed; a string: that string; None: nothing); `paper`: what they type before it, when asked for the
    bundle key's fingerprint. Returns (exit status, what the terminal showed).
    No TPM2TOOLS_TCTI reaches it: the unit's environment is its own."""
    identity = set(cluster.identity("sync"))
    props = [p for p in cluster.properties(name, "sync") if p.split("=", 1)[0] not in identity]   # root's, not regalia-sync's
    unit = "%s%s-console-%d" % (threenode.UNIT_PREFIX, name, int(time.monotonic() * 1000))
    command = ["systemd-run", "--unit", unit, "--collect", "--quiet", "--pty", "--wait"] + sum((["-p", p] for p in props), []) + argv
    pid, fd = pty.fork()
    if pid == 0:                                                       # the child: systemd-run on the pty's terminal
        os.execvp(command[0], command)
    asked = [(b"Type the SHA-256 of the owner's bundle key", paper), (b"Type exactly: ", answer)]
    shown, deadline = b"", time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 2)
        if not ready:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:                                                # the terminal closed: the command ended
            break
        if not data:
            break
        shown += data
        for prompt, reply in list(asked):
            _, found, rest = shown.replace(b"\r", b"").partition(prompt)
            if reply is not None and found and b"\n> " in rest:
                os.write(fd, (rest.split(b"\n", 1)[0] if reply is True else reply.encode()) + b"\n")
                asked.remove((prompt, reply))
    else:
        os.kill(pid, 9)                                                # the client only: the unit is stopped below, so that
        sh("systemctl", "stop", unit, check=False)                     # no next step races it in the node's namespace
        sh("systemctl", "reset-failed", unit, check=False)
    _, status = os.waitpid(pid, 0)
    os.close(fd)
    return os.waitstatus_to_exitcode(status), shown.decode(errors="replace").replace("\r", "")


def scenario(cluster, work):
    names = list(cluster.nodes)
    a, b, c = names

    header("1  three nodes, a second epoch from the root, every node leased on it")
    cluster.build()
    # the owner's bundle key, which has no other role: its public half in every node's node.json, as enrolment leaves it
    bundle_key = Ed25519PrivateKey.generate()
    bundle_pub = bundle_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    on_paper = hashlib.sha256(bundle_pub).hexdigest()
    for name in names:
        path = cluster.nodes[name].cfg_path
        path.write_text(json.dumps(dict(json.loads(path.read_text()), owner_bundle_key=bundle_pub.hex())))      # in place: its owner and mode stay
    for name in names:
        cluster.disk(name)
    for name in names:
        cluster.enrol(name)
    for name in names:
        cluster.start(name, SERVICES)
    manifest, _ = cluster.advance(a)                  # the root's envelope, given to a running a (deliver.py); b and c pull it
    fresh = cluster.fresh(names, manifest["epoch"], timeout=300)
    ok(all(fresh.values()) and all(cluster.node(n).store().load()["epoch"] == 2 for n in names),
       "every node holds epoch 2 (the root's, delivered to a, pulled by b and c) and a heartbeat the nodes signed for it (%s)" % fresh,
       cluster.beat_events(names))
    for name in names:
        ok(bool(until(lambda: cluster.lease(name), 150, 3)), "%s holds a lease" % name, cluster.journal(name, "admission")[-600:])

    header("1b  b down; a third epoch to a and c: b's ESP and anchor stay at epoch 2")
    # so that the re-anchor gives b a chain NEWER than its ESP holds: after it, b's ESP is below its new anchor, which
    # the initrd refuses (ROLLBACK) until regalia-esp-advance runs (regalia-kms-24 on #391)
    cluster.stop(b)
    third, _ = cluster.advance(a)
    fresh = cluster.fresh([a, c], third["epoch"], timeout=300)
    ok(third["epoch"] == 3 and all(fresh.values()) and all(cluster.node(n).store().load()["epoch"] == 3 for n in (a, c))
       and (cluster.node(b).store().load()["epoch"], cluster.anchored(b), cluster.esp_epoch(b)) == (2, 2, 2),
       "a and c hold epoch 3 with a heartbeat they signed; b, down, still holds epoch 2, its anchor and its ESP too",
       {"fresh": fresh, "b": (cluster.anchored(b), cluster.esp_epoch(b))})

    header("2  the total outage")
    for name in names:
        cluster.stop(name)
    ok(not any(cluster.running(n) for n in names), "a, b and c are powered off")

    header("3  b's anchor unusable: its epoch counter gone from its TPM")
    cfg = cluster.node(b).cfg
    index = "0x%x" % int(str(cfg["nv_epoch"]), 0)
    with cluster.tpm_of(b) as n:                       # its route, socket or tpm2-abrmd (regalia-afi): never the raw socket by hand
        gone = sh("tpm2_nvundefine", "-T", n.tcti, "-C", "o", index, check=False)
    said = refusal(lambda: cluster.node(b).store().load())
    ok(gone.returncode == 0 and said is not None,
       "b's epoch counter %s undefined in its TPM: b's own membership no longer loads (%s)" % (index, (said or "it loads")[:120]),
       gone.stderr[-300:])

    header("4  a and c opened by hand, each with its own recovery key, and started")
    d = work / "reanchor"
    d.mkdir(mode=0o700)
    for name in (a, c):
        got = cluster.recover(name)
        ok(got["rc"] == 0 and got["peer"] is None and got["marker"],
           "%s's volume opened by hand with its recovery key (keyslot %s, no peer's) and read back" % (name, got["slot"]), got)
    for name in (a, c):
        cluster.start(name, SERVICES)
    held = {n: node.read_published(cluster.nodes[n].state / node.PUBLISHED) for n in (a, c)}
    ok(all(len(held[n]) == 3 for n in (a, c)) and membership.digest(held[a][-1]["manifest"]) == membership.digest(held[c][-1]["manifest"]),
       "a's and c's published chains both end at epoch 3, at one manifest",
       {n: [e["manifest"]["epoch"] for e in held[n]] for n in (a, c)})

    header("5  b opened by hand, its services stopped; its session, a's and c's bundles for it; what is refused, changing nothing")
    got = cluster.recover(b)
    ok(got["rc"] == 0 and got["peer"] is None and got["marker"], "b's volume opened by hand with its recovery key", got)
    # it boots, and its services start by themselves; they are stopped before anything touches the anchor (the procedure's
    # step 5): its sync refuses its membership first, for the reason above. Its wg-apply refuses too (it reads the anchor
    # before it applies a chain), and the fixture's start raises on a oneshot that fails: on a host that is a failed unit
    # and the boot goes on, so the refusal is taken here, and must be the anchor's
    reason = "not defined" if "not defined" in (said or "") else (said or "")[:40]
    cluster.expect_restarts(b, "its sync refuses a membership whose epoch counter is gone from its TPM")     # every 5 s, as on a host
    try:
        cluster.start(b, SERVICES)
        refused_at_start = None
    except RuntimeError as failure:
        refused_at_start = str(failure)
    seen = until(lambda: reason in cluster.journal(b, "sync"), 60, 2)
    cluster.stop(b, power=None)
    states = {u: sh("systemctl", "is-active", cluster.unit(b, u), check=False).stdout.strip() for u in ("sync", "admission")}
    ok(seen is True and all(v != "active" for v in states.values()) and (refused_at_start is None or reason in refused_at_start),
       "b's services, started by its boot, refuse its membership (%r); stopped, and inactive (%s), before the re-anchor" % (reason, states),
       {"sync": cluster.journal(b, "sync")[-400:], "start": (refused_at_start or "")[-600:]})

    def on_node(name, label, *argv):
        """A command of recover.py as root at `name`'s console that asks for nothing, until it succeeds or 60 s have gone."""
        tries = []

        def once():
            tries.append(cluster.as_root(name, "%s-%d" % (label, time.monotonic_ns()), ["/usr/bin/python3", "-Es", "-m", "deploy.baremetal.recover",
                                                                                     *argv, "--config", str(cluster.nodes[name].cfg_path)], in_ns=True))
            return tries[-1].returncode == 0
        until(once, 60, 3)                             # its authenticated time may still be on its way after the boot
        return tries[-1]
    said_session = on_node(b, "recover-session", "session")
    found = re.search(r"SESSION (\S+) ISSUED (\d+) SITE (\S+)", said_session.stdout)
    ok(said_session.returncode == 0 and found is not None, "b's console prints this operation's session, its time and b's site",
       said_session.stdout[-300:] + said_session.stderr[-300:])
    if found is None:
        raise RuntimeError("no session: nothing after this can run")
    session, issued_at, site = found.group(1), found.group(2), found.group(3)
    # the owner's machine: what it signed (its signing record), and the bundle key on its own token (a software key here)
    record = [{"verified": True, "epoch": e["manifest"]["epoch"], "digest": membership.digest(e["manifest"])} for e in cluster.chain]
    token = types.SimpleNamespace(public=bundle_pub.hex, sign=bundle_key.sign)

    def as_printed(text):
        return text.rsplit("Type exactly: ", 1)[1].split("\n", 1)[0]
    exports, bundles, why = {}, {}, {}
    for name in (a, c):
        exports[name], bundles[name] = d / ("%s.export.json" % name), d / ("%s.bundle.json" % name)
        done = on_node(name, "recover-export", "export", "--site", site, "--node-id", b, "--purpose", "reanchor", "--session", session,
                       "--session-issued", issued_at, "--out", str(exports[name]))
        why[name] = done.stdout[-300:] + done.stderr[-300:]
        if done.returncode == 0:
            bundles[name].write_bytes(owner.countersign(exports[name].read_bytes(), cfg["root_key"], record, "reanchor", b, session, int(issued_at),
                                                        lambda: token, as_printed, say=lambda text: None))
    ok(all(bundles[n].exists() for n in (a, c)), "a and c each export their chain for that session, signed by their own TPM; the owner countersigns both", why)
    for name in (a, c):
        cluster.stop(name, power=None)                 # so that step 7 is the start of all three
    trail = cluster.ship_tool_trail(b, "reanchor")                 # b's /var/log/regalia/reanchor.jsonl, shipped as on a host (#340)
    esp_lock = cluster.nodes[b].run / "esp-advance.lock"          # the lock the fixture's regalia-esp-advance takes (_esp_args)

    def reanchor(given, answer=None):
        argv = ["/usr/bin/python3", "-Es", "-m", "deploy.baremetal.reanchor", "--membership", str(cluster.node(b).path("membership.json")),
                "--root-key", cfg["root_key"], "--tpm-index", index, "--tcti", cluster.nodes[b].tcti, "--node-id", b,
                "--node-config", str(cluster.nodes[b].cfg_path), "--audit-log", str(trail), "--esp-lock", str(esp_lock),
                "--esp", str(cluster.esp(b))]
        for path in given:
            argv += ["--bundle", str(path)]
        return at_console(cluster, b, argv, answer, paper=on_paper)

    def snapshot():
        """What a refusal must leave as it was: b's membership file (its bytes) and locks (their metadata), the NV indices
        its TPM holds and their public areas, and what each index of its anchor holds (read with the owner's authorization).
        Its TPM reads go through b's route (tpm_of): in abrmd mode the raw socket is the daemon's, and its bus is set only
        inside (regalia-afi, #605's follow-up)."""
        with cluster.tpm_of(b) as n:
            return _snapshot(n.tcti)

    def _snapshot(tcti):
        files = {}
        for name in ("membership.json", "membership.json.lock", "highwater.lock"):
            path = cluster.node(b).path(name)
            if os.path.lexists(path):
                st = os.lstat(path)
                files[name] = (pathlib.Path(path).read_bytes() if name == "membership.json" else None,
                               st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns, st.st_ino)
        contents = {}
        for i in sorted(cluster.node(b).anchor().indices()):
            done = subprocess.run(["tpm2_nvread", "-T", tcti, "-C", "o", "0x%x" % i], capture_output=True)
            contents[i] = (done.returncode, done.stdout)
        on_esp = cluster.esp(b) / "EFI" / "regalia" / "membership.json"
        return (files, sh("tpm2_getcap", "-T", tcti, "handles-nv-index", check=False).stdout,
                sh("tpm2_nvreadpublic", "-T", tcti, check=False).stdout, contents, on_esp.read_bytes() if on_esp.exists() else None)
    before = snapshot()

    def unchanged():
        return snapshot() == before and refusal(lambda: cluster.node(b).store().load()) is not None
    both = [bundles[a], bundles[c]]
    rc, shown = reanchor([bundles[a]])
    # not vacuous (regalia-kms-1e): the snapshot read what at least one index of b's anchor holds
    read = sorted("0x%x" % i for i, (code, data) in before[3].items() if code == 0 and data)
    ok(rc == 1 and "bundles from 1 of the 2 other nodes" in shown and unchanged() and read,
       "one peer's bundle only: refused (status %s), nothing changed (anchor indices read: %s)" % (rc, ", ".join(read) or "none"), shown[-400:])
    rc, shown = reanchor([bundles[a], exports[c]])
    ok(rc == 1 and "fields mismatch" in shown and unchanged(),
       "c's export, which the owner did not countersign, given as a bundle: refused (status %s), nothing changed" % rc, shown[-400:])
    rc, shown = reanchor(both, answer="re-anchor b")
    ok(rc == 1 and "not confirmed" in shown and unchanged(), "the phrase mistyped at the terminal: refused (status %s), nothing changed" % rc,
       shown[-400:])
    # regalia-esp-advance running (its lock held, as between two of its anchor calls): refused before anything is asked
    fd = os.open(esp_lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        rc, shown = reanchor(both, answer=True)
    finally:
        os.close(fd)
    ok(rc == 1 and "regalia-esp-advance holds the anchor's lock" in shown and "Type " not in shown and unchanged(),
       "regalia-esp-advance running (its lock held): refused (status %s) before the phrase, nothing changed" % rc, shown[-400:])

    header("6  the re-anchor from a's and c's bundles, typed at b's terminal")
    rc, shown = reanchor(both, answer=True)
    digest = membership.digest(held[a][-1]["manifest"])
    ok(rc == 0 and ("reanchor: done. b now holds epoch 3, manifest %s" % digest) in shown,
       "done (status %s): b holds epoch 3, manifest %s..., under a new anchor" % (rc, digest[:16]), shown[-800:])
    # the ESP written BEFORE the anchor moved (#410's order, regalia-kms-24 on #391): no moment where b's ESP is below its
    # anchor, which its initrd would refuse (ROLLBACK), not even before regalia-esp-advance runs
    ok((cluster.anchored(b), cluster.esp_epoch(b)) == (3, 3),
       "b's ESP and its new anchor both at epoch 3 as the command ends, before any regalia-esp-advance: no reboot lands below it",
       (cluster.anchored(b), cluster.esp_epoch(b)))
    lines = [json.loads(line) for line in trail.read_text().splitlines() if line.strip()]
    ok([e.get("outcome") for e in lines if e.get("event") == "reanchor"][-1:] == ["ALLOW"]
       and any(e.get("event") == "reanchor-requested" and e.get("epoch") == 3 for e in lines),
       "its audit trail records the request at epoch 3, then ALLOW", lines[-3:])
    loaded = refusal(lambda: cluster.node(b).store().load())
    ok(loaded is None and cluster.node(b).store().load()["epoch"] == 3, "b's own membership loads again, at epoch 3", loaded)
    sync = pwd.getpwnam("regalia-sync")
    held_by = os.stat(cluster.node(b).path("membership.json"))
    ok((held_by.st_uid, held_by.st_gid) == (sync.pw_uid, sync.pw_gid),
       "the membership file root wrote is regalia-sync's again (#388), as its directory is", (held_by.st_uid, held_by.st_gid))
    rc, shown = reanchor(both, answer=True)
    ok(rc == 1 and "the TPM anchor is usable" in shown, "run again, it is refused (status %s): a usable anchor is never reset" % rc, shown[-400:])

    header("7  the three start: b serves again")
    since = time.time()
    for name in names:
        cluster.start(name, SERVICES)
    # b's start ran its regalia-esp-advance (the fixture's start, as the unit's WantedBy= does on a host; the procedure's
    # step 6): it finds the ESP and the anchor already at the chain, and agrees
    advanced = until(lambda: (cluster.anchored(b), cluster.esp_epoch(b)) == (3, 3), 60, 2)
    ok(advanced is True and "the ESP's membership chain is epoch 3" in cluster.journal(b, "esp-watch"),
       "b's regalia-esp-advance ran and agrees: its ESP and its anchor both at epoch 3", {"b": (cluster.anchored(b), cluster.esp_epoch(b)),
                                                                              "esp-watch": cluster.journal(b, "esp-watch")[-600:]})
    fresh = cluster.fresh(names, 3, timeout=300)
    ok(all(fresh.values()), "every node holds a heartbeat for epoch 3 the nodes signed (%s)" % fresh, cluster.beat_events(names))
    ok(bool(until(lambda: cluster.lease(b), 150, 3)), "b holds a lease again (from %s)" % cluster.lease_issuer(b), cluster.journal(b, "admission")[-600:])
    issued = until(lambda: [e.get("subject") for e in cluster.trail(b) if e.get("event") == "sync-lease" and e.get("outcome") == "ALLOW"
                            and e.get("at", 0) >= since], 300, 5)
    ok(bool(issued), "and b issues leases to its peers again (%s): it serves" % sorted(set(issued or [])), cluster.journal(b, "sync")[-600:])

    header("8  #340: every node's trails, and b's re-anchor trail, in the audit collector, for the node that recorded them")
    wrong = cluster.audit_complete()
    counts = {"%s.%s" % (n, t): len(cluster.audit_stream(n, t)) for n in names for t in cluster._node_trails(n)}
    ok(wrong == {}, "every node's sync, admission and ESP-advance trail, and b's re-anchor trail, is written and in the collector line "
       "for line: sequence from 1, chained from genesis, each DENY a deny, its head as the receipt and the head file state it %s" % counts,
       {"%s.%s" % k: v for k, v in wrong.items()})
    has = lambda r: (lambda reason: isinstance(reason, str) and r in reason)
    decided = [e for e in cluster.audit_has(b, "reanchor") if e.get("event") in ("reanchor", "reanchor-requested")]
    shape = [(e["event"], e.get("outcome")) for e in decided]
    ok(shape == [("reanchor", "DENY"), ("reanchor", "DENY"), ("reanchor-requested", None), ("reanchor", "DENY"), ("reanchor", "DENY"),
                 ("reanchor-requested", None), ("reanchor", "ALLOW"), ("reanchor", "DENY")],
       "b's reanchor stream holds its decisions in order: two refused plans, a request refused for the phrase, the refusal "
       "with the ESP lock held, a request and its ALLOW, then the refused run on a usable anchor", shape)
    named = {"one peer only": bool(cluster.audit_has(b, "reanchor", event="reanchor", outcome="DENY", reason=has("bundles from 1 of the 2 other nodes"))),
             "not countersigned": bool(cluster.audit_has(b, "reanchor", event="reanchor", outcome="DENY", reason=has("fields mismatch"))),
             "phrase mistyped": bool(cluster.audit_has(b, "reanchor", event="reanchor", outcome="DENY", reason=has("not confirmed"))),
             "ESP lock held": bool(cluster.audit_has(b, "reanchor", event="reanchor", outcome="DENY", epoch=0,
                                                     reason=has("regalia-esp-advance holds the anchor's lock"))),
             "the re-anchor": bool(cluster.audit_has(b, "reanchor", event="reanchor", outcome="ALLOW", epoch=3, manifest_digest=digest)),
             "usable anchor": bool(cluster.audit_has(b, "reanchor", event="reanchor", outcome="DENY", reason=has("the TPM anchor is usable")))}
    ok(all(named.values()), "each of b's re-anchor decisions is in b's reanchor stream, by its reason", named)


def main():
    try:
        machine = pathlib.Path("/etc/machine-id").read_text().strip()
    except OSError:
        machine = None
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" and (not machine or os.environ.get("REGALIA_THREE_NODE_HOST_OK") != machine):
        print("three-node-reanchor: refused: this changes the machine (namespaces, interfaces, loop devices, dm-crypt, transient units). "
              "It runs on a GitHub-hosted runner; on another throwaway host set REGALIA_THREE_NODE_HOST_OK to its /etc/machine-id.")
        return 2
    present = [p for p in ("/run/netns/" + threenode.SWITCH,) + tuple("/run/netns/e2e3-" + n for n in threenode.NAMES) if os.path.exists(p)]
    present += sh("systemctl", "list-units", "--all", "--plain", "--no-legend", threenode.UNIT_PREFIX + "*", check=False).stdout.split()[:1]
    if present:
        print("three-node-reanchor: refused: %s exists: another run's leftovers are still here" % ", ".join(present))
        return 2
    if os.geteuid() != 0 or not os.access(os.environ.get("REGALIA_UNLOCK_BIN", "/nonexistent"), os.X_OK):
        print("three-node-reanchor: run as root, with REGALIA_UNLOCK_BIN naming a built cmd/regalia-unlock")
        return 2
    work = pathlib.Path(tempfile.mkdtemp(prefix="three-node-", dir="/tmp"))   # where swtpm's AppArmor profile lets it write
    cluster = threenode.Cluster(work, audit=True)
    try:
        scenario(cluster, work)
    except Exception:                     # noqa: BLE001 - a step that could not run is a failure, said once
        import traceback
        ok(False, "the scenario ran to its end", traceback.format_exc()[-1500:])
        for name in list(cluster.nodes):
            print("----- %s sync\n%s\n----- %s admission\n%s" % (name, cluster.journal(name, "sync"), name, cluster.journal(name, "admission")))
        print("----- heartbeat events\n%s" % cluster.beat_events(list(cluster.nodes), last=8))
    finally:
        if failed:
            print(threenode.render_state_files(cluster))      # before the close: whose each state file is (regalia-kms-mx6f)
        cluster.close()
        sh("rm", "-rf", "--", str(work), check=False)
        print("\nthree-node-reanchor: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
