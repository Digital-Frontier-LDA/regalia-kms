#!/usr/bin/env python3
"""#432 (owner requirement 2026-10-05: the servers may be about 500 km apart), tier N: today's three-node services
across a WAN (e2e/lib/threenode.py), every link given about 100 ms round trip with jitter and a little loss (netem on
each node's underlay; 50 ms +- 15 ms each way). It measures what the multi-active design (#432) must keep or beat.

    REGALIA_UNLOCK_BIN=<built cmd/regalia-unlock> sudo --preserve-env=RUNNER_ENVIRONMENT,REGALIA_UNLOCK_BIN python3 -Es e2e/three-node-wan.py

IT CHANGES THE MACHINE (namespaces, interfaces, queueing disciplines inside the nodes' namespaces, loop devices,
dm-crypt mappings, transient units), so it runs only on a GitHub-hosted runner, or on a throwaway host whose
/etc/machine-id is in REGALIA_THREE_NODE_HOST_OK. It needs the kernel's netem module (linux-modules-extra on the runner).

  1  three nodes, then the WAN: each node's own eth0 root qdisc read as WAN's netem (delay, jitter, loss), which proves
     netem on every underlay, and every pair's round trip on the underlay at least 40 ms as the end-to-end sanity check
     that it delays at all; both again once the services are up and at the end. netem is per egress, so a pair is
     ~100 ms with both ends on, ~50 ms with one off and ~1 ms with both off: the round trip alone can't see one node off.
     (80 ms was ~3 sd below the 10-ping mean of ~100 and tripped at 79.62 ms, b->c in run 47808699919.)
  2  every node leased across the WAN, and every node's sync pulls from both others
  3  a's lease renewed across the WAN
  4  failover: a's issuer cut off entirely (netem loss 100%, its pings to both peers lost); a renewed by the other
     peer with no gap in serving (sampled every 0.5 s); the cut-off node stops serving by itself at its lease's end
  5  heal: the cut-off node rejoins and is leased again
  6  a new epoch across the WAN: every node takes it and the nodes sign its heartbeat (the stateful path today)
  7  #340: every line of every node's sync, admission and ESP-advance trail is in the audit collector (the nodes' real
     shippers, Cluster(audit=True)), and this scenario's own decisions are there by name, each in the stream of the node
     that made it: a's renewal (step 3) in its issuer's, the failover renewal in the other peer's, the cut-off node's
     stop in its own admission stream, and the sync round that moved each other node to the new epoch

Each step prints a MEASURED line. Today's runtime lease is lease.MAX_LIFETIME (300 s), renewed at a third of its life;
the multi-active design's short leases and majority commits (#432) are measured here once they exist. The
namespaces share one kernel clock, so clock skew is not here (authtime's and the Gate's unit tests hold it).
"""
import os
import pathlib
import re
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "lib"))
import threenode                                     # noqa: E402
from threenode import sh, until                      # noqa: E402
from deploy.baremetal import admission, authtime, lease   # noqa: E402

passed, failed = 0, 0
SERVICES = ("sync", "wg-apply", "admission")
WAN = ("delay", "50ms", "15ms", "distribution", "normal", "loss", "0.5%")   # each way: ~100 ms round trip per pair
CUT = ("loss", "100%")
# What each node's eth0 root qdisc must read while the WAN is on, taken from WAN itself. tc prints netem as e.g.
# "qdisc netem 8001: root refcnt 2 limit 1000 delay 50ms  15ms loss 0.5%": kind, root, delay, jitter and loss. It does
# not reliably print the distribution (regalia-6x5's exact check in e2e/wg-boot-netns.sh reads only delay and loss), so
# that one field is not asserted.
WAN_QDISC = {"kind": "netem", "delay": WAN[WAN.index("delay") + 1], "jitter": WAN[WAN.index("delay") + 2],
             "loss": WAN[WAN.index("loss") + 1]}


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


def netem(cluster, name, spec):
    """The node's underlay (eth0 in its namespace) through netem `spec`: its egress only, so a pair's round trip is
    the sum of both nodes' delays. Inside the node's namespace, never the host's."""
    cluster.member(name).in_ns("tc", "qdisc", "replace", "dev", "eth0", "root", "netem", *spec)


def rtt(cluster, name, other):
    """(min, avg, max) round trip in ms from `name` to `other` on the underlay, from ping's summary; None if none."""
    out = cluster.member(name).in_ns("ping", "-c", "10", "-i", "0.2", "-W", "2", "-q", cluster.member(other).underlay, check=False).stdout
    found = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/", out)
    return tuple(float(v) for v in found.groups()) if found else None


def held(cluster, name):
    """(lease_issued_at, issuer) of the lease the node's admission holds now, or (None, None) when it serves none."""
    document = cluster.lease(name)
    return (document.get("lease_issued_at"), cluster.lease_issuer(name)) if document else (None, None)


def renewed(cluster, name, after, by=None):
    """A lease issued after `after` (its issued_at string), by `by` if given, and serving."""
    issued, issuer = held(cluster, name)
    return issued and issued > (after or "") and (by is None or issuer == by) and (issued, issuer)


def answered(cluster, server, caller, since=0.0):
    """Whether `server`'s sync answered a pull from `caller` (ALLOW) at or after `since` (unix seconds)."""
    return any(e.get("event") == "sync-pull" and e.get("subject") == caller and e.get("outcome") == "ALLOW" and e.get("at", 0) >= int(since)
               for e in cluster.trail(server))


def root_qdisc(shown):
    """`tc qdisc show dev eth0`'s root line, parsed exactly: {"kind", "delay", "jitter", "loss"} (None for a field it
    does not carry), or None unless exactly one line is the root's. A child (parent ...) qdisc is never the root."""
    roots = [line.split() for line in shown.splitlines() if line.split()[:1] == ["qdisc"] and line.split()[3:4] == ["root"]]
    if len(roots) != 1:
        return None
    words = roots[0]

    def after(word, n=1):
        at = words.index(word) + n if word in words else len(words)
        return words[at] if at < len(words) else None
    jitter = after("delay", 2)
    return {"kind": words[1], "delay": after("delay"), "jitter": jitter if jitter and re.fullmatch(r"[\d.]+[mun]?s", jitter) else None,
            "loss": after("loss")}


def netem_on(cluster, when):
    """Each node's own eth0 root qdisc (tc qdisc show, in its namespace) is the WAN netem: kind, delay, jitter and loss
    exactly WAN_QDISC. netem on every underlay, node by node; another netem, or one that is not the root, fails."""
    for name in ("a", "b", "c"):
        member = cluster.member(name)
        shown = member.in_ns("tc", "qdisc", "show", "dev", "eth0", check=False).stdout
        got = root_qdisc(shown)
        ok(got == WAN_QDISC, "%s: netem WAN qdisc on %s's underlay (namespace %s, eth0 root)" % (when, name, member.ns),
           "read %r, parsed %s, want %s" % (shown.strip(), got, WAN_QDISC))


def wan_holds(cluster, when):
    """netem still on every underlay (3e: start(), wg-apply and a power cycle touch the namespaces' interfaces): each
    node's own qdisc is the WAN netem (netem_on), which proves it per node. Every pair's round trip at least 40 ms stays
    as the end-to-end sanity check that netem delays at all; alone it can't see one node off (that pair is ~50 ms)."""
    netem_on(cluster, when)
    for name, other in (("a", "b"), ("b", "c"), ("c", "a")):
        measured = rtt(cluster, name, other)
        ok(measured is not None and measured[1] >= 40, "%s: %s -> %s round trip %s ms, netem still on" % (when, name, other, measured), measured)


def cut_off(cluster, name):
    """Whether `name` reaches neither other node on the underlay: every ping lost."""
    others = [o for o in ("a", "b", "c") if o != name]
    said = [cluster.member(name).in_ns("ping", "-c", "3", "-i", "0.2", "-W", "1", "-q", cluster.member(o).underlay, check=False).stdout
            for o in others]
    return all("100% packet loss" in s for s in said), said


def scenario(cluster):
    names = ["a", "b", "c"]
    renewal = lease.MAX_LIFETIME / 3 + 30            # one renewal within a third of the lease's life, and slack

    header("1  three nodes, then the WAN on every underlay")
    cluster.build()
    for name in names:
        cluster.disk(name)
    for name in names:
        cluster.enrol(name)
    for name in names:
        netem(cluster, name, WAN)
    netem_on(cluster, "after the WAN")
    for name, other in (("a", "b"), ("b", "c"), ("c", "a")):
        measured = rtt(cluster, name, other)
        ok(measured is not None and measured[1] >= 40, "%s -> %s round trip on the underlay: %s ms (min/avg/max), netem on" % (name, other, measured), measured)
        print("  MEASURED: %s <-> %s underlay round trip min/avg/max %s ms" % (name, other, measured))

    header("2  every node leased across the WAN; every node pulls from both others")
    started = time.time()
    for name in names:
        cluster.start(name, SERVICES)
    for name in names:
        ok(bool(until(lambda: cluster.lease(name), 240, 3)), "%s holds a lease across the WAN" % name, cluster.journal(name, "admission")[-400:])
    print("  MEASURED: services started -> every node leased: %.0f s" % (time.time() - started))
    for server in names:
        for caller in names:
            if caller != server:
                ok(until(lambda: answered(cluster, server, caller, started), 120, 2) is True,
                   "%s answered %s's pull across the WAN" % (server, caller), cluster.journal(caller, "sync")[-400:])

    wan_holds(cluster, "services up")

    header("3  a's lease renewed across the WAN")
    first, _ = held(cluster, "a")
    asked = time.time()
    got = until(lambda: renewed(cluster, "a", first), renewal + 60, 3)
    renewed_by = got and got[1]
    ok(bool(got), "a's lease renewed (issued %s, then %s, by %s)" % (first, got and got[0], got and got[1]), held(cluster, "a"))
    print("  MEASURED: a's renewal seen %.0f s after the wait began (due at a third of %d s)" % (time.time() - asked, lease.MAX_LIFETIME))

    header("4  failover: a's issuer cut off entirely; the other peer renews a, and the cut-off node stops by itself")
    current, issuer = held(cluster, "a")
    other = next(n for n in ("b", "c") if n != issuer)
    netem(cluster, issuer, CUT)
    cut = time.time()
    lost, said = cut_off(cluster, issuer)
    ok(lost, "%s is cut off: its pings to both peers are all lost" % issuer, said)
    gaps, got, end = [], None, time.time() + renewal + 120
    while time.time() < end and not got:
        if not cluster.lease("a"):
            gaps.append(round(time.time() - cut))
        got = renewed(cluster, "a", current, by=other)
        time.sleep(0.5)                              # 3e: a gap shorter than the sampling interval would be missed
    ok(bool(got), "with %s cut off, a's next lease is %s's (%s)" % (issuer, other, got and got[0]), held(cluster, "a"))
    ok(not gaps, "and a served at every sample from the cut until %s's lease came" % other, gaps)
    print("  MEASURED: %s cut off -> a renewed by %s: %.0f s" % (issuer, other, time.time() - cut))
    stopped = until(lambda: not cluster.lease(issuer), lease.MAX_LIFETIME + admission.MARGIN + 60, 2)
    took = time.time() - cut
    ok(stopped is True and took <= lease.MAX_LIFETIME + 15,
       "%s, cut off from both peers, stopped serving by itself %.0f s after the cut (its lease had at most %d s)" % (issuer, took, lease.MAX_LIFETIME),
       cluster.journal(issuer, "admission")[-400:])
    print("  MEASURED: %s cut off -> it stops serving: %.0f s (bound: MAX_LIFETIME %d s)" % (issuer, took, lease.MAX_LIFETIME))
    ok(until(lambda: all(cluster.lease(n) for n in names if n != issuer), 30, 2) is True,
       "the two connected nodes serve throughout", {n: held(cluster, n) for n in names})

    header("5  heal: the cut-off node rejoins")
    netem(cluster, issuer, WAN)
    back = time.time()
    ok(bool(until(lambda: cluster.lease(issuer), renewal + 120, 3)), "%s, back on the WAN, is leased again" % issuer,
       cluster.journal(issuer, "admission")[-400:])
    print("  MEASURED: %s healed -> leased again: %.0f s" % (issuer, time.time() - back))

    header("6  a new epoch across the WAN")
    began = time.time()
    manifest, _ = cluster.advance(other)             # raises unless every running node takes it
    for name in names:
        ok(cluster.node(name).store().load()["epoch"] == manifest["epoch"], "%s holds epoch %d" % (name, manifest["epoch"]))
    fresh = cluster.fresh(names, epoch=manifest["epoch"], timeout=300)
    ok(all(fresh.values()), "every node holds epoch %d's heartbeat, signed by the nodes, across the WAN" % manifest["epoch"], fresh)
    wan_holds(cluster, "at the end")
    print("  MEASURED: epoch %d delivered on %s -> every node holds it and its heartbeat: %.0f s" % (manifest["epoch"], other, time.time() - began))

    header("7  #340: every line of every node's sync, admission and ESP-advance trail is in the audit collector, for the node that recorded it")
    wrong = cluster.audit_complete()
    counts = {"%s.%s" % (n, t): len(cluster.audit_stream(n, t)) for n in names for t, _, _ in threenode.AUDIT_TRAILS}
    ok(wrong == {}, "every node's sync, admission and ESP-advance trail is written and in the collector line for line: sequence from 1, chained from "
       "genesis, each DENY a deny, and its head as the collector's signed receipt and the shipper's head file state it %s" % counts,
       {"%s.%s" % k: v for k, v in wrong.items()})
    # The windows compare this harness's clock with the nodes' own trail "at": sound because the three nodes share this
    # runner's clock (b9 on #576). `asked` and `began` are taken before the action they bound; `cut` and `back` just after
    # their netem call, which only widens a window by that call's time, and a line it admits is still that node's decision.
    before = lambda end: (lambda at: isinstance(at, int) and at <= int(end))
    leases = {"step 3 by %s" % renewed_by: bool(renewed_by) and bool(cluster.audit_has(renewed_by, "sync", since=asked, event="sync-lease", subject="a",
                                                                                       outcome="ALLOW", at=before(cut))),
              "step 4 by %s" % other: bool(cluster.audit_has(other, "sync", since=cut, event="sync-lease", subject="a", outcome="ALLOW", at=before(back)))}
    ok(all(leases.values()), "a's renewal across the WAN is in its issuer's stream, and its failover lease in %s's" % other, leases)
    # by ORDER, not by `back`: the stop is the admission-serving DENY after the cut and before the node serves again (its
    # next admission-serving ALLOW), however its "at" falls against the harness's heal (#588's first run: a time bound
    # missed it). The detail is every line since the cut, so a failure says what the stream held.
    # This reads admission-serving as what admission.py writes it as: a transition or a mode change, never a periodic
    # "still serving" (_publish_locked writes it only when `recorded` flips, or the serving mode changes; the crash path
    # in run() writes the DENY). An ALLOW in the cut's own second (`since` is taken to its second) would end the search
    # before the stop: a false red, never a false green (b9 on #588).
    since_cut = cluster.audit_has(issuer, "admission", since=cut)
    serving = [e for e in since_cut if e.get("event") == "admission-serving" and e.get("subject") == issuer]
    again = next((i for i, e in enumerate(serving) if e.get("outcome") == "ALLOW"), len(serving))
    stop = [e for e in serving[:again] if e.get("outcome") == "DENY"]
    ok(bool(stop), "%s, cut off, stopping by itself is in its own admission stream (an admission-serving DENY before it serves again)" % issuer,
       [(e.get("seq"), e.get("event"), e.get("outcome"), e.get("at")) for e in since_cut])
    moved = {name: cluster.moved_by_sync(name, began, manifest["epoch"]) for name in names if name != other}
    ok(all(moved.values()), "the sync round that moved each node to epoch %d across the WAN is in its own stream" % manifest["epoch"], moved)


def main():
    try:
        machine = pathlib.Path("/etc/machine-id").read_text().strip()
    except OSError:
        machine = None
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" and (not machine or os.environ.get("REGALIA_THREE_NODE_HOST_OK") != machine):
        print("three-node-wan: refused: this changes the machine (namespaces, interfaces, loop devices, dm-crypt, transient units). "
              "It runs on a GitHub-hosted runner; on another throwaway host set REGALIA_THREE_NODE_HOST_OK to its /etc/machine-id.")
        return 2
    present = [p for p in ("/run/netns/" + threenode.SWITCH,) + tuple("/run/netns/e2e3-" + n for n in threenode.NAMES) if os.path.exists(p)]
    present += sh("systemctl", "list-units", "--all", "--plain", "--no-legend", threenode.UNIT_PREFIX + "*", check=False).stdout.split()[:1]
    present += [p for p in (os.path.join(authtime.RUN_DIR, "authtime.json"),) if os.path.lexists(p)]
    present += [authtime.RUN_DIR + " (not empty)"] if os.path.isdir(authtime.RUN_DIR) and os.listdir(authtime.RUN_DIR) else []
    if present:
        print("three-node-wan: refused: %s exists: another run's leftovers, or this host's own, are here" % ", ".join(present))
        return 2
    if os.geteuid() != 0 or not os.access(os.environ.get("REGALIA_UNLOCK_BIN", "/nonexistent"), os.X_OK):
        print("three-node-wan: run as root, with REGALIA_UNLOCK_BIN naming a built cmd/regalia-unlock")
        return 2
    work = pathlib.Path(tempfile.mkdtemp(prefix="three-node-", dir="/tmp"))   # where swtpm's AppArmor profile lets it write
    cluster = threenode.Cluster(work, audit=True)
    try:
        scenario(cluster)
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
        print("\nthree-node-wan: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
