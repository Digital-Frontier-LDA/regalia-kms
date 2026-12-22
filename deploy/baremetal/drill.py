#!/usr/bin/env python3
"""The production failure drills (#495), run at a node's own console from signed scripts the image ships
(regalia-kms-fvg; the procedure is the private RUNBOOK-KMS-FAULT-DRILLS.md, "Production burn-in and recurring drills").

    cd /usr/lib/regalia-kms && python3 -Es -m deploy.baremetal.drill run --script partition --operator NAME --witness NAME
    cd /usr/lib/regalia-kms && python3 -Es -m deploy.baremetal.drill restore

As root, on the physical console or the iLO's virtual serial one. NOTHING HERE REACHES ANOTHER HOST: LocalRunner starts three
programs, by absolute path, on this node, and console() takes no other runner. The lab's runner, which does reach other
machines, is e2e/lib/drill_lab.py: it is not in the image, and it refuses a host that is not the staging image.

THE ARGUMENTS ARE FIXED: a drill's name, and who runs and witnesses it. Its parameters are the signed script's (drillscript.py),
signed by the image key, which the root-signed measurements must approve for this node (node.image_key). The operator types a phrase.

  * console(): one drill from its checks to its record. Every refusal, the REQUEST before anything is injected, and the outcome
    is a line of the drill trail (trails.py), which regalia-audit-ship@drill ships to the audit collector. A REQUEST that
    cannot be written stops the drill. The outcome holds the report and this node's signature over it (its TPM signing key).
  * Partition: S3's cut. A drill-only nftables table dropping UDP 51821 (wg-svc: sync, leases, heartbeats, etcd's peers) in
    and out; UDP 51820 and the collector's path stay up. In this order, each step checked: the dead-man timer ARMED FIRST (a
    transient systemd timer that deletes the table, so a console that dies mid-drill cannot leave the node cut off), `nft -c`
    on the ruleset, then `nft -f`; then both the table and the timer are read back. Never persisted: a reboot clears it.
    Removal deletes the table, stops the timer, and reads back that the table is gone.
  * Journal: every fault is written with its undo and fsynced BEFORE it is injected, and marked undone after; `restore` replays
    every undo still pending, newest first, a failed one left pending and said. On a node it is in the run directory: a reboot
    clears it with the cut. `restore` needs no signature: the way back is never refused for want of one.
  * run(scenarios, abort): each scenario's inject, then its judge, with `abort()` asked between every step; restore ALWAYS runs
    (finally), also on SIGTERM, SIGHUP or SIGINT (they stop the run as an abort), and an abort ends the run as failed.
  * preflight(checks): every check run, the drill refused if any fails. canary_only() is one of them.

CURRENT LIMITATIONS:
  * ONE DRILL is converted: the partition. It proves that the cut held and was taken back, not what the cluster did meanwhile:
    the load and its predicates (S3's pass criteria) are not here.
  * REQUIRED_CHECKS are ATTESTED, not measured: the operator and the witness are shown them and the trail says "attested". A
    console on one node cannot see the others' health.
  * The power drills are the iLO's (redfish.py, from the management network): a server cannot power itself back on.
"""
import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
import time

from deploy.baremetal import drillscript, membership

Refused, require = membership.Refused, membership.require

TABLE = "regalia_drill"                    # inet family: drill-only, never another tool's
WG_SVC_PORT = 51821                        # wg-svc: every runtime inter-node path (48 on #495)
TIMER_UNIT = "regalia-drill-unpartition"
TTL_MIN, TTL_MAX = drillscript.TTL_MIN, drillscript.TTL_MAX
REPORT_SCHEMA = "regalia.drill-report/v1"
REPORT_DOMAIN = b"regalia-drill-report/v1\0"            # what the node's signing key signs is this and the report's bytes
TRAIL = "drill"                                        # trails.TRAILS: every console drill, shipped to the audit collector
CONFIG = "/etc/regalia/node.json"                      # fixed: another file could pin another root
JOURNAL_FILE = "drill-faults.jsonl"                    # in the run directory: a reboot clears it, and the cut
PERSON = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
NODE = re.compile(r"[a-z][a-z0-9-]{0,31}")


class LocalRunner:
    """runner(node, argv, input=None) -> CompletedProcess, on THIS node and no other: three programs, by absolute path, no shell."""

    PROGRAMS = {"nft": "/usr/sbin/nft", "systemctl": "/usr/bin/systemctl", "systemd-run": "/usr/bin/systemd-run"}

    def __init__(self, node_id, run=subprocess.run):
        self.node_id, self.run = node_id, run

    def __call__(self, node, argv, input=None):
        require(node == self.node_id, "this is %s's console: it does nothing to %s, whose drill is run at its own" % (self.node_id, node))
        require(argv and argv[0] in self.PROGRAMS, "a production drill starts only %s, not %r"
                % (", ".join(sorted(self.PROGRAMS)), argv[0] if argv else None))
        return self.run([self.PROGRAMS[argv[0]]] + list(argv[1:]), input=input, capture_output=True, text=True, timeout=60)


def ruleset():
    """The partition's nftables ruleset: its own table, two chains, UDP 51821 dropped in and out. Nothing else."""
    return ("table inet %s {\n"
            "  chain input { type filter hook input priority -10; policy accept; udp dport %d drop; udp sport %d drop; }\n"
            "  chain output { type filter hook output priority -10; policy accept; udp dport %d drop; udp sport %d drop; }\n"
            "}\n" % (TABLE, WG_SVC_PORT, WG_SVC_PORT, WG_SVC_PORT, WG_SVC_PORT))


class Partition:
    """S3's cut on one server, through `runner(node, argv, input=None)` -> CompletedProcess (as root there)."""

    def __init__(self, runner):
        self.runner = runner

    def _run(self, node, argv, input=None, what=""):
        done = self.runner(node, argv, input=input)
        require(done.returncode == 0, "%s on %s failed (exit %s): %s" % (what or argv[0], node, done.returncode,
                                                                         (done.stderr or done.stdout or "").strip()[:300]))
        return done

    def present(self, node):
        """(the table is loaded, the dead-man timer is active) on `node`."""
        table = self.runner(node, ["nft", "list", "table", "inet", TABLE]).returncode == 0
        timer = self.runner(node, ["systemctl", "is-active", "--quiet", TIMER_UNIT + ".timer"]).returncode == 0
        return table, timer

    def install(self, node, ttl):
        require(NODE.fullmatch(node or "") is not None, "the node %r is not a node name" % (node,))
        require(isinstance(ttl, int) and not isinstance(ttl, bool) and TTL_MIN <= ttl <= TTL_MAX,
                "the dead-man timer is %d to %d s, not %r" % (TTL_MIN, TTL_MAX, ttl))
        table, timer = self.present(node)
        require(not table and not timer, "%s already holds a drill partition or its timer: remove it first (unpartition)" % node)
        # 1. the way back FIRST: whatever happens to the machine that runs this, the table goes when the timer fires
        self._run(node, ["systemd-run", "--unit", TIMER_UNIT, "--on-active=%ds" % ttl, "--timer-property=AccuracySec=1s",
                         "/usr/sbin/nft", "delete", "table", "inet", TABLE], what="arming the dead-man timer")
        try:
            # 2. the ruleset checked, then loaded; never persisted (no file under /etc/nftables*)
            self._run(node, ["nft", "-c", "-f", "-"], input=ruleset(), what="nft -c")
            self._run(node, ["nft", "-f", "-"], input=ruleset(), what="loading the partition")
            # 3. both read back before anything else is injected
            table, timer = self.present(node)
            require(table and timer, "after the partition, %s reads table=%s timer=%s: refused to go on" % (node, table, timer))
        except BaseException:
            # nothing half-done is left behind: the table (if it loaded) and the timer go (24 on #498)
            with contextlib.suppress(Exception):
                self.remove(node)
            raise
        return {"node": node, "ttl": ttl, "installed_at_ms": int(time.time() * 1000)}

    def remove(self, node):
        if self.present(node)[0]:
            self._run(node, ["nft", "delete", "table", "inet", TABLE], what="removing the partition")
        self.runner(node, ["systemctl", "stop", TIMER_UNIT + ".timer"])        # gone already if it fired
        table, _ = self.present(node)
        require(not table, "%s still holds the drill table after its removal" % node)
        return {"node": node, "removed_at_ms": int(time.time() * 1000)}


class Journal:
    """The fault journal (d9 and 24 on #498): every fault is written, with how to undo it, and fsynced
    BEFORE it is injected; marked undone after its undo. A powered-off server has no dead-man of its own (iLO 4 has no
    timed power-on), so if the machine that runs the drill or this process dies, `restore` replays the undo of
    every fault not marked undone, newest first. Append-only JSON lines; the file is never rewritten."""

    def __init__(self, path):
        self.path = path

    def _append(self, entry):
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            size = os.fstat(fd).st_size
            if size and os.pread(fd, 1, size - 1) != b"\n":
                # a torn last write (power lost mid-append): ended, and marked, so the next line is not glued onto it
                os.write(fd, b"\n" + membership.canonical({"kind": "torn-line"}) + b"\n")
            os.write(fd, membership.canonical(entry) + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)

    TORN = {"kind": "fault", "id": 0, "action": "unknown", "node": "?", "undo": {"action": "torn", "node": "?"}}

    def entries(self):
        """The journal's entries. A line that does not parse is a write torn by a power loss (d9 on #498) only if it is the
        LAST line, or the next is the "torn-line" marker _append writes after one: it stands for a fault whose undo is
        unknown (restore refuses it: every server to be checked by hand, then `restore --torn-checked`). A bad line
        anywhere else is not a torn write: refused."""
        try:
            with open(self.path, "rb") as f:
                lines = [line for line in f.read().splitlines() if line.strip()]
        except FileNotFoundError:
            return []
        def marker(i):
            try:
                return i < len(lines) and json.loads(lines[i]) == {"kind": "torn-line"}
            except ValueError:
                return False
        out = []
        for i, line in enumerate(lines):
            try:
                out.append(json.loads(line))
            except ValueError:
                require(i == len(lines) - 1 or marker(i + 1), "the fault journal %s has an unreadable line %d that is neither "
                        "its last nor marked torn: refused" % (self.path, i + 1))
                out.append(dict(self.TORN))
        return [e for e in out if e != {"kind": "torn-line"}]

    def fault(self, action, node, undo):
        """Record a fault BEFORE it is injected. `undo` is {"action", "node"}, what restore does. Returns its id."""
        fault_id = len([e for e in self.entries() if e.get("kind") == "fault" and e.get("id")]) + 1
        self._append({"kind": "fault", "id": fault_id, "action": action, "node": node, "undo": undo,
                      "at_ms": int(time.time() * 1000)})
        return fault_id

    def undone(self, fault_id):
        self._append({"kind": "undone", "id": fault_id, "at_ms": int(time.time() * 1000)})

    def pending(self):
        """The faults not undone, newest first."""
        done = {e["id"] for e in self.entries() if e.get("kind") == "undone"}
        return [e for e in reversed(self.entries()) if e.get("kind") == "fault" and e["id"] not in done]

    def restore(self, undoers, torn_checked=False):
        """Each pending fault's undo, newest first, through undoers[undo["action"]](node); each marked undone once it
        succeeds. Returns (done, failed): a failed undo stays pending, said, and is tried again next time. `torn_checked`:
        the operator has checked every server by hand after a torn write, which clears it."""
        if torn_checked and any(e["undo"]["action"] == "torn" for e in self.pending()):
            self.undone(0)
        done, failed = [], []
        for entry in self.pending():
            undo = entry["undo"]
            if undo["action"] == "torn":
                failed.append({"id": 0, "undo": undo, "error": "the journal's last line is torn (power lost mid-write): the fault it "
                               "recorded is unknown. Check every server by hand: its power (iLO) and `nft list table inet %s`" % TABLE})
                continue
            try:
                undoers[undo["action"]](undo["node"])
            except Exception as failure:              # noqa: BLE001 - each fault's undo tried; the rest go on
                failed.append({"id": entry["id"], "undo": undo, "error": "%s: %s" % (type(failure).__name__, failure)})
                continue
            self.undone(entry["id"])
            done.append({"id": entry["id"], "undo": undo})
        return done, failed


def canary_only(keys, purpose_of):
    """A preflight check (24 on #498): every key the load uses is a canary key IN THE KMS's KEY-STATE STORE
    (`purpose_of(key)` reads it), not only by its name. Returns (ok, what it saw)."""
    if not keys:
        return False, "the load names no key"
    wrong = {key: purpose_of(key) for key in keys}
    wrong = {key: purpose for key, purpose in wrong.items() if not (isinstance(purpose, str) and purpose.startswith("canary-"))}
    return (not wrong), ("every key's purpose is canary-*" if not wrong else "not canary in the key-state store: %s" % wrong)


# #495 section 2: what preflight must have checked, by name, before a drill may start (d9 on #498: a caller cannot drop
# one, the canary check above all)
REQUIRED_CHECKS = ("three-serving", "etcd-healthy", "collector-current", "monitoring-reachable", "ilo-reachable",
                   "canary-only", "baseline-on-file", "pin-retries-recorded", "operator-and-witness")


def preflight(checks, required=REQUIRED_CHECKS):
    """Each (name, check) run; check() -> (ok, what it saw). Returns the results; refuses if any failed, or if any
    `required` check is missing from the list."""
    missing = [name for name in required if name not in {name for name, _ in checks}]
    require(not missing, "preflight refused: the required check(s) %s are not in the list" % ", ".join(missing))
    results = []
    for name, check in checks:
        try:
            good, saw = check()
        except Exception as failure:                  # noqa: BLE001 - a check that cannot run has not passed
            good, saw = False, "the check failed: %s: %s" % (type(failure).__name__, failure)
        results.append({"check": name, "ok": bool(good), "saw": saw})
    failed = [r for r in results if not r["ok"]]
    require(not failed, "preflight refused: %s" % "; ".join("%s (%s)" % (r["check"], r["saw"]) for r in failed))
    return results


class Aborted(Refused):
    pass


class Stopped(BaseException):
    """SIGTERM, SIGHUP or SIGINT (Ctrl-C at the console): the run stops, and restore still runs (24 on #498: a signal must not skip `finally`)."""


STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)    # SIGINT too (cc on #498): Ctrl-C during restore


@contextlib.contextmanager
def signals_stop_the_run(state=None):
    """Installed for the whole run, restore included (CodeRabbit on #498: a SIGTERM during restore must not kill it).
    The first signal while `state["raise"]` raises Stopped, once; any later one, or one after the scenarios ended, is
    only recorded in `state["late"]`."""
    state = {} if state is None else state
    state.update({"raise": True, "late": []})

    def stop(number, _frame):
        if not state["raise"]:
            state["late"].append(number)
            return
        state["raise"] = False
        raise Stopped("signal %d" % number)
    previous = {n: signal.signal(n, stop) for n in STOP_SIGNALS}
    try:
        yield state
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def _ms(clock):
    return int(clock() * 1000)


def run(scenarios, abort, restore, clock=time.time):
    """Each scenario: {"name", "inject": callable, "judge": callable -> {predicate: (ok, evidence)}}. `abort()` returns
    a reason to stop, or None; it is asked before each inject, after it and after the judge. `restore()` ALWAYS runs at
    the end, also on SIGTERM, SIGHUP or SIGINT. Returns the per-scenario results; an abort, a signal or an exception ends the
    run, recorded as failed. Times are integer milliseconds."""
    results, stopped = [], None

    def check(when):
        reason = abort()
        if reason:
            raise Aborted("%s: %s" % (when, reason))

    def scenarios_in_turn():
        for scenario in scenarios:
            entry = {"scenario": scenario["name"], "started_ms": _ms(clock)}
            results.append(entry)
            check("before %s" % scenario["name"])
            entry["injected_ms"] = _ms(clock)
            entry["injection"] = scenario["inject"]()
            check("after injecting %s" % scenario["name"])
            entry["predicates"] = {name: {"ok": bool(good), "evidence": evidence}
                                   for name, (good, evidence) in scenario["judge"]().items()}
            entry["passed"] = bool(entry["predicates"]) and all(p["ok"] for p in entry["predicates"].values())
            entry["ended_ms"] = _ms(clock)
            check("after judging %s" % scenario["name"])
    def said(failure):
        return "%s: %s" % ("ABORTED" if isinstance(failure, (Aborted, Stopped)) else type(failure).__name__, failure)
    with signals_stop_the_run() as signals:
        try:
            try:
                scenarios_in_turn()
                signals["raise"] = False              # from here a signal is recorded, never raised: restore runs whole
            except (Exception, Stopped) as failure:   # noqa: BLE001 - recorded, then restore, then the run is failed
                signals["raise"] = False
                stopped = said(failure)
        except Stopped as late:                       # a signal while an earlier failure was handled (cc on #498): both said
            first = late.__context__
            stopped = "%s; then %s" % (said(first), said(late)) if first is not None else said(late)
        finally:
            try:
                restored = restore()
            except Exception as failure:              # noqa: BLE001 - a restore that fails is an incident, said
                restored = {"failed": "%s: %s" % (type(failure).__name__, failure)}
    out = {"scenarios": results, "stopped": stopped, "restored": restored}
    if signals["late"]:
        out["late_signals"] = signals["late"]
        out["stopped"] = stopped or "ABORTED: signal %d after the scenarios" % signals["late"][0]
    out["passed"] = out["stopped"] is None and bool(results) and all(r.get("passed") for r in results)
    return out


def _no_floats(value, where):
    """The report's canonical bytes hold no float (24 on #498: times are integer ms; a float's text and NaN are not
    canonical across languages). Refused, naming where."""
    if isinstance(value, float):
        raise Refused("%s holds a float (%r): times are integer milliseconds" % (where, value) if not math.isnan(value)
                      else "%s holds NaN" % where)
    if isinstance(value, dict):
        for key, item in value.items():
            _no_floats(item, "%s.%s" % (where, key))
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _no_floats(item, "%s[%d]" % (where, i))


def report(run_id, operator, witness, outcome, context):
    """The report's canonical bytes and their SHA-256. The operator and the witness are two people (the runbook)."""
    require(operator and witness and operator != witness, "a drill names an operator and a different witness")
    require(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_id or "") is not None, "the run id %r is not plain" % (run_id,))
    document = {"schema": REPORT_SCHEMA, "run_id": run_id, "operator": operator, "witness": witness,
                "passed": bool(outcome.get("passed")), "outcome": outcome, "context": context}
    _no_floats(document, "the report")
    data = membership.canonical(document)
    return data, hashlib.sha256(data).hexdigest()


def power_on_by_hand(node):
    """The power undo, where there is no iLO client: said, never pretended. A node's console has none (redfish.py)."""
    raise Refused("nothing here can power a server: power %s on through its iLO by hand (redfish.py on, from the management "
                  "network), then run restore again" % node)


# ---- one drill at this node's console ----

def _admitted(node, name, operator, witness, journal, image_key, now):
    """(the signed script, the manifest's tip), once everything that needs no answer from the operator has passed."""
    for who, label in ((operator, "operator"), (witness, "witness")):
        require(isinstance(who, str) and PERSON.fullmatch(who) is not None, "the %s's name is not plain" % label)
    require(operator.casefold() != witness.casefold(), "a drill names an operator and a different witness")
    tip = node.manifest()
    require(tip["schema"] in membership.QUORUM_SCHEMAS, "a drill runs under a manifest that names its nodes' signing keys, not %s" % tip["schema"])
    membership.not_single_node(tip, "the drill %s" % name)
    script = drillscript.opened(name, image_key(tip), now())
    require(not journal.pending(), "a fault of an earlier drill is not undone: run restore first")
    return script, tip


def _confirmed(node, script, ask):
    """The drill's own phrase, typed by the operator after the checks this node cannot make are shown."""
    phrase = "drill %s on %s %s" % (script.name, node.node_id, script.sha256[:8])
    said = ask("THE DRILL %s ON %s, with %s.\nThis node has NOT checked these. You and the witness say that each holds now:\n%s\n"
               "Type exactly: %s\n> " % (script.name, node.node_id, json.dumps(script.parameters, sort_keys=True),
                                         "".join("  %s\n" % check for check in REQUIRED_CHECKS), phrase))
    require((said or "").strip() == phrase, "the phrase typed is not this drill's: nothing was changed")


def _partition(cut, journal, node_id, parameters, sleep):
    def inject():
        journal.fault("partition", node_id, {"action": "unpartition", "node": node_id})          # fsynced BEFORE the cut
        done = cut.install(node_id, parameters["ttl_s"])
        sleep(parameters["hold_s"])
        return done

    def judge():
        table, timer = cut.present(node_id)
        return {"cut-held": (table and timer, "after %d s: table=%s timer=%s" % (parameters["hold_s"], table, timer))}
    return {"name": "partition", "inject": inject, "judge": judge}


def console(node, name, operator, witness, *, runner, record, image_key, signer, ask, now, sleep=time.sleep):
    """The drill `name` on `node`, this one. `record(event)` appends to the drill trail; `image_key(tip)` is the running
    image's key (PEM), approved by the measurements the manifest `tip` commits to, or a refusal; `signer()` gives the node's
    signing function, taken before the cut so that a node that cannot sign refuses the drill; `ask(prompt)` reads the console;
    `now()` is authenticated time, in seconds. Returns (passed, the report's SHA-256)."""
    fields = {"event": "drill", "node_id": node.node_id, "drill": membership.printable(str(name)),
              "operator": membership.printable(str(operator)), "witness": membership.printable(str(witness))}
    journal = Journal(os.path.join(node.cfg["run_dir"], JOURNAL_FILE))
    try:
        # by its exact type: whatever else can be called like a runner may send the drill to another machine
        require(type(runner) is LocalRunner and runner.node_id == node.node_id, "a production drill runs only at the node's own console, "
                "through LocalRunner")
        script, tip = _admitted(node, name, operator, witness, journal, image_key, now)
        sign = signer()
        _confirmed(node, script, ask)
        started = now()
        drillscript.in_window(script, started)                                                   # the prompt may have stood open
    except (Refused, OSError) as refusal:
        record(dict(fields, outcome="DENY", reason=membership.printable(str(refusal))))
        raise
    run_id = "%s-%d" % (script.name, started)                       # bounded: report() refuses a long one, after the cut
    fields.update(run_id=run_id, script_sha256=script.sha256, attested=list(REQUIRED_CHECKS))
    record(dict(fields, outcome="REQUEST", reason=""))
    cut = Partition(runner)

    def put_back():
        done, failed = journal.restore({"unpartition": cut.remove})
        return {"restored": done, "still_pending": failed}
    outcome = run([_partition(cut, journal, node.node_id, script.parameters, sleep)], lambda: None, put_back)
    # run() judges the scenarios; a drill whose fault is still in place has not passed, whatever they say
    clean = not journal.pending()
    outcome["passed"] = outcome["passed"] and clean
    data, digest = report(run_id, operator, witness, outcome, {"node_id": node.node_id, "epoch": tip["epoch"], "script": script.name,
                                                              "script_sha256": script.sha256, "parameters": script.parameters,
                                                              "attested": list(REQUIRED_CHECKS)})
    last = dict(fields, report=json.loads(data), report_sha256=digest)
    why = "" if outcome["passed"] else outcome["stopped"] or ("a predicate failed" if clean else "a fault is not undone: run restore")
    try:
        last["report_sig"] = sign(REPORT_DOMAIN + data)
    except (Refused, OSError, subprocess.SubprocessError) as failure:                             # recorded all the same: it happened
        why = "%s%sthe report is not signed: %s" % (why, "; " if why else "", failure)
    record(dict(last, outcome="INCOMPLETE" if why else "ALLOW", reason=membership.printable(why)))
    return not why, digest


def restore_here(node_id, runner, journal, record, torn_checked=False):
    """Every fault this node's journal still holds, undone. The undo first, then its line: a trail that cannot be written must not
    keep a node cut off."""
    done, failed = journal.restore({"unpartition": Partition(runner).remove, "power-on": power_on_by_hand}, torn_checked=torn_checked)
    record({"event": "drill-restore", "node_id": node_id, "outcome": "INCOMPLETE" if failed else "ALLOW",
            "reason": "a fault is still pending" if failed else "", "restored": done, "still_pending": failed})
    return done, failed


def main(argv=None):
    from deploy.baremetal import keyfd, node as node_module, recover, trails
    ap = argparse.ArgumentParser(prog="python3 -Es -m deploy.baremetal.drill", description=__doc__.splitlines()[0], allow_abbrev=False)
    sub = ap.add_subparsers(dest="op", required=True)
    p = sub.add_parser("run", allow_abbrev=False, help="(root, at this node's console) one signed drill, on this node")
    p.add_argument("--script", required=True, choices=sorted(drillscript.SCRIPTS), help="the drill's name: its parameters are its signed script's")
    p.add_argument("--operator", required=True, help="who runs it")
    p.add_argument("--witness", required=True, help="who watches it: another person")
    p = sub.add_parser("restore", allow_abbrev=False, help="(root, at this node's console) undo every fault not marked undone, newest first")
    p.add_argument("--torn-checked", action="store_true", help="after a torn journal write: this server was checked by hand")
    args = ap.parse_args(argv)
    try:
        require(os.geteuid() == 0, "run as root, at the node's console")
        cfg = node_module.load(CONFIG)
        record = node_module.Trail(trails.where(TRAIL), TRAIL)
        runner = LocalRunner(cfg["node_id"])
        if args.op == "restore":
            # from the configuration alone: neither the TPM nor the membership is needed to take a cut back
            done, failed = restore_here(cfg["node_id"], runner, Journal(os.path.join(cfg["run_dir"], JOURNAL_FILE)), record, args.torn_checked)
            print(json.dumps({"restored": done, "still_pending": failed}, sort_keys=True))
            return 0 if not failed else 3
        node = node_module.Node(cfg)
        passed, digest = console(node, args.script, args.operator, args.witness, runner=runner, record=record, ask=keyfd.tty_line,
                                 image_key=lambda tip: node_module.image_key(cfg, manifest=tip),
                                 signer=lambda: node_module.node_beat_signer(node)._sign,
                                 now=lambda: recover._authenticated_now(node))
    except (Refused, trails.Refused, OSError) as refusal:
        print("drill: %s refused, or not recorded: %s" % (args.op, refusal), file=sys.stderr)
        return 1
    print("%s: the report's SHA-256 is %s; the drill trail holds it, and ships it to the audit collector"
          % ("PASSED" if passed else "NOT PASSED (read the trail's last line)", digest))
    return 0 if passed else 3


if __name__ == "__main__":
    sys.exit(main())
