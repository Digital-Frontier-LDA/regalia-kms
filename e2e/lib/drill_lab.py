#!/usr/bin/env python3
"""The drills' partition over SSH, for the QEMU guests and the staging host: THE LAB ONLY (regalia-kms-fvg).

    python3 -Es e2e/lib/drill_lab.py partition --node b --host 192.0.2.12 --journal faults.jsonl --ttl 600
    python3 -Es e2e/lib/drill_lab.py unpartition --node b --host 192.0.2.12 --journal faults.jsonl
    python3 -Es e2e/lib/drill_lab.py restore --journal faults.jsonl --host b=192.0.2.12

A production drill runs at the node's own console, from a signed script (deploy/baremetal/drill.py), which takes no runner of this
kind. This file is under e2e/, which no image holds.

NO PRODUCTION HOST, whatever is typed. Before its first command to a node, the runner reads VARIANT there: the file only the
staging image has (deploy/baremetal/imagevariant.py refuses a production image that holds it). A host that does not answer
exactly "staging", or does not answer, gets nothing else. There is no flag that skips this.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from deploy.baremetal import drill, membership  # noqa: E402

Refused, require = membership.Refused, membership.require
VARIANT = "/usr/lib/regalia-staging/VARIANT"


def ssh_runner(host_of, user="root", run=subprocess.run):
    """runner(node, argv, input) over OpenSSH, as `user` on host_of(node), the command quoted, batch mode (no prompt); each node
    shown to be a staging host before its first command."""
    shown = set()

    def ssh(node, argv, input=None):
        return run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "%s@%s" % (user, host_of(node)),
                    " ".join(shlex.quote(a) for a in argv)], input=input, capture_output=True, text=True, timeout=60)

    def runner(node, argv, input=None):
        if node not in shown:
            said = ssh(node, ["cat", VARIANT])
            require(said.returncode == 0 and said.stdout == "staging\n", "%s does not show that it is a staging host (%s): the lab's drills "
                    "are not for it, and nothing was done to it. A production drill runs at the node's own console" % (node, VARIANT))
            shown.add(node)
        return ssh(node, argv, input)
    return runner


def main(argv=None, run=subprocess.run):
    ap = argparse.ArgumentParser(prog="python3 -Es e2e/lib/drill_lab.py", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="op", required=True)
    for name in ("partition", "unpartition"):
        p = sub.add_parser(name)
        p.add_argument("--node", required=True)
        p.add_argument("--host", help="the node's SSH address (default: the node name)")
        p.add_argument("--journal", required=True, help="the workstation's fault journal (restore --journal replays it)")
        if name == "partition":
            p.add_argument("--ttl", type=int, default=600, help="the dead-man timer, seconds (%d to %d)" % (drill.TTL_MIN, drill.TTL_MAX))
    p = sub.add_parser("restore", help="undo every fault the journal holds that is not marked undone, newest first")
    p.add_argument("--journal", required=True)
    p.add_argument("--torn-checked", action="store_true", help="after a torn journal write: every server was checked by hand")
    p.add_argument("--host", action="append", default=[], metavar="NODE=ADDRESS", help="a node's SSH address")
    args = ap.parse_args(argv)
    hosts = dict(h.split("=", 1) for h in args.host) if args.op == "restore" else {args.node: args.host or args.node}
    cut = drill.Partition(ssh_runner(lambda node: hosts.get(node, node), run=run))
    journal = drill.Journal(args.journal)
    try:
        if args.op == "partition":
            journal.fault("partition", args.node, {"action": "unpartition", "node": args.node})   # fsynced BEFORE the cut
            done = cut.install(args.node, args.ttl)
        elif args.op == "unpartition":
            done = cut.remove(args.node)
            for entry in journal.pending():
                if entry["undo"] == {"action": "unpartition", "node": args.node}:
                    journal.undone(entry["id"])
        else:
            restored, failed = journal.restore({"unpartition": cut.remove, "power-on": drill.power_on_by_hand}, torn_checked=args.torn_checked)
            print(json.dumps({"restored": restored, "still_pending": failed}, sort_keys=True))
            return 0 if not failed else 3
    except Refused as refusal:
        print("drill_lab: %s refused: %s" % (args.op, refusal), file=sys.stderr)
        return 1
    print(json.dumps(done, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
