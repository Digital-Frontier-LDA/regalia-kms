"""When to repeat a live lease collection in section 1b of three-node recovery."""
import re

from deploy.baremetal import lease


# sync._answer wrapping lease.RevisionFloor.require. A different refusal with
# an "ask again" hint must still fail the check.
WATCH = re.compile(
    r"the source refused: this issuer has watched etcd for (0|[1-9][0-9]?) s, "
    rf"less than one lease \({lease.MAX_LIFETIME} s\): it issues no lease until it knows what it held a lease ago\. "
    r"Expected for a peer that \(re\)started less than one lease ago, not a fault: ask again in ([1-9][0-9]?) s")


def valid_leases(leases):
    return all(v["node_id"] == "a" and v["issuer"] == p and v["this_session"] and v["left"] > 0
               for p, v in leases.items())


def retry_after(got, watch_remaining):
    """Seconds until the one retry, or None to judge this collection as it stands."""
    leases, refused = got["leases"], got["refused"]
    if not refused or sorted([*leases, *refused]) != ["b", "c"]:
        return None
    if not valid_leases(leases) or got["private_left"] != []:
        return None
    if not all(isinstance(reason, str) for reason in refused.values()):
        return None
    # a's admission can spend its sync.RATE budget during bootstrap.
    # Keep the existing one-window retry for RATE alone.
    if all(reason.startswith("the source refused: RATE:") for reason in refused.values()):
        return 61

    delay = 0
    for reason in refused.values():
        match = WATCH.fullmatch(reason)
        if not match:
            return None
        watched, hint = map(int, match.groups())
        # The issuer rounds the displayed age to nearest, but adds one to
        # the whole seconds still to go. Even "30 s" can mean one more second.
        if watched + hint not in (lease.MAX_LIFETIME, lease.MAX_LIFETIME + 1):
            return None
        delay = max(delay, hint)
    return delay if delay <= watch_remaining else None
