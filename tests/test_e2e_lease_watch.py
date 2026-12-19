"""When three-node recovery may repeat update.py's live lease collection."""
import os
import sys
import unittest

from deploy.baremetal import lease

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
from lease_watch import retry_after  # noqa: E402


SHORT = ("the source refused: this issuer has watched etcd for 29 s, less than one lease (30 s): it issues "
         "no lease until it knows what it held a lease ago. Expected for a peer that (re)started less than one lease "
         "ago, not a fault: ask again in 1 s")
RATE = "the source refused: RATE: more than 18 lease requests in 60 s from a"


def collection(**refused):
    leases = {p: dict(node_id="a", issuer=p, this_session=True, left=29) for p in ("b", "c") if p not in refused}
    return dict(leases=leases, refused=refused, private_left=[])


class LeaseWatch(unittest.TestCase):
    def test_only_c_is_one_second_short(self):
        self.assertEqual(retry_after(collection(c=SHORT), 5), 1)
        self.assertIsNone(retry_after(collection(), 5))

    def test_wait_for_the_longest_issuer_hint(self):
        # RevisionFloor rounds the displayed watch age, but gives the delay separately.
        now = 0.0
        floor = lease.RevisionFloor(clock=lambda: now)
        floor.applied("cluster", 1, 1)
        for now, delay in ((0.0, 31), (28.8, 2), (29.9, 1)):
            with self.subTest(now=now):
                with self.assertRaises(lease.Refused) as refused:
                    floor.require("cluster", 1, 1)
                reason = "the source refused: " + str(refused.exception)
                self.assertEqual(retry_after(collection(b=reason, c=SHORT), 35), delay)

    def test_other_or_mixed_refusals_are_final(self):
        for reason in ("the source refused: STALE STATE: ask again in 1 s", "unreachable (TimeoutError: timed out)"):
            self.assertIsNone(retry_after(collection(c=reason), 35))
            self.assertIsNone(retry_after(collection(b=reason, c=SHORT), 35))
        self.assertIsNone(retry_after(collection(b=RATE, c=SHORT), 35))
        self.assertEqual(retry_after(collection(c=RATE), 35), 61)

    def test_malformed_refusal_is_final(self):
        for reason in (SHORT + " extra", SHORT.replace("30 s", "60 s"), SHORT.replace("it issues", "it issued"),
                       SHORT.replace("in 1 s", "in 0 s"), SHORT.replace("in 1 s", "in 9 s"), SHORT[:-2], None):
            with self.subTest(reason=reason):
                self.assertIsNone(retry_after(collection(c=reason), 35))

    def test_hint_must_fit_the_remaining_time(self):
        self.assertEqual(retry_after(collection(c=SHORT), 1), 1)
        for remaining in (0.9, 0, -1):
            self.assertIsNone(retry_after(collection(c=SHORT), remaining))

    def test_retry_cannot_hide_a_bad_collection(self):
        got = collection(c=SHORT)
        got["leases"]["b"]["issuer"] = "c"
        self.assertIsNone(retry_after(got, 35))
        self.assertIsNone(retry_after(dict(collection(c=SHORT), leases={}), 35))
        self.assertIsNone(retry_after(dict(collection(c=SHORT), private_left=["work"]), 35))


if __name__ == "__main__":
    unittest.main()
