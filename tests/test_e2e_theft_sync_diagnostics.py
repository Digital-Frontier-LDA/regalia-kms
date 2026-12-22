"""e2e/three-node-theft.py (regalia-kms-mxx9): the failure diagnostics that make the next red run self-explanatory.

A hosted run failed because node c's regalia-sync never took part in a heartbeat (no beat event at all, later
ConnectionRefused), but the job prints only PASS/FAIL lines and keeps only the TPM logs, so the cause could not be
seen. The script now prints, once, only when the run has at least one FAIL, each node's regalia-sync unit state
(a fixed property list) and a bounded, scrubbed journal tail of that unit.

These tests run rootless (no machine, no systemd, no namespaces) and prove the two guarantees the change must hold:

  * the ALLOWLIST: every journal line is printed only if it matches a known-safe shape (the sync's own
    event/refusal lines, systemd's start/stop/exit lines) AND carries no token that could be key material. A long
    hex/base64 run, a PEM boundary, or a named secret (PIN, secret, token, key=, handle) withholds the line, and a
    line of an unknown shape withholds it too. A normal sync refusal line and a systemd exit line pass.
  * THE VERDICT IS UNCHANGED: the diagnostics hook never changes the PASS/FAIL of any check and never changes the
    exit status. Whether the hook is absent (a green run), works, raises, or returns garbage, the exit status is the
    same `1 if failed else 0` and the passed/failed counts are untouched; a misbehaving hook is reported as
    "diagnostics unavailable", not propagated.
"""
import ast
import importlib.util
import pathlib
import sys
import unittest
from types import SimpleNamespace
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "e2e" / "lib"))
import threenode  # noqa: E402

SOURCE = ROOT / "e2e" / "three-node-theft.py"
spec = importlib.util.spec_from_file_location("three_node_theft_fixture", SOURCE)
theft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(theft)


class Allowlist(unittest.TestCase):
    """scrub_journal_line: a line passes only if it is a known-safe shape carrying no secret token."""

    def test_a_normal_sync_refusal_line_passes(self):
        line = "sync: DENY pull from b: a is REVOKED_STOLEN under epoch 2"
        self.assertEqual(threenode.scrub_journal_line(line), line)

    def test_a_sync_did_not_answer_line_passes(self):
        line = "sync: peer b did not answer (TimeoutError)"
        self.assertEqual(threenode.scrub_journal_line(line), line)

    def test_a_sync_applied_line_passes(self):
        line = "sync: applied epoch 2 from b (held 1 before)"
        self.assertEqual(threenode.scrub_journal_line(line), line)

    def test_a_systemd_exit_line_passes(self):
        line = "Main process exited, code=exited, status=1/FAILURE"
        self.assertEqual(threenode.scrub_journal_line(line), line)

    def test_a_systemd_start_line_passes(self):
        line = "Starting Regalia KMS: membership, heartbeats and leases between the three sites..."
        self.assertEqual(threenode.scrub_journal_line(line), line)

    def test_a_long_hex_run_is_withheld(self):
        line = "sync: DENY pull from b: digest " + "ab" * 20
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_a_long_base64_run_is_withheld(self):
        line = "sync: DENY pull from b: blob aGVsbG8gd29ybGQgdGhpcyBpcyBsb25nZW5vdWc="
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_a_pem_marker_is_withheld(self):
        line = "-----BEGIN PRIVATE KEY-----"
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_each_named_secret_token_is_withheld(self):
        for token in ("PIN", "pin", "secret", "token", "key=", "handle"):
            with self.subTest(token=token):
                line = "sync: DENY pull from b: %s for this round" % token
                self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_an_unknown_shape_is_withheld(self):
        line = "some log line of an unknown shape that matches no allow rule"
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_the_withholding_carries_the_length_and_nothing_of_the_content(self):
        line = "sync: DENY pull from b: the whole secret " + "ab" * 20
        out = threenode.scrub_journal_line(line)
        self.assertTrue(out.startswith("<line withheld: ") and out.endswith(" chars>"))
        self.assertNotIn("abababab", out)                     # nothing of the content survives
        self.assertIn(str(len(line)), out)                    # only the length

    def test_scrub_journal_applies_the_line_rule_to_every_line_of_the_tail(self):
        safe = "sync: nothing newer from b: epoch 2 held"
        unsafe = "-----BEGIN CERTIFICATE-----"
        out = threenode.scrub_journal(safe + "\n" + unsafe)
        self.assertEqual(out, safe + "\n" + "<line withheld: %d chars>" % len(unsafe))

    def test_an_empty_tail_stays_empty(self):
        self.assertEqual(threenode.scrub_journal(""), "")


class UnitState(unittest.TestCase):
    """sync_diagnostics: a fixed property list, reusing the fixture's unit() and journal() helpers."""

    def cluster(self, journal_text):
        cluster = threenode.Cluster.__new__(threenode.Cluster)
        cluster.nodes = {"a": object(), "b": object(), "c": object()}
        cluster.journal = lambda name, service, lines: journal_text
        return cluster

    def test_it_reads_the_fixed_property_list_for_each_nodes_sync_unit(self):
        calls = []

        class out:
            stdout = "ActiveState=inactive\nSubState=failed\nResult=exit-code\n"

        with unittest.mock.patch.object(threenode, "sh", lambda *argv, **kw: calls.append(list(argv)) or out()):
            info = self.cluster("sync: DENY pull from b: a is REVOKED_STOLEN under epoch 2").sync_diagnostics(40)
        self.assertEqual(sorted(info), ["a", "b", "c"])
        # one systemctl show per node, for that node's sync unit, with the fixed property list and nothing else
        shows = [c for c in calls if c[0] == "systemctl" and c[1] == "show"]
        self.assertEqual([c[2] for c in shows], ["e2e3-a-sync", "e2e3-b-sync", "e2e3-c-sync"])
        self.assertTrue(all(c[4] == ",".join(threenode.SYNC_STATE_PROPS) for c in shows))
        self.assertFalse(any(c[4] == "LoadState" for c in shows))    # no free-form `systemctl show`
        self.assertEqual(info["a"]["state"], {"ActiveState": "inactive", "SubState": "failed", "Result": "exit-code"})

    def test_the_unit_state_has_only_the_fixed_properties(self):
        self.assertEqual(threenode.SYNC_STATE_PROPS,
                         ("ActiveState", "SubState", "Result", "NRestarts", "ExecMainStatus", "ExecMainCode",
                          "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic", "MainPID", "InvocationID"))

    def test_the_journal_tail_is_bounded_and_scrubbed(self):
        journal = "Main process exited, code=exited, status=1/FAILURE\n-----BEGIN PRIVATE KEY-----\n"
        with unittest.mock.patch.object(threenode, "sh", lambda *a, **k: SimpleNamespace(stdout="ActiveState=active\n")):
            info = self.cluster(journal).sync_diagnostics(40)
        self.assertEqual(info["a"]["journal"],
                         "Main process exited, code=exited, status=1/FAILURE\n"
                         "<line withheld: %d chars>" % len("-----BEGIN PRIVATE KEY-----"))


class VerdictUnchanged(unittest.TestCase):
    """the verdict (each check's PASS/FAIL and the exit status) is identical with and without the diagnostics.

    The exit status is proven from the SCRIPT'S OWN source (its AST), not re-implemented here: `main()` must still
    `return 1 if failed else 0` (the PASS/FAIL of every check, counted by `ok`), and the diagnostics hook must be
    captured once, inside the finally, behind a `failed > 0` guard, and BEFORE cluster.close() (which would leave
    every unit reading inactive/dead) — so the hook never changes any count and never reaches the return."""

    @classmethod
    def setUpClass(cls):
        tree = ast.parse(SOURCE.read_text(), str(SOURCE))
        cls.main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        # main() has an earlier try/except (the machine-id read, no finally) and earlier `return 2` refusals: the
        # scenario's try is the one with a finally, and the verdict is the `return 1 if failed else 0` (an IfExp)
        cls.finally_body = next(b.finalbody for b in cls.main.body if isinstance(b, ast.Try) and b.finalbody)
        cls.final_return = next(s for s in cls.main.body if isinstance(s, ast.Return) and isinstance(s.value, ast.IfExp))
        expected_guard = ast.parse("failed > 0", mode="eval").body    # mode="eval": .body IS the node, not a list
        cls.diag_ifs = [n for n in cls.finally_body if isinstance(n, ast.If) and ast.dump(n.test) == ast.dump(expected_guard)]
        cls.expected_return = ast.parse("1 if failed else 0", mode="eval").body    # the verdict, as a tree

    def fake_cluster(self, mode):
        """A cluster whose sync_diagnostics behaves as `mode`: works, raises, or returns garbage."""
        working = {"a": {"state": {"ActiveState": "inactive", "SubState": "failed"}, "journal": "sync: DENY pull from b: x"}}
        if mode == "works":
            cluster = SimpleNamespace()
            cluster.sync_diagnostics = lambda lines: working
        elif mode == "raises":
            cluster = SimpleNamespace()
            cluster.sync_diagnostics = lambda lines: (_ for _ in ()).throw(RuntimeError("systemctl timed out"))
        else:                                  # garbage: not the mapping the fixture hands back
            cluster = SimpleNamespace()
            cluster.sync_diagnostics = lambda lines: "not a mapping" if mode == "string" else None
        return cluster

    def verdict(self, failed):
        """The script's own exit status for `failed` fails, evaluated from its real return expression."""
        return eval(compile(ast.Expression(self.final_return.value), "<theft>", "eval"), {}, {"failed": failed})

    def test_main_still_returns_one_if_failed_else_zero(self):
        # the exit status is exactly the verdict: one fail -> 1, none -> 0, more fails -> 1
        self.assertEqual(self.verdict(0), 0)
        self.assertEqual(self.verdict(1), 1)
        self.assertEqual(self.verdict(5), 1)
        # ... and the return is that verdict, not a different expression (the diagnostics never touch it)
        self.assertEqual(ast.dump(self.final_return.value), ast.dump(self.expected_return))

    def test_the_hook_is_captured_once_behind_a_failed_greater_than_zero_guard(self):
        self.assertEqual(len(self.diag_ifs), 1)          # captured once, and only on a failed run
        (guard,) = self.diag_ifs
        body = guard.body
        self.assertEqual(len(body), 1)
        self.assertIsInstance(body[0], ast.Assign)
        self.assertEqual(len(body[0].targets), 1)
        self.assertIsInstance(body[0].value, ast.Call)
        self.assertIsInstance(body[0].value.func, ast.Name)
        self.assertEqual(body[0].value.func.id, "diagnostics")   # the guard captures diag = diagnostics(cluster)

    def test_the_hook_is_captured_before_cluster_close(self):
        statements = [i for i, s in enumerate(self.finally_body) if (
            (isinstance(s, ast.If) and ast.dump(s.test) == ast.dump(ast.parse("failed > 0", mode="eval").body)) or
            (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute)
             and s.value.func.attr == "close" and isinstance(s.value.func.value, ast.Name) and s.value.func.value.id == "cluster"))]
        self.assertEqual(len(statements), 2)
        self.assertLess(statements[0], statements[1])    # captured before close(): the units are still up

    def test_the_hook_is_absent_on_a_green_run(self):
        theft.passed, theft.failed = 3, 0
        self.assertFalse(theft.failed > 0)               # the guard is false: the hook is never called
        self.assertEqual(self.verdict(theft.failed), 0)  # ... and the exit status is the green one
        theft.passed, theft.failed = 0, 0

    def test_a_misbehaving_hook_never_changes_the_verdict_or_the_counts(self):
        for mode in ("works", "raises", "string", "none"):
            for failed in (0, 1, 2):
                with self.subTest(mode=mode, failed=failed):
                    cluster = self.fake_cluster(mode)
                    theft.passed, theft.failed = 10, failed
                    before = (theft.passed, theft.failed)
                    reported = theft.diagnostics(cluster)     # must not raise, whatever the hook does
                    after = (theft.passed, theft.failed)
                    self.assertEqual(before, after)           # the counts stand as before (so the verdict does)
                    self.assertIsInstance(reported, str)     # printable, so `print(diagnostics(cluster))` cannot fail
        theft.passed, theft.failed = 0, 0

    def test_a_working_hook_reports_each_node_without_touching_the_verdict(self):
        cluster = self.fake_cluster("works")
        theft.passed, theft.failed = 1, 1
        reported = theft.diagnostics(cluster)
        self.assertIn("a regalia-sync", reported)
        self.assertIn("ActiveState=inactive", reported)
        self.assertIn("sync: DENY pull from b: x", reported)
        self.assertEqual((theft.passed, theft.failed), (1, 1))
        self.assertEqual(self.verdict(theft.failed), 1)
        theft.passed, theft.failed = 0, 0

    def test_a_raising_hook_is_reported_as_unavailable(self):
        self.assertTrue(theft.diagnostics(self.fake_cluster("raises")).startswith("diagnostics unavailable: "))

    def test_garbage_from_the_hook_is_reported_as_unavailable_not_raised(self):
        for mode in ("string", "none"):
            with self.subTest(mode=mode):
                self.assertTrue(theft.diagnostics(self.fake_cluster(mode)).startswith("diagnostics unavailable: "))


if __name__ == "__main__":
    unittest.main()
