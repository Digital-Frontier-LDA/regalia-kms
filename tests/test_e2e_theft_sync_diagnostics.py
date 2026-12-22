"""e2e/three-node-theft.py (regalia-kms-mxx9, round 2): the failure diagnostics that make the next red run
self-explanatory, with the review's tightening.

A hosted run failed because node c's regalia-sync never took part in a heartbeat (no beat event at all, later
ConnectionRefusedError), but the job prints only PASS/FAIL lines and keeps only the TPM logs, so the cause could not
be seen. The script prints, once, only when the run has at least one FAIL, each node's regalia-sync unit state (a
fixed property list) and a bounded, scrubbed journal tail of that unit.

These tests run rootless (no machine, no systemd, no namespaces) and prove the guarantees the change must hold:

  * THE ALLOWLIST: every journal line is printed only if it matches a known-safe shape (the sync's own event/refusal
    lines, systemd's start/stop/exit lines) AND carries no token that could be key material or configuration (a long
    hex/base64url run, a PEM boundary, an NV index, a named secret, an absolute path, an address, or a host name) AND
    stays within its shape's bound. A line failing the secret gate is withheld with one constant marker (no length,
    no content); a line of an unknown shape is withheld with its length. A normal sync refusal line and a systemd
    exit line pass — including the `did not answer (ConnectionRefusedError)` line, whose 22-char class name is the
    longest legitimate run (the threshold sits above it, and below the 29-char base64url document version it catches).
  * THE VERDICT IS UNCHANGED: the teardown runs the diagnostics hook only on a failed run (never on a green one),
    exactly once, and prints it BEFORE cluster.close() (so a close that raises cannot lose it); the exit status is
    still `1 if failed else 0`, read from the SCRIPT'S OWN source, and a misbehaving hook (one that raises, or
    returns garbage) is reported as "diagnostics unavailable", never propagated.
  * THE CALLS: the diagnostics use the fixture's real journalctl and systemctl-show argv (asserted, not
    re-implemented), each with a 30 s timeout (a journalctl that hangs ends as that node's diagnostics unavailable),
    and one node's subprocess failing keeps the other nodes' output.
"""
import ast
import importlib.util
import pathlib
import subprocess
import sys
import unittest
from types import SimpleNamespace
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
# three-node-theft.py's module-level imports need both the e2e fixture library (threenode) and the repo's
# deploy.baremetal (authtime); set both up here rather than relying on a sibling test's sys.path insert.
sys.path.insert(0, str(ROOT))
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

    def test_the_did_not_answer_line_names_the_connection_refusal_that_failed_the_run(self):
        # the longest legitimate run in the admitted shapes: the exception class name a `did not answer (...)` line
        # carries (sync.py's type(failure).__name__). These must stay printed — the threshold sits above them
        for name in ("ConnectionRefusedError", "ConnectionAbortedError", "TimeoutError"):
            with self.subTest(name=name):
                line = "sync: peer b did not answer (%s)" % name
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
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_a_long_base64_run_is_withheld(self):
        line = "sync: DENY pull from b: blob aGVsbG8gd29ybGQgdGhpcyBpcyBsb25nZW5vdWc="
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_a_base64url_run_is_withheld(self):
        # the m1- document version (measurements.py's m1- + 29 base64url, a 32-char run). The old [0-9A-Za-z+/]{32,}
        # missed it twice over: its - (and _) are not in that class, so the run breaks into fragments of 2, and the
        # longest fragment is under 32 — so a measurement-digest refusal went out on fae45c9f, and must not now. The
        # class now includes - and _, and 23 is below the 32-char version
        line = "sync: DENY measurements from b: the document m1-A1-B2_C3-D4_E5-F6_G7-H8_J0-K1 is not held"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_an_nv_index_is_withheld(self):
        # node.py's NV-overlap report names the indices as 0x%x (0x1500016): an NV index, not an address
        line = "REFUSED: nv_epoch and nv_heartbeat must not overlap (both take 0x1500016, 0x1500017): nv_epoch takes " \
               "0x1500016, 0x1500017, nv_heartbeat takes 0x1500018"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_a_colon_separated_hex_run_is_withheld(self):
        line = "sync: DENY quote from b: aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb does not match"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_a_pem_marker_is_withheld(self):
        line = "-----BEGIN PRIVATE KEY-----"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_each_named_secret_token_is_withheld(self):
        for token in ("PIN", "pin", "secret", "token", "key=", "handle"):
            with self.subTest(token=token):
                line = "sync: DENY pull from b: %s for this round" % token
                self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_a_tcti_path_in_a_refused_is_withheld(self):
        # the tcti value of node.json (sitecfg's, quoted in the refusal) is a configuration of the site's: withheld
        line = "REFUSED: tcti 'swtpm:/tmp/e2e3/a/tpm.sock' is a test fixture's TPM, which no unit's DevicePolicy constrains"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_a_cidr_in_a_refused_is_withheld(self):
        line = "REFUSED: client_cidrs: 192.0.2.0/24 is not an IPv4 network"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_a_host_name_in_a_refused_is_withheld(self):
        # an NTS host name (three labels); a one-dot unit name (regalia-sync.service) is not a host name and is not
        # withheld (the systemd exit and job lines rely on it)
        line = "REFUSED: time.nts names nts.netnod.se by host name and outbound has no dns entry"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_an_ipv6_address_in_a_deny_is_withheld(self):
        line = "sync: DENY endpoint from b: fd72:6567:6c61:0:0:0:abcd:1234 has no route"
        self.assertEqual(threenode.scrub_journal_line(line), threenode._JOURNAL_SECRET_MARKER)

    def test_an_overlong_deny_reason_is_withheld(self):
        # the free-form tails are bounded: a DENY reason over 200 chars is no longer a known-safe shape
        line = "sync: DENY pull from b: " + "word " * 41
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_an_overlong_refused_reason_is_withheld(self):
        line = "REFUSED: " + "word " * 41
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_an_overlong_starting_line_is_withheld(self):
        # Starting/Started carry the unit's fixed Description (a few words); a longer suffix is not a known-safe shape
        line = "Starting " + "word " * 30 + "..."
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_an_unknown_shape_is_withheld(self):
        line = "some log line of an unknown shape that matches no allow rule"
        self.assertEqual(threenode.scrub_journal_line(line), "<line withheld: %d chars>" % len(line))

    def test_the_secret_gate_carries_no_length_and_the_unknown_shape_gate_carries_only_the_length(self):
        # a line withheld by the secret gate says what kind of token it was, and nothing else (its length would say
        # how much secret it held); a line withheld for an unknown shape keeps its length (that is the information there)
        secret = "sync: DENY pull from b: the whole secret " + "ab" * 20
        self.assertEqual(threenode.scrub_journal_line(secret), threenode._JOURNAL_SECRET_MARKER)
        self.assertFalse(any(c.isdigit() for c in threenode._JOURNAL_SECRET_MARKER))
        unknown = "some log line of an unknown shape that matches no allow rule"
        out = threenode.scrub_journal_line(unknown)
        self.assertEqual(out, "<line withheld: %d chars>" % len(unknown))
        self.assertIn(str(len(unknown)), out)

    def test_scrub_journal_applies_the_line_rule_to_every_line_of_the_tail(self):
        safe = "sync: nothing newer from b: epoch 2 held"
        unsafe = "-----BEGIN CERTIFICATE-----"
        out = threenode.scrub_journal(safe + "\n" + unsafe)
        self.assertEqual(out, safe + "\n" + threenode._JOURNAL_SECRET_MARKER)

    def test_an_empty_tail_stays_empty(self):
        self.assertEqual(threenode.scrub_journal(""), "")


class UnitState(unittest.TestCase):
    """sync_diagnostics: the real journalctl and systemctl-show argv, a fixed property list, a 30 s timeout on each,
    and one node's subprocess failing without taking the others' output with it."""

    def cluster(self, journal_text=None):
        cluster = threenode.Cluster.__new__(threenode.Cluster)
        cluster.nodes = {"a": object(), "b": object(), "c": object()}
        if journal_text is not None:
            cluster.journal = lambda name, service, lines, timeout=None: journal_text
        return cluster

    def test_it_reads_the_fixed_property_list_for_each_nodes_sync_unit(self):
        calls = []

        def fake_sh(*argv, **kw):
            calls.append((list(argv), dict(kw)))
            return SimpleNamespace(stdout="ActiveState=inactive\nSubState=failed\nResult=exit-code\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster("sync: DENY pull from b: a is REVOKED_STOLEN under epoch 2").sync_diagnostics(40)
        self.assertEqual(sorted(info), ["a", "b", "c"])
        # exactly one systemctl show per node (no free-form `systemctl show`, no second call for a node)
        shows = [c for c in calls if c[0][0] == "systemctl" and c[0][1] == "show"]
        self.assertEqual(len(shows), len(self.cluster(None).nodes))
        self.assertEqual([c[0][2] for c in shows], ["e2e3-a-sync", "e2e3-b-sync", "e2e3-c-sync"])
        for argv, _kw in shows:                     # the fixed property list and nothing else
            self.assertEqual(argv, ["systemctl", "show", argv[2], "-p", ",".join(threenode.SYNC_STATE_PROPS)])
        self.assertEqual(info["a"]["state"], {"ActiveState": "inactive", "SubState": "failed", "Result": "exit-code"})

    def test_the_unit_state_has_only_the_fixed_properties(self):
        self.assertEqual(threenode.SYNC_STATE_PROPS,
                         ("ActiveState", "SubState", "Result", "NRestarts", "ExecMainStatus", "ExecMainCode",
                          "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic", "MainPID", "InvocationID"))

    def test_the_journalctl_argv_is_the_real_call(self):
        calls = []

        def fake_sh(*argv, **kw):
            calls.append((list(argv), dict(kw)))
            return SimpleNamespace(stdout="")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            self.cluster(None).journal("a", "sync")
        # the fixture's real unit-naming scheme (e2e3-<node>-sync) and its real journalctl flags, asserted not re-implemented
        self.assertEqual(calls, [(["journalctl", "-u", "e2e3-a-sync", "-n", "40", "--no-pager", "-o", "cat"],
                                  {"check": False})])

    def test_sync_diagnostics_gives_both_subprocess_calls_a_timeout(self):
        calls = []

        def fake_sh(*argv, **kw):
            calls.append((list(argv), dict(kw)))
            return SimpleNamespace(stdout="ActiveState=active\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            self.cluster(None).sync_diagnostics(40)
        self.assertTrue(calls)
        for argv, kw in calls:                       # the systemctl show and the journalctl, each bounded
            self.assertEqual(kw.get("timeout"), 30, " ".join(argv))

    def test_a_journalctl_that_does_not_answer_ends_as_unavailable_for_that_node(self):
        def fake_sh(*argv, **kw):
            if argv[0] == "journalctl" and argv[2] == "e2e3-b-sync":
                raise subprocess.TimeoutExpired(cmd=list(argv), timeout=kw["timeout"])
            return SimpleNamespace(stdout="ActiveState=active\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster(None).sync_diagnostics(40)
        self.assertTrue(info["b"]["journal"].startswith("diagnostics unavailable: TimeoutExpired"))
        self.assertEqual(info["b"]["state"], {"ActiveState": "active"})    # its show answered: only the tail is lost
        self.assertEqual(info["a"]["journal"], "<line withheld: %d chars>" % len("ActiveState=active"))

    def test_one_node_failing_keeps_the_others_output(self):
        # b's journalctl fails (OSError, not a timeout): b's tail says unavailable, but a's and c's stand
        def fake_sh(*argv, **kw):
            if argv[0] == "journalctl" and argv[2] == "e2e3-b-sync":
                raise OSError("journalctl failed")
            return SimpleNamespace(stdout="ActiveState=active\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster(None).sync_diagnostics(40)
        self.assertEqual(info["b"]["state"], {"ActiveState": "active"})
        self.assertTrue(info["b"]["journal"].startswith("diagnostics unavailable: OSError"))
        self.assertEqual(info["a"]["state"], {"ActiveState": "active"})
        self.assertEqual(info["c"]["state"], {"ActiveState": "active"})
        self.assertEqual(info["a"]["journal"], "<line withheld: %d chars>" % len("ActiveState=active"))

    def test_a_state_read_that_fails_is_shown_as_unavailable_but_the_journal_still_reads(self):
        # a's systemctl show fails: a's state is None, but a's journal is still read (the two are read on their own)
        def fake_sh(*argv, **kw):
            if argv[0] == "systemctl" and argv[2] == "e2e3-a-sync":
                raise OSError("no such unit")
            return SimpleNamespace(stdout="ActiveState=active\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster(None).sync_diagnostics(40)
        self.assertEqual(info["a"]["state"], None)
        self.assertEqual(info["a"]["journal"], "<line withheld: %d chars>" % len("ActiveState=active"))
        self.assertEqual(info["b"]["state"], {"ActiveState": "active"})

    def test_the_journal_tail_is_bounded_and_scrubbed(self):
        journal = "Main process exited, code=exited, status=1/FAILURE\n-----BEGIN PRIVATE KEY-----\n"
        with unittest.mock.patch.object(threenode, "sh", lambda *a, **k: SimpleNamespace(stdout="ActiveState=active\n")):
            info = self.cluster(journal).sync_diagnostics(40)
        self.assertEqual(info["a"]["journal"],
                         "Main process exited, code=exited, status=1/FAILURE\n" + threenode._JOURNAL_SECRET_MARKER)


class VerdictUnchanged(unittest.TestCase):
    """the verdict (each check's PASS/FAIL and the exit status) is identical with and without the diagnostics.

    The exit status is proven from the SCRIPT'S OWN source (its AST), not re-implemented here: `main()` must still
    `return 1 if failed else 0` (the PASS/FAIL of every check, counted by `ok`), and its finally must be exactly the
    teardown, which runs the diagnostics hook once behind a `failed > 0` guard and PRINTS IT BEFORE cluster.close()
    (which would leave every unit reading inactive/dead) — so the hook never changes any count, never reaches the
    return, and a close that raises cannot lose the diagnostic."""

    @classmethod
    def setUpClass(cls):
        tree = ast.parse(SOURCE.read_text(), str(SOURCE))
        cls.main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        cls.teardown = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_teardown")
        # main() has an earlier try/except (the machine-id read, no finally) and earlier `return 2` refusals: the
        # scenario's try is the one with a finally, and the verdict is the `return 1 if failed else 0` (an IfExp)
        cls.finally_body = next(b.finalbody for b in cls.main.body if isinstance(b, ast.Try) and b.finalbody)
        cls.final_return = next(s for s in cls.main.body if isinstance(s, ast.Return) and isinstance(s.value, ast.IfExp))
        cls.expected_return = ast.parse("1 if failed else 0", mode="eval").body    # the verdict, as a tree

    def verdict(self, failed):
        """The script's own exit status for `failed` fails, evaluated from its real return expression."""
        return eval(compile(ast.Expression(self.final_return.value), "<theft>", "eval"), {}, {"failed": failed})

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

    def test_main_still_returns_one_if_failed_else_zero(self):
        # the exit status is exactly the verdict: one fail -> 1, none -> 0, more fails -> 1
        self.assertEqual(self.verdict(0), 0)
        self.assertEqual(self.verdict(1), 1)
        self.assertEqual(self.verdict(5), 1)
        # ... and the return is that verdict, not a different expression (the diagnostics never touch it)
        self.assertEqual(ast.dump(self.final_return.value), ast.dump(self.expected_return))

    def test_the_scenario_finally_is_the_teardown_and_nothing_else(self):
        self.assertEqual(len(self.finally_body), 1)
        (call,) = self.finally_body
        self.assertIsInstance(call, ast.Expr)
        self.assertIsInstance(call.value, ast.Call)
        self.assertIsInstance(call.value.func, ast.Name)
        self.assertEqual(call.value.func.id, "_teardown")
        self.assertEqual(len(call.value.args), 2)

    def test_the_hook_is_captured_once_behind_a_failed_greater_than_zero_guard(self):
        expected_guard = ast.parse("failed > 0", mode="eval").body    # mode="eval": .body IS the node, not a list
        diag_ifs = [n for n in self.teardown.body if isinstance(n, ast.If) and ast.dump(n.test) == ast.dump(expected_guard)]
        self.assertEqual(len(diag_ifs), 1)          # captured once, and only on a failed run
        (guard,) = diag_ifs
        body = guard.body
        self.assertEqual(len(body), 1)
        self.assertIsInstance(body[0], ast.Assign)
        self.assertEqual(len(body[0].targets), 1)
        self.assertIsInstance(body[0].value, ast.Call)
        self.assertIsInstance(body[0].value.func, ast.Name)
        self.assertEqual(body[0].value.func.id, "diagnostics")   # the guard captures diag = diagnostics(cluster)

    def test_the_hook_is_captured_and_printed_before_cluster_close(self):
        body = self.teardown.body
        expected_guard = ast.parse("failed > 0", mode="eval").body
        guard_i = [i for i, s in enumerate(body) if isinstance(s, ast.If) and ast.dump(s.test) == ast.dump(expected_guard)]
        print_i = [i for i, s in enumerate(body)
                   if isinstance(s, ast.If) and ast.dump(s.test) == ast.dump(ast.parse("diag", mode="eval").body)]
        close_i = [i for i, s in enumerate(body)
                   if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
                   and isinstance(s.value.func, ast.Attribute) and s.value.func.attr == "close"
                   and isinstance(s.value.func.value, ast.Name) and s.value.func.value.id == "cluster"]
        self.assertEqual((len(guard_i), len(print_i), len(close_i)), (1, 1, 1))
        self.assertLess(guard_i[0], close_i[0])    # captured before close(): the units are still up
        self.assertLess(print_i[0], close_i[0])    # printed before close(): a close that raises cannot lose it
        printed = [a for s in self.teardown.body[print_i[0]].body
                   if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
                   and isinstance(s.value.func, ast.Name) and s.value.func.id == "print"
                   for a in s.value.args]
        self.assertTrue(any(isinstance(a, ast.Name) and a.id == "diag" for a in printed))   # it prints the diagnostic

    def test_teardown_runs_the_hook_once_on_a_failed_run_and_never_on_a_green_one(self):
        for failed, expected in ((0, 0), (1, 1), (5, 1)):
            with self.subTest(failed=failed):
                events = []

                class cluster:
                    def sync_diagnostics(self, lines):
                        events.append("diagnostics")
                        return {"a": {"state": {"ActiveState": "active"},
                                      "journal": "sync: applied epoch 2 from b (held 1 before)"}}

                    def close(self):
                        events.append("close")

                theft.passed, theft.failed = 3, failed
                with unittest.mock.patch.object(theft, "sh"):
                    theft._teardown(cluster(), "/tmp/three-node-test")
                self.assertEqual(events.count("diagnostics"), expected)   # once on a failed run, never on a green one
                self.assertEqual(events, ["diagnostics", "close"] if failed else ["close"])   # and before close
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

    def test_a_node_that_could_not_be_read_is_shown_by_name_with_its_others_standing(self):
        # a per-node failure (sync_diagnostics's state None) must not take the other nodes' output with it
        cluster = SimpleNamespace(
            sync_diagnostics=lambda lines: {
                "a": {"state": None, "journal": "diagnostics unavailable: OSError: no such unit"},
                "b": {"state": {"ActiveState": "active"}, "journal": "sync: applied epoch 2 from b (held 1 before)"}})
        reported = theft.diagnostics(cluster)
        self.assertIn("----- a regalia-sync", reported)
        self.assertIn("unit: unavailable", reported)
        self.assertIn("----- b regalia-sync", reported)
        self.assertIn("ActiveState=active", reported)

    def test_a_raising_hook_is_reported_as_unavailable(self):
        self.assertTrue(theft.diagnostics(self.fake_cluster("raises")).startswith("diagnostics unavailable: "))

    def test_garbage_from_the_hook_is_reported_as_unavailable_not_raised(self):
        for mode in ("string", "none"):
            with self.subTest(mode=mode):
                self.assertTrue(theft.diagnostics(self.fake_cluster(mode)).startswith("diagnostics unavailable: "))


if __name__ == "__main__":
    unittest.main()
