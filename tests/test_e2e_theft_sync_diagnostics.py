"""e2e/three-node-theft.py (regalia-kms-mxx9, round 3): the failure diagnostics render every journal line as a
FIXED-VOCABULARY line, replacing the deny/allow list an independent read blocked twice on the same class (a
22-character unpadded base64 secret and a run of space-separated hex, both of which the threshold missed).

The rule: a journal line is shown only if it maps to one known event template, and then it is RE-RENDERED from
that template's fixed format string — never copied from the raw line. Only digits (bounded) and members of the
fixed enumerations are ever printed. A line that maps to no template (or a capture outside the vocabulary,
re-checked) is withheld and counted: the per-node output ends with '<N> lines withheld' (N digits, no length and
no content of any withheld line). The unit-state part keeps its fixed property list, and each value passes the same
rule (a fixed enumeration member or bounded digits, else the property shows empty).

These tests run rootless (no machine, no systemd, no namespaces) and prove the guarantees:

  * EACH TEMPLATE RENDERS from a real-shaped line (the sync's own RoundLog lines, the top-level REFUSED, and
    systemd's start/exit/restart lines for the sync unit).
  * ADVERSARIAL LINES ARE WITHHELD and nothing of them appears in the output: a 22-char unpadded base64 key, a
    43-char base64url, a 64-char hex run plain / colon-separated / space-separated, 0x81000001, a TCTI string, an
    IPv4, an IPv6, a CIDR, a host name, a PEM boundary, a named secret, a real-shaped line with a secret embedded in
    its refusal reason or appended, and a line whose reason is NOT in the fixed list.
  * A PROPERTY VALUE OUTSIDE its enumeration is withheld (the property shows empty).
  * THE WITHHELD COUNT is right.
  * THE VERDICT IS UNCHANGED: the teardown runs the diagnostics hook only on a failed run, once, and prints it
    BEFORE cluster.close(); the exit status is still `1 if failed else 0` (from the script's own source), and a
    misbehaving hook is reported "diagnostics unavailable", never propagated.
  * THE CALLS: the diagnostics use the fixture's real journalctl and systemctl-show argv, each with a 30 s timeout,
    and one node's subprocess failing keeps the other nodes' output. The journalctl read is checked: one that exits
    non-zero is that node's "diagnostics unavailable: RuntimeError", and nothing it wrote is shown.
"""
import ast
import contextlib
import importlib.util
import io
import pathlib
import subprocess
import sys
import unittest
from types import SimpleNamespace
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "e2e" / "lib"))
import threenode  # noqa: E402

SOURCE = ROOT / "e2e" / "three-node-theft.py"
spec = importlib.util.spec_from_file_location("three_node_theft_fixture", SOURCE)
theft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(theft)

# Adversarial inputs, each with a pinned length so the claim (22 / 43 / 64) is checked, not assumed. All are
# realistic shapes a refusal or configuration could carry: key material (base64, base64url, hex, an NV index),
# configuration (a TCTI path, addresses, a CIDR, a host name), and a PEM boundary.
B64_22 = "A" * 16 + "B" * 6                       # 22 chars, unpadded base64 class: below the old 23-char threshold
B64URL_43 = "A" * 43                              # 43 chars, base64url class
HEX_64 = "a1" * 32                                # 64 hex chars, plain
HEX_64_COLON = ":".join("a1" for _ in range(32))  # 64 hex chars, colon-separated
HEX_64_SPACE = " ".join("a1" for _ in range(32))  # 64 hex chars, space-separated (the class the old list missed)
TCTI = "swtpm:/tmp/e2e3/a/tpm.sock"               # a TCTI string (configuration)
IPV4 = "192.0.2.10"
IPV6 = "fd72:6567:6c61:0:0:0:abcd:1234"
CIDR = "192.0.2.0/24"
HOSTNAME = "nts.netnod.se"
PEM = "-----BEGIN PRIVATE KEY-----"


def leaks_of(output, lines):
    """Every (window, line) where a length-6 substring of `line` appears in `output` — proof a withheld line leaked.
    Empty means nothing of length >= 6 of any `line` appears in `output`."""
    return [(line[i:i + 6], line)
            for line in lines
            for i in range(len(line) - 5)
            if line[i:i + 6] in output]


class FixedVocabularyRendering(unittest.TestCase):
    """render_journal_line: a line is printed only as a known template, re-rendered from that template."""

    def test_lengths_are_pinned(self):
        self.assertEqual((len(B64_22), len(B64URL_43), len(HEX_64)), (22, 43, 64))

    def test_applied_epoch_with_a_number_renders(self):
        line = "sync: applied epoch 2 from b (held 1 before)"
        self.assertEqual(threenode.render_journal_line(line), line)

    def test_applied_epoch_with_none_renders(self):
        line = "sync: applied epoch 2 from b (held none before)"
        self.assertEqual(threenode.render_journal_line(line), line)

    def test_nothing_newer_renders(self):
        line = "sync: nothing newer from b: epoch 1 held"
        self.assertEqual(threenode.render_journal_line(line), line)

    def test_did_not_answer_names_each_connection_error_class(self):
        # the exception class names sync.py's transport can raise — these are the very failures this diagnostic shows
        for name in ("OSError", "ValueError", "TimeoutError", "ConnectionRefusedError", "ConnectionResetError"):
            with self.subTest(name=name):
                line = "sync: peer b did not answer (%s)" % name
                self.assertEqual(threenode.render_journal_line(line), line)

    def test_deny_by_terminal_state_renders(self):
        for line in ("sync: DENY pull from b: a is REVOKED_STOLEN under epoch 2",
                     "sync: DENY sync-apply from c: b is RETIRED under epoch 3"):
            with self.subTest(line=line):
                self.assertEqual(threenode.render_journal_line(line), line)

    def test_deny_with_a_fixed_reason_renders(self):
        for line in ("sync: DENY pull from b: the manifest signature does not verify",
                     "sync: DENY pull from b: an envelope must hold a manifest",
                     "sync: DENY pull from b: the round failed (OSError)",
                     "sync: DENY pull from b: the source refused: this node could not answer (OSError)",
                     "sync: DENY pull from b: CONFLICT: a different manifest at epoch 2: two manifests were signed for "
                     "one epoch; record an incident",
                     "sync: DENY pull from b: CONFLICT: the peer holds a different manifest at epoch 2: two manifests "
                     "were signed for one epoch; record an incident"):
            with self.subTest(line=line[:48]):
                self.assertEqual(threenode.render_journal_line(line), line)

    def test_a_source_refusal_with_a_free_reason_is_withheld(self):
        # the fixed shape is the peer's handler failing; a refusal naming anything else is withheld
        self.assertIsNone(threenode.render_journal_line("sync: DENY pull from b: the source refused: " + TCTI))
        self.assertIsNone(threenode.render_journal_line("sync: DENY pull from b: the source refused: some other reason"))

    def test_site_profile_refused_renders(self):
        line = "REFUSED: the site configuration is for a multi-node host and the manifest is single-node: the site's " \
               "boot mesh is accepted only under the profile it is for"
        self.assertEqual(threenode.render_journal_line(line), line)

    def test_systemd_start_and_stop_lines_are_withheld(self):
        # after the verb is the unit's Description (none here: the transient unit's command line — paths, arguments),
        # not a fixed-vocabulary value, so it is withheld (its content would say how the unit was started)
        for line in ("Starting e2e3-b-sync", "Starting e2e3-b-sync.service", "Started e2e3-b-sync.",
                     "Stopping e2e3-b-sync", "Stopped e2e3-b-sync..."):
            with self.subTest(line=line):
                self.assertIsNone(threenode.render_journal_line(line))

    def test_systemd_exit_lines_render(self):
        self.assertEqual(threenode.render_journal_line("Main process exited, code=exited, status=1/FAILURE"),
                         "Main process exited, code=exited, status=1/FAILURE")
        self.assertEqual(threenode.render_journal_line("Main process exited, code=killed, signal=TERM"),
                         "Main process exited, code=killed, signal=TERM")
        self.assertEqual(threenode.render_journal_line("e2e3-a-sync.service: Main process exited, code=exited, "
                                                       "status=0/SUCCESS"),
                         "Main process exited, code=exited, status=0/SUCCESS")
        self.assertEqual(threenode.render_journal_line("Failed with result 'timeout'."), "Failed with result 'timeout'.")
        self.assertEqual(threenode.render_journal_line("Deactivated successfully."), "Deactivated successfully.")
        self.assertEqual(threenode.render_journal_line("Scheduled restart job, restart counter is at 4."),
                         "Scheduled restart job, restart counter is at 4.")
        self.assertEqual(threenode.render_journal_line("Job for e2e3-b-sync.service failed."),
                         "Job for e2e3-b-sync.service failed.")
        self.assertIsNone(threenode.render_journal_line("See systemctl status e2e3-b-sync.service for details."))

    def test_the_fixed_enumerations_are_members(self):
        # the values a template may carry are exactly the fixed enumerations plus bounded digits
        for value in ("a", "b", "c", "RETIRED", "REVOKED_STOLEN", "OSError", "sync-apply", "sync-heartbeat", "pull",
                      "e2e3-a-sync", "exited", "FAILURE", "KILL", "exit-code", "failed",
                      "multi-node", "single-node", "single-site", "none", "1234"):
            with self.subTest(value=value):
                self.assertTrue(threenode._journal_value_ok(value))
        for value in ("SUSPENDED", "e2e3-d-sync", "not-a-class", "/tmp/x", "deadbeef"):
            with self.subTest(value=value):
                self.assertFalse(threenode._journal_value_ok(value))

    def test_digits_are_ascii_digits_only(self):
        # \d takes every script's decimal digits; a number slot takes 0-9 only, so nothing else rides in as a "number"
        for value in ("\u0663", "1\u0663", "\uff11\uff12"):
            with self.subTest(value=ascii(value)):
                self.assertFalse(threenode._journal_value_ok(value))
                self.assertFalse(threenode._state_value_ok(value))
        self.assertEqual(threenode.render_journal("sync: applied epoch \u0663 from b (held none before)"), "1 lines withheld")
        self.assertEqual(threenode.render_journal("sync: applied epoch 3 from b (held none before)"),
                         "sync: applied epoch 3 from b (held none before)\n0 lines withheld")


class AdversarialWithheld(unittest.TestCase):
    """Adversarial lines are withheld, and nothing of them appears in the rendered output."""

    def adversarial_lines(self):
        return [
            B64_22, B64URL_43, HEX_64, HEX_64_COLON, HEX_64_SPACE,
            "0x81000001", TCTI, IPV4, IPV6, CIDR, HOSTNAME, PEM,
            # a real-shaped line whose refusal reason is where the old list leaked: a 22-char base64 secret, and a
            # run of space-separated hex — the exact class blocked twice on
            "sync: DENY pull from b: " + B64_22,
            "sync: DENY pull from b: " + HEX_64_SPACE,
            # a real-shaped line with a secret appended, and one whose reason is NOT in the fixed list
            B64_22 + "sync: applied epoch 2 from b (held 1 before)",
            "sync: applied epoch 2 from b (held 1 before) " + TCTI,
            "sync: DENY pull from b: a is SUSPENDED under epoch 2",
            "sync: DENY pull from b: some free form reason",
            "sync: DENY pull from b: key=",
            "sync: DENY pull from b: token",
        ]

    def test_every_adversarial_line_is_withheld(self):
        for line in self.adversarial_lines():
            with self.subTest(line=line[:32]):
                self.assertIsNone(threenode.render_journal_line(line))

    def test_nothing_of_any_adversarial_line_appears_in_the_output(self):
        lines = self.adversarial_lines()
        out = threenode.render_journal("\n".join(lines))
        self.assertEqual(out, "%d lines withheld" % len(lines))
        self.assertEqual(leaks_of(out, lines), [])

    def test_the_22_char_base64_key_is_withheld_not_printed(self):
        # the 22-char base64 key: neither a template nor digits — it is counted, and its length is never said
        out = threenode.render_journal(B64_22)
        self.assertEqual(out, "1 lines withheld")
        self.assertEqual(leaks_of(out, [B64_22]), [])

    def test_space_separated_hex_is_withheld_as_a_whole_line(self):
        out = threenode.render_journal("sync: DENY pull from b: " + HEX_64_SPACE)
        self.assertEqual(out, "1 lines withheld")
        self.assertEqual(leaks_of(out, ["sync: DENY pull from b: " + HEX_64_SPACE]), [])

    def test_a_pem_boundary_is_withheld(self):
        self.assertIsNone(threenode.render_journal_line(PEM))

    def test_a_named_secret_and_an_nv_index_are_withheld(self):
        for line in ("sync: DENY pull from b: key=", "sync: DENY pull from b: token", "0x81000001", TCTI,
                     "REFUSED: tcti '" + TCTI + "' is a test fixture's TPM, which no unit's DevicePolicy constrains",
                     "REFUSED: client_cidrs: " + CIDR + " is not an IPv4 network",
                     "REFUSED: time.nts names " + HOSTNAME + " by host name and outbound has no dns entry"):
            with self.subTest(line=line[:40]):
                self.assertIsNone(threenode.render_journal_line(line))


class WithheldCount(unittest.TestCase):
    """The withheld count is right, and the rendered lines and the count do not interleave wrongly."""

    def test_a_mixed_tail_counts_only_the_withheld_lines(self):
        text = "sync: applied epoch 2 from b (held 1 before)\n" + B64_22 + "\n" + HEX_64_SPACE + \
            "\nMain process exited, code=exited, status=1/FAILURE"
        out = threenode.render_journal(text).splitlines()
        self.assertEqual(out, ["sync: applied epoch 2 from b (held 1 before)",
                               "Main process exited, code=exited, status=1/FAILURE",
                               "2 lines withheld"])

    def test_an_entirely_withheld_tail_still_counts(self):
        out = threenode.render_journal(B64_22 + "\n" + TCTI + "\n" + IPV6)
        self.assertEqual(out, "3 lines withheld")

    def test_a_fully_rendered_tail_still_ends_with_the_count(self):
        out = threenode.render_journal("sync: applied epoch 2 from b (held 1 before)\n"
                                       "Main process exited, code=exited, status=1/FAILURE")
        self.assertEqual(out.splitlines(), ["sync: applied epoch 2 from b (held 1 before)",
                                            "Main process exited, code=exited, status=1/FAILURE",
                                            "0 lines withheld"])

    def test_an_empty_tail_renders_empty(self):
        self.assertEqual(threenode.render_journal(""), "")


class UnitStateValues(unittest.TestCase):
    """The unit-state part keeps its fixed property list, and each value passes the fixed-vocabulary rule."""

    def test_a_state_value_outside_its_enumeration_is_not_shown(self):
        for good in ("active", "inactive", "failed", "activating", "deactivating", "1234", ""):
            with self.subTest(good=good):
                self.assertTrue(threenode._state_value_ok(good))
        for bad in ("deadbeefcafebabe", "/tmp/e2e3/a", "swtpm:socket", "A" * 32):
            with self.subTest(bad=bad[:16]):
                self.assertFalse(threenode._state_value_ok(bad))

    def test_the_unit_state_has_only_the_fixed_properties_and_checked_values(self):
        self.assertEqual(threenode.SYNC_STATE_PROPS,
                         ("ActiveState", "SubState", "Result", "NRestarts", "ExecMainStatus", "ExecMainCode",
                          "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic", "MainPID", "InvocationID"))
        cluster = threenode.Cluster.__new__(threenode.Cluster)
        cluster.nodes = {"a": object()}

        def fake_sh(*argv, **kw):
            # an InvocationID that is a long hash (outside the vocabulary): dropped; a MainPID that is digits: kept
            return SimpleNamespace(stdout="ActiveState=active\nMainPID=1234\nInvocationID=%s\n" % ("a" * 32))

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            state = threenode._sync_unit_state("e2e3-a-sync")
        self.assertEqual(state, {"ActiveState": "active", "MainPID": "1234"})
        self.assertNotIn("InvocationID", state)          # a value outside the vocabulary is withheld, not shown


class VerdictUnchanged(unittest.TestCase):
    """the verdict (each check's PASS/FAIL and the exit status) is identical with and without the diagnostics.

    The exit status is proven from the SCRIPT'S OWN source (its AST): `main()` must still `return 1 if failed else 0`,
    and its finally must be exactly the teardown, which runs the diagnostics hook once behind a `failed > 0` guard
    and PRINTS IT BEFORE cluster.close() — so the hook never changes any count and a close that raises cannot lose
    the diagnostic."""

    @classmethod
    def setUpClass(cls):
        tree = ast.parse(SOURCE.read_text(), str(SOURCE))
        cls.main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        cls.teardown = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_teardown")
        # the teardown's body is one try: the diagnostics in its body, the close and removal in its finally
        (cls.teardown_try,) = [n for n in cls.teardown.body if isinstance(n, ast.Try)]
        cls.finally_body = next(b.finalbody for b in cls.main.body if isinstance(b, ast.Try) and b.finalbody)
        cls.final_return = next(s for s in cls.main.body if isinstance(s, ast.Return) and isinstance(s.value, ast.IfExp))
        cls.expected_return = ast.parse("1 if failed else 0", mode="eval").body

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
        else:
            cluster = SimpleNamespace()
            cluster.sync_diagnostics = lambda lines: "not a mapping" if mode == "string" else None
        return cluster

    def test_main_still_returns_one_if_failed_else_zero(self):
        self.assertEqual(self.verdict(0), 0)
        self.assertEqual(self.verdict(1), 1)
        self.assertEqual(self.verdict(5), 1)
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
        expected_guard = ast.parse("failed > 0", mode="eval").body
        diag_ifs = [n for n in self.teardown_try.body if isinstance(n, ast.If) and ast.dump(n.test) == ast.dump(expected_guard)]
        self.assertEqual(len(diag_ifs), 1)
        (guard,) = diag_ifs
        body = guard.body
        self.assertEqual(len(body), 1)
        self.assertIsInstance(body[0], ast.Assign)
        self.assertEqual(len(body[0].targets), 1)
        self.assertIsInstance(body[0].value, ast.Call)
        self.assertIsInstance(body[0].value.func, ast.Name)
        self.assertEqual(body[0].value.func.id, "diagnostics")

    def test_the_hook_is_captured_and_printed_before_cluster_close(self):
        # the guard and the print are in the try's body and the close is in its finally, so both come before the close,
        # and the teardown holds nothing else that could run first
        self.assertEqual(len(self.teardown.body), 2)                  # the docstring, then the try
        body, final = self.teardown_try.body, self.teardown_try.finalbody
        self.assertEqual(self.teardown_try.handlers, [])
        expected_guard = ast.parse("failed > 0", mode="eval").body
        guard_i = [i for i, s in enumerate(body) if isinstance(s, ast.If) and ast.dump(s.test) == ast.dump(expected_guard)]
        print_i = [i for i, s in enumerate(body)
                   if isinstance(s, ast.If) and ast.dump(s.test) == ast.dump(ast.parse("diag", mode="eval").body)]
        close_i = [i for i, s in enumerate(final)
                   if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
                   and isinstance(s.value.func, ast.Attribute) and s.value.func.attr == "close"
                   and isinstance(s.value.func.value, ast.Name) and s.value.func.value.id == "cluster"]
        self.assertEqual((len(guard_i), len(print_i), len(close_i)), (1, 1, 1))
        self.assertEqual(close_i[0], 0)                               # the close is the finally's first statement
        printed = [a for s in body[print_i[0]].body
                   if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
                   and isinstance(s.value.func, ast.Name) and s.value.func.id == "print"
                   for a in s.value.args]
        self.assertTrue(any(isinstance(a, ast.Name) and a.id == "diag" for a in printed))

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
                self.assertEqual(events.count("diagnostics"), expected)
                self.assertEqual(events, ["diagnostics", "close"] if failed else ["close"])
        theft.passed, theft.failed = 0, 0

    def test_an_interrupt_during_the_diagnostics_still_tears_down_and_then_propagates(self):
        # Ctrl-C while a diagnostic subprocess waits raises KeyboardInterrupt, which no `except Exception` catches: the
        # cluster's namespaces and the work directory must still go (the next run refuses leftovers), and the
        # interrupt must still reach the caller afterwards
        events = []

        class cluster:
            def sync_diagnostics(self, lines):
                events.append("diagnostics")
                raise KeyboardInterrupt

            def close(self):
                events.append("close")

        theft.passed, theft.failed = 3, 1
        try:
            with unittest.mock.patch.object(theft, "sh", side_effect=lambda *args, **kwargs: events.append("rm")):
                with self.assertRaises(KeyboardInterrupt):
                    theft._teardown(cluster(), "/tmp/three-node-test")
        finally:
            theft.passed, theft.failed = 0, 0
        self.assertEqual(events, ["diagnostics", "close", "rm"])

    def test_a_misbehaving_hook_never_changes_the_verdict_or_the_counts(self):
        for mode in ("works", "raises", "string", "none"):
            for failed in (0, 1, 2):
                with self.subTest(mode=mode, failed=failed):
                    cluster = self.fake_cluster(mode)
                    theft.passed, theft.failed = 10, failed
                    before = (theft.passed, theft.failed)
                    reported = theft.diagnostics(cluster)     # must not raise, whatever the hook does
                    after = (theft.passed, theft.failed)
                    self.assertEqual(before, after)
                    self.assertIsInstance(reported, str)
        theft.passed, theft.failed = 0, 0

    def test_a_working_hook_reports_each_node_without_touching_the_verdict(self):
        cluster = self.fake_cluster("works")
        theft.passed, theft.failed = 1, 1
        reported = theft.diagnostics(cluster)
        self.assertIn("a regalia-sync", reported)
        self.assertIn("ActiveState=inactive", reported)
        self.assertIn("sync: DENY pull from b: x", reported)      # the node's journal block is printed, verbatim, by name
        self.assertEqual((theft.passed, theft.failed), (1, 1))
        self.assertEqual(self.verdict(theft.failed), 1)
        theft.passed, theft.failed = 0, 0

    def test_a_node_that_could_not_be_read_is_shown_by_name_with_its_others_standing(self):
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

    def test_the_unavailable_line_carries_the_exception_type_and_nothing_of_its_text(self):
        # a journal byte that is not UTF-8 makes subprocess's text decode raise, and that exception's own text holds the
        # byte's value and offset: the line names the type only, so nothing of a withheld line reaches the log
        decode = UnicodeDecodeError("utf-8", b"ab\x9c", 2, 3, "invalid start byte")
        for error in (decode, KeyError("a value from the journal"), RuntimeError("stdout: a value from the journal")):
            with self.subTest(error=type(error).__name__):
                cluster = SimpleNamespace(sync_diagnostics=lambda lines, error=error: (_ for _ in ()).throw(error))
                self.assertEqual(theft.diagnostics(cluster), "diagnostics unavailable: %s" % type(error).__name__)
        garbage = SimpleNamespace(sync_diagnostics=lambda lines: {"a": {"state": {}, "journal": ""}, "b": "a value from the journal"})
        self.assertEqual(theft.diagnostics(garbage), "diagnostics unavailable: TypeError")

    def test_garbage_from_the_hook_is_reported_as_unavailable_not_raised(self):
        for mode in ("string", "none"):
            with self.subTest(mode=mode):
                self.assertTrue(theft.diagnostics(self.fake_cluster(mode)).startswith("diagnostics unavailable: "))


class TheCalls(unittest.TestCase):
    """the real journalctl and systemctl-show argv, a 30 s timeout on each, per-node isolation."""

    def cluster(self, journal_text=None):
        cluster = threenode.Cluster.__new__(threenode.Cluster)
        cluster.nodes = {"a": object(), "b": object(), "c": object()}
        if journal_text is not None:
            cluster.journal = lambda name, service, lines, timeout=None, check=False: journal_text
        return cluster

    def test_it_reads_the_fixed_property_list_for_each_nodes_sync_unit(self):
        calls = []

        def fake_sh(*argv, **kw):
            calls.append((list(argv), dict(kw)))
            return SimpleNamespace(stdout="ActiveState=inactive\nSubState=failed\nResult=exit-code\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster("sync: DENY pull from b: a is REVOKED_STOLEN under epoch 2").sync_diagnostics(40)
        self.assertEqual(sorted(info), ["a", "b", "c"])
        shows = [c for c in calls if c[0][0] == "systemctl" and c[0][1] == "show"]
        self.assertEqual(len(shows), 3)
        self.assertEqual([c[0][2] for c in shows], ["e2e3-a-sync", "e2e3-b-sync", "e2e3-c-sync"])
        for argv, _kw in shows:
            self.assertEqual(argv, ["systemctl", "show", argv[2], "-p", ",".join(threenode.SYNC_STATE_PROPS)])
        self.assertEqual(info["a"]["state"], {"ActiveState": "inactive", "SubState": "failed", "Result": "exit-code"})

    def test_the_journalctl_argv_is_the_real_call(self):
        calls = []

        def fake_sh(*argv, **kw):
            calls.append((list(argv), dict(kw)))
            return SimpleNamespace(stdout="")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            self.cluster(None).journal("a", "sync")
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
        for argv, kw in calls:
            self.assertEqual(kw.get("timeout"), 30, " ".join(argv))

    def test_a_journalctl_that_does_not_answer_ends_as_unavailable_for_that_node(self):
        def fake_sh(*argv, **kw):
            if argv[0] == "journalctl" and argv[2] == "e2e3-b-sync":
                raise subprocess.TimeoutExpired(cmd=list(argv), timeout=kw["timeout"])
            return SimpleNamespace(stdout="ActiveState=active\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster(None).sync_diagnostics(40)
        self.assertTrue(info["b"]["journal"].startswith("diagnostics unavailable: TimeoutExpired"))
        self.assertEqual(info["b"]["state"], {"ActiveState": "active"})
        self.assertEqual(info["a"]["journal"], "1 lines withheld")   # its show answered; its journal is one non-template line

    def test_a_failed_journalctl_shows_its_type_only_and_the_others_still_render(self):
        # through the real sh, whose RuntimeError quotes the command's stdout and stderr: a exits non-zero, b does not
        # answer, c succeeds and renders as before. Unchecked, a's output would be rendered as if the read had worked.
        secrets = (HEX_64, "PASSWORD=hunter2")
        said = "\n".join(secrets)

        def fake_run(argv, **kw):
            if argv[0] == "systemctl":
                return SimpleNamespace(returncode=0, stdout="ActiveState=active\n", stderr="")
            if argv[2] == "e2e3-a-sync":
                return SimpleNamespace(returncode=1, stdout=said, stderr=said)
            if argv[2] == "e2e3-b-sync":
                raise subprocess.TimeoutExpired(cmd=argv, timeout=kw["timeout"], output=said, stderr=said)
            return SimpleNamespace(returncode=0, stdout="sync: applied epoch 2 from b (held 1 before)\n" + HEX_64, stderr="")

        out = io.StringIO()
        with unittest.mock.patch.object(threenode.subprocess, "run", fake_run), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            info = self.cluster(None).sync_diagnostics(40)
            reported = theft.diagnostics(self.cluster(None))
        self.assertEqual({name: node["journal"] for name, node in info.items()},
                         {"a": "diagnostics unavailable: RuntimeError",
                          "b": "diagnostics unavailable: TimeoutExpired",
                          "c": "sync: applied epoch 2 from b (held 1 before)\n1 lines withheld"})
        self.assertIn("diagnostics unavailable: RuntimeError", reported)
        self.assertEqual(out.getvalue(), "")                         # returned, and nothing printed on the way
        self.assertEqual(leaks_of(reported + repr(info), secrets), [])

    def test_a_journalctl_that_fails_with_stderr_only_is_not_an_empty_tail(self):
        def fake_run(argv, **kw):
            if argv[0] == "systemctl":
                return SimpleNamespace(returncode=0, stdout="ActiveState=active\n", stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="PASSWORD=hunter2")

        with unittest.mock.patch.object(threenode.subprocess, "run", fake_run):
            info = self.cluster(None).sync_diagnostics(40)
        for name in ("a", "b", "c"):
            self.assertEqual(info[name], {"state": {"ActiveState": "active"},
                                          "journal": "diagnostics unavailable: RuntimeError"})

    def test_the_diagnostic_journal_read_is_checked(self):
        calls = []

        def fake_sh(*argv, **kw):
            calls.append((argv[0], kw))
            return SimpleNamespace(stdout="")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            self.cluster(None).sync_diagnostics(40)
        self.assertEqual([kw for command, kw in calls if command == "journalctl"], [{"check": True, "timeout": 30}] * 3)

    def test_one_node_failing_keeps_the_others_output(self):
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
        self.assertEqual(info["a"]["journal"], "1 lines withheld")

    def test_any_exception_on_one_node_costs_that_node_only_and_prints_its_type_only(self):
        # a decode error is a ValueError, not a timeout or an OSError: it too stays with the node it happened on
        def fake_sh(*argv, **kw):
            if argv[0] == "journalctl" and argv[2] == "e2e3-b-sync":
                raise UnicodeDecodeError("utf-8", b"ab\x9c", 2, 3, "invalid start byte")
            if argv[0] == "systemctl" and "e2e3-c-sync" in argv:
                raise ValueError("a value from the journal")
            return SimpleNamespace(stdout="ActiveState=active\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster(None).sync_diagnostics(40)
        self.assertEqual(info["b"]["journal"], "diagnostics unavailable: UnicodeDecodeError")
        self.assertEqual(info["b"]["state"], {"ActiveState": "active"})
        self.assertIsNone(info["c"]["state"])
        self.assertEqual(info["c"]["journal"], "1 lines withheld")
        self.assertEqual(info["a"]["state"], {"ActiveState": "active"})
        self.assertEqual(info["a"]["journal"], "1 lines withheld")

    def test_a_state_read_that_fails_is_shown_as_unavailable_but_the_journal_still_reads(self):
        def fake_sh(*argv, **kw):
            if argv[0] == "systemctl" and argv[2] == "e2e3-a-sync":
                raise OSError("no such unit")
            return SimpleNamespace(stdout="ActiveState=active\n")

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            info = self.cluster(None).sync_diagnostics(40)
        self.assertEqual(info["a"]["state"], None)
        self.assertEqual(info["a"]["journal"], "1 lines withheld")
        self.assertEqual(info["b"]["state"], {"ActiveState": "active"})

    def test_the_journal_tail_is_bounded_and_rendered(self):
        journal = "Main process exited, code=exited, status=1/FAILURE\n-----BEGIN PRIVATE KEY-----\n"
        with unittest.mock.patch.object(threenode, "sh", lambda *a, **k: SimpleNamespace(stdout="ActiveState=active\n")):
            info = self.cluster(journal).sync_diagnostics(40)
        self.assertEqual(info["a"]["journal"],
                         "Main process exited, code=exited, status=1/FAILURE\n1 lines withheld")


if __name__ == "__main__":
    unittest.main()
