"""e2e/three-node-theft.py (regalia-kms-9g5j): the two failure paths the fixed-vocabulary PR (regalia-kms-mxx9)
left printing raw content, now tightened to the same rule (a journal line is shown only as a known template
re-rendered from itself, or withheld and counted; an exception's own text is never shown, only its type name):

  * PATH 1, the lease check: its detail (shown by ok() on failure) was a raw slice of the node's admission journal,
    which holds the service's own refusal and audit-warning lines (free-form reasons) as well as systemd's
    lifecycle lines for the unit. The detail is now the journal rendered through threenode.render_journal.
  * PATH 2, the scenario raising: the handler printed the last 1500 characters of the full traceback (an exception
    whose message quotes a journal holds that journal's bytes in its message) and then every node's raw sync and
    admission journals (a non-UTF-8 byte in a journal raised out of the handler itself). The handler now says the
    stack's frames only (file, line, function, from traceback.extract_tb) and the exception's type name, renders
    each node's journals through render_journal, and cannot raise: a journal that cannot be read or decoded shows
    "diagnostics unavailable: <type name>" for that node only, as sync_diagnostics does. A journalctl that exits
    non-zero, or does not answer within 30 s, is a journal that cannot be read: it shows the same marker.
  * PATH 2, the heartbeat block: the handler's heartbeat-events print copied each trail event's fields verbatim
    (Cluster.beat_events), and an event's "reason" carries a peer's free-form refusal verbatim — the same text the
    journal vocabulary withholds by design. The handler now renders the events through threenode.render_beat_events:
    per node, each event only as one of the fixed templates (event and outcome from the fixed tuples the code
    writes, epoch and sequence as bounded non-negative ints, subject as a known node name); an unknown event is
    withheld as a whole, and every "reason" is counted ("<N> reasons withheld"), never shown.

The verdict is unchanged: the scenario's exception still adds exactly one failed check, and the exit status is
still the failed count (proven again from the script's own source, as the mxx9 suite does).

These tests run rootless. They fail on the code before this change: the old handler had no _scenario_failure at
all (an AttributeError wherever it is named), the old detail was the raw journal slice (the wiring test fails),
the old vocabulary had no admission unit (its systemd lines are withheld where a rendered one is expected), and
the old heartbeat print was Cluster.beat_events verbatim (an unknown event is not withheld, a bool epoch is
printed, and one unreadable trail loses every node's events — the HeartbeatVocabulary tests expect the opposite).

Admission service lines, checked against deploy/baremetal/admission.py and deploy/baremetal/node.py: the
service's own stderr lines (its AUDIT warnings, its "renewal failed" reasons, node.py's "REFUSED: <refusal>")
are all free-form refusals, so they match no template and are WITHHELD by design; the only lines the admission
journal holds that the vocabulary renders are systemd's lifecycle lines for its unit — which is exactly what
this file's fixed-vocabulary tests pin (the unit prefix, the exit and job lines for an admission unit)."""
import ast
import contextlib
import importlib.util
import inspect
import io
import pathlib
import subprocess
import sys
import unittest
import unittest.mock
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "e2e" / "lib"))
import threenode  # noqa: E402

SOURCE = ROOT / "e2e" / "three-node-theft.py"
spec = importlib.util.spec_from_file_location("three_node_theft_fixture", SOURCE)
theft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(theft)

# Adversarial lines, each a realistic shape a journal could carry: key material (a 64-char base64 run, a
# 64-char hex run), a PEM boundary, and a path. A leak is any length-6 substring of one of them in the output
# (as in the mxx9 suite): empty means nothing of length >= 6 of any of them appears. The path and the message
# words are chosen so that none of their 6-char windows collides with a fixed-vocabulary line, the frames' own
# file path, or the test's own file name (a shared window would be read as a leak of a legitimately rendered
# line).
B64_64 = "QUJD" * 16                                # 64 chars, a base64 run
HEX_64 = "a1" * 32                                  # 64 hex chars
PEM = "-----BEGIN PRIVATE KEY-----"
PATH = "/var/lib/kms-keys/operator.pem"
ADVERSARIAL = (B64_64, HEX_64, PEM, PATH)

# Fixed-vocabulary lines that must still render: one of the sync service's own (its RoundLog) and systemd's
# lifecycle lines for the ADMISSION unit (the unit prefix is an admission unit: the vocabulary's new part). The
# unit prefix is consumed by the template (not a capture), so a prefixed line renders from the template's fixed
# format: FIXED_ADMISSION is the journal's line, FIXED_ADMISSION_RENDERED what the output holds.
FIXED_SYNC = "sync: applied epoch 2 from b (held 1 before)"
FIXED_ADMISSION = "e2e3-a-admission.service: Main process exited, code=exited, status=1/FAILURE"
FIXED_ADMISSION_RENDERED = "Main process exited, code=exited, status=1/FAILURE"


def leaks_of(output, lines):
    """Every (window, line) where a length-6 substring of `line` appears in `output` — proof a withheld line leaked."""
    return [(line[i:i + 6], line)
            for line in lines
            for i in range(len(line) - 5)
            if line[i:i + 6] in output]


def an_error(message="a step failed"):
    """A RuntimeError carrying `message` and its own traceback (this file's frames)."""
    try:
        raise RuntimeError(message)
    except RuntimeError as caught:
        return caught


class FailureCluster:
    """A cluster for the failure handler: a journal per (node, service) — a str to return, or an Exception to
    raise (a read that fails, or a decode of a byte that is not valid UTF-8) — and per-node trail overrides for the
    heartbeat block: a list to return as that node's `trail`, or an Exception to raise. `nodes` is the keys: the
    handler prints a block for each, whatever its journal does."""

    def __init__(self, journals, beat="", trails=None):
        self.journals = journals
        self.beat = beat
        self.trails = trails or {}
        self.nodes = {name: object() for name, _ in journals}

    def journal(self, name, service, lines=40, timeout=None, *, check=False):
        value = self.journals[(name, service)]
        if isinstance(value, Exception):
            raise value
        return value

    def trail(self, name):
        """The node's sync trail (the source Cluster.beat_events reads, on the real cluster): a per-node override
        (a list to return, an Exception to raise), else empty."""
        value = self.trails.get(name)
        if isinstance(value, Exception):
            raise value
        return value or []

    def beat_events(self, names, last=8):
        """As the real Cluster.beat_events: each node's beat-prefixed trail events, read from that node's trail
        (which is what a per-node read failure raises from). `self.beat`, when set to an Exception, stands in for a
        beat_events read that cannot be made at all (the old handler's failure mode); when set to a mapping, it is
        returned as-is — the raw beat_events output the old handler printed verbatim, which is what the
        HeartbeatVocabulary tests feed the renderer to prove it withholds the free fields."""
        if self.beat != "":
            if isinstance(self.beat, Exception):
                raise self.beat
            return self.beat
        keep = ("event", "outcome", "epoch", "sequence", "subject", "reason")
        return {n: [{k: e.get(k) for k in keep if k in e} for e in self.trail(n)
                    if str(e.get("event", "")).startswith(("beat", "sync-beat", "owner-beat"))][-last:]
                for n in names}


def standard_cluster():
    """The handler's usual test cluster: four nodes-services, mixing adversarial and fixed-vocabulary lines."""
    return FailureCluster({
        ("a", "sync"): B64_64 + "\n" + HEX_64 + "\n" + FIXED_SYNC + "\n" + PEM,
        ("a", "admission"): FIXED_ADMISSION + "\n" + PATH,
        ("b", "sync"): "Main process exited, code=exited, status=1/FAILURE",
        ("b", "admission"): HEX_64,
    })


def run_handler(failure, cluster):
    """theft._scenario_failure with stdout captured: what the public log would hold after the scenario raised.
    A raise out of the handler propagates here, which is how a handler that cannot hold a bad journal is tested."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        theft._scenario_failure(failure, cluster)
    return out.getvalue()


class PathOneTheLeaseCheck(unittest.TestCase):
    """The lease check's detail: the admission journal through the fixed vocabulary, not a raw slice."""

    def test_the_admission_units_are_in_the_fixed_vocabulary(self):
        # the admission unit's name is a fixed-vocabulary value (the unit prefix, the job line), as the sync unit's is
        for unit in ("e2e3-a-sync", "e2e3-a-admission", "e2e3-c-admission"):
            with self.subTest(unit=unit):
                self.assertTrue(threenode._journal_value_ok(unit))
        self.assertNotIn("e2e3-d-admission", threenode._FIXED_JOURNAL_VALUES)   # a node that is not one of the three

    def test_the_admission_unit_systemd_lines_render(self):
        # systemd's lifecycle lines for the admission unit: the only admission-journal lines the vocabulary renders
        # (the service's own lines are free-form refusals: withheld, as the sync's are). The unit prefix is consumed
        # by the template (it is not a capture), so a prefixed line renders from the template's fixed format, and a
        # line with no prefix renders as itself; the job line's unit IS a capture, and re-renders in place.
        self.assertEqual(threenode.render_journal_line(FIXED_ADMISSION), "Main process exited, code=exited, status=1/FAILURE")
        self.assertEqual(threenode.render_journal_line("e2e3-b-sync.service: Main process exited, code=exited, "
                                                       "status=1/FAILURE"),
                         "Main process exited, code=exited, status=1/FAILURE")
        for line in ("Main process exited, code=killed, signal=TERM",
                     "Job for e2e3-b-admission.service timed out.",
                     "Job for e2e3-c-admission.service failed.",
                     "Scheduled restart job, restart counter is at 2."):
            with self.subTest(line=line[:48]):
                self.assertEqual(threenode.render_journal_line(line), line)

    def test_the_admission_service_own_lines_are_withheld(self):
        # admission.py's stderr lines carry free-form reasons (its AUDIT warnings, a renewal failure, node.py's
        # REFUSED): they name what happened in the journal's own words, so they are counted, never shown
        for line in ("regalia-admission: AUDIT: this node stopped serving (%s) and the admission trail did not take it: %s"
                     % (PATH, B64_64),
                     "regalia-admission: the lapse watcher failed: " + B64_64,
                     "REFUSED: " + PEM,
                     "REFUSED: " + PATH):
            with self.subTest(line=line[:48]):
                self.assertIsNone(threenode.render_journal_line(line))

    def test_the_admission_journal_renders_fixed_lines_and_counts_the_rest(self):
        text = FIXED_ADMISSION + "\n" + B64_64 + "\n" + HEX_64 + "\n" + PEM + "\n" + PATH
        out = threenode.render_journal(text)
        self.assertEqual(out.splitlines(), [FIXED_ADMISSION_RENDERED, "4 lines withheld"])
        self.assertEqual(leaks_of(out, ADVERSARIAL), [])

    def test_the_lease_check_detail_is_the_rendered_admission_journal(self):
        # the wiring: the lease check's detail (the third ok() argument) is threenode.render_journal applied to the
        # admission journal — the raw slice (the old detail) is not what ok() receives, so it cannot reach the log
        tree = ast.parse(SOURCE.read_text(), str(SOURCE))
        calls = [n for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "ok"
                 and len(n.args) == 3 and isinstance(n.args[1], ast.BinOp)
                 and isinstance(n.args[1].left, ast.Constant) and "holds a lease" in n.args[1].left.value]
        self.assertEqual(len(calls), 1)
        detail = calls[0].args[2]
        self.assertIsInstance(detail, ast.Call)
        self.assertIsInstance(detail.func, ast.Attribute)
        self.assertEqual(detail.func.attr, "render_journal")
        self.assertIsInstance(detail.func.value, ast.Name)
        self.assertEqual(detail.func.value.id, "threenode")
        tail = detail.args[0]
        self.assertIsInstance(tail, ast.Subscript)                             # [-400:], the bounded tail as before
        self.assertIsInstance(tail.value, ast.Call)
        self.assertIsInstance(tail.value.func, ast.Attribute)
        self.assertEqual(tail.value.func.attr, "journal")
        self.assertEqual([a.value for a in tail.value.args if isinstance(a, ast.Constant)], ["admission"])



class PathTwoTheScenarioRaising(unittest.TestCase):
    """The scenario's exception in the public log: the frames and the type only, the journals rendered, and a
    handler that cannot raise."""

    def test_the_adversarial_lines_do_not_reach_the_failure_output(self):
        theft.passed, theft.failed = 0, 0
        output = run_handler(an_error(), standard_cluster())
        self.assertEqual(leaks_of(output, ADVERSARIAL), [])
        for line in (FIXED_SYNC, FIXED_ADMISSION_RENDERED):
            self.assertIn(line, output)
        self.assertIn("3 lines withheld", output)                       # a's sync: three of its four lines withheld
        self.assertIn("1 lines withheld", output)                       # a's admission and b's admission: one each

    def test_the_exception_message_is_never_printed_and_the_frames_are(self):
        # the message holds a trail's worth of material: it is never shown. What is shown: the type name, and the
        # frames (file, line, function) — this test's own file is one of the frames that raised. (The message's words
        # are chosen to share no 6-char window with the rendered output: the leak detector counts every substring.)
        theft.passed, theft.failed = 0, 0
        message = "the trail said " + HEX_64 + " and the key is " + B64_64
        output = run_handler(an_error(message), standard_cluster())
        self.assertEqual(leaks_of(output, [message]), [])
        self.assertIn("RuntimeError", output)
        self.assertIn(pathlib.Path(__file__).name, output)               # the raising frame's file
        self.assertIn(" in ", output)                                    # the frames' "file:line in function" shape

    def test_a_non_utf8_byte_in_a_journal_does_not_escape_the_handler(self):
        # a raw journal read of a byte that is not valid UTF-8 raises out of the handler (and the exception's own
        # text holds the byte): the handler shows the type for that node only, and the byte never reaches the log
        theft.passed, theft.failed = 0, 0
        cluster = standard_cluster()
        cluster.journals[("b", "sync")] = UnicodeDecodeError("utf-8", b"ab\x9c", 2, 3, "invalid start byte")
        output = run_handler(an_error(), cluster)                        # a raise out of the handler would fail this
        self.assertIn("diagnostics unavailable: UnicodeDecodeError", output)
        self.assertNotIn("0x9c", output)
        for block in ("----- a sync", "----- a admission", "----- b admission"):
            self.assertIn(block, output)                                 # the other nodes' and services' blocks stand

    def test_a_journal_read_error_costs_that_node_only(self):
        theft.passed, theft.failed = 0, 0
        cluster = standard_cluster()
        cluster.journals[("b", "admission")] = OSError("no such unit")
        output = run_handler(an_error(), cluster)
        self.assertIn("diagnostics unavailable: OSError", output)
        self.assertIn(FIXED_SYNC, output)                                # a's sync still renders
        self.assertNotIn("no such unit", output)                         # the error's text, never

    def test_the_handler_prints_both_journals_for_every_node(self):
        theft.passed, theft.failed = 0, 0
        output = run_handler(an_error(), standard_cluster())
        for name in ("a", "b"):
            for service in ("sync", "admission"):
                self.assertIn("----- %s %s" % (name, service), output)
        self.assertIn("----- heartbeat events", output)

    def test_a_beat_events_read_that_fails_costs_only_its_type(self):
        theft.passed, theft.failed = 0, 0
        cluster = standard_cluster()
        cluster.beat = ValueError("the trail is unreadable at " + PATH)
        output = run_handler(an_error(), cluster)
        self.assertIn("unavailable: ValueError", output)
        self.assertNotIn(PATH, output)
        self.assertIn(FIXED_SYNC, output)


class AFailedJournalctl(unittest.TestCase):
    """The handler over the real Cluster.journal and the real sh, with subprocess.run faked: a journalctl that exits
    non-zero or does not answer is said ("diagnostics unavailable: <type name>"), not shown as an empty or a counted
    tail, and nothing it wrote reaches the output. These fail where journal() has no `check` and the handler's read
    has no timeout: the failed read is rendered as if it had worked."""

    SECRETS = (HEX_64, "PASSWORD=hunter2")
    SERVICES = [(name, service) for name in ("a", "b") for service in ("sync", "admission")]

    def cluster(self):
        cluster = threenode.Cluster.__new__(threenode.Cluster)
        cluster.nodes = {"a": object(), "b": object()}
        cluster.trail = lambda name: []
        return cluster

    def handler_output(self, fake_run):
        """Everything the handler writes, to stdout or stderr, with subprocess.run replaced by `fake_run`."""
        out = io.StringIO()
        theft.passed, theft.failed = 0, 0
        try:
            with unittest.mock.patch.object(threenode.subprocess, "run", fake_run), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                theft._scenario_failure(an_error(), self.cluster())
        finally:
            theft.passed, theft.failed = 0, 0
        return out.getvalue()

    def assert_only_the_marker(self, output, kind):
        for name, service in self.SERVICES:
            self.assertIn("----- %s %s\ndiagnostics unavailable: %s\n-----" % (name, service, kind), output)
        self.assertEqual(leaks_of(output, self.SECRETS), [])

    def test_a_journalctl_that_exits_non_zero_shows_the_type_only(self):
        said = "\n".join(self.SECRETS)

        def fake_run(argv, **kw):
            return SimpleNamespace(returncode=1, stdout=said, stderr=said)

        with unittest.mock.patch.object(threenode.subprocess, "run", fake_run):
            with self.assertRaises(RuntimeError) as raised:              # the premise: sh's error does quote the output
                threenode.sh("journalctl")
        for secret in self.SECRETS:
            self.assertIn(secret, str(raised.exception))
        self.assert_only_the_marker(self.handler_output(fake_run), "RuntimeError")

    def test_a_journalctl_that_fails_with_stderr_only_is_not_an_empty_tail(self):
        def fake_run(argv, **kw):
            return SimpleNamespace(returncode=1, stdout="", stderr="\n".join(self.SECRETS))

        self.assert_only_the_marker(self.handler_output(fake_run), "RuntimeError")

    def test_a_journalctl_that_does_not_answer_shows_the_type_only(self):
        said = "\n".join(self.SECRETS)

        def fake_run(argv, **kw):                                        # no timeout given: a KeyError, not a hang
            raise subprocess.TimeoutExpired(cmd=argv, timeout=kw["timeout"], output=said, stderr=said)

        self.assert_only_the_marker(self.handler_output(fake_run), "TimeoutExpired")

    def test_a_journalctl_that_succeeds_renders_as_before_from_a_checked_bounded_read(self):
        calls = []

        def fake_sh(*argv, **kw):
            calls.append((list(argv), kw))
            return SimpleNamespace(stdout=FIXED_SYNC + "\n" + HEX_64)

        with unittest.mock.patch.object(threenode, "sh", fake_sh):
            rendered = theft._rendered_journal(self.cluster(), "a", "sync")
        self.assertEqual(rendered, FIXED_SYNC + "\n1 lines withheld")
        self.assertEqual(calls, [(["journalctl", "-u", "e2e3-a-sync", "-n", "40", "--no-pager", "-o", "cat"],
                                  {"check": True, "timeout": 30})])

    def test_every_other_caller_keeps_the_unchecked_read(self):
        # the default is check=False, and only the two diagnostic reads pass `check`
        self.assertIs(inspect.signature(threenode.Cluster.journal).parameters["check"].default, False)

        def fake_run(argv, **kw):
            return SimpleNamespace(returncode=1, stdout="a partial tail", stderr="")

        with unittest.mock.patch.object(threenode.subprocess, "run", fake_run):
            self.assertEqual(self.cluster().journal("a", "esp-watch"), "a partial tail")
        checked = set()
        for path in sorted((ROOT / "e2e").rglob("*.py")):
            for function in ast.walk(ast.parse(path.read_text(), str(path))):
                if isinstance(function, ast.FunctionDef):
                    checked |= {(path.name, function.name) for call in ast.walk(function)
                                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                                and call.func.attr == "journal" and any(k.arg == "check" for k in call.keywords)}
        self.assertEqual(checked, {("three-node-theft.py", "_rendered_journal"), ("threenode.py", "sync_diagnostics")})


class HeartbeatVocabulary(unittest.TestCase):
    """The handler's heartbeat-events print through the fixed vocabulary (regalia-kms-9g5j's B1): the old print was
    Cluster.beat_events itself — every kept field copied verbatim, "reason" among them — and a beat event's "reason"
    is a peer's free-form refusal verbatim ("the source refused: <peer's text>"): the same text the journal
    vocabulary withholds by design. The handler now renders through threenode.render_beat_events, which reads and
    renders PER NODE (each node's trail under its own guard, so one unreadable trail costs that node only), each
    event only as a fixed template — event and outcome from the fixed tuples the code writes, epoch and sequence as
    bounded non-negative ints (a bool is not), subject as a known node name — an unknown event withheld as a whole,
    and every "reason" counted, never shown.

    These tests fail at the code before this change (18a7350a): there the handler's heartbeat print is
    Cluster.beat_events verbatim (a raw dict of trail events), so the reviewer's input event leaks its reason to
    the output, an unknown event is not withheld, a bool epoch is printed, and one unreadable trail (the old guard
    covering all nodes in one try) loses every node's events."""

    # The reviewer's input: a node's trail holding a beat event whose "reason" carries a peer's free-form refusal
    # verbatim — a base64 run inside it. A leak is any length-6 substring of that run in the output (as in the
    # mxx9 suite); every six-character window of it is asserted absent, not just the run as a whole.
    BEAT_B64 = "QUJDQUJDQUJDQUJDQUJDQQ"
    REVIEWER_INPUT = {"event": "beat-propose", "outcome": "DENY", "epoch": 2,
                      "reason": "no node co-signed sequence 5 (b: the source refused: %s)" % BEAT_B64}

    def test_the_reviewers_refusal_reason_never_reaches_the_output(self):
        # the reviewer's input event: "reason" carries a peer's refusal verbatim — never shown, counted. The event's
        # own event, outcome and epoch DO render, so a good event still renders. (Fails at 18a7350a: the old print is
        # the raw beat_events dict, reason included — QUJDQUJDQUJDQUJDQUJDQQ in the output.)
        cluster = standard_cluster()
        cluster.beat = {"a": [self.REVIEWER_INPUT]}
        output = run_handler(an_error(), cluster)
        for window in (self.BEAT_B64[i:i + 6] for i in range(len(self.BEAT_B64) - 5)):
            self.assertNotIn(window, output)
        self.assertNotIn("the source refused", output)                   # the refusal's own words: never
        self.assertIn("beat-propose", output)                            # the event renders: its own fields
        self.assertIn("DENY", output)
        self.assertIn("epoch=2", output)
        self.assertIn("----- a heartbeat events", output)
        self.assertIn("1 reasons withheld", output)
        self.assertIn(FIXED_SYNC, output)                                # the journals stand beside the heartbeat block

    def test_an_unknown_event_name_is_withheld_as_a_whole(self):
        # an event name no code path writes: withheld as a whole — its outcome, epoch, sequence and subject are shown
        # no more than its name (the check is over the fixed tuples, not over fields). (Fails at 18a7350a: the old
        # print is the raw event, every field included.)
        cluster = standard_cluster()
        cluster.beat = {"a": [{"event": "sync-beat", "outcome": "DENY", "epoch": 2, "sequence": 5, "subject": "b"}]}
        output = run_handler(an_error(), cluster)
        self.assertIn("----- a heartbeat events", output)
        self.assertIn("1 events withheld", output)
        self.assertNotIn("sync-beat", output)
        self.assertNotIn("sequence=5", output)
        self.assertNotIn("subject=b", output)

    def test_a_bool_epoch_is_not_printed(self):
        # a bool is an int subclass: "epoch": True is not a count, and is not printed (an event whose epoch is a bool
        # still renders for the rest — event, outcome, sequence — the check is on the count, not the event). (Fails at
        # 18a7350a: the old print copies every kept field verbatim, "epoch": True included — the bool's repr "True"
        # would be in the output.)
        cluster = standard_cluster()
        cluster.beat = {"a": [{"event": "beat-propose", "outcome": "ALLOW", "epoch": True, "sequence": 7}]}
        output = run_handler(an_error(), cluster)
        self.assertIn("beat-propose", output)                            # the event renders
        self.assertIn("ALLOW", output)
        self.assertIn("sequence=7", output)
        self.assertNotIn("True", output)                                 # the bool epoch: not printed (its repr is "True")

    def test_one_unreadable_trail_leaves_the_other_nodes_events(self):
        # each node's trail under its own guard: a trail that cannot be read shows "unavailable: <type name>" for that
        # node only, and the other nodes' events stand. (Fails at 18a7350a: the old guard covers all nodes in one try —
        # one unreadable trail loses every node's events.)
        cluster = standard_cluster()
        cluster.trails = {"a": [{"event": "beat-propose", "outcome": "DENY", "epoch": 2,
                                 "reason": "no node co-signed sequence 5"}],
                          "b": RuntimeError("the trail is unreadable at " + PATH)}
        output = run_handler(an_error(), cluster)
        self.assertIn("unavailable: RuntimeError", output)                # b's trail: the type only, its text never
        self.assertNotIn(PATH, output)
        self.assertIn("beat-propose", output)                             # a's event still renders
        self.assertIn("1 reasons withheld", output)


class VerdictOnThisPath(unittest.TestCase):
    """The scenario's exception still adds exactly one failed check, and the exit status is still the failed count."""

    @classmethod
    def setUpClass(cls):
        tree = ast.parse(SOURCE.read_text(), str(SOURCE))
        cls.main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")

    def _final_return(self):
        return next(s for s in self.main.body if isinstance(s, ast.Return) and isinstance(s.value, ast.IfExp))

    def _scenario_try(self):
        return next(t for t in self.main.body if isinstance(t, ast.Try) and t.finalbody)

    def test_the_exit_status_still_comes_from_the_failed_count(self):
        expected = ast.parse("1 if failed else 0", mode="eval").body
        self.assertEqual(ast.dump(self._final_return().value), ast.dump(expected))
        self.assertEqual(eval(compile(ast.Expression(self._final_return().value), "<theft>", "eval"), {}, {"failed": 0}), 0)
        self.assertEqual(eval(compile(ast.Expression(self._final_return().value), "<theft>", "eval"), {}, {"failed": 1}), 1)

    def test_the_scenario_except_says_the_failure_and_nothing_else(self):
        # the handler adds its one failed check through _scenario_failure, and the finally is the teardown (which
        # never changes the verdict): a misbehaving diagnostic cannot add or remove a failure
        (handler,) = self._scenario_try().handlers
        self.assertIsInstance(handler, ast.ExceptHandler)
        self.assertIsInstance(handler.type, ast.Name)
        self.assertEqual(handler.type.id, "Exception")
        self.assertEqual(len(handler.body), 1)
        call = handler.body[0]
        self.assertIsInstance(call, ast.Expr)
        self.assertIsInstance(call.value, ast.Call)
        self.assertIsInstance(call.value.func, ast.Name)
        self.assertEqual(call.value.func.id, "_scenario_failure")
        (final,) = self._scenario_try().finalbody
        self.assertIsInstance(final, ast.Expr)
        self.assertIsInstance(final.value, ast.Call)
        self.assertIsInstance(final.value.func, ast.Name)
        self.assertEqual(final.value.func.id, "_teardown")

    def test_a_failure_on_this_path_is_exactly_one_failed_check(self):
        # whatever the journals hold, the handler adds one FAIL and nothing else to the counts
        theft.passed, theft.failed = 3, 0
        out = run_handler(an_error(), standard_cluster())
        self.assertEqual((theft.passed, theft.failed), (3, 1))
        self.assertIn("FAIL", out)
        theft.passed, theft.failed = 0, 0


if __name__ == "__main__":
    unittest.main()
