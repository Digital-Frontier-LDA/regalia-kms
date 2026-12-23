"""e2e/lib/threenode.py Cluster.audit_complete's `trails` (#340, three-node-netns): a scenario that runs no admission
judges its sync and ESP-advance trails only, and each trail it names must still have been written. A unit test on a
Cluster with no machine behind it, so the rule is held here and not only by a scenario that needs a runner. And the
receipt's race (regalia-kms-7co): the shipper's head file may commit a line after the check read the collector's
stream, and the check must judge it against a FRESH read, not the stale one — with every real gap still failing, a
collector that holds none of the trail's lines included (the receipt's fresh re-read may never stand in for the
check's own read of the collector)."""
import datetime
import hashlib
import json
import os
import pathlib
import shutil
import ssl
import sys
import tempfile
import types
import unittest
import unittest.mock
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import threenode  # noqa: E402


class Subset(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        node = types.SimpleNamespace(dir=self.d, state=self.d / "state", admission=self.d / "admission", admission_log=self.d / "log-admission",
                                     log=self.d / "log")
        for p in (node.state, node.admission, node.admission_log, node.log):
            p.mkdir()
        self.cluster = object.__new__(threenode.Cluster)
        self.cluster.nodes = {"a": node}
        self.cluster.tool_trails = {}
        self.streams = {}
        self.cluster._ship_start = lambda name: None
        self.cluster.audit_stream = lambda name, trail: self.streams.get(trail, [])
        self.cluster.journal = lambda *a, **k: ""
        self.cluster._receipt_problem = lambda *a: None
        self.write("sync", node.state / "sync-audit.jsonl")
        self.write("esp-advances", node.log / "esp-advances.jsonl")    # admission: never written

    def write(self, trail, path):
        line = (json.dumps({"event": "x", "outcome": "ALLOW"}) + "\n").encode()
        path.write_bytes(line)
        self.streams[trail] = [{"sequence": 1, "previous_hash": threenode.Cluster.GENESIS, "hash": "h1",
                                "detail": {"line_sha256": hashlib.sha256(line).hexdigest()}}]

    def complete(self, **kw):
        with unittest.mock.patch.object(threenode, "until", lambda what, *a, **k: what()):
            return self.cluster.audit_complete(timeout=0, **kw)

    def test_all_trails_by_default_so_an_unwritten_admission_is_wrong(self):
        self.assertEqual(self.complete(), {("a", "admission"): "the trail was never written"})

    def test_a_subset_judges_only_its_trails(self):
        self.assertEqual(self.complete(trails=("sync", "esp-advances")), {})

    def test_a_trail_it_names_must_still_have_been_written(self):
        self.assertEqual(self.complete(trails=("sync", "admission")), {("a", "admission"): "the trail was never written"})

    def test_a_subset_still_judges_the_lines(self):
        self.streams["sync"] = []
        self.assertIn("1 trail lines, 0 in the collector", self.complete(trails=("sync",))[("a", "sync")])

    def test_an_iterator_is_read_once_and_still_judged(self):
        # CodeRabbit on #587: a set() of an iterator consumed it, so nothing was judged and {} came back
        self.streams["sync"] = []
        self.assertIn(("a", "sync"), self.complete(trails=iter(("sync",))))
        with self.assertRaisesRegex(ValueError, "each must be one of"):
            self.complete(trails=iter(()))

    def test_an_unknown_or_empty_subset_is_refused(self):
        for bad in ((), ("sync", "time"), ("nonsense",)):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "each must be one of sync, admission, esp-advances"):
                self.complete(trails=bad)


class ToolTrail(Subset):
    """ship_tool_trail (#340, three-node-reanchor): an operator tool's trail on one node, shipped and judged with its own."""

    def test_it_lives_in_the_node_s_log_directory_and_is_judged_for_that_node(self):
        path = self.cluster.ship_tool_trail("a", "reanchor")
        self.assertEqual(path, self.d / "tools" / "reanchor.jsonl")              # its own directory, not the ESP advance's log
        self.assertEqual(os.stat(path.parent).st_mode & 0o7777, 0o700)
        self.assertEqual(self.cluster._node_trails("a"), ["sync", "admission", "esp-advances", "reanchor"])
        self.assertEqual(self.complete(trails=("sync", "esp-advances")), {("a", "reanchor"): "the trail was never written"})
        self.write("reanchor", path)
        self.assertEqual(self.complete(trails=("sync", "esp-advances")), {})
        self.assertEqual(self.cluster._trail_group("reanchor"), "regalia-audit")
        self.assertEqual(self.cluster._trail_group("sync"), "regalia-audit-sync")

    def test_only_an_operator_tool_s_trail(self):
        for bad in ("sync", "esp-advances", "time", "nonsense"):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "not an operator tool's trail"):
                self.cluster.ship_tool_trail("a", bad)


class ReceiptFixture(unittest.TestCase):
    """The world the receipt's tests live in (regalia-kms-7co): a node whose trails are written and committed at a
    collector's stand-in — one line each, one signed event each (a real Ed25519 key over the collector's own
    preimage), the shipper's head file on disk — with only the two collector reads (audit_stream) and the receipt
    fetch (receipt) faked, and the shipper's head-file read (_head_text) wrapped so the order of its reads is
    recorded (self.read_order). No tests of its own: the world classes stage their own collectors on top of this,
    because a collector staged by one world must never be what another's test judges."""

    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        node = types.SimpleNamespace(dir=self.d, state=self.d / "state", admission=self.d / "admission", admission_log=self.d / "log-admission",
                                     log=self.d / "log")
        for p in (node.state, node.admission, node.admission_log, node.log):
            p.mkdir()
        self.cluster = object.__new__(threenode.Cluster)
        self.cluster.nodes = {"a": node}
        self.cluster.tool_trails = {}
        self.streams = {}
        self.cluster._ship_start = lambda name: None
        self.cluster.journal = lambda *a, **k: ""
        self.cluster.audit_stream = self.fake_audit_stream
        self.cluster.receipt = self.fake_receipt
        self.cluster.audit_dir = self.d / "audit"
        self.cluster.audit_dir.mkdir()
        (self.cluster.audit_dir / "heads").mkdir()
        self.key = Ed25519PrivateKey.generate()
        (self.cluster.audit_dir / "receipt.pub").write_bytes(
            self.key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        (self.cluster.audit_dir / "shipper.pem").write_bytes(self.shipper_cert())
        # one trail line and its one committed event per written trail: the world a test that needs more re-stages in
        # its own setUp
        self.lines = [json.dumps({"event": "x", "outcome": "ALLOW"}) + "\n"]
        self.sync_path = self.cluster.nodes["a"].state / "sync-audit.jsonl"
        self.sync_path.write_bytes(self.lines[0].encode())
        self.esp_path = self.cluster.nodes["a"].log / "esp-advances.jsonl"
        self.esp_path.write_bytes(self.lines[0].encode())
        self.stream = self.events(1)
        self.streams["sync"] = self.stream
        self.streams["esp-advances"] = self.stream
        self.stream_reads = []                                                 # staged reads of the collector's stream, in order
        self.read_order = []                                                   # every read of a collector stream or head file, in the order taken
        self.receipts = {}                                                     # sync positions the collector signed, as it holds them
        self.sign(1)
        self.write_head("a", "sync", 1)
        self.write_head("a", "esp-advances", 1)
        self.real_read_head = self.cluster._head_text                        # the check's head-file read (production's _head_text)
        self.cluster._head_text = self.recorded_read_head                     # wrapped, so the order of the reads is recorded

    def shipper_cert(self):
        # a self-signed certificate in the collector's own format (internal/audit.PKI.new): the SHA-256 of its DER is
        # the shipper identity every receipt names, and the check recomputes it from this very file
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "e2e3-a")])
        now = datetime.datetime.now(tz=datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1)).sign(self.key, None))
        return cert.public_bytes(serialization.Encoding.PEM)

    def events(self, count):
        # the collector's stream over the first `count` trail lines: each event chains to the one before (genesis for
        # the first) and names its line by its SHA-256, as internal/audit's commit appends it
        events, chain = [], threenode.Cluster.GENESIS
        for i in range(count):
            event = {"sequence": i + 1, "previous_hash": chain, "hash": "sha256:%064d" % i, "decision": "allow",
                     "detail": {"line_sha256": hashlib.sha256(self.lines[i].encode()).hexdigest()}}
            events.append(event)
            chain = event["hash"]
        return events

    def preimage(self, name, trail, event, line, chain):
        # internal/audit.ReceiptPreimage: the domain, the certificate's identity (recomputed from the same file the
        # check recomputes from), the site, the position, the event's hash, the line it names, the running chain
        identity = hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.cluster.audit_dir / "shipper.pem").read_text())).hexdigest()
        return "\n".join(["regalia.collector.receipt/v1", identity, "e2e3-%s.%s" % (name, trail), str(event["sequence"]),
                          event["hash"], event["detail"]["line_sha256"], chain]).encode()

    def receipt_preimage(self, name, trail, rcpt):
        # the preimage the check verifies a receipt's signature over, built from the receipt's OWN fields (what
        # internal/audit.ReceiptPreimage is, reconstructed from the receipt: _receipt_check does exactly this). So a
        # receipt signed over this verifies whatever its fields say, and the check proceeds to judge those fields.
        identity = hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.cluster.audit_dir / "shipper.pem").read_text())).hexdigest()
        return "\n".join(["regalia.collector.receipt/v1", identity, "e2e3-%s.%s" % (name, trail), str(rcpt["sequence"]),
                          rcpt["event_hash"], rcpt["line_sha256"], rcpt["line_chain"]]).encode()

    def chain(self, lines, up_to):
        # the running digest the collector signs (internal/audit.LineChain): each line by its SHA-256, the first from
        # all zeros
        digest = "0" * 64
        for line in lines[:up_to]:
            digest = hashlib.sha256(bytes.fromhex(digest) + hashlib.sha256(line.encode()).digest()).hexdigest()
        return digest

    def sign(self, position):
        # the collector's signed receipt at `position` of the sync stream, as internal/audit's handleReceipt signs it
        event = self.stream[position - 1]
        chain = self.chain(self.lines, position)
        self.receipts[position] = {"sequence": position, "event_hash": event["hash"], "line_sha256": event["detail"]["line_sha256"],
                                   "line_chain": chain,
                                   "signature": self.key.sign(self.preimage("a", "sync", event, self.lines[position - 1], chain)).hex()}
        return self.receipts[position]

    def write_head(self, name, trail, committed):
        # the shipper's head file, as cmd/regalia-audit-ship's writeHead writes it after its pass
        (self.cluster.audit_dir / "heads" / ("%s-%s.head.json" % (name, trail))).write_text(
            json.dumps({"identity": "x", "trail": trail, "stream": "e2e3-%s.%s" % (name, trail), "committed": committed, "archives": []}))

    def recorded_read_head(self, name, trail):
        # the head-file read, recorded in self.read_order: the check may re-read the collector's stream, but only
        # AFTER it has read the head file — the order the fix stands on
        self.read_order.append(("head", name, trail))
        return self.real_read_head(name, trail)

    def snapshot(self, count):
        # the trail's first `count` lines, as audit_complete's snapshot holds them: bytes, newline included
        return [line.encode() for line in self.lines[:count]]

    def fake_audit_stream(self, name, trail):
        # the collector's stream as the test staged it (self.streams); the sync trail spends the staged reads
        # (self.stream_reads, each what the collector held at that moment) first
        self.read_order.append(("stream", name, trail))                        # the order of the reads: held against the head file's
        if trail == "sync" and self.stream_reads:
            return self.stream_reads.pop(0)
        return self.streams.get(trail, [])

    def fake_receipt(self, name, trail, sequence):
        if type(sequence) is not int or sequence < 1:
            raise ValueError("a receipt's sequence is a non-negative int, not %r" % (sequence,))
        if trail != "sync":
            # the trail's staged events, and the receipt the collector would sign for the position
            events = self.streams.get(trail, [])
            if sequence > len(events):
                raise OSError("404: this collector holds no such position of your stream")
            event = events[sequence - 1]
            path = self.cluster._trail_path(name, trail)
            lines = [line.decode() for line in (path.read_bytes().splitlines(keepends=True) if path.exists() else [])]
            chain = self.chain(lines, sequence)
            return {"sequence": sequence, "event_hash": event["hash"], "line_sha256": event["detail"]["line_sha256"],
                    "line_chain": chain, "signature": self.key.sign(self.preimage(name, trail, event, lines[sequence - 1], chain)).hex()}
        if sequence not in self.receipts:
            raise OSError("404: this collector holds no such position of your stream")
        return self.receipts[sequence]

    def complete(self, **kw):
        with unittest.mock.patch.object(threenode, "until", lambda what, *a, **k: what()):
            return self.cluster.audit_complete(timeout=0, **kw)


class ReceiptRace(ReceiptFixture):
    """regalia-kms-7co: the shipper's head file may commit a line after audit_complete read the collector's stream,
    and the check used to compare that fresh number with the stale read (the three-node harnesses' "not between the
    snapshot's N-1 and the collector's N-1" with the head at N). This class drives _receipt_problem — the real code,
    with the real head-file read — with the real order: the check's stream read, then the head file the shipper wrote
    in between (its pass is: commit at the collector, then writeHead, cmd/regalia-audit-ship's loop). It stages its
    OWN collector (four lines, the fourth committed between the reads) and inherits no test from another world: a
    staged collector must never stand in for the one a test sets — the race's tests once ran against a collector
    staged by another class, whose signed events stood in for the empty collector the tests set, so a trail line the
    collector did not hold passed (the same error's later shadow: ReceiptsCaughtUp)."""

    def setUp(self):
        super().setUp()
        # four trail lines and their collector stream: the first three are what the check's stream read held, the
        # fourth is the line the shipper commits between the check's read and its head-file read.
        self.lines = [json.dumps({"event": "x", "outcome": "ALLOW", "at": i}) + "\n" for i in range(1, 5)]
        self.sync_path.write_bytes(b"".join(line.encode() for line in self.lines))
        self.stream = self.events(4)
        self.streams["sync"] = self.stream
        self.stream_reads = []
        self.receipts = {}
        self.read_order = []                                                  # the check's stream and head reads, in the order taken
        self.sign(3)
        self.sign(4)
        self.write_head("a", "sync", 4)

    def fresh_rewrite(self, prefix):
        # the fresh read the check takes: `prefix` (the committed events it now holds, possibly rewritten) followed
        # by the fourth event, the one committed between the two reads — what a collector that no longer begins with
        # what the check held would answer to the re-read
        self.stream_reads.append(list(prefix) + [self.stream[3]])

    def fresh_event(self, **changes):
        # the fourth line's event, as the collector commits it between the two reads
        event = {"sequence": 4, "previous_hash": self.stream[2]["hash"], "hash": "sha256:000003", "decision": "allow",
                 "detail": {"line_sha256": hashlib.sha256(self.lines[3].encode()).hexdigest()}}
        event.update(changes)
        return event

    def test_a_commit_between_the_two_reads_is_not_an_audit_gap(self):
        # the real race: the check's stream read held 3 events, and the shipper then committed line 4 and wrote its
        # head (4) — the harnesses' "the shipper's head file says N committed: not between the snapshot's N-1 and the
        # collector's N-1". Main compared the head with the stale read and failed although nothing is missing; the fix
        # re-reads the stream, after the head file, and judges the new line.
        self.stream_reads = [self.stream]                                      # the one read left to the check: the fresh one
        self.assertIsNone(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]))
        self.assertEqual(self.stream_reads, [])                                # the fresh read did happen, after the head file

    def test_a_head_ahead_of_the_fresh_stream_is_the_real_gap(self):
        # the collector really lacks the committed line: even the re-read holds 3, and the head says 4. The re-read
        # must not turn a gap into a pass.
        self.stream = self.events(3)
        self.streams["sync"] = self.stream
        self.receipts = {3: self.sign(3)}
        self.stream_reads = [self.stream]
        self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream),
                         "the shipper's head file says 4 committed: not between the snapshot's 3 and the collector's fresh read of 3")
        self.assertEqual(self.stream_reads, [])

    def test_a_head_behind_the_snapshot_fails_without_a_re_read(self):
        # a re-read only grows the stream and cannot save a head below the snapshot's end: it fails as read, with no
        # re-read at all. The no-re-read part is held by the staged fresh read: had the check re-read, it would have
        # spent it (a re-read before the head file is the mutant the order test catches, and this one catches the
        # spend itself).
        self.stream_reads.append(list(self.stream))
        for committed in (2, 0, None, "4", True):
            with self.subTest(committed):
                self.write_head("a", "sync", committed)
                self.assertIn("committed", self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]))
                self.assertEqual(self.stream_reads, [list(self.stream)])
        self.write_head("a", "sync", 0)
        self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]),
                         "the shipper's head file says 0 committed: below the snapshot's 3")
        self.assertEqual(self.stream_reads, [list(self.stream)])
        # each call read the head file once and NOTHING ELSE: the head below the snapshot fails as read, no re-read
        self.assertEqual(self.read_order, [("head", "a", "sync")] * 6)

    def test_a_sequence_held_as_true_or_a_float_is_not_the_position_s_integer(self):
        # Python's == folds true into 1 and 1.0 into 1, so the check of an event's position passed an event holding its
        # sequence as true (or 1.0): another JSON value, not the integer the position names. The check is strict on the
        # type, as the receipt's own read of a sequence is.
        for name, value in (("the first event's sequence held as true", True),
                            ("the first event's sequence held as 1.0", 1.0)):
            with self.subTest(name):
                self.stream[0] = dict(self.stream[0])
                self.stream[0]["sequence"] = value
                self.assertEqual(self.complete(trails=("sync",)),
                                 {("a", "sync"): "event 0 carries sequence %r" % value})

    def test_a_newly_re_read_line_is_judged_like_the_others(self):
        # the line the fresh read holds new is checked exactly like the others: a wrong sequence, a broken chain, or a
        # line the collector does not name by its SHA-256
        for bad, want in (({"sequence": 3}, "event 3 carries sequence 3"),
                          ({"previous_hash": "sha256:" + "f" * 64}, "event 3 does not chain to the one before"),
                          ({"detail": {"line_sha256": "0" * 64}}, "line 3: the collector holds another line")):
            with self.subTest(want):
                self.stream = self.stream[:3] + [self.fresh_event(**bad)]
                self.streams["sync"] = self.stream
                self.receipts = {3: self.sign(3)}
                self.stream_reads = [self.stream]
                self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]), want)
        # and each DENY a deny: the trail's fourth line is a DENY, so the collector must hold it as a deny
        self.lines[3] = json.dumps({"event": "x", "outcome": "DENY", "at": 4}) + "\n"
        self.sync_path.write_bytes(b"".join(line.encode() for line in self.lines))
        self.stream = self.events(4)
        self.streams["sync"] = self.stream
        self.receipts = {3: self.sign(3)}
        self.stream_reads = [self.stream]
        self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]),
                         "line 3 is a DENY the collector holds as 'allow'")

    def test_a_head_file_that_holds_committed_as_true_or_a_float_is_not_a_head(self):
        # isinstance(True, int) is True in Python, so the head file's type check admitted "committed": true and judged
        # it as the integer 1: at the one-line snapshot, the head held as true was the head at 1, and the check passed
        # it. Strict on the type, as the receipt's own read of a sequence is.
        self.receipts[1] = self.sign(1)
        for name, committed in (("committed held as true", True),
                                ("committed held as 1.0", 1.0)):
            with self.subTest(name):
                self.write_head("a", "sync", committed)
                self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(1), self.stream[:1]),
                                 "the shipper's head file says %r committed: below the snapshot's 1" % committed)

    def test_a_newly_re_read_commit_wants_the_collector_s_signature(self):
        # the head's position past the first read must carry the collector's signature, as the snapshot's end does: a
        # head the collector would not sign for is a gap, not a race
        for bad, want in (("a wrong signature", "the head receipt at 4 does not verify under the receipt key"),
                          ("no receipt at all", "no receipt for the head (404: this collector holds no such position of your stream)")):
            with self.subTest(bad):
                self.stream = self.stream[:3] + [self.fresh_event()]
                self.streams["sync"] = self.stream
                self.receipts = {3: self.sign(3), 4: self.sign(4)}
                if "wrong" in bad:
                    event = self.stream[3]
                    self.receipts[4] = {"sequence": 4, "event_hash": event["hash"], "line_sha256": event["detail"]["line_sha256"],
                                        "line_chain": self.chain(self.lines, 4),
                                        "signature": self.key.sign(self.preimage("a", "sync", event, self.lines[3], self.chain(self.lines, 4)) + b"tampered").hex()}
                else:
                    del self.receipts[4]
                self.stream_reads = [self.stream]
                self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]), want)

    def test_a_fresh_read_that_no_longer_begins_with_the_first_read_is_a_rewritten_stream(self):
        # the fix's fresh read is the first read's continuation: the collector's stream is append-only, so a re-read
        # that no longer begins with the first read holds a rewritten prefix, and the check must say so before it
        # judges anything on it. The prefix is judged as the collector returned it: every one of these rewrites was
        # a passing stream under a check that judged only the new events.
        rewritten = "the collector's fresh read no longer begins with the 3 events it held: it was rewritten"
        first = self.stream[:3]
        cases = []
        swapped = list(first); swapped[0], swapped[1] = swapped[1], swapped[0]     # the earlier events reordered
        cases.append(("the earlier events reordered", swapped))
        emptied = list(first); emptied[0] = {}                                     # an event replaced by nothing
        cases.append(("an event replaced by nothing", emptied))
        cases.append(("an event duplicated", [first[0], first[0], first[2]]))
        another = list(first); another[1] = dict(first[1])                         # an event naming another line
        another[1]["detail"] = {"line_sha256": hashlib.sha256(self.lines[0].encode()).hexdigest()}
        cases.append(("an event naming another line", another))
        flipped = list(first); flipped[0] = dict(first[0])                         # a decision changed, its hash left
        flipped[0]["decision"] = "deny"                                            # as it was: it still chains
        cases.append(("a decision changed, its hash left as it was", flipped))
        for name, prefix in cases:
            with self.subTest(name):
                self.fresh_rewrite(prefix)
                self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), first), rewritten)

    def test_a_fresh_read_that_holds_an_integer_field_as_true_or_a_float_is_rewritten(self):
        # Python's == folds true into 1 and 1.0 into 1, so the guard that the fresh read still begins with the first
        # read (a == of the DECODED events) passed a prefix holding the first event's "sequence" as true or 1.0: the
        # same event under ==, another line of the stream. The guard compares each event by its canonical JSON, where
        # true, 1 and 1.0 are three different things. An unchanged prefix must still pass: the commit-between-reads
        # test is that case, held as before.
        rewritten = "the collector's fresh read no longer begins with the 3 events it held: it was rewritten"
        first = self.stream[:3]
        for name, value in (("an earlier event's sequence held as true", True),
                            ("an earlier event's sequence held as 1.0", 1.0)):
            with self.subTest(name):
                prefix = list(first)
                prefix[0] = dict(first[0])
                prefix[0]["sequence"] = value
                self.fresh_rewrite(prefix)
                self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), first), rewritten)

    def test_the_fresh_read_comes_after_the_head_file(self):
        # the fix stands on the order of its two reads: the head file first, then the stream re-read — the only
        # reading the head may lawfully outgrow. A check that re-read the stream BEFORE the head file would still
        # pass every other test here, and it is the three-node race all over again.
        self.stream_reads.append(list(self.stream))
        self.assertIsNone(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]))
        self.assertEqual(self.read_order, [("head", "a", "sync"), ("stream", "a", "sync")])
        self.assertEqual(self.stream_reads, [])

    def test_a_validly_signed_receipt_must_name_the_head(self):
        # the receipt's contents are judged under its signature: a VALID signature cannot carry the wrong position,
        # the wrong line chain or the wrong line — each of these is signed, each must fail where an unsigned
        # forgery fails.
        want = "the receipt at 4 names %r, not %r"
        self.stream = self.stream[:3] + [self.fresh_event()]
        self.streams["sync"] = self.stream
        event = self.stream[3]
        # each receipt below is signed over its OWN fields, the way the check reconstructs the preimage — so each
        # verifies under the receipt key and the check proceeds to judge what the fields say: a wrong position, a
        # wrong line chain, a wrong line.
        # a validly signed receipt for position 3, served at 4: every field but the position names position 3, and
        # the signature proves it
        self.receipts[4] = {"sequence": 3, "event_hash": self.stream[2]["hash"],
                            "line_sha256": self.stream[2]["detail"]["line_sha256"], "line_chain": self.chain(self.lines, 3)}
        self.receipts[4]["signature"] = self.key.sign(self.receipt_preimage("a", "sync", self.receipts[4])).hex()
        self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]),
                         want % (self.receipts[4], (4, event["hash"],
                                                    hashlib.sha256(self.lines[3].encode()).hexdigest(),
                                                    self.chain(self.lines, 4))))
        # a validly signed receipt whose line chain is the trail's up to 3: it names another trail
        self.receipts[4] = {"sequence": 4, "event_hash": event["hash"],
                            "line_sha256": event["detail"]["line_sha256"], "line_chain": self.chain(self.lines, 3)}
        self.receipts[4]["signature"] = self.key.sign(self.receipt_preimage("a", "sync", self.receipts[4])).hex()
        self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]),
                         want % (self.receipts[4], (4, event["hash"],
                                                    hashlib.sha256(self.lines[3].encode()).hexdigest(),
                                                    self.chain(self.lines, 4))))
        # a validly signed receipt naming another line: the trail's third line at the fourth event
        self.receipts[4] = {"sequence": 4, "event_hash": event["hash"],
                            "line_sha256": self.stream[2]["detail"]["line_sha256"], "line_chain": self.chain(self.lines, 4)}
        self.receipts[4]["signature"] = self.key.sign(self.receipt_preimage("a", "sync", self.receipts[4])).hex()
        self.assertEqual(self.cluster._receipt_problem("a", "sync", self.snapshot(3), self.stream[:3]),
                         want % (self.receipts[4], (4, event["hash"],
                                                    hashlib.sha256(self.lines[3].encode()).hexdigest(),
                                                    self.chain(self.lines, 4))))

    def test_the_whole_check_passes_when_the_shipper_is_caught_up(self):
        # audit_complete end to end, with the real receipt check (not the stub): the collector's stream, the trail's
        # lines, and the head file all agree at 4, so the whole check — wait pass, receipt pass, and final return —
        # comes back empty. This holds the normal path through _receipt_problem as the check calls it: a head that
        # is not ahead of the stream takes no fresh read, and the snapshot's end carries the collector's signature.
        self.assertEqual(self.complete(trails=("sync", "esp-advances")), {})

    def test_the_whole_check_still_reports_a_head_ahead_of_the_stream(self):
        # the full check must still report a real gap the way the harnesses saw it: the collector holds 4 — at its
        # own reads AND the fresh read the fix takes — and the head says 5. The verdict is a "not between" problem
        # for (a, sync), on the fix as on main; the re-read may not turn a gap into a pass.
        self.write_head("a", "sync", 5)
        wrong = self.complete(trails=("sync", "esp-advances"))
        self.assertIn(("a", "sync"), wrong)
        self.assertIn("not between", wrong[("a", "sync")])


class ReceiptsCaughtUp(Subset, ReceiptFixture):
    """Subset's tests, held against the real receipt check instead of its stub, with the collector caught up (one line
    written per trail, its one event signed, the head at it): a trail line the collector does not hold is ALWAYS
    reported — a subset and an iterator of trails included — even with the receipt's fresh re-read in the code. These
    were once run inside the race's world, where its staged four signed events stood in for the empty collector the
    tests set, so the rule passed although the collector held none of the trail's lines; this class holds them against
    the world that respects the collector a test stages, and the test below is what would have caught that stand-in."""

    def setUp(self):
        # the fixture's world — the real receipt check and a collector read that returns what the test staged
        # (self.streams) — not Subset's stubbed one
        ReceiptFixture.setUp(self)

    def test_the_empty_collector_the_tests_set_is_what_the_sync_trail_reads(self):
        # the rule tests in this class set self.streams["sync"] = [] and judge the rule against THAT collector; the
        # fixture's read of the sync trail must return it. The race's world once answered a staged full stream instead,
        # and two of these tests passed although the collector held none of the trail's lines.
        self.streams["sync"] = []
        self.assertEqual(self.cluster.audit_stream("a", "sync"), [])


if __name__ == "__main__":
    unittest.main()
