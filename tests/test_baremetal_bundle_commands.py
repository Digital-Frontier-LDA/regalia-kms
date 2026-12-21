"""`recover apply --bundle` and `reanchor --bundle`: a recovery without SSH, at the commands (regalia-kms-fvg).

chainbundle's own tests show what one bundle and a quorum of them must be. These show what the COMMANDS do with it: the
session is used up after the typed phrase and before the first change, so the same bytes never run twice in one boot; every
refusal is recorded and changes nothing; a raw chain from a peer is no longer taken; and one peer is enough only with the
owner's own statement beside its bundle (#387). The cases in Both run for each command."""
import contextlib
import copy
import errno
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import types
import unittest
import unittest.mock

from deploy.baremetal import chainbundle, membership as m, reanchor, recover
import tests.test_baremetal_chainbundle as cb
from tests.test_baremetal_heartbeat import FakeTpm
from tests.test_baremetal_membership import ROOT, ROOT_PUB, sign
from tests.test_baremetal_membership_v4 import OWNER_KEYS, STRANGER, ed25519, manifest4, nodes4, typed
from tests.test_baremetal_membership_v5 import single5

T0 = cb.T0
NOW = T0 + 60
CONFIG = "/etc/regalia/node.json"


class Killed(BaseException):
    """The process dies where the first change would be made."""


class Fixture(cb.Case):
    """Node b at epoch 3 of a v4 chain on a fake TPM, with its session made and its membership file lost."""
    NODE = "b"

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.membership = os.path.join(self.d, "membership.json")
        self.session_path = os.path.join(self.d, recover.SESSION_FILE)
        # the fake TPM's indices are owner-written, which a v4 chain does not take: the write policy has its own tests
        judged = unittest.mock.patch.object(m.Store, "_judge_by", lambda store, manifests: None)
        judged.start()
        self.addCleanup(judged.stop)
        self.tpm = FakeTpm()
        self.hw = self.highwater()
        self.hw.define()
        self.store = m.Store(self.membership, ROOT_PUB, self.hw)
        for envelope in self.chain:
            self.store.commit(envelope)
        os.unlink(self.membership)
        self.asked, self.at_change, self.kill = [], [], False
        self.shown, self.said = [], io.StringIO()                  # what stood on the console when each phrase was asked for
        self.bundle_key = typed(cb.BUNDLE_KEY)["key"]               # node.json's owner_bundle_key; None: the field is not there
        self.paper = self.fingerprint()                             # what the owner's paper record says, and the operator types
        self.compared = []                                          # what stood on the console when it was asked for
        self.clock, self.typing = NOW, 0                            # authenticated time, and how long the phrase takes to type
        self.answering = []                                         # the other nodes that answer over the service tunnel
        pathlib.Path(self.d, "boot_id").write_text("boot-1\n")
        self.new_session()

    def fingerprint(self):
        return hashlib.sha256(bytes.fromhex(self.bundle_key)).hexdigest()

    def highwater(self, policy=None, define_policy=None):
        return m.HighWater("0x1500016", lock_path=self.d + "/hw.lock", run=self.tpm, policy=policy, define_policy=define_policy)

    def new_session(self, at=T0):
        self.session = recover.new_session(self.session_path, "boot-1", now=lambda: at)

    def marks(self):
        return [name for name in sorted(os.listdir(self.d)) if name.startswith(recover.SESSION_FILE + chainbundle.USED)]

    def node(self):
        cfg = {"node_id": self.NODE, "root_key": ROOT_PUB, "run_dir": self.d}
        if self.bundle_key is not None:
            cfg["owner_bundle_key"] = self.bundle_key
        return types.SimpleNamespace(node_id=self.NODE, cfg=cfg, site={"site": "site-b"}, store=lambda: self.store,
                                     anchor=lambda **kw: self.hw, path=lambda name: os.path.join(self.d, name))

    @contextlib.contextmanager
    def host(self):
        """The node's own parts stood in for: its configuration, the kernel's boot ID, authenticated time and its tunnel."""
        node, real_open = self.node(), open

        def opened(path, *args, **kw):
            return real_open(self.d + "/boot_id" if path == "/proc/sys/kernel/random/boot_id" else path, *args, **kw)
        with unittest.mock.patch("deploy.baremetal.node.Node", return_value=node), \
                unittest.mock.patch("deploy.baremetal.node.load", return_value=node.cfg), \
                unittest.mock.patch("deploy.baremetal.node.publish"), \
                unittest.mock.patch.object(recover, "_authenticated_now", side_effect=lambda node: self.clock), \
                unittest.mock.patch.object(recover, "second_node_answers", side_effect=lambda *given: list(self.answering)), \
                unittest.mock.patch("builtins.open", side_effect=opened), \
                contextlib.redirect_stdout(self.said), contextlib.redirect_stderr(self.said):
            yield

    def first_change(self):
        """Called where the command makes its first change: what the session looks like by then, and the crash."""
        self.at_change.append((os.path.exists(self.session_path), len(self.marks())))
        if self.kill:
            raise Killed()

    @contextlib.contextmanager
    def lock_held_for(self, seconds):
        """Once the phrase is typed, the session's lock is given only after `seconds` of authenticated time."""
        exclusive, asked, waits = m._exclusive, len(self.asked), [seconds]

        @contextlib.contextmanager
        def waited(path):
            with exclusive(path):
                if path == self.session_path + ".lock" and len(self.asked) > asked and waits:
                    self.clock += waits.pop()
                yield
        with unittest.mock.patch.object(m, "_exclusive", waited):
            yield
        self.assertEqual(waits, [], "the session's lock was not taken after the phrase")

    def answer(self, phrase):
        def typed_phrase(prompt):
            if "Type exactly: " not in prompt:                       # the bundle key's fingerprint, asked for first
                self.compared.append(self.said.getvalue() + prompt)
                return self.paper
            self.asked.append(prompt.split("Type exactly: ", 1)[1].split("\n", 1)[0])
            self.shown.append(self.said.getvalue() + prompt)
            self.clock += self.typing
            return self.asked[-1] if phrase is None else phrase
        return typed_phrase

    def content(self, path):
        return pathlib.Path(path).read_bytes() if os.path.exists(path) else None

    def state(self):
        """Everything a refusal must leave alone."""
        return copy.deepcopy(self.tpm.nv), self.tpm.highest, self.content(self.membership)


class RecoverFixture(Fixture):
    PURPOSE = "recover"

    def setUp(self):
        super().setUp()
        self.trail = []

    def runner(self, cmd, cwd=None, capture_output=None, text=None, input=None):
        """The hand-over to regalia-sync, in this process. A recorded refusal is no change; a restore is the first one."""
        self.assertIn("_restore", cmd)
        given = json.loads(input)
        if not given.get("refused"):
            self.first_change()
        try:
            out = recover.handed(self.node(), given, self.trail.append)
        except m.Refused as refusal:
            return subprocess.CompletedProcess(cmd, 1, "", "REFUSED: %s" % refusal)
        return subprocess.CompletedProcess(cmd, 0, json.dumps(out) + "\n", "")

    def apply(self, phrase=None, **kw):
        with self.host():
            return recover.apply(CONFIG, typed=self.answer(phrase), run=self.runner, now=lambda: self.clock, boot_id="boot-1", **kw)

    def operate(self, raws, phrase=None, signed=None):
        self.apply(phrase, bundles=list(raws), one_source=signed)

    def events(self):
        return self.trail


class ReanchorFixture(Fixture):
    PURPOSE = "reanchor"

    def setUp(self):
        super().setUp()
        for index in self.hw.record_indices:                         # neither record slot is valid: the anchor is unusable
            self.tpm(["tpm2_nvwrite", index, "-C", "o", "-i", "-"], input=b"\x5a" * 48)
        self.esp = self.d + "/esp"
        os.makedirs(self.esp + "/EFI/regalia")
        for directory in (self.esp, self.esp + "/EFI", self.esp + "/EFI/regalia"):
            os.chmod(directory, 0o755)
        pathlib.Path(reanchor.esp_chain_path(self.esp)).write_bytes(m.canonical(self.chain[:2]))

    def state(self):
        return super().state() + (self.content(reanchor.esp_chain_path(self.esp)),)

    def operate(self, raws, phrase=None, signed=None):
        """The program, its refusal raised with what it said."""
        argv = ["--membership", self.membership, "--root-key", ROOT_PUB, "--tpm-index", "0x1500016", "--node-id", self.NODE,
                "--audit-log", self.d + "/audit.jsonl", "--esp", self.esp, "--node-config", CONFIG]
        for number, raw in enumerate(raws):
            path = pathlib.Path(self.d, "bundle-%d.json" % number)
            path.write_bytes(raw)
            argv += ["--bundle", str(path)]
        if signed is not None:
            path = pathlib.Path(self.d, "statement.json")
            path.write_text(json.dumps(signed))
            argv += ["--one-source", "--owner-statement", str(path)]
        write_esp = reanchor.write_esp
        self.said.seek(0)
        self.said.truncate()

        class OwnerWritten:                                          # the define policy has its own tests (#242)
            def __init__(self, path, node_id):
                pass

            def prepare(self, planned):
                pass

            def define(self):
                return None

            def reader(self):
                return reanchor.node_policy(None, "b")()

        def written(esp, envelopes):                                 # the ESP is the re-anchor's first change
            self.first_change()
            return write_esp(esp, envelopes)
        with self.host(), unittest.mock.patch.object(reanchor, "NodePolicies", OwnerWritten), \
                unittest.mock.patch.object(reanchor, "write_esp", side_effect=written):
            status = reanchor.main(argv, ask=self.answer(phrase), active=lambda: [],
                                   highwater=lambda index, tcti, policy=None, define_policy=None, lock_path=None:
                                   self.highwater(policy, define_policy))
        if status == 1:
            raise m.Refused(self.said.getvalue())
        self.assertEqual(status, 0, self.said.getvalue())

    def events(self):
        raw = self.content(self.d + "/audit.jsonl")
        return [json.loads(line) for line in raw.splitlines()] if raw else []


class Both:
    """What holds for either command."""

    def raws(self, *exporters, purpose=None):
        return [self.bundle(name, purpose=purpose or self.PURPOSE) for name in exporters or ("a", "c")]

    def last(self):
        return self.events()[-1]

    def assert_denied(self, reason, before, asked, fn, *args, **kw):
        """Refused for `reason` with a DENY in the trail, nothing changed, and `asked` prompts so far."""
        recorded, changes = len(self.events()), len(self.at_change)
        self.refused(reason, fn, *args, **kw)
        self.assertEqual(self.state(), before)
        self.assertEqual((len(self.asked), len(self.at_change)), (asked, changes))
        self.assertGreater(len(self.events()), recorded)
        self.assertEqual((self.last()["event"], self.last()["outcome"]), (self.PURPOSE, "DENY"))

    def assert_done(self):
        self.assertEqual(self.store.load(), self.m3)
        self.assertEqual((self.last()["event"], self.last()["outcome"], self.last()["epoch"]), (self.PURPOSE, "ALLOW", 3))
        self.assertEqual(self.last()["sources"], ["a", "c"])

    def test_both_other_nodes_bundles_recover_the_node_and_use_up_the_session_first(self):
        self.operate(self.raws())
        self.assert_done()
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(self.at_change, [(False, 1)])               # by the first change the session is gone and marked used

    def crashed(self):
        """One operation killed at its first change; returns its bundles and the state it left."""
        raws, before = self.raws(), self.state()
        self.kill = True
        with self.assertRaises(Killed):
            self.operate(raws)
        self.kill = False
        self.assertEqual(self.state(), before)
        self.assertEqual(len(self.asked), 1)
        return raws, before

    def test_the_same_bytes_after_a_crash_are_refused_before_any_prompt_and_recorded(self):
        """Killed after the session was used up and before the first change; then the same bytes, same boot, same window."""
        raws, before = self.crashed()
        self.assert_denied("already used", before, 1, self.operate, raws)
        self.new_session(T0 + 30)                                    # a new session, and bundles signed for it
        self.operate(self.raws())
        self.assert_done()

    def test_without_the_session_being_used_up_the_same_bytes_run_again(self):
        """The control: it is the command's consume() that stops the replay, and nothing else."""
        with unittest.mock.patch.object(chainbundle, "consume", return_value=None):
            raws, _ = self.crashed()
            self.operate(raws)
        self.assert_done()

    def test_a_session_that_cannot_be_used_up_changes_nothing(self):
        before = self.state()
        with unittest.mock.patch.object(chainbundle, "_make_mark", side_effect=OSError(errno.ENOSPC, "no space")):
            self.assert_denied("cannot be marked as used", before, 1, self.operate, self.raws())

    def test_a_mistyped_phrase_changes_nothing_and_leaves_the_session(self):
        raws = self.raws()
        self.assert_denied("phrase typed is not", self.state(), 1, self.operate, raws, phrase="yes")
        self.assertEqual(self.marks(), [])
        self.operate(raws)
        self.assert_done()

    def test_one_node_is_never_enough(self):
        """Also where the TPM's record still names the manifest, which one raw chain used to be enough for."""
        before = self.state()
        self.assert_denied("a majority of the cluster's designed nodes", before, 0, self.operate, self.raws("a"))
        self.assert_denied("a majority of the cluster's designed nodes", before, 0, self.operate, self.raws("a", "a"))
        self.assertEqual(self.marks(), [])

    def test_a_bundle_for_the_other_command_is_refused(self):
        other = {"recover": "reanchor", "reanchor": "recover"}[self.PURPOSE]
        self.assert_denied("the bundle's purpose is %s" % other, self.state(), 0, self.operate, self.raws(purpose=other))

    # ---- who a refusal names in the trail ----

    def test_a_refusal_before_the_bundles_hold_names_their_nodes_as_unverified(self):
        """Never an empty list, and never a name that reads as a checked source: no node ID holds a colon."""
        before, (a, c) = self.state(), self.raws()
        renamed = json.loads(a)
        renamed["statement"]["exporter"] = "a\nb"
        for label, raws, reason, named in (
                ("a bundle the owner did not countersign", [self.bundle("a", purpose=self.PURPOSE, owner=ed25519(78)), c],
                 "owner bundle signature", ["unverified:a", "unverified:c"]),
                ("one node of the two", [a], "a majority of the cluster's designed nodes", ["unverified:a"]),
                ("a file that is no bundle", [b"no bundle", c], "not valid JSON", ["unverified:(no name)", "unverified:c"]),
                ("a name no node can have", [m.canonical(renamed), c], "exporter is malformed", ["unverified:(no name)", "unverified:c"]),
                ("no bundle at all", [], "at least one ", ["unverified:(no bundle)"])):
            with self.subTest(label):
                self.assert_denied(reason, before, 0, self.operate, raws)
                self.assertEqual(self.last()["sources"], named)

    def test_a_refusal_once_the_bundles_hold_names_their_nodes_as_they_are(self):
        before = self.state()
        self.assert_denied("phrase typed is not", before, 1, self.operate, self.raws(), phrase="yes")
        self.assertEqual(self.last()["sources"], ["a", "c"])
        # the owner's statement is refused, and the bundle beside it held (recover's trail has the owner in a field of its own)
        self.assert_denied("not one of the tip manifest's owner_keys", before, 1, self.one_peer, self.statement(key=cb.BUNDLE_KEY))
        self.assertEqual(self.last()["sources"], {"recover": ["a"], "reanchor": ["a", "owner"]}[self.PURPOSE])

    # ---- the owner's bundle key, from node.json ----

    def test_the_prompt_shows_the_bundle_key_s_fingerprint(self):
        """A key someone changed in node.json can be noticed by the operator, who holds the right one on paper."""
        self.operate(self.raws())
        self.assertIn(self.fingerprint(), self.shown[0])

    def test_the_fingerprint_is_typed_from_paper_before_the_node_shows_its_own(self):
        """Shown first, it would be copied from the screen. As enrolment takes the root's: blanks, colons and capitals are fine."""
        paper = self.paper.upper()
        self.paper = " ".join(paper[i:i + 4] for i in range(0, 64, 4)) + "\n"
        self.operate(self.raws())
        self.assert_done()
        self.assertEqual((len(self.compared), len(self.asked)), (1, 1))
        self.assertNotIn(self.fingerprint(), self.compared[0])
        self.assertNotIn(self.fingerprint()[:16], self.compared[0])

    def test_another_key_in_node_json_is_refused_on_both_paths(self):
        """Someone put their own key in node.json. The owner's bundles no longer verify; bundles countersigned with the other
        key do, and then only the owner's paper record tells them apart."""
        original, before, theirs = self.raws(), self.state(), ed25519(78)
        paper, signed = self.paper, self.statement()
        self.bundle_key = typed(theirs)["key"]
        matching = [self.bundle(name, purpose=self.PURPOSE, owner=theirs) for name in ("a", "c")]
        for label, raws, statement in (("a quorum", 2, None), ("one peer and the owner's statement", 1, signed)):
            with self.subTest(label):
                self.assert_denied("owner bundle signature", before, 0, self.operate, original[:raws], signed=statement)
                for typed_one in (paper, "", None, paper[:63], paper[:-1] + ("0" if paper[-1] != "0" else "1")):
                    self.paper = typed_one
                    self.assert_denied("not the one typed", before, 0, self.operate, matching[:raws], signed=statement)
                self.assertNotIn(self.fingerprint(), self.said.getvalue())           # a refusal does not give it away either
        self.assertEqual(self.marks(), [])
        self.paper = self.fingerprint()                              # the control: these bundles had nothing else wrong
        self.operate(matching)
        self.assert_done()

    def test_a_node_without_the_bundle_key_refuses_and_names_the_field(self):
        raws, before, key = self.raws(), self.state(), self.bundle_key
        self.bundle_key = None
        self.assert_denied("owner_bundle_key", before, 0, self.operate, raws)
        self.assert_denied("owner_bundle_key", before, 0, self.operate, raws[:1], signed=self.statement())
        self.assertEqual(self.marks(), [])
        self.bundle_key = key                                        # the control: the same bundles, once it is configured
        self.operate(raws)
        self.assert_done()

    def test_a_bundle_key_with_another_role_is_refused(self):
        self.bundle_key = typed(OWNER_KEYS[0])["key"]
        raws = [self.bundle(name, purpose=self.PURPOSE, owner=OWNER_KEYS[0]) for name in ("a", "c")]
        self.assert_denied("already has another role", self.state(), 0, self.operate, raws)

    # ---- one peer, with the owner's own statement (#387) ----

    def statement(self, key=OWNER_KEYS[0], **change):
        """The owner's statement beside a bundle of a's, signed AFTER `change`, so only the check of that field refuses it."""
        st = recover.statement(self.PURPOSE, self.NODE, self.m3, recover.session_id(self.session), T0 + 300, peer="a")
        st.update(change)
        return {"statement": st, "key": typed(key)["key"], "sig": key.sign(recover.message(st)).hex()}

    def one_peer(self, signed, raws=None, **kw):
        self.operate(self.raws("a") if raws is None else raws, signed=signed, **kw)

    def test_one_peer_s_bundle_and_the_owner_s_statement_recover_the_node(self):
        self.one_peer(self.statement())
        self.assertEqual(self.store.load(), self.m3)
        self.assertEqual((self.last()["event"], self.last()["outcome"], self.last()["epoch"]), (self.PURPOSE, "ALLOW", 3))
        self.assertIn("a", self.last()["sources"])
        self.assertNotIn("c", self.last()["sources"])
        self.assertTrue("one_source" in self.last() or "owner" in self.last()["sources"])       # recover's way, or reanchor's
        self.assertEqual((self.at_change, len(self.asked)), ([(False, 1)], 1))

    def test_neither_of_the_two_stands_in_for_the_other(self):
        before = self.state()
        self.assert_denied("a majority of the cluster's designed nodes", before, 0, self.operate, self.raws("a"))
        self.assert_denied("exactly one", before, 0, self.one_peer, self.statement(), raws=[])
        self.assert_denied("exactly one", before, 0, self.one_peer, self.statement(), raws=self.raws())
        # the bundle key's signature is no statement, and the owner's approval key does not pass a bundle
        self.assert_denied("not one of the tip manifest's owner_keys", before, 0, self.one_peer, self.statement(key=cb.BUNDLE_KEY))
        self.assert_denied("owner bundle", before, 0, self.one_peer, self.statement(),
                           raws=[self.bundle("a", purpose=self.PURPOSE, owner=OWNER_KEYS[0])])
        self.assert_denied("peer bundle", before, 0, self.one_peer, self.statement(),
                           raws=[self.bundle("a", purpose=self.PURPOSE, peer=STRANGER)])
        self.assertEqual(self.marks(), [])
        self.one_peer(self.statement())                              # the control: both, and nothing was used up before
        self.assertEqual(self.store.load(), self.m3)

    def test_the_bundle_and_the_statement_name_the_same_operation(self):
        """One mismatch at a time, each side validly signed for what it says."""
        rival = manifest4(3, m.digest(self.m2), nodes4(), issued_at="2026-10-04T11:30:00Z", policy_version="p3")
        before = self.state()
        for label, change, reason in (
                ("peer", {"peer": "c"}, "the statement is for the chain c gave, not a's"),
                ("target", {"node_id": "c"}, "the statement is for node c"),
                ("purpose", {"purpose": {"recover": "reanchor", "reanchor": "recover"}[self.PURPOSE]}, "the statement is for re"),
                ("epoch", {"epoch": 2, "tip_digest": m.digest(self.m2)}, "the statement is over epoch 2"),
                ("tip", {"tip_digest": m.digest(rival)}, "the statement is over epoch 3"),
                ("session", {"session": "00ff" * 8 + ":boot-1"}, "the statement is for another operation")):
            with self.subTest(label):
                self.assert_denied(reason, before, 0, self.one_peer, self.statement(**change))
        self.assertEqual(self.marks(), [])

    def test_a_statement_that_names_no_peer_is_refused(self):
        """The older form: it says which tip, and not who gave it."""
        st = {k: v for k, v in self.statement()["statement"].items() if k != "peer"}
        older = {"recover": b"regalia-recover/v1\0", "reanchor": b"regalia-reanchor/v1\0"}[self.PURPOSE] + m.canonical(st)
        signed = {"statement": st, "key": typed(OWNER_KEYS[0])["key"], "sig": OWNER_KEYS[0].sign(older).hex()}
        self.assert_denied("the statement names no peer", self.state(), 0, self.one_peer, signed)

    def test_a_second_node_that_answers_refuses_the_one_peer_path(self):
        before, self.answering = self.state(), ["c"]
        self.assert_denied("c answers over the service tunnel", before, 0, self.one_peer, self.statement())
        self.answering = []
        self.one_peer(self.statement())
        self.assertEqual(self.store.load(), self.m3)

    def test_the_one_peer_path_uses_up_the_session_too(self):
        raws, signed, before = self.raws("a"), self.statement(), self.state()
        self.kill = True
        with self.assertRaises(Killed):
            self.one_peer(signed, raws=raws)
        self.kill = False
        self.assertEqual((self.at_change, len(self.asked)), ([(False, 1)], 1))
        self.assert_denied("already used", before, 1, self.one_peer, signed, raws=raws)
        self.new_session(T0 + 30)
        self.one_peer(self.statement())
        self.assertEqual(self.store.load(), self.m3)

    def test_a_statement_that_runs_out_while_the_prompt_is_open_changes_nothing(self):
        """It expires before the session does, so the session's own limit does not catch it."""
        raws, signed, before = self.raws("a"), self.statement(), self.state()
        self.typing = signed["statement"]["expires"] - NOW
        self.assertLess(self.clock + self.typing, self.session["issued"] + recover.SESSION_TTL)
        self.assert_denied("the owner's statement expired", before, 1, self.one_peer, signed, raws=raws)
        self.assertEqual(self.marks(), [])
        self.clock, self.typing = NOW, self.typing - 1               # the control: one second earlier it still holds
        self.one_peer(signed, raws=raws)
        self.assertEqual(self.store.load(), self.m3)

    def test_a_statement_that_runs_out_while_the_session_s_lock_is_waited_for_changes_nothing(self):
        """Another command holds the session's lock past the statement's end: it is judged by the time once the lock is held."""
        raws, signed, before = self.raws("a"), self.statement(), self.state()
        with self.lock_held_for(signed["statement"]["expires"] - NOW):
            self.assert_denied("the owner's statement expired", before, 1, self.one_peer, signed, raws=raws)
        self.assertEqual(self.marks(), [])
        self.assertTrue(os.path.exists(self.session_path))
        self.clock = NOW                                             # the control: one second earlier it still holds
        with self.lock_held_for(signed["statement"]["expires"] - NOW - 1):
            self.one_peer(signed, raws=raws)
        self.assertEqual(self.store.load(), self.m3)

    def test_a_raw_chain_from_a_peer_is_not_taken(self):
        """No way around the bundles, with the owner's statement or without: a v4 chain cut back to its older part would
        otherwise come in that way."""
        module, argv = {"recover": (recover, ["apply", "--config", CONFIG]),
                        "reanchor": (reanchor, ["--membership", self.membership, "--root-key", ROOT_PUB, "--tpm-index", "0x1500016",
                                                "--node-id", self.NODE])}[self.PURPOSE]
        for more in ([], ["--one-source", "--owner-statement", self.d + "/statement.json"]):
            with self.subTest(more):
                said = io.StringIO()
                with contextlib.redirect_stderr(said), self.assertRaises(SystemExit) as stopped:
                    module.main(argv + more + ["--peer", "a=%s/a.json" % self.d])
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn("unrecognized arguments: --peer", said.getvalue())


class RecoverCommand(Both, RecoverFixture):
    def test_a_file_that_cannot_be_given_back_is_a_recorded_refusal(self):
        """A link in place of a lock: O_NOFOLLOW refuses it with an OSError, which must be in the trail as any refusal is."""
        before = self.state()
        planted = OSError(errno.ELOOP, "Too many levels of symbolic links", self.membership + ".lock")
        with unittest.mock.patch.object(m, "hand_back", side_effect=planted):
            self.assert_denied("could not be given back", before, 0, self.operate, self.raws())


class ReanchorCommand(Both, ReanchorFixture):
    pass


class SingleNodeRecover(RecoverFixture):
    """The owner's chain on a single-node host takes no bundle, and uses up the same session."""
    NODE = "a"

    def setUp(self):
        super().setUp()
        self.tip = dict(single5(1, ""), owner_keys=[typed(OWNER_KEYS[0])])
        self.tpm = FakeTpm()
        self.hw = self.highwater()
        self.hw.define()
        self.store = m.Store(self.membership, ROOT_PUB, self.hw)
        self.store.commit(sign(self.tip, ROOT))
        os.unlink(self.membership)

    def statement(self):
        st = recover.statement("recover", "a", self.tip, recover.session_id(self.session), T0 + 300, collector_epoch=1)
        return {"statement": st, "key": typed(OWNER_KEYS[0])["key"], "sig": OWNER_KEYS[0].sign(recover.message(st)).hex()}

    def owner_chain(self, signed):
        return self.apply(one_source=signed, owner_chain=[sign(self.tip, ROOT)])

    def test_the_same_statement_after_a_crash_is_refused_before_any_prompt_and_recorded(self):
        signed, before = self.statement(), self.state()
        self.kill = True
        with self.assertRaises(Killed):
            self.owner_chain(signed)
        self.kill = False
        self.assertEqual((self.at_change, len(self.asked)), ([(False, 1)], 1))
        self.refused("already used", self.owner_chain, signed)
        self.assertEqual((self.state(), len(self.asked)), (before, 1))
        self.assertEqual([(e["event"], e["outcome"], e["sources"]) for e in self.trail], [("recover", "DENY", ["owner-chain"])])
        self.new_session(T0 + 30)
        self.assertEqual(self.owner_chain(self.statement()), 1)
        self.assertEqual(self.store.load(), self.tip)

    def test_the_owner_s_statement_that_runs_out_while_the_prompt_is_open_changes_nothing(self):
        signed, before = self.statement(), self.state()
        self.typing = signed["statement"]["expires"] - NOW
        self.refused("the owner's statement expired", self.owner_chain, signed)
        self.assertEqual((self.state(), self.marks(), len(self.asked)), (before, [], 1))
        self.assertEqual([(e["event"], e["outcome"]) for e in self.trail], [("recover", "DENY")])
        self.clock, self.typing = NOW, self.typing - 1
        self.assertEqual(self.owner_chain(signed), 1)

    def test_the_owner_s_statement_that_runs_out_while_the_session_s_lock_is_waited_for_changes_nothing(self):
        signed, before = self.statement(), self.state()
        with self.lock_held_for(signed["statement"]["expires"] - NOW):
            self.refused("the owner's statement expired", self.owner_chain, signed)
        self.assertEqual((self.state(), self.marks(), len(self.asked)), (before, [], 1))
        self.assertEqual([(e["event"], e["outcome"]) for e in self.trail], [("recover", "DENY")])
        self.clock = NOW
        with self.lock_held_for(signed["statement"]["expires"] - NOW - 1):
            self.assertEqual(self.owner_chain(signed), 1)


if __name__ == "__main__":
    unittest.main()
