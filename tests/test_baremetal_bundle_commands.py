"""`recover apply --bundle` and `reanchor --bundle`: a recovery without SSH, at the commands (regalia-kms-fvg).

chainbundle's own tests show what one bundle and a quorum of them must be. These show what the COMMANDS do with it: the
session is used up after the typed phrase and before the first change, so the same bytes never run twice in one boot; every
refusal is recorded and changes nothing; and a raw chain from a peer is no longer taken. The cases in Both run for each."""
import contextlib
import copy
import errno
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
from tests.test_baremetal_membership_v4 import OWNER_KEYS, typed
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
        self.new_session()

    def highwater(self, policy=None, define_policy=None):
        return m.HighWater("0x1500016", lock_path=self.d + "/hw.lock", run=self.tpm, policy=policy, define_policy=define_policy)

    def new_session(self, at=T0):
        self.session = recover.new_session(self.session_path, "boot-1", now=lambda: at)

    def marks(self):
        return [name for name in sorted(os.listdir(self.d)) if name.startswith(recover.SESSION_FILE + chainbundle.USED)]

    def node(self):
        cfg = {"node_id": self.NODE, "root_key": ROOT_PUB, "run_dir": self.d, "owner_bundle_key": typed(cb.BUNDLE_KEY)}
        return types.SimpleNamespace(node_id=self.NODE, cfg=cfg, site={"site": "site-b"}, store=lambda: self.store,
                                     anchor=lambda **kw: self.hw, path=lambda name: os.path.join(self.d, name))

    def first_change(self):
        """Called where the command makes its first change: what the session looks like by then, and the crash."""
        self.at_change.append((os.path.exists(self.session_path), len(self.marks())))
        if self.kill:
            raise Killed()

    def answer(self, phrase):
        def typed_phrase(prompt):
            self.asked.append(prompt.split("Type exactly: ", 1)[1].split("\n", 1)[0])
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
        node = self.node()
        with unittest.mock.patch("deploy.baremetal.node.Node", return_value=node), \
                unittest.mock.patch("deploy.baremetal.node.load", return_value=node.cfg), \
                unittest.mock.patch("deploy.baremetal.node.publish"):
            return recover.apply(CONFIG, {}, typed=self.answer(phrase), run=self.runner, now=lambda: NOW, boot_id="boot-1", **kw)

    def operate(self, raws, phrase=None):
        self.apply(phrase, bundles=list(raws))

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
        pathlib.Path(self.d, "boot_id").write_text("boot-1\n")

    def state(self):
        return super().state() + (self.content(reanchor.esp_chain_path(self.esp)),)

    def operate(self, raws, phrase=None):
        """The program, its refusal raised with what it said."""
        argv = ["--membership", self.membership, "--root-key", ROOT_PUB, "--tpm-index", "0x1500016", "--node-id", self.NODE,
                "--audit-log", self.d + "/audit.jsonl", "--esp", self.esp, "--node-config", CONFIG]
        for number, raw in enumerate(raws):
            path = pathlib.Path(self.d, "bundle-%d.json" % number)
            path.write_bytes(raw)
            argv += ["--bundle", str(path)]
        node, real_open, write_esp, said = self.node(), open, reanchor.write_esp, io.StringIO()

        class OwnerWritten:                                          # the define policy has its own tests (#242)
            def __init__(self, path, node_id):
                pass

            def prepare(self, planned):
                pass

            def define(self):
                return None

            def reader(self):
                return reanchor.node_policy(None, "b")()

        def opened(path, *args, **kw):
            return real_open(self.d + "/boot_id" if path == "/proc/sys/kernel/random/boot_id" else path, *args, **kw)

        def written(esp, envelopes):                                 # the ESP is the re-anchor's first change
            self.first_change()
            return write_esp(esp, envelopes)
        with unittest.mock.patch("deploy.baremetal.node.Node", return_value=node), \
                unittest.mock.patch("deploy.baremetal.node.load", return_value=node.cfg), \
                unittest.mock.patch.object(recover, "_authenticated_now", return_value=NOW), \
                unittest.mock.patch.object(reanchor, "NodePolicies", OwnerWritten), \
                unittest.mock.patch.object(reanchor, "write_esp", side_effect=written), \
                unittest.mock.patch("builtins.open", side_effect=opened), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            status = reanchor.main(argv, ask=self.answer(phrase), active=lambda: [],
                                   highwater=lambda index, tcti, policy=None, define_policy=None, lock_path=None:
                                   self.highwater(policy, define_policy))
        if status == 1:
            raise m.Refused(said.getvalue())
        self.assertEqual(status, 0, said.getvalue())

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

    def test_a_raw_chain_from_a_peer_is_not_taken(self):
        """No way around the bundles: a v4 chain cut back to its older part would otherwise come in that way."""
        module, argv = {"recover": (recover, ["apply", "--config", CONFIG]),
                        "reanchor": (reanchor, ["--membership", self.membership, "--root-key", ROOT_PUB, "--tpm-index", "0x1500016",
                                                "--node-id", self.NODE])}[self.PURPOSE]
        said = io.StringIO()
        with contextlib.redirect_stderr(said), self.assertRaises(SystemExit) as stopped:
            module.main(argv + ["--peer", "a=%s/a.json" % self.d])
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("unrecognized arguments: --peer", said.getvalue())


class RecoverCommand(Both, RecoverFixture):
    pass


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


if __name__ == "__main__":
    unittest.main()
