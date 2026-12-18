"""deploy/baremetal/chainbundle.py: a peer's membership chain carried by hand, for a recovery without SSH.

A case that shows one check is written once and run twice: against the module, which refuses it for the reason given, and
against the module with that check taken out (a mutant), which takes it. A check nothing here needs would leave its
mutant refusing for another reason, and the case fails."""
import errno
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
import unittest.mock

from deploy.baremetal import chainbundle, membership as m, recover
from tests.test_baremetal_membership import ROOT, ROOT_PUB, STRANGER as OTHER_ROOT, sign
from tests.test_baremetal_membership_v4 import (K_A, NODE_KEYS, OWNER_KEYS, STRANGER, ed25519, manifest3, manifest4, nodes4, p256_sig,
                                                typed)
from tests.test_baremetal_membership_v5 import single5

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent
SOURCE = REPOSITORY / "deploy" / "baremetal" / "chainbundle.py"
T0 = 1790000000
BUNDLE_KEY = ed25519(77)                                     # TEST: the owner's bundle key, and no other key of a manifest
NONCE = "0f" * 16


def mutant(*changes):
    """The module with each (old, new) applied, old standing in it exactly once."""
    text = SOURCE.read_text()
    for old, new in changes:
        if text.count(old) != 1:
            raise AssertionError("a mutant's text stands %d times in the module: %r" % (text.count(old), old))
        text = text.replace(old, new)
    made = types.ModuleType("chainbundle_mutant")
    exec(compile(text, "chainbundle_mutant.py", "exec"), made.__dict__)
    return made


class Case(unittest.TestCase):
    def setUp(self):
        self.m1 = manifest4(1, "", nodes4())
        self.m2 = manifest4(2, m.digest(self.m1), nodes4(), issued_at="2026-10-04T10:00:00Z")
        self.m3 = manifest4(3, m.digest(self.m2), nodes4(), issued_at="2026-10-04T11:00:00Z", policy_version="p2")
        self.chain = self.signed(self.m1, self.m2, self.m3)
        self.session = {"nonce": NONCE, "boot_id": "boot-1", "issued": T0}

    @staticmethod
    def signed(*manifests, root=ROOT):
        return [sign(man, root) for man in manifests]

    def bundle(self, exporter="a", chain=None, peer=None, owner=BUNDLE_KEY, change=None, target="b", purpose="recover"):
        """One bundle's bytes, signed by `peer` (default: the exporter's own key) and `owner`; `change` is applied to the
        statement BEFORE both sign it, so only the check of that field can refuse it."""
        chain = self.chain if chain is None else chain
        st = chainbundle.statement("site-b", exporter, target, purpose, self.session, chain)
        st.update(change or {})
        return chainbundle.encode(st, chain, p256_sig(peer or NODE_KEYS[exporter], chainbundle.message("peer", st)),
                                  p256_sig(owner, chainbundle.message("owner", st)))

    def verify(self, *raws, module=chainbundle, now=T0 + 60, **kw):
        args = dict(owner_key=typed(BUNDLE_KEY), root_key=ROOT_PUB, site_id="site-b", target="b", purpose="recover",
                    session=self.session, now=now, last_known=None, counter=None, records=())
        args.update(kw)
        return module.verify_set(raws, **args)

    def refused(self, reason, fn, *args, **kw):
        with self.assertRaises(m.Refused) as caught:
            fn(*args, **kw)
        self.assertIn(reason, str(caught.exception))

    def held_by(self, reason, changes, scenario):
        """`scenario(module)` is refused for `reason`, and taken once the check in `changes` is gone."""
        self.refused(reason, scenario, chainbundle)
        scenario(mutant(*changes))


class Accepted(Case):
    def test_both_other_nodes_at_one_tip_give_the_chain(self):
        for purpose in ("recover", "reanchor"):
            with self.subTest(purpose):
                agreed = self.verify(self.bundle("c", purpose=purpose), self.bundle("a", purpose=purpose), purpose=purpose,
                                     last_known=self.m2, counter=3, records=[(2, m.digest(self.m2)), (3, m.digest(self.m3))])
                self.assertEqual((agreed.epoch, agreed.tip_digest, agreed.exporters), (3, m.digest(self.m3), ("a", "c")))
                self.assertEqual((agreed.chain, agreed.tip), (self.chain, self.m3))

    def test_a_lost_disk_an_unreadable_counter_and_an_empty_record_are_no_floor(self):
        self.assertEqual(self.verify(self.bundle("a"), self.bundle("c"), records=[(0, "00" * 32)]).epoch, 3)

    def test_each_signature_has_its_own_domain(self):
        st = chainbundle.statement("site-b", "a", "b", "recover", self.session, self.chain)
        self.assertEqual(chainbundle.message("peer", st), b"regalia-chain-bundle-peer/v1\0" + m.canonical(st))
        self.assertEqual(chainbundle.message("owner", st), b"regalia-chain-bundle-owner/v1\0" + m.canonical(st))
        self.refused("signed as one of", chainbundle.message, "root", st)

    def test_the_statement_names_the_operation_and_the_chain(self):
        st = chainbundle.statement("site-b", "a", "b", "recover", self.session, self.chain)
        self.assertEqual(sorted(st), sorted(("site_id", "exporter", "target", "purpose", "boot_id", "nonce", "issued", "epoch",
                                             "tip_digest", "chain_sha256")))
        self.assertEqual((st["nonce"], st["boot_id"], st["issued"], st["epoch"], st["tip_digest"]),
                         (NONCE, "boot-1", T0, 3, m.digest(self.m3)))


class Bound(Case):
    def test_a_bundle_made_for_anything_else_is_refused(self):
        for field, value, line in (
                ("site_id", "site-c", '("site_id", site_id),\n'),
                ("target", "a", '("target", target),\n'),
                ("purpose", "reanchor", '("purpose", purpose),\n'),
                ("boot_id", "boot-0", '("boot_id", session["boot_id"]),\n'),
                ("nonce", "1e" * 16, '("nonce", session["nonce"]),\n'),
                ("issued", T0 + 1, '("issued", session["issued"])):\n')):
            with self.subTest(field):
                self.held_by("the bundle's %s is" % field, [(line, "):\n" if line.endswith("):\n") else "\n")],
                             lambda module: self.verify(self.bundle("a"), self.bundle("c", change={field: value}), module=module))

    def test_the_session_s_window_is_the_node_s_and_never_the_future(self):
        check = [('0 <= now - session["issued"] <= recover.SESSION_TTL', "True")]
        raws = self.bundle("a"), self.bundle("c")
        self.verify(*raws, now=T0 + recover.SESSION_TTL)
        for now in (T0 + recover.SESSION_TTL + 1, T0 - 1):
            with self.subTest(now - T0):
                self.held_by("the recovery session is", check, lambda module: self.verify(*raws, module=module, now=now))

    def test_the_statement_is_over_this_very_chain(self):
        self.held_by("is not over the chain", [('st["chain_sha256"] == chain_digest(chain)', "True")],
                     lambda module: self.verify(self.bundle("a"), self.bundle("c", change={"chain_sha256": "ab" * 32}), module=module))
        for change in ({"epoch": 2}, {"tip_digest": m.digest(self.m2)}):
            with self.subTest(sorted(change)):
                self.held_by("not its chain's tip", [('(st["epoch"], st["tip_digest"]) == (tip["epoch"], digests[-1])', "True")],
                             lambda module: self.verify(self.bundle("a"), self.bundle("c", change=change), module=module))


class Signatures(Case):
    PEER = [('membership.verify_revocation(alg, key, message("peer", st), doc["peer_sig"], "peer bundle")', "pass")]
    OWNER = [('membership.verify_revocation(owner_alg, owner_hex, message("owner", st), doc["owner_sig"], "owner bundle")', "pass")]

    def test_the_exporter_s_own_key_signed_it(self):
        for name, key in (("a stranger", STRANGER), ("the other peer", NODE_KEYS["a"]), ("the recovering node", NODE_KEYS["b"])):
            with self.subTest(name):
                self.held_by("the peer bundle signature does not verify", self.PEER,
                             lambda module: self.verify(self.bundle("a"), self.bundle("c", peer=key), module=module))

    def test_the_owner_s_bundle_key_signed_it_too(self):
        for name, key in (("an approval key", OWNER_KEYS[0]), ("a stranger", ed25519(78))):
            with self.subTest(name):
                self.held_by("the owner bundle signature does not verify", self.OWNER,
                             lambda module: self.verify(self.bundle("a"), self.bundle("c", owner=key), module=module))

    def test_neither_signature_stands_in_for_the_other(self):
        good = json.loads(self.bundle("c"))
        st = good["statement"]
        for name, change in (
                ("peer", {"peer_sig": good["owner_sig"]}),
                ("owner", {"owner_sig": good["peer_sig"]}),
                ("peer", {"peer_sig": p256_sig(NODE_KEYS["c"], chainbundle.message("owner", st))}),
                ("owner", {"owner_sig": p256_sig(BUNDLE_KEY, chainbundle.message("peer", st))})):
            with self.subTest(sorted(change)):
                self.refused("the %s bundle signature" % name, self.verify, self.bundle("a"), m.canonical(dict(good, **change)))
        for missing in ("peer_sig", "owner_sig"):
            with self.subTest(missing):
                self.refused("fields mismatch", self.verify, self.bundle("a"), m.canonical({k: v for k, v in good.items() if k != missing}))
                self.refused("must be 128 lowercase hex", self.verify, self.bundle("a"), m.canonical(dict(good, **{missing: ""})))

    def test_every_signed_field_is_under_both_signatures(self):
        good = json.loads(self.bundle("c"))
        for field, value in (("exporter", "a"), ("epoch", 2), ("tip_digest", "ab" * 32), ("chain_sha256", "ab" * 32), ("nonce", "1e" * 16)):
            st = dict(good["statement"], **{field: value})
            for role, key in (("peer", NODE_KEYS["c"]), ("owner", BUNDLE_KEY)):
                with self.subTest(field=field, role=role):
                    alg, public = typed(key)["alg"], typed(key)["key"]
                    m.verify_revocation(alg, public, chainbundle.message(role, good["statement"]), good[role + "_sig"], role)
                    self.refused("does not verify", m.verify_revocation, alg, public, chainbundle.message(role, st), good[role + "_sig"], role)

    def test_the_bundle_key_is_no_key_with_another_role(self):
        check = [("owner_hex not in taken", "True")]
        for name, key in (("an approval key", OWNER_KEYS[1]), ("a node's key", NODE_KEYS["a"]), ("the anchor policy key", K_A), ("the root", ROOT)):
            with self.subTest(name):
                self.held_by("already has another role", check, lambda module: self.verify(
                    self.bundle("a", owner=key), self.bundle("c", owner=key), module=module, owner_key=typed(key)))


class Quorum(Case):
    COUNT = "len({one.exporter for one in verified}), len({one.signing_key for one in verified})"

    def test_one_peer_is_not_enough_for_either_command(self):
        for purpose in ("recover", "reanchor"):
            with self.subTest(purpose):
                # an exact match of counter, record and tip changes nothing: no exception is built
                self.held_by("1 of the 2", [("need = membership.node_floor(first.tip)", "need = 1")], lambda module: self.verify(
                    self.bundle("a", purpose=purpose), module=module, purpose=purpose, counter=3, records=[(3, m.digest(self.m3))]))
        self.refused("at least one bundle", self.verify)

    def test_one_node_counts_once_however_many_bundles_it_gives(self):
        self.held_by("1 of the 2", [("min(%s)" % self.COUNT, "len(verified)")],
                     lambda module: self.verify(self.bundle("a"), self.bundle("a"), module=module))

    def test_a_node_that_gave_two_bundles_is_named_once(self):
        agreed = self.verify(self.bundle("c"), self.bundle("a"), self.bundle("a"))
        self.assertEqual(agreed.exporters, ("a", "c"))

    def test_one_signing_key_counts_once_under_two_names(self):
        def two_names(module):
            one = chainbundle.verify(self.bundle("a"), owner_key=typed(BUNDLE_KEY), root_key=ROOT_PUB, site_id="site-b", target="b",
                                     purpose="recover", session=self.session, now=T0, last_known=None, counter=None, records=())
            return module.quorum([one, one._replace(exporter="c")])
        self.held_by("1 of the 2", [("min(%s)" % self.COUNT, "len({one.exporter for one in verified})")], two_names)

    def test_a_peer_that_may_not_authorize_neither_counts_nor_lowers_the_majority(self):
        chain = self.signed(self.m1, self.m2, manifest4(3, m.digest(self.m2), nodes4(c="QUARANTINED"), issued_at="2026-10-04T11:00:00Z"))
        self.held_by("may not authorize", [('membership.may(tip, st["exporter"], "authorize")', "True")],
                     lambda module: self.verify(self.bundle("a", chain=chain), self.bundle("c", chain=chain), module=module))
        live = 'need = sum(membership.may(first.tip, n["node_id"], "authorize") for n in first.tip["nodes"]) // 2'
        self.held_by("1 of the 2", [("need = membership.node_floor(first.tip)", live)],
                     lambda module: self.verify(self.bundle("a", chain=chain), module=module))

    def test_the_recovering_node_is_no_source_for_itself(self):
        self.held_by("its own recovery", [('st["exporter"] != target', "True")],
                     lambda module: self.verify(self.bundle("a"), self.bundle("b"), module=module))

    def test_the_tips_are_one_tip(self):
        self.held_by("end at different epochs", [("len({one.epoch for one in verified}) == 1", "True")],
                     lambda module: self.verify(self.bundle("a"), self.bundle("c", chain=self.chain[:2]), module=module))
        fork = manifest4(3, m.digest(self.m2), nodes4(), issued_at="2026-10-04T11:00:00Z", policy_version="p3")
        self.held_by("CONFLICT: the bundles' chains differ at epoch 3", [("ours == theirs", "True")],
                     lambda module: self.verify(self.bundle("a"), self.bundle("c", chain=self.signed(self.m1, self.m2, fork)), module=module))
        early = manifest4(2, m.digest(self.m1), nodes4(), issued_at="2026-10-04T10:30:00Z")
        self.refused("CONFLICT: the bundles' chains differ at epoch 2", self.verify, self.bundle("a"),
                     self.bundle("c", chain=self.signed(self.m1, early)))


class Chain(Case):
    def both(self, chain, **kw):
        return self.verify(self.bundle("a", chain=chain), self.bundle("c", chain=chain), **kw)

    def test_what_the_tpm_and_the_disk_still_hold_is_a_floor(self):
        self.held_by("below the TPM counter (4)", [("counter is None or tip[\"epoch\"] >= counter", "True")],
                     lambda module: self.both(self.chain, module=module, counter=4))
        record = [("epoch <= len(digests) and digests[epoch - 1] == recorded", "True")]
        for name, records in (("another manifest", [(2, "ab" * 32)]), ("a later epoch", [(4, "ab" * 32)]),
                              ("the second slot", [(3, m.digest(self.m3)), (2, "ab" * 32)])):
            with self.subTest(name):
                self.held_by("a record slot of the TPM holds", record, lambda module: self.both(self.chain, module=module, records=records))
        fork2 = manifest4(2, m.digest(self.m1), nodes4(), issued_at="2026-10-04T10:30:00Z")
        self.held_by("does not extend this node's last known manifest", [("recover.verify_chain(chain, root_key, last_known)",
                                                                          "recover.verify_chain(chain, root_key, None)")],
                     lambda module: self.both(self.chain, module=module, last_known=fork2))

    def test_no_older_schema_and_no_way_back_to_one(self):
        bare = [{k: v for k, v in n.items() if k != "signing_key"} for n in nodes4()]
        v3 = manifest3(1, "", bare)
        self.refused("v1 to v3", self.both, self.signed(v3))
        moved = manifest4(2, m.digest(v3), nodes4())
        whole = self.signed(v3, moved)
        self.assertEqual(self.both(whole).epoch, 2)
        self.refused("v1 to v3", self.both, whole[:1])                      # cut back to the part before v4, the anchor unreadable

    def test_a_single_node_chain_has_no_peer(self):
        chain = self.signed(single5(1, ""))
        self.refused("single-node", self.verify, self.bundle("a", chain=chain))

    def test_the_recovering_node_is_in_the_chain(self):
        self.held_by("d is not a node of", [("target in nodes", "True")], lambda module: self.verify(
            self.bundle("a", target="d"), self.bundle("c", target="d"), module=module, target="d"))

    def test_the_chain_starts_at_the_pinned_root_and_names_each_epoch_once(self):
        with self.assertRaises(m.Refused):
            self.both(self.signed(self.m1, self.m2, self.m3, root=OTHER_ROOT))
        with self.assertRaises(m.Refused):
            self.both(self.chain[1:])
        self.held_by("repeats an epoch", [('len(chain) == tip["epoch"]', "True")],
                     lambda module: self.both(self.signed(self.m1, self.m2, self.m2, self.m3), module=module))


class Document(Case):
    def test_one_document_has_one_form(self):
        good = json.loads(self.bundle("c"))
        self.held_by("not in its canonical form", [("raw == membership.canonical(doc)", "True")],
                     lambda module: self.verify(self.bundle("a"), json.dumps(good, indent=1).encode(), module=module))

    def test_anything_else_is_a_refusal_and_never_a_traceback(self):
        good = json.loads(self.bundle("c"))
        raw = m.canonical(good)
        st = good["statement"]
        cases = [("empty", b""), ("truncated", raw[:-1]), ("cut in half", raw[:len(raw) // 2]), ("not an object", b"[]"), ("not bytes", "{}"),
                 ("a field twice", raw.replace(b'{"chain"', b'{"schema":"x","chain"', 1)),
                 ("an unknown field", m.canonical(dict(good, private="x"))),
                 ("another schema", m.canonical(dict(good, schema="regalia-chain-bundle/v2"))),
                 ("no chain", m.canonical(dict(good, chain=[]))), ("a chain that is an object", m.canonical(dict(good, chain={"a": 1}))),
                 ("no statement", m.canonical(dict(good, statement=None)))]
        for field, values in (("epoch", ("3", 0, True, None)), ("issued", (-1, "1", True)), ("nonce", ("0f" * 8, "0F" * 16, 7)),
                              ("boot_id", ("", "a b", None)), ("exporter", ("A", "a\n", "", None)), ("target", ("../b", 1)), ("site_id", ("", 1)),
                              ("purpose", ("recount", None, [])), ("tip_digest", ("ab", None)), ("chain_sha256", ("AB" * 32, None))):
            cases += [("%s = %r" % (field, v), m.canonical(dict(good, statement=dict(st, **{field: v})))) for v in values]
        for name, bad in cases:
            with self.subTest(name), self.assertRaises(m.Refused):
                self.verify(self.bundle("a"), bad)
        for chain in ([None], [1], [{}], ["x"], [{"manifest": 1, "signature": 2}], [{"manifest": {}, "signature": {}}], self.chain + [None]):
            doc = dict(good, chain=chain, statement=dict(st, chain_sha256=chainbundle.chain_digest(chain)))
            with self.subTest(chain=str(chain)[:40]), self.assertRaises(m.Refused):
                self.verify(self.bundle("a"), m.canonical(doc))

    def test_its_size_is_capped_before_it_is_parsed(self):
        with unittest.mock.patch.object(chainbundle, "MAX_BUNDLE_BYTES", 100), \
                unittest.mock.patch.object(m.json, "loads", side_effect=AssertionError("parsed")):
            self.refused("at most 100 bytes", chainbundle.parse, b" " * 101)
        self.assertEqual(chainbundle.MAX_BUNDLE_BYTES, m.MAX_CHAIN_BYTES + 4096)

    def test_it_carries_public_data_only(self):
        """Every field name a bundle may hold, at any depth: nothing here can name a secret."""
        def names(value):
            if isinstance(value, dict):
                return set(value).union(*[names(v) for v in value.values()])
            return set().union(*[names(v) for v in value]) if isinstance(value, list) else set()
        held = names(json.loads(self.bundle("a")))
        self.assertTrue({"statement", "manifest", "signing_key"} <= held)
        self.assertEqual([n for n in held if any(w in n for w in ("private", "secret", "pin", "passphrase", "seed", "share"))], [])


class Session(Case):
    """One session is good for one operation: it is consumed before the first change, once, and a doubt is a refusal."""
    KEPT = ("os.unlink(path)\n", "pass\n")                          # the session is not removed
    # the two checks of a session's own mark: looked up before the prompt and at the end, and made only where there is none
    SPENT = ('not _spent(path, session["nonce"])', "True")
    EXCLUSIVE = ("os.O_CREAT | os.O_EXCL", "os.O_CREAT | os.O_TRUNC")

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, recover.SESSION_FILE)
        self.session = recover.new_session(self.path, "boot-1", now=lambda: T0)
        self.prompts, self.changes = [], []

    def fresh(self, at=T0):
        self.session = recover.new_session(self.path, "boot-1", now=lambda: at)

    def operate(self, raws, module=chainbundle, purpose="recover", now=T0 + 60):
        """The order both commands take: the session, the bundles, the prompt, the session consumed, the change."""
        session = module.held(self.path, "boot-1", lambda: now)
        agreed = self.verify(*raws, module=module, session=session, now=now, purpose=purpose)
        self.prompts.append(agreed.epoch)
        module.consume(self.path, session, "boot-1", lambda: now)
        self.changes.append(agreed.epoch)

    def in_another_process(self, at=T0 + 60, start=None):
        """Takes the session and consumes it in a process of its own, which then dies as if killed (status 9)."""
        code = ("import os, sys; sys.path.insert(0, sys.argv[1])\n"
                "from deploy.baremetal import chainbundle as c\n"
                "now = lambda: int(sys.argv[3])\n"
                "try:\n    held = c.held(sys.argv[2], 'boot-1', now); sys.stdin.read(); c.consume(sys.argv[2], held, 'boot-1', now)\n"
                "except c.Refused as refusal:\n    print(refusal); sys.stdout.flush(); os._exit(1)\n"
                "os._exit(9)\n")
        return subprocess.Popen([sys.executable, "-Es", "-c", code, str(REPOSITORY), self.path, str(at)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def test_the_same_bytes_after_a_crash_are_refused_before_any_prompt(self):
        """Killed after the session was consumed and before the restore; a new process in the same boot, inside the window."""
        for purpose in ("recover", "reanchor"):
            with self.subTest(purpose):
                self.fresh()
                raws = self.bundle("a", purpose=purpose), self.bundle("c", purpose=purpose)
                child = self.in_another_process()
                child.communicate("", timeout=60)
                self.assertEqual(child.returncode, 9)
                self.refused("already used", self.operate, raws, purpose=purpose)
                self.assertEqual((self.prompts, self.changes), ([], []))
                self.fresh(T0 + 30)                                                 # a new session, newly signed bundles
                self.operate((self.bundle("a", purpose=purpose), self.bundle("c", purpose=purpose)), purpose=purpose)
                self.assertEqual((self.prompts, self.changes), ([3], [3]))
                self.prompts, self.changes = [], []

    def marks(self):
        return [os.path.join(self.d, name) for name in sorted(os.listdir(self.d)) if name.startswith(recover.SESSION_FILE + chainbundle.USED)]

    def test_without_the_used_checks_the_same_bytes_run_twice(self):
        raws = self.bundle("a"), self.bundle("c")
        unchecked = mutant(self.KEPT, self.SPENT, self.EXCLUSIVE)
        self.operate(raws, module=unchecked)
        self.operate(raws, module=unchecked)
        self.assertEqual(self.changes, [3, 3])

    def test_the_used_mark_lost_in_the_same_boot_loses_the_session_too(self):
        def lost(module):
            self.fresh()
            raws = self.bundle("a"), self.bundle("c")
            self.operate(raws, module=module)
            marks = self.marks()
            self.assertEqual(len(marks), 1)
            os.unlink(marks[0])
            self.operate(raws, module=module)
        self.held_by("no recovery session", [self.KEPT], lost)
        for name in os.listdir(self.d):
            os.unlink(os.path.join(self.d, name))
        self.refused("no recovery session", self.operate, (self.bundle("a"), self.bundle("c")))

    def test_a_used_session_put_back_is_still_used(self):
        def put_back(module):
            self.fresh()
            raws = self.bundle("a"), self.bundle("c")
            kept = pathlib.Path(self.path).read_bytes()
            self.operate(raws, module=module)
            self.put_in(kept)
            self.prompts, self.changes = [], []
            self.operate(raws, module=module)
        self.held_by("the recovery session was already used", [self.SPENT, self.EXCLUSIVE], put_back)
        # each of the two checks stops it alone: the lookup before the prompt, the exclusive mark after it
        self.refused("the recovery session was already used", put_back, mutant(self.EXCLUSIVE))
        self.assertEqual((self.prompts, self.changes), ([], []))
        self.refused("cannot be marked as used", put_back, mutant(self.SPENT))
        self.assertEqual((self.prompts, self.changes), ([3], []))

    def put_in(self, raw):
        """The session file with the bytes `raw`, as a restored copy would leave it."""
        with open(self.path, "wb") as f:
            f.write(raw)
        os.chmod(self.path, 0o600)

    def test_an_earlier_used_session_put_back_after_another_is_still_used(self):
        """Every session used in this boot stays used, not only the newest."""
        def put_back(module):
            self.fresh()
            raws = self.bundle("a"), self.bundle("c")
            kept = pathlib.Path(self.path).read_bytes()
            self.operate(raws, module=module)
            self.fresh(T0 + 10)
            self.operate((self.bundle("a"), self.bundle("c")), module=module)
            self.put_in(kept)
            self.operate(raws, module=module)
        self.refused("the recovery session was already used", put_back, chainbundle)
        self.assertEqual((self.prompts, self.changes), ([3, 3], [3, 3]))            # refused before the prompt
        self.fresh(T0 + 20)                                                         # the control: a new session is taken
        self.operate((self.bundle("a"), self.bundle("c")))
        self.assertEqual(self.changes, [3, 3, 3])
        put_back(mutant(self.SPENT, self.EXCLUSIVE))
        self.assertEqual(self.changes, [3] * 6)

    def test_a_lookup_that_fails_never_means_unused(self):
        """Only "no such file" says a session has no mark: any other answer is a refusal, before the prompt and at the end."""
        lstat = os.lstat

        def failing(code):
            def look(path, *args, **kw):
                if os.fspath(path).startswith(self.path + chainbundle.USED):
                    raise OSError(code, os.strerror(code))
                return lstat(path, *args, **kw)
            return unittest.mock.patch.object(os, "lstat", side_effect=look)

        raws = self.bundle("a"), self.bundle("c")
        kept = pathlib.Path(self.path).read_bytes()
        self.operate(raws)
        for code in (errno.EIO, errno.EACCES, errno.ENOTDIR):
            self.put_in(kept)                                                       # used, and its mark cannot be looked up
            with failing(code):
                self.refused("cannot be shown unused", self.operate, raws)
            self.assertEqual((self.prompts, self.changes), ([3], [3]))
        with failing(errno.EIO):
            self.operate(raws, module=mutant(("except FileNotFoundError:\n        return False", "except OSError:\n        return False"),
                                             self.EXCLUSIVE))
        self.assertEqual(self.changes, [3, 3])
        self.fresh(T0 + 10)
        with failing(errno.EIO):                                                    # it was readable before the prompt, and is not now
            self.refused("cannot be shown unused", chainbundle.consume, self.path, self.session, "boot-1", lambda: T0 + 60)
        self.operate((self.bundle("a"), self.bundle("c")))                          # the control: the same one, once it can be read
        self.assertEqual(self.changes, [3, 3, 3])

    def test_the_session_and_its_window_are_checked_again_when_it_is_consumed(self):
        self.held_by("the recovery session is", [("current = _held(path, boot_id, seconds)", "current = _read(path)")], self.too_late)
        self.assertEqual(self.changes, [])
        self.fresh()
        first = self.session
        self.fresh()
        self.refused("another session", chainbundle.consume, self.path, first, "boot-1", lambda: T0)
        self.refused("from another boot", chainbundle.consume, self.path, self.session, "boot-2", lambda: T0)
        self.assertEqual(chainbundle.held(self.path, "boot-1", lambda: T0), self.session)       # neither refusal used it

    def too_late(self, module):
        self.fresh()
        module.consume(self.path, self.session, "boot-1", lambda: T0 + recover.SESSION_TTL + 1)

    def another_session(self):
        """Another session put at the path by something that does not take the lock."""
        self.put_in(m.canonical({"nonce": os.urandom(16).hex(), "boot_id": "boot-1", "issued": T0}))

    def test_a_session_replaced_while_it_is_consumed_is_not_taken_for_this_one(self):
        """`recover session` waits for the lock (the next test). The check stays for a writer that does not."""
        fsync = os.fsync

        def swapped(fd):
            self.another_session()
            fsync(fd)

        def scenario(module):
            self.fresh()
            with unittest.mock.patch.object(os, "fsync", side_effect=swapped):
                module.consume(self.path, self.session, "boot-1", lambda: T0)
        self.refused("another session took this one's place", scenario, chainbundle)
        self.assertNotEqual(chainbundle.held(self.path, "boot-1", lambda: T0), self.session)    # the other one is left, unused
        scenario(mutant(("_read(path) == session", "True")))

    def new_session_while(self, boundary):
        """`recover session` started from inside `boundary(hook)`, which calls `hook` while it holds the session's lock.
        Returns (the new session, whether it was written before the lock was given back). Nothing here waits for a time:
        the hook goes on once the writer has asked for the lock, or has written without it."""
        exclusive, moved, made, early = m._exclusive, threading.Event(), [], []

        def write():
            try:
                made.append(recover.new_session(self.path, "boot-1", now=lambda: T0 + 5))
            finally:
                moved.set()
        writer = threading.Thread(target=write, daemon=True)

        def asked(lock_path):
            if threading.current_thread() is writer:
                self.assertEqual(lock_path, self.path + ".lock")
                moved.set()
            return exclusive(lock_path)

        def hook():
            if not writer.ident:
                writer.start()
                self.assertTrue(moved.wait(60), "recover session neither asked for the lock nor wrote")
                early.append(bool(made))
        with unittest.mock.patch.object(m, "_exclusive", side_effect=asked):
            boundary(hook)
            writer.join(60)
        self.assertFalse(writer.is_alive())
        self.assertEqual((len(made), len(early)), (1, 1))
        return made[0], early[0]

    def test_a_session_made_between_the_last_check_and_the_removal_is_kept(self):
        """Without the shared lock the new session lands on the path consume() is about to remove, and is lost with it."""
        unlink = os.unlink

        def consuming(hook):
            def removing(path, *args, **kw):
                if os.fspath(path) == self.path:
                    hook()
                return unlink(path, *args, **kw)
            with unittest.mock.patch.object(os, "unlink", side_effect=removing):
                chainbundle.consume(self.path, self.session, "boot-1", lambda: T0)
        first = self.session
        made, early = self.new_session_while(consuming)
        self.assertFalse(early, "recover session wrote while consume() held the lock")
        self.assertEqual(chainbundle.held(self.path, "boot-1", lambda: T0 + 60), made)          # there, whole and unused
        self.assertEqual(self.marks(), [self.path + chainbundle.USED + "." + first["nonce"]])   # and only the first is used

    def test_a_session_is_never_read_while_it_is_being_written(self):
        """held() reads under the same lock, so a new session is seen whole or not yet."""
        read = chainbundle._read

        def holding(hook):
            def reading(path):
                hook()
                return read(path)
            with unittest.mock.patch.object(chainbundle, "_read", side_effect=reading):
                self.assertEqual(chainbundle.held(self.path, "boot-1", lambda: T0), self.session)
        made, early = self.new_session_while(holding)
        self.assertFalse(early, "recover session wrote while held() had the lock")
        self.assertEqual(chainbundle.held(self.path, "boot-1", lambda: T0 + 60), made)

    def test_the_session_s_lock_is_never_taken_through_a_link(self):
        target = os.path.join(self.d, "elsewhere")
        if os.path.lexists(self.path + ".lock"):
            os.unlink(self.path + ".lock")
        os.symlink(target, self.path + ".lock")
        before = pathlib.Path(self.path).read_bytes()
        self.refused("is a symbolic link", recover.new_session, self.path, "boot-1", now=lambda: T0 + 5)
        self.assertFalse(os.path.lexists(target))
        self.assertEqual(pathlib.Path(self.path).read_bytes(), before)

    def test_the_mark_is_read_back_before_the_first_change(self):
        unlink = os.unlink

        def scenario(module):
            self.fresh()

            def losing(path):
                unlink(path)
                for mark in self.marks():
                    unlink(mark)
            with unittest.mock.patch.object(os, "unlink", side_effect=losing):
                module.consume(self.path, self.session, "boot-1", lambda: T0)
        self.held_by("cannot be marked as used", [("_read(mark) == session", "True")], scenario)

    def test_of_several_at_once_one_goes_on(self):
        children = [self.in_another_process() for _ in range(4)]
        for child in children:
            child.stdin.close()
        said = [child.stdout.read() for child in children]
        for child in children:
            child.wait(timeout=60)
            child.stdout.close()
        self.assertEqual(sorted(child.returncode for child in children), [1, 1, 1, 9], said)

    def test_a_mark_that_cannot_be_made_or_kept_stops_the_operation(self):
        def unsynced(module):
            self.fresh()
            with unittest.mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "I/O error")):
                self.operate((self.bundle("a"), self.bundle("c")), module=module)
        self.refused("cannot be marked as used", unsynced, chainbundle)
        self.refused("the recovery session was already used", chainbundle.held, self.path, "boot-1", lambda: T0)    # a doubt: used
        marked = "        f.write(membership.canonical(session))\n        f.flush()\n        "                  # _make_mark's, not write()'s
        unsynced(mutant(("os.fsync(fd)\n", "pass\n"), (marked + "os.fsync(f.fileno())\n", marked + "pass\n")))
        self.changes = []
        opened = os.open

        def read_only(path, flags, *args, **kw):
            if os.fspath(path).startswith(self.path + chainbundle.USED):
                raise OSError(errno.EROFS, "read-only")
            return opened(path, flags, *args, **kw)
        for name, fails in (("open", read_only), ("unlink", OSError(errno.EROFS, "read-only"))):
            self.fresh()
            with unittest.mock.patch.object(os, name, side_effect=fails):
                self.refused("cannot be marked as used", self.operate, (self.bundle("a"), self.bundle("c")))
        self.assertEqual(self.changes, [])

    def test_a_mark_counts_whatever_it_holds(self):
        for name, make in (("empty", lambda mark: pathlib.Path(mark).write_bytes(b"")),
                           ("another session's", lambda mark: pathlib.Path(mark).write_bytes(b'{"nonce":"x"}')),
                           ("a link to nothing", lambda mark: os.symlink("nothing", mark)), ("a directory", os.mkdir)):
            with self.subTest(name):
                self.fresh()
                self.assertEqual(chainbundle.held(self.path, "boot-1", lambda: T0), self.session)
                make("%s%s.%s" % (self.path, chainbundle.USED, self.session["nonce"]))
                self.refused("the recovery session was already used", chainbundle.held, self.path, "boot-1", lambda: T0)

    def test_the_session_is_private_to_the_user_that_made_it(self):
        self.assertEqual(chainbundle.held(self.path, "boot-1", lambda: T0), self.session)
        private = [("held.st_mode & 0o077 == 0", "True")]

        def readable(module):
            os.chmod(self.path, 0o640)
            module.held(self.path, "boot-1", lambda: T0)
        self.held_by("is not a private file", private, readable)
        os.chmod(self.path, 0o600)

        def shared(module):
            os.chmod(self.d, 0o770)
            module.held(self.path, "boot-1", lambda: T0)
        self.held_by("can be changed by another user", [("where.st_mode & 0o022 == 0", "True")], shared)
        os.chmod(self.d, 0o700)
        real = os.path.join(self.d, "elsewhere.json")
        os.rename(self.path, real)
        os.symlink(real, self.path)
        self.refused("cannot be read", chainbundle.held, self.path, "boot-1", lambda: T0)

    def test_a_malformed_session_is_a_refusal(self):
        for change in ({"nonce": "0f" * 8}, {"nonce": 5}, {"issued": "1"}, {"issued": True}, {"boot_id": None}):
            with self.subTest(str(change)):
                with open(self.path, "w") as f:
                    json.dump(dict(self.session, **change), f)
                with self.assertRaises(m.Refused):
                    chainbundle.held(self.path, "boot-1", lambda: T0)


if __name__ == "__main__":
    unittest.main()
