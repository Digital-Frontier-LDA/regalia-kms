"""A production drill at a node's own console (regalia-kms-fvg): deploy/baremetal/drill.py's console(), the signed scripts it takes
(drillscript.py), and the two steps that sign them. No TPM, no nftables and no systemd: the node, its signing key and
its three programs are stood in for; the trail is a real one, written by trails.append.

Where a check is one line, the case is run twice: against the module, which refuses, and against the module with that line
taken out (a mutant), which does not."""
import ast
import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import types
import unittest
import unittest.mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from deploy.baremetal import drill, drillscript, membership as m, trails
import tests.test_baremetal_chainbundle as cb
from tests.test_baremetal_drill import FakeServer
from tests.test_baremetal_membership_v4 import NODE_KEYS, manifest3, nodes4, p256_sig, typed
from tests.test_baremetal_membership_v5 import single5

BASE = pathlib.Path(__file__).resolve().parent.parent / "deploy" / "baremetal"
T0 = cb.T0
DAY = 86400
IMAGE_KEY, OTHER_KEY = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))      # TEST: made here, kept nowhere
SCRIPT = {"schema": drillscript.SCHEMA, "name": "partition", "parameters": {"ttl_s": 600, "hold_s": 300}}


def pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def rsa_sig(key, message):
    return key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def without(name, old, new="True"):
    """deploy/baremetal/<name>.py with `old`, which stands in it exactly once, replaced by `new`."""
    text = (BASE / (name + ".py")).read_text()
    if text.count(old) != 1:
        raise AssertionError("a mutant's text stands %d times in %s: %r" % (text.count(old), name, old))
    made = types.ModuleType(name + "_mutant")
    made.__file__ = str(BASE / (name + ".py"))
    exec(compile(text.replace(old, new), name + "_mutant.py", "exec"), made.__dict__)
    return made


def signature(raw, key=IMAGE_KEY, name="partition", issued=T0, expires=T0 + 30 * DAY, **change):
    """The .sig bytes over the script `raw`; `change` is made after it was signed."""
    sha256 = hashlib.sha256(raw).hexdigest()
    # not drillscript.message: a window it refuses must be signable here, so that the node's own check is what refuses it
    signed = {"name": name, "script_sha256": sha256, "issued": issued, "expires": expires}
    sig = rsa_sig(key, drillscript.DOMAIN + m.canonical(signed)).hex()
    return m.canonical(dict(dict(signed, schema=drillscript.SIGNATURE_SCHEMA, sig=sig), **change))


class Fixture(cb.Case):
    """Node b, under a v4 manifest, with one signed drill in its image."""

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.image, self.trail = os.path.join(self.d, "drills"), os.path.join(self.d, "drill.jsonl")
        os.mkdir(self.image)
        self.raw = m.canonical(SCRIPT)
        self.ship(self.raw, signature(self.raw))
        for name, value in (("DIRECTORY", self.image), ("read_only", lambda directory: True)):
            patched = unittest.mock.patch.object(drillscript, name, value)
            patched.start()
            self.addCleanup(patched.stop)
        self.server, self.started, self.asked, self.slept = FakeServer(), [], [], []
        self.clock, self.tip = T0 + 60, self.m3
        self.cfg = {"node_id": "b", "run_dir": self.d}

    def ship(self, raw, sig):
        for name, data in (("partition.json", raw), ("partition.sig", sig)):
            path = pathlib.Path(self.image, name)
            path.unlink(missing_ok=True)
            if data is not None:
                path.write_bytes(data)

    def programs(self, argv, input=None, **_):
        """subprocess.run on node b, for LocalRunner."""
        self.started.append(argv[0])
        return self.server("b", [os.path.basename(argv[0])] + argv[1:], input)

    def answer(self, prompt):
        self.asked.append(prompt)
        return prompt.rsplit("Type exactly: ", 1)[1].split("\n", 1)[0]

    def console(self, module=drill, name="partition", **kw):
        node = types.SimpleNamespace(node_id="b", cfg=self.cfg, manifest=lambda: self.tip)
        args = dict(runner=module.LocalRunner("b", run=self.programs), record=lambda event: trails.append(self.trail, event),
                    image_key=lambda tip: pem(IMAGE_KEY), signer=lambda: lambda message: p256_sig(NODE_KEYS["b"], message), ask=self.answer, now=lambda: self.clock,
                    sleep=self.slept.append)
        people = kw.pop("operator", "op-a"), kw.pop("witness", "wit-b")
        args.update(kw)
        return module.console(node, name, *people, **args)

    def lines(self):
        if not os.path.exists(self.trail):
            return []
        with open(self.trail, "rb") as f:
            return [json.loads(line) for line in f]

    def denied(self, reason, asked=None, **kw):
        """Refused for `reason`, one DENY line saying so, and nothing done to the node."""
        before = len(self.lines())
        self.refused(reason, self.console, **kw)
        added = self.lines()[before:]
        self.assertEqual([(e["event"], e["outcome"]) for e in added], [("drill", "DENY")])
        self.assertIn(reason, added[0]["reason"])
        self.assertEqual((self.server.table, self.server.timer, drill.Journal(os.path.join(self.d, drill.JOURNAL_FILE)).entries()), (False, False, []))
        if asked is not None:
            self.assertEqual(len(self.asked), asked)


class Console(Fixture):
    def test_a_signed_drill_cuts_holds_and_takes_the_cut_back(self):
        passed, digest = self.console()
        self.assertTrue(passed)
        self.assertEqual((self.server.table, self.server.timer, self.slept), (False, False, [300]))
        self.assertIn("--on-active=600s", next(argv for _, argv, _ in self.server.calls if argv[0] == "systemd-run"))   # the script's
        self.assertEqual(set(self.started), {"/usr/sbin/nft", "/usr/bin/systemctl", "/usr/bin/systemd-run"})
        self.assertEqual(self.lines()[-1]["report_sha256"], digest)

    def test_the_result_is_a_chained_trail_the_shipper_takes_and_the_node_signed_it(self):
        self.console()
        self.assertEqual({k: v for k, v in trails.verify(self.trail).items() if k != "head"}, {"lines": 2, "chained": 2, "legacy": 0, "torn": 0})
        request, last = self.lines()
        self.assertEqual([(e["event"], e["outcome"], e["node_id"], e["drill"]) for e in (request, last)],
                         [("drill", "REQUEST", "b", "partition"), ("drill", "ALLOW", "b", "partition")])
        self.assertEqual((last["operator"], last["witness"], last["script_sha256"]), ("op-a", "wit-b", hashlib.sha256(self.raw).hexdigest()))
        self.assertEqual(last["attested"], list(drill.REQUIRED_CHECKS))                       # said, never claimed as measured
        data = m.canonical(last["report"])
        self.assertEqual((last["report"]["passed"], hashlib.sha256(data).hexdigest()), (True, last["report_sha256"]))
        m.verify_revocation("ecdsa-p256", typed(NODE_KEYS["b"])["key"], drill.REPORT_DOMAIN + data, last["report_sig"], "report")
        with open(self.trail, "rb") as f:                                                     # internal/audit/trail.go: maxTrailContent
            self.assertTrue(all(len(line) <= 40 << 10 for line in f), "the collector would get this line's hash and not its content")
        self.assertEqual(trails.where(drill.TRAIL), "/var/log/regalia/drill.jsonl")

    def test_a_runner_that_reaches_another_machine_is_refused(self):
        def remote(node, argv, input=None):
            return self.server(node, argv, input)
        self.denied("only at the node's own console", runner=remote, asked=0)
        self.assertEqual(self.server.calls, [])
        self.denied("only at the node's own console", runner=drill.LocalRunner("a", run=self.programs), asked=0)
        mutant = without("drill", "type(runner) is LocalRunner and runner.node_id == node.node_id")
        self.assertTrue(self.console(module=mutant, runner=remote)[0])                       # so the check is what refuses it

    def test_the_local_runner_starts_three_programs_here_and_nothing_else(self):
        runner = drill.LocalRunner("b", run=self.programs)
        self.refused("it does nothing to a", runner, "a", ["nft", "list", "table"])
        for argv in (["ssh", "a", "true"], ["sh", "-c", "true"], ["/usr/sbin/nft", "-f", "-"], []):
            with self.subTest(argv=argv):
                self.refused("a production drill starts only", runner, "b", argv)
        self.assertEqual(self.started, [])

    def test_an_image_key_the_measurements_do_not_approve_runs_none(self):
        asked = []

        def unapproved(tip):
            asked.append(tip)
            raise m.Refused("the running image's system-phase PCR key is not one the root approved")
        self.denied("not one the root approved", image_key=unapproved, asked=0)
        self.assertEqual(asked, [self.tip])                                                    # judged under this manifest

    def test_a_single_node_or_an_old_manifest_has_no_partition_drill(self):
        for reason, tip in (("refused under the single-node profile", single5(1, "")), ("names its nodes' signing keys", manifest3(1, "", nodes4()))):
            with self.subTest(reason):
                self.tip = tip
                self.denied(reason, asked=0)

    def test_two_people_and_plain_names(self):
        for people in ({"operator": "a", "witness": "A"}, {"operator": ""}, {"witness": "b\nc"}):
            with self.subTest(people):
                self.denied("witness" if "witness" in people else "operator", asked=0, **people)

    def test_the_phrase_is_this_drill_s_and_the_unmeasured_checks_are_shown(self):
        shown = []

        def wrong(prompt):
            shown.append(prompt)
            return "yes"
        self.denied("is not this drill's", ask=wrong)
        for check in drill.REQUIRED_CHECKS:
            self.assertIn(check, shown[0])

    def test_a_signature_that_ran_out_while_the_prompt_stood_open_is_refused(self):
        def slow(prompt):
            self.clock += 31 * DAY
            return self.answer(prompt)
        self.denied("is not good now", ask=slow)

    def test_nothing_is_injected_that_cannot_be_recorded(self):
        def full(event):
            raise OSError("no space left on device")
        with self.assertRaisesRegex(OSError, "no space left"):
            self.console(record=full)
        self.assertEqual(self.server.calls, [])

    def test_a_node_that_cannot_sign_refuses_before_the_cut(self):
        def unable():
            raise m.Refused("this boot is not a UKI")
        self.denied("this boot is not a UKI", signer=unable, asked=0)

    def test_a_report_that_could_not_be_signed_is_recorded_and_is_no_pass(self):
        def fails(message):
            raise m.Refused("the TPM went away")
        self.assertFalse(self.console(signer=lambda: fails)[0])
        last = self.lines()[-1]
        self.assertEqual((last["outcome"], "report_sig" in last), ("INCOMPLETE", False))
        self.assertIn("the report is not signed", last["reason"])
        self.assertEqual((self.server.table, self.server.timer), (False, False))

    def test_a_cut_that_ended_by_itself_is_no_pass(self):
        def fired(seconds):
            self.server.table = self.server.timer = False                                      # the dead-man timer, early
        self.assertFalse(self.console(sleep=fired)[0])
        self.assertEqual((self.lines()[-1]["outcome"], self.lines()[-1]["reason"]), ("INCOMPLETE", "a predicate failed"))

    def test_a_cut_that_stays_is_no_pass_stops_the_next_drill_and_restore_takes_it_back(self):
        self.server.fail = lambda argv: argv[:3] == ["nft", "delete", "table"]
        self.assertFalse(self.console()[0])
        last = self.lines()[-1]
        self.assertEqual((last["outcome"], last["report"]["passed"]), ("INCOMPLETE", False))
        self.assertIn("a fault is not undone", last["reason"])
        self.refused("run restore first", self.console)
        self.server.fail = lambda argv: False
        journal = drill.Journal(os.path.join(self.d, drill.JOURNAL_FILE))
        done, failed = drill.restore_here("b", drill.LocalRunner("b", run=self.programs), journal, lambda event: trails.append(self.trail, event))
        self.assertEqual((len(done), failed, self.server.table, journal.pending()), (1, [], False, []))
        self.assertEqual((self.lines()[-1]["event"], self.lines()[-1]["outcome"]), ("drill-restore", "ALLOW"))


class Signed(Fixture):
    """What the image must hold for a drill to run, at the console: each case but the last is one file changed."""

    def test_a_drill_that_is_not_signed_as_it_stands_is_refused(self):
        edited = m.canonical(dict(SCRIPT, parameters={"ttl_s": 3600, "hold_s": 300}))
        good = json.loads(signature(self.raw))
        for name, raw, sig, reason in (
                ("no signature", self.raw, None, "is not signed"),
                ("no script", None, signature(self.raw), "there is no"),
                ("edited", edited, signature(self.raw), "it was changed"),
                ("edited, and its digest with it", edited, m.canonical(dict(good, script_sha256=hashlib.sha256(edited).hexdigest())), "does not verify"),
                ("another key", self.raw, signature(self.raw, key=OTHER_KEY), "does not verify"),
                ("an empty signature", self.raw, signature(self.raw, sig=""), "must be 512 lowercase hex"),
                ("a longer life than was signed", self.raw, signature(self.raw, expires=T0 + 61).replace(b"%d" % (T0 + 61), b"%d" % (T0 + 99)),
                 "does not verify"),
                ("not yet good", self.raw, signature(self.raw, issued=T0 + 61), "is not good now"),
                ("expired", self.raw, signature(self.raw, expires=T0 + 60), "is not good now"),
                ("good for too long", self.raw, signature(self.raw, expires=T0 + drillscript.MAX_VALID_S + 1), "at most"),
                ("a field more", self.raw, m.canonical(dict(good, note="x")), "fields mismatch"),
                ("not JSON", self.raw, b"signed", "")):
            with self.subTest(name):
                self.ship(raw, sig)
                self.denied(reason, asked=0)

    def test_each_check_is_what_refuses(self):
        key, edited = pem(IMAGE_KEY), m.canonical(dict(SCRIPT, parameters={"ttl_s": 3600, "hold_s": 300}))
        for old, new, raw, sig, reason in (
                ("        key.verify(bytes.fromhex(sig), signed, padding.PKCS1v15(), hashes.SHA256())\n", "        pass\n",
                 self.raw, signature(self.raw, key=OTHER_KEY), "does not verify"),
                ('doc["script_sha256"] == sha256', "True", edited, signature(self.raw), "it was changed"),
                ("    in_window(found, now)\n", "", self.raw, signature(self.raw, expires=T0 + 60), "is not good now"),
                ("expires - issued <= MAX_VALID_S", "True", self.raw, signature(self.raw, expires=T0 + drillscript.MAX_VALID_S + 1), "at most")):
            with self.subTest(reason):
                self.refused(reason, drillscript.judged, "partition", raw, sig, key, T0 + 60)
                mutant = without("drillscript", old, new)
                if reason == "it was changed":                                                 # the signature still stands behind it
                    self.refused("does not verify", mutant.judged, "partition", raw, sig, key, T0 + 60)
                else:
                    self.assertEqual(mutant.judged("partition", raw, sig, key, T0 + 60).sha256, hashlib.sha256(raw).hexdigest())

    def test_a_script_gives_a_known_drill_its_own_parameters_and_no_more(self):
        for reason, change in (("schema must be", {"schema": "x"}), ("names another drill", {"name": "other"}), ("fields mismatch", {"run": "sh"}),
                               ("fields mismatch", {"parameters": {"ttl_s": 600}}), ("ttl_s must be", {"parameters": {"ttl_s": 3601, "hold_s": 1}}),
                               ("hold_s must be", {"parameters": {"ttl_s": 600, "hold_s": True}}),
                               ("dead-man timer", {"parameters": {"ttl_s": 600, "hold_s": 541}})):
            with self.subTest(change):
                raw = m.canonical(dict(SCRIPT, **change))
                self.ship(raw, signature(raw))                                                # signed: the form is judged all the same
                self.denied(reason, asked=0)

    def test_a_drill_is_named_and_never_a_path(self):
        for name in ("../drills/partition", "partition.json", "power", "", None):
            with self.subTest(name=name):
                self.denied("is not a drill", name=name, asked=0)

    def test_only_a_read_only_usr_is_the_image(self):
        with unittest.mock.patch.object(drillscript, "read_only", return_value=False):
            self.denied("can be written", asked=0)
        with unittest.mock.patch.object(drillscript, "DIRECTORY", os.path.join(self.d, "none")), \
                unittest.mock.patch.object(drillscript, "read_only", side_effect=FileNotFoundError("no such directory")):
            self.denied("ships no drills", asked=0)

    def test_read_only_is_the_file_system_s_own_word(self):
        module = without("drillscript", "MARGIN_S = 60 ", "MARGIN_S = 60 ")                      # unchanged: the fixture stands in for the imported one
        for flag, want in ((os.ST_RDONLY, True), (0, False)):
            with unittest.mock.patch("os.statvfs", return_value=types.SimpleNamespace(f_flag=flag)):
                self.assertIs(module.read_only("/usr"), want)
        self.assertEqual(module.DIRECTORY, "/usr/lib/regalia-kms/deploy/baremetal/drills")

    def test_the_script_this_tree_ships_is_well_formed(self):
        """Every drill has its script; a .sig is added when an image is signed for, and one that is there is for the script beside it."""
        source = pathlib.Path(drillscript.SOURCE)
        self.assertEqual(sorted(p.stem for p in source.glob("*.json")), sorted(drillscript.SCRIPTS))
        for name in drillscript.SCRIPTS:
            raw, _ = drillscript.script(name, drillscript.SOURCE)
            sig = source / (name + ".sig")
            if sig.exists():
                self.assertEqual(json.loads(sig.read_bytes())["script_sha256"], hashlib.sha256(raw).hexdigest())


class Command(unittest.TestCase):
    def main(self, *argv, euid=0):
        said = io.StringIO()
        with unittest.mock.patch("os.geteuid", return_value=euid), contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), \
                unittest.mock.patch("deploy.baremetal.node.load", side_effect=AssertionError("the configuration was read")):
            return drill.main(list(argv)), said.getvalue()

    def test_the_arguments_are_a_drill_and_two_people(self):
        good = ["run", "--script", "partition", "--operator", "a", "--witness", "b"]
        for argv in (good + ["--ttl", "60"], good + ["--node", "a"], good + ["--host", "192.0.2.1"], good + ["--config", "/tmp/node.json"],
                     good + ["x"], ["run", "--script", "/tmp/partition.json", "--operator", "a", "--witness", "b"], good[:-2],
                     ["run", "--scr", "partition", "--operator", "a", "--witness", "b"], ["partition", "--node", "b"], ["restore", "--host", "b=192.0.2.1"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as stopped:
                self.main(*argv)
            self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(self.main(*good, euid=1000)[0], 1)                                   # the form is right: refused as not root

    def test_the_production_tools_hold_no_remote_shell(self):
        """In their code: a name, an argument or a string. What a comment or a docstring says is not a way in."""
        for name in ("drill", "drillscript", "redfish", "fence"):
            tree, words = ast.parse((BASE / (name + ".py")).read_text()), set()
            prose = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef))
                     and n.body and isinstance(n.body[0], ast.Expr)}
            for n in ast.walk(tree):
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in prose:
                    words.add(n.value)
                words |= {getattr(n, field) for field in ("id", "attr", "arg", "name") if isinstance(getattr(n, field, None), str)}
            self.assertEqual([w for w in words if any(s in w.lower() for s in ("ssh", "scp", "sftp", "rsync", "paramiko"))], [], name)


class Signing(Fixture):
    """drillscript statement, the image key's signature over it, drillscript attach: what comes out is what a node takes."""

    def run_tool(self, *argv):
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), unittest.mock.patch.object(drillscript, "SOURCE", self.image), \
                unittest.mock.patch("time.time", return_value=float(T0)):
            return drillscript.main(list(argv)), said.getvalue()

    # not "signed": that name is the base case's, and its setUp calls it to build the chain
    def signed_drill(self, key=IMAGE_KEY, public=IMAGE_KEY, edit=lambda: None):
        paths = {n: os.path.join(tempfile.mkdtemp(dir=self.d), n) for n in ("statement", "raw", "pem", "sig")}
        self.assertEqual(self.run_tool("statement", "--script", "partition", "--out", paths["statement"])[0], 0)
        edit()
        pathlib.Path(paths["raw"]).write_bytes(rsa_sig(key, pathlib.Path(paths["statement"]).read_bytes()))
        pathlib.Path(paths["pem"]).write_bytes(pem(public))
        code, said = self.run_tool("attach", "--statement", paths["statement"], "--signature", paths["raw"], "--image-key", paths["pem"], "--out", paths["sig"])
        return code, said, pathlib.Path(paths["sig"])

    def test_the_node_takes_it(self):
        code, said, sig = self.signed_drill()
        self.assertEqual(code, 0, said)
        self.ship(self.raw, sig.read_bytes())
        self.assertTrue(self.console()[0])

    def test_what_a_node_would_refuse_is_not_written(self):
        for reason, kw in (("does not verify", {"key": OTHER_KEY}), ("it was changed", {"edit": lambda: self.ship(m.canonical(SCRIPT) + b"\n", None)})):
            with self.subTest(reason):
                code, said, sig = self.signed_drill(**kw)
                self.assertEqual((code, sig.exists()), (1, False))
                self.assertIn(reason, said)
        self.assertEqual(self.run_tool("statement", "--script", "partition", "--valid-days", "91", "--out", os.path.join(self.d, "x"))[0], 1)


if __name__ == "__main__":
    unittest.main()
