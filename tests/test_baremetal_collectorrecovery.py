"""deploy/baremetal/collectorrecovery.py and owner.py sign-collector-recovery (regalia-kms-l7kx): the owner's statement for an
audit collector that is empty, or lost events it had confirmed. The node's side is cmd/regalia-kms/collector_recovery_test.go;
tests/vectors/collector-recovery-v1.json holds the two to the same bytes."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import tests.test_baremetal_heartbeat as hbt
from deploy.baremetal import collectorrecovery as cr, keyfd, membership as m, owner, p11sign
from tests.test_baremetal_membership_v4 import OWNER_KEYS, ed25519, manifest4, nodes4, pub

T0 = 1791201600                                              # 2026-10-05T12:00:00Z
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINE = "recover sitea a mark 6 collector 3 journal 8 5e5e5e5e collector-certificate c0c0c0c0"


class Card:
    """A token that remembers what it was asked to sign."""

    def __init__(self, key):
        self.key, self.signed = key, []

    def public(self):
        return pub(self.key)

    def sign(self, message):
        self.signed.append(message)
        return self.key.sign(message)


class OwnerTool(unittest.TestCase):
    """Through owner.main with its exact argv: the chain verified from the pinned root, the line typed at the terminal."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.m1 = manifest4(1, "", nodes4())
        self.m2 = manifest4(2, m.digest(self.m1), nodes4(c="QUARANTINED"))
        self.root = hbt.pub(hbt.ROOT)
        self.chain = self.write("chain.json", [{"manifest": man, "signature": {
            "signer": "root", "key": self.root, "sig": hbt.ROOT.sign(m.DOMAIN + m.canonical(man)).hex()}} for man in (self.m1, self.m2)])
        self.out = os.path.join(self.d, "signed.json")
        self.card, self.opened, self.prompts = Card(OWNER_KEYS[0]), 0, 0

    def write(self, name, value):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            json.dump(value, f)
        return path

    def request(self, **over):
        body = {"schema": "regalia.collector-recovery/v1", "node_id": "a", "site": "sitea", "journal_sequence": 8,
                "journal_hash": "sha256:" + "5e" * 32, "shipped_sequence": 6, "collector_sequence": 3, "collector_hash": "sha256:" + "7c" * 32,
                "collector_origin": "https://collector.example:8443", "collector_cert_sha256": "c0" * 32, "client_cert_sha256": "d1" * 32,
                "previous_client_cert_sha256": "d1" * 32, "manifest_epoch": 2, "manifest_digest": m.digest(self.m2)}
        body.update(over)
        return body

    def run_tool(self, request, typed=LINE, extra=(), on_a_node=False):
        """(exit code, what was shown, what was refused, the file written or None)"""
        def open_card(*args, **kw):
            self.opened += 1
            return self.card

        def tty_line(prompt):
            self.prompts += 1
            return typed
        exists = os.path.exists
        marks = (lambda path: path in owner.NODE_MARKS or exists(path)) if on_a_node else (lambda path: path not in owner.NODE_MARKS and exists(path))
        shown, refused = io.StringIO(), io.StringIO()
        with mock.patch.object(p11sign, "Pkcs11Signer", open_card), mock.patch.object(keyfd, "tty_line", tty_line), \
                mock.patch.object(owner.os.path, "exists", marks), mock.patch.object(owner.time, "time", lambda: T0), \
                contextlib.redirect_stdout(shown), contextlib.redirect_stderr(refused):
            code = owner.main(["sign-collector-recovery", "--chain", self.chain, "--root-key", self.root,
                               "--request", self.write("request.json", request), "--out", self.out,
                               "--module", "/nonexistent/opensc-pkcs11.so", "--serial", "12345678"] + list(extra))
        signed = None
        if exists(self.out):
            with open(self.out) as f:
                signed = json.load(f)
        return code, shown.getvalue(), refused.getvalue(), signed

    def refused(self, reason, request, **kw):
        code, _, refused, signed = self.run_tool(request, **kw)
        self.assertEqual((code, signed, self.card.signed), (1, None, []), refused)
        self.assertIn(reason, refused)

    def test_it_signs_the_request_for_an_hour(self):
        request = self.request()
        code, shown, refused, signed = self.run_tool(request)
        self.assertEqual(code, 0, refused)
        self.assertEqual(set(signed), {"recovery", "signature"})
        self.assertEqual(signed["recovery"], dict(request, issued_at="2026-10-05T12:00:00Z", expires_at="2026-10-05T13:00:00Z"))
        message = b"regalia-collector-recovery/v1\x00" + m.canonical(signed["recovery"])
        self.assertEqual(self.card.signed, [message])
        self.assertEqual(m.counting_parties(self.m2, message, [signed["signature"]], "test"), {"owner"})
        self.assertEqual((self.opened, self.prompts), (1, 1))
        for name, value in signed["recovery"].items():
            self.assertIn(str(value), shown, name)
        self.assertIn("Type exactly: " + LINE + "\n", shown)
        self.assertIn("under any certificate", shown)               # the question a higher sequence elsewhere answers

    def test_an_empty_collector(self):
        request = self.request(collector_sequence=0, collector_hash="", shipped_sequence=0, previous_client_cert_sha256="unknown")
        code, shown, refused, signed = self.run_tool(
            request, typed="recover sitea a mark 0 collector 0 journal 8 5e5e5e5e collector-certificate c0c0c0c0")
        self.assertEqual(code, 0, refused)
        self.assertEqual((signed["recovery"]["collector_sequence"], signed["recovery"]["collector_hash"]), (0, ""))
        self.assertIn("EMPTY", shown)

    def test_a_node_never_signs(self):
        self.refused("this is a KMS node", self.request(), on_a_node=True)
        self.assertEqual(self.opened, 0)

    def test_the_line_binds_every_part_the_owner_checked(self):
        for typed in ("", "recover", LINE.upper(), LINE.replace("sitea", "siteb"), LINE.replace(" a ", " b "),
                      LINE.replace("mark 6", "mark 5"), LINE.replace("collector 3", "collector 2"), LINE.replace("journal 8", "journal 9"),
                      LINE.replace("5e5e5e5e", "5e5e5e5f"), LINE.replace("c0c0c0c0", "c0c0c0c1")):
            with self.subTest(typed):
                self.refused("the line typed is not this statement's", self.request(), typed=typed)
        self.assertEqual(self.opened, 0)                             # no card, and so no PIN, before the line

    def test_another_card_is_refused_before_it_signs(self):
        self.card = Card(ed25519(77))
        self.refused("not one of the tip manifest's owner_keys", self.request())

    def test_a_pin_from_the_environment_is_for_tests_only(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("REGALIA_OWNER_TEST", None)
            self.refused("--pin-env is for tests only", self.request(), extra=["--pin-env", "SOME_PIN"])
        self.assertEqual(self.opened, 0)

    def test_a_request_for_another_manifest_or_a_node_that_does_not_count(self):
        self.refused("is not this chain's last", self.request(manifest_epoch=1, manifest_digest=m.digest(self.m1)))
        self.refused("is not this chain's last", self.request(manifest_digest="ab" * 32))
        for node_id in ("c", "z"):                                   # quarantined, and unknown
            with self.subTest(node_id):
                self.refused("does not count", self.request(node_id=node_id), typed=LINE.replace(" a ", " %s " % node_id))
        self.assertEqual(self.opened, 0)

    def test_a_malformed_request_is_never_shown_for_signing(self):
        hash_ = "sha256:" + "ab" * 32
        for field, value in (("schema", "regalia.collector-recovery/v2"), ("node_id", "a\nb"), ("node_id", 1), ("site", "site a"), ("site", ""),
                             ("site", "a" * 65), ("journal_sequence", 0), ("journal_sequence", True), ("journal_sequence", "8"),
                             ("journal_hash", "5e" * 32), ("journal_hash", ""), ("shipped_sequence", -1), ("shipped_sequence", 9),
                             ("collector_sequence", 9), ("collector_sequence", None), ("collector_sequence", 0), ("collector_hash", ""),
                             ("collector_hash", hash_.upper()), ("collector_origin", "http://collector.example"),
                             ("collector_origin", "https://collector.example/\x1b[2K"), ("collector_cert_sha256", "unknown"),
                             ("client_cert_sha256", ""), ("previous_client_cert_sha256", ""), ("previous_client_cert_sha256", "none"),
                             ("manifest_epoch", "2"), ("manifest_digest", hash_)):
            with self.subTest(field=field, value=value):
                self.refused(field, self.request(**{field: value}))
        request = self.request()
        del request["shipped_sequence"]
        self.refused("shipped_sequence", request)
        # the times are the tool's own: a request cannot choose them
        self.refused("issued_at", self.request(issued_at="2026-10-05T12:00:00Z", expires_at="2036-10-05T12:00:00Z"))
        self.assertEqual((self.opened, self.prompts), (0, 0))

    def test_a_file_that_is_there_is_kept(self):
        with open(self.out, "w") as f:
            f.write("{}")
        code, _, refused, signed = self.run_tool(self.request())
        self.assertEqual((code, signed), (1, {}), refused)


class Vector(unittest.TestCase):
    """tests/vectors/collector-recovery-v1.json is what this module signs, and cmd/regalia-kms checks the same bytes."""

    def test_the_vector_is_what_the_generator_makes_now(self):
        with open(os.path.join(ROOT_DIR, "tests", "vectors", "collector-recovery-v1.json")) as f:
            held = json.load(f)
        made = subprocess.run([sys.executable, "-Es", os.path.join(ROOT_DIR, "tests", "vectors", "make-collector-recovery-v1.py")],
                              capture_output=True, text=True, check=True, cwd=ROOT_DIR).stdout
        self.assertEqual(json.loads(made), held,
                         "regenerate: python3 -Es tests/vectors/make-collector-recovery-v1.py > tests/vectors/collector-recovery-v1.json")
        self.assertTrue(any(c["statement"]["collector_sequence"] == 0 for c in held["cases"]))
        self.assertTrue(all(bytes.fromhex(c["message"]).startswith(cr.DOMAIN) for c in held["cases"]))


if __name__ == "__main__":
    unittest.main()
