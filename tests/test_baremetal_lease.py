"""deploy/baremetal/lease.py (#74, Phase 14): a running node serves only while an ACTIVE peer with fresh
membership keeps vouching for it. PoC 14.1-14.4 as decisions, each binding of the signed lease with its own
refusal, and the time rules.

The issuers' TPM quotes are built here and signed with OpenSSL P-256 keys (as tests/test_baremetal_attest.py
does); the last class runs issue, install, revocation and a subject reboot on software TPMs."""
import copy
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
import unittest.mock

from deploy.baremetal import attest, lease
from deploy.baremetal import heartbeat as hb
from deploy.baremetal import membership as m
from tests.swtpm_socket import swtpm_socket
import tests.test_baremetal_heartbeat as hbt   # FakeTpm, beat, pub, REVOKE: the heartbeat fixtures

T0 = hbt.T0
SESSION, OTHER_SESSION = "5e" * 32, "0b" * 32
# D32 (#432): the subject's stated etcd cluster and revision, and its daemon's session key
CLUSTER, OTHER_CLUSTER, REVISION, STATE_EPOCH = "c1" * 8, "c2" * 8, 7, 1


def _session_key(seed):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


SESSION_KEY, OTHER_SESSION_KEY = _session_key(7), _session_key(8)
STATE = {"cluster_id": CLUSTER, "state_epoch": STATE_EPOCH, "state_revision": REVISION, "session_key": SESSION_KEY}       # a request's v2 fields
SOURCES = dict(state=lambda: (CLUSTER, STATE_EPOCH, REVISION), session_key=lambda: SESSION_KEY)          # a Holder's


def primed_floor(held=0):
    """An issuer's RevisionFloor that has watched etcd for just over one lease and had applied `held` a lease ago."""
    floor = lease.RevisionFloor(clock=lambda: 100000.0)
    floor.started, floor.cluster_id, floor.epoch = 100000.0 - lease.MAX_LIFETIME - 1, CLUSTER, STATE_EPOCH
    floor.seen = [(100000.0 - lease.MAX_LIFETIME - 1, held)]
    return floor
NAMES = ("a", "b", "c")


def slurp(path):
    with open(path, "rb") as f:
        return f.read()


def b2(data):
    return struct.pack(">H", len(data)) + data


class Key:
    """One node's TPM identity: an EK Name, and an AK whose private half OpenSSL holds."""

    def __init__(self, directory, name, n):
        self.pem = os.path.join(directory, name + ".pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.pem],
                       check=True, capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-in", self.pem, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        area = struct.pack(">HHI", attest.ALG_ECC, attest.ALG_SHA256, attest.AK_ATTRIBUTES) + b2(b"") + struct.pack(
            ">HHHHH", attest.ALG_NULL, attest.ALG_ECDSA, attest.ALG_SHA256, attest.CURVE_P256, attest.ALG_NULL) + b2(der[-64:-32]) + b2(der[-32:])
        self.ak_public = b2(area)
        self.ak_name = attest.ak_identity(self.ak_public)[0].hex()
        self.ek_name = "000b" + ("%02x" % (0x10 + n)) * 32

    def signer(self, ek_name=None, ak_public=None, reset=1):
        """What TpmSigner returns: a quote over the digest, by this AK under this EK (in the TPM's boot `reset`)."""
        def sign(digest):
            signer = attest.qualified_name(bytes.fromhex(ek_name or self.ek_name), bytes.fromhex(self.ak_name))
            quote = (struct.pack(">IH", attest.TPM_GENERATED, attest.ST_ATTEST_QUOTE) + b2(signer) + b2(digest)
                     + struct.pack(">QIIB", 1000, reset, 0, 1) + bytes(8) + struct.pack(">IHB", 1, attest.ALG_SHA256, 3)
                     + bytes([0x80, 0, 0]) + b2(hashlib.sha256(bytes(32)).digest()))
            with tempfile.NamedTemporaryFile() as f:
                f.write(quote)
                f.flush()
                sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.pem, f.name], check=True, capture_output=True).stdout
            return {"ak_public": (ak_public or self.ak_public).hex(), "quote": quote.hex(), "sig": sig.hex()}
        return sign


def sign(body, key, **kw):
    """An envelope for an arbitrary lease body: what a peer that signs anything would produce."""
    return {"lease": body, "signature": key.signer(**kw)(lease.signed_digest(body))}


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keydir = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.keydir)
        cls.keys = {name: Key(cls.keydir, name, i) for i, name in enumerate(NAMES)}

    def manifest(self, epoch=1, prev="", **states):
        return {"schema": m.SCHEMA, "epoch": epoch, "prev_digest": prev, "policy_version": "p1",
                "issued_at": "2026-09-21T09:00:00Z", "revocation_keys": [hbt.pub(hbt.REVOKE)],
                "nodes": [{"node_id": n, "state": states.get(n, "ACTIVE"), "ek_name": self.keys[n].ek_name,
                           "ak_name": self.keys[n].ak_name, "wg_boot_pub": ("%02x" % (0x70 + i)) * 32,
                           "wg_service_pub": ("%02x" % (0xa0 + i)) * 32, "hsm_serials": ["DENK04041%02d" % i]}
                          for i, n in enumerate(NAMES)]}

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.now, self.authenticated, self.ticks = T0 + 60, True, 5000
        self.boottime, self.revision = 100000.0, REVISION               # CLOCK_BOOTTIME (s), and the subject's applied revision
        self.clock = lambda: (self.now, self.authenticated)
        self.m1 = self.manifest()
        self.sequence = 0
        self.peers = {name: self.peer(name) for name in ("b", "c")}
        self.beat(self.m1)
        self.holder = lease.Holder("a", SESSION, self.clock, lambda: self.ticks, os.path.join(self.d, "lease.json"),
                                   rand=lambda n: os.urandom(n), state=lambda: (CLUSTER, STATE_EPOCH, self.revision), session_key=lambda: SESSION_KEY)

    def peer(self, name, tag=""):
        """A peer's own state: its heartbeat counter and freshness, and its attestation verifier for node a."""
        tpm = hbt.FakeTpm()
        counter = hb.Counter("0x1500018", lock_path=os.path.join(self.d, name + tag + ".lock"), run=tpm)
        counter.define()
        freshness = hb.Freshness(counter, self.clock, lambda: self.ticks, os.path.join(self.d, name + tag + "-freshness.json"))
        policy = {"schema": attest.POLICY_SCHEMA, "nodes": {"a": {"ek_name": self.keys["a"].ek_name,
                                                                  "tpm_firmware_version": "0" * 16, "pcrs": {"7": "00" * 32}}}}
        attester = attest.Verifier(policy, os.path.join(self.d, name + tag + "-attest.json"), now=lambda: self.now)
        self.enroll(attester, self.keys["a"].ak_public)
        return {"freshness": freshness, "attester": attester, "signer": self.keys[name].signer(), "floor": self.floor()}

    def floor(self, held=0, watched=None):
        """An issuer's RevisionFloor that has watched etcd for `watched` seconds (default: just over one lease) and had
        applied revision `held` one lease ago."""
        watched = lease.MAX_LIFETIME + 1 if watched is None else watched
        floor = lease.RevisionFloor(clock=lambda: self.boottime)
        floor.started = self.boottime - watched
        if watched > lease.MAX_LIFETIME:
            floor.cluster_id, floor.epoch, floor.seen = CLUSTER, STATE_EPOCH, [(self.boottime - lease.MAX_LIFETIME - 1, held)]
        return floor

    @staticmethod
    def enroll(attester, ak_public):
        with open(attester.state_path, "w") as f:
            json.dump({"schema": attest.STATE_SCHEMA, "nodes": {"a": {"ak_public": ak_public.hex()}}, "nonces": {}}, f)

    def beat(self, manifest, peers=("b", "c"), **kw):
        self.sequence += 1
        for name in peers:
            self.peers[name]["freshness"].accept(hbt.beat(manifest, self.sequence, **kw), manifest)

    def later(self, seconds):
        self.now += seconds
        self.ticks += seconds * 1000

    def evidence(self, attester, manifest, session=SESSION, reset=1, signed_by="a", binding="state", **quoted):
        """Node a's fresh quote for `attester`: over a nonce it issues now, this epoch and that boot session, binding
        `binding` (D32: the request's lease.request_binding) (`quoted` overrides what the quote is really over)."""
        nonce = attester.nonce("a")
        if binding == "state":
            binding = lease.request_binding(dict(STATE, state_revision=self.revision))
        key = b"ephemeral key of boot " + bytes.fromhex(session)
        fields = dict(node_id="a", epoch=manifest["epoch"], session_id=bytes.fromhex(session), ephemeral_public=key, nonce=nonce)
        fields.update(quoted)
        signed = self.keys[signed_by].signer(ek_name=self.keys["a"].ek_name, reset=reset)(
            attest.qualifying_data(*fields.values(), binding=binding))
        return {"ephemeral_public": key.hex(), "nonce": nonce.hex(), "quote": signed["quote"], "signature": signed["sig"]}

    def issue(self, issuer="b", manifest=None, request=None, evidence="default", reset=1, **kw):
        manifest = manifest or self.m1
        peer = self.peers.get(issuer, self.peers["b"])
        args = dict(attester=peer["attester"], freshness=peer["freshness"], signer=peer["signer"], floor=peer["floor"])
        args.update(kw)
        request = request or self.holder.request()
        if evidence == "default":
            session = request["session_id"] if m.re.fullmatch("[0-9a-f]{64}", str(request.get("session_id"))) else SESSION
            try:
                binding = lease.request_binding(request)
            except (KeyError, TypeError, ValueError):
                binding = None                               # a malformed request: refused before any quote is judged
            evidence = self.evidence(args["attester"], manifest, session, reset, binding=binding)
        return lease.issue(manifest, issuer, request, evidence=evidence, **args)

    def body(self, manifest=None, **override):
        """A well-formed lease body for node a from peer b."""
        manifest = manifest or self.m1
        return dict({"schema": lease.SCHEMA, "node_id": "a", "ak_name": self.keys["a"].ak_name, "issuer": "b",
                     "epoch": manifest["epoch"], "manifest_digest": m.digest(manifest), "session_id": SESSION, "nonce": "11" * 32,
                     "cluster_id": CLUSTER, "state_epoch": STATE_EPOCH, "state_revision": REVISION, "session_key": SESSION_KEY,
                     "issued_at": hbt.stamp(self.now), "expires_at": hbt.stamp(self.now + lease.MAX_LIFETIME)}, **override)

    # ---- regalia-kms-dx7.3: the single-node profile's self-issued lease (SelfIssued, and admission's Single) ----

    def single(self, epoch=1, prev="", state="ACTIVE"):
        """A v5 single-node manifest naming node a alone, under a's TPM identities."""
        import tests.test_baremetal_membership_v5 as v5
        return v5.single5(epoch, prev, nodes=[dict(v5.one("a", state), ek_name=self.keys["a"].ek_name, ak_name=self.keys["a"].ak_name)])

    def multi5(self):
        """A v5 multi-node manifest of three nodes, under their TPM identities."""
        import tests.test_baremetal_membership_v5 as v5
        nodes = [dict(n, ek_name=self.keys[n["node_id"]].ek_name, ak_name=self.keys[n["node_id"]].ak_name) for n in v5.nodes4()]
        return v5.manifest5(1, "", nodes)

    def self_issuing(self):
        """Node a's own issuer parts (self.own) and its single-node manifest (self.s1). Its verifier of its own quotes is
        b's here: the same policy for a, and a's AK enrolled."""
        self.s1 = self.single()
        self.own = {"attester": self.peers["b"]["attester"], "freshness": LiveHeartbeat(self.clock, lambda: self.now + 3600),
                    "signer": self.keys["a"].signer(), "floor": self.floor()}

    def issue_self(self, manifest=None, request=None, evidence="default", node_id="a", **kw):
        manifest = manifest or self.s1
        args = dict(self.own, **kw)
        request = request or self.holder.request()
        if evidence == "default":
            evidence = self.evidence(args["attester"], manifest, request["session_id"], binding=lease.request_binding(request))
        return lease.issue_self(manifest, node_id, request, evidence=evidence, **args)

    def refused(self, reason, fn, *args, **kw):
        with self.assertRaises(m.Refused) as caught:
            fn(*args, **kw)
        self.assertIn(reason, str(caught.exception))


class Verify(Case):
    """What every verifier requires, whoever it is."""

    def test_a_lease_from_an_active_peer_is_good_for_its_thirty_seconds(self):
        envelope = self.issue()
        self.assertEqual(lease.verify(envelope, self.m1, self.now), lease.MAX_LIFETIME)
        self.assertEqual(sorted(envelope["lease"]), sorted(lease.LEASE_KEYS))
        self.later(lease.MAX_LIFETIME - 1)
        self.assertEqual(lease.verify(envelope, self.m1, self.now), 1)
        self.later(1)
        self.refused("EXPIRED", lease.verify, envelope, self.m1, self.now)

    def test_every_field_is_under_the_signature(self):
        envelope = self.issue()
        for field, other in (("node_id", "c"), ("ak_name", self.keys["c"].ak_name), ("issuer", "c"), ("epoch", 2),
                             ("manifest_digest", "00" * 32), ("session_id", OTHER_SESSION), ("nonce", "22" * 32),
                             ("issued_at", hbt.stamp(self.now + 1)), ("expires_at", hbt.stamp(self.now + 299)), ("schema", "x"),
                             ("cluster_id", OTHER_CLUSTER), ("state_revision", REVISION + 1), ("session_key", OTHER_SESSION_KEY)):
            with self.subTest(field=field):
                altered = copy.deepcopy(envelope)
                altered["lease"][field] = other
                with self.assertRaises(m.Refused):
                    lease.verify(altered, self.manifest(2, m.digest(self.m1)) if field == "epoch" else self.m1, self.now)
        self.assertEqual(sorted(envelope["lease"]), sorted(lease.LEASE_KEYS))   # and there is no field outside it

    def test_each_binding_is_refused_on_its_own_even_when_validly_signed(self):
        b, c, a = self.keys["b"], self.keys["c"], self.keys["a"]
        for label, reason, envelope in (
                ("another subject AK", "names another AK than the manifest's for a", sign(self.body(ak_name=c.ak_name), b)),
                ("a subject not in the manifest", "z is not in the manifest", sign(self.body(node_id="z"), b)),
                ("an issuer not in the manifest", "z may not authorize", sign(self.body(issuer="z"), b)),
                ("self-issued", "a node does not vouch for itself", sign(self.body(issuer="a"), a)),
                ("signed by another node's AK", "not signed by the AK the manifest names for b", sign(self.body(), c)),
                ("b's AK under another EK", "not signed by b's AK under the EK the manifest names", sign(self.body(), b, ek_name=c.ek_name)),
                ("another manifest at this epoch", "another manifest at epoch 1 (digest mismatch)", sign(self.body(manifest_digest="00" * 32), b)),
                ("a newer epoch than the verifier's", "newer than this verifier's 1: fetch the chain", sign(self.body(epoch=2), b)),
                ("too long a life", "lives at most %d seconds" % lease.MAX_LIFETIME, sign(self.body(expires_at=hbt.stamp(self.now + lease.MAX_LIFETIME + 1)), b)),
                ("no life", "expires_at must be after issued_at", sign(self.body(expires_at=hbt.stamp(self.now)), b)),
                ("issued in the future", "issued in the future", sign(self.body(issued_at=hbt.stamp(self.now + lease.FUTURE_SKEW + 1), expires_at=hbt.stamp(self.now + lease.FUTURE_SKEW + 1 + lease.MAX_LIFETIME)), b)),
                ("expired", "EXPIRED", sign(self.body(issued_at=hbt.stamp(self.now - lease.MAX_LIFETIME - 10), expires_at=hbt.stamp(self.now - 10)), b))):
            with self.subTest(label):
                self.refused(reason, lease.verify, envelope, self.m1, self.now)
        skew = lease.FUTURE_SKEW
        ahead = sign(self.body(issued_at=hbt.stamp(self.now + skew), expires_at=hbt.stamp(self.now + skew + lease.MAX_LIFETIME)), b)
        self.assertEqual(lease.verify(ahead, self.m1, self.now), skew + lease.MAX_LIFETIME)   # the skew allowed between two authenticated clocks

    def test_the_quote_must_be_a_tpm_quote_over_this_lease_under_the_lease_domain(self):
        body, b = self.body(), self.keys["b"]
        no_domain = {"lease": body, "signature": b.signer()(hashlib.sha256(m.canonical(body)).digest())}
        self.refused("the quote is not over this lease", lease.verify, no_domain, self.m1, self.now)
        heartbeat_domain = {"lease": body, "signature": b.signer()(hashlib.sha256(hb.DOMAIN + m.canonical(body)).digest())}
        self.refused("the quote is not over this lease", lease.verify, heartbeat_domain, self.m1, self.now)
        good = sign(body, b)
        for label, reason, change in (
                ("an altered signature", "signature does not verify", lambda s: s.update(sig=s["sig"][:-2] + ("00" if s["sig"][-2:] != "00" else "01"))),
                ("an altered quote", "signature does not verify", lambda s: s.update(quote=s["quote"][:-2] + ("ff" if s["quote"][-2:] != "ff" else "fe"))),
                ("not a TPM structure", "lease signature is refused", lambda s: s.update(quote="00" * 40)),
                ("an unrestricted key", "restricted, sign-only", lambda s: s.update(ak_public=s["ak_public"].replace("00050072", "00040072", 1))),
                ("uppercase hex", "signature.sig must be lowercase hex", lambda s: s.update(sig=s["sig"].upper())),
                ("an oversized quote", "signature.quote must be lowercase hex, at most 1024 bytes", lambda s: s.update(quote="00" * 1025)),
                ("an extra field", "signature fields mismatch", lambda s: s.update(key="x"))):
            with self.subTest(label):
                envelope = copy.deepcopy(good)
                change(envelope["signature"])
                self.refused(reason, lease.verify, envelope, self.m1, self.now)
        self.refused("envelope fields mismatch", lease.verify, dict(good, extra=1), self.m1, self.now)
        self.assertEqual(lease.verify(good, self.m1, self.now), lease.MAX_LIFETIME)

    def test_poc_14_3_a_manifest_that_revokes_the_subject_or_the_issuer_kills_the_lease_at_once(self):
        envelope = self.issue()
        for state in ("QUARANTINED", "RETIRED", "REVOKED_STOLEN", "MAINTENANCE"):
            with self.subTest(subject=state):
                revoked = self.manifest(2, m.digest(self.m1), a=state)
                self.refused("a may not serve under epoch 2 (%s)" % state, lease.verify, envelope, revoked, self.now)
        for state in ("QUARANTINED", "RETIRED", "REVOKED_STOLEN", "MAINTENANCE", "DRAINING"):
            with self.subTest(issuer=state):
                self.refused("b may not authorize under epoch 2", lease.verify, envelope, self.manifest(2, m.digest(self.m1), b=state), self.now)
        # an unrelated change (c drained) does not: the verifier's own manifest still lets a serve and b authorize
        self.assertEqual(lease.verify(envelope, self.manifest(2, m.digest(self.m1), c="DRAINING"), self.now), lease.MAX_LIFETIME)
        draining = self.manifest(a="DRAINING")           # a DRAINING node still serves, so it is still vouched for
        self.beat(draining)
        self.assertEqual(lease.verify(self.issue(manifest=draining), draining, self.now), lease.MAX_LIFETIME)

    def test_malformed_leases_are_refused(self):
        for label, reason, change in (
                ("unknown field", "lease fields mismatch", lambda b: b.update(site="sitea")),
                ("missing nonce", "lease fields mismatch", lambda b: b.pop("nonce")),
                ("schema", "schema must be", lambda b: b.update(schema="regalia.runtime-lease/v0")),
                ("node id", "node_id must be a node ID", lambda b: b.update(node_id="A")),
                ("issuer", "issuer must be a node ID", lambda b: b.update(issuer="")),
                ("ak_name", "ak_name must be 68 lowercase hex", lambda b: b.update(ak_name="00")),
                ("epoch", "epoch must be an integer >= 1", lambda b: b.update(epoch=True)),
                ("session", "session_id must be 64 lowercase hex", lambda b: b.update(session_id="5E" * 32)),
                ("nonce", "nonce must be 64 lowercase hex", lambda b: b.update(nonce="1")),
                ("time", "issued_at must be UTC", lambda b: b.update(issued_at=self.now))):
            with self.subTest(label):
                body = self.body()
                change(body)
                self.refused(reason, lease.verify, sign(body, self.keys["b"]), self.m1, self.now)


class Issue(Case):
    """What a peer requires before it vouches."""

    def test_poc_14_1_an_active_peer_with_fresh_membership_issues_to_a_node_that_re_attested(self):
        request = self.holder.request()
        envelope = self.issue(request=request)
        self.assertEqual(envelope["lease"], self.body(nonce=request["nonce"]))
        self.assertEqual(self.holder.install(envelope, self.m1), lease.MAX_LIFETIME)
        self.assertEqual(self.holder.check(self.m1), lease.MAX_LIFETIME)

    def test_a_lease_never_outlives_the_issuer_s_heartbeat(self):
        self.later(hb.MAX_LIFETIME - 60 - 15)           # the heartbeat has 15 s left, less than a lease
        envelope = self.issue()
        self.assertEqual(lease.verify(envelope, self.m1, self.now), 15)
        self.later(15)
        self.refused("EXPIRED: the heartbeat expired", self.issue)

    def test_who_may_issue_and_to_whom(self):
        for state in ("MAINTENANCE", "DRAINING", "QUARANTINED", "RETIRED", "REVOKED_STOLEN"):
            with self.subTest(issuer=state):
                self.refused("b may not authorize under epoch 1", self.issue, manifest=self.manifest(b=state))
        for state in ("MAINTENANCE", "QUARANTINED", "RETIRED", "REVOKED_STOLEN"):
            with self.subTest(subject=state):
                self.refused("a may not serve under epoch 1: no lease", self.issue, manifest=self.manifest(a=state))
        self.refused("z may not authorize", self.issue, issuer="z")
        self.refused("a node does not vouch for itself", self.issue, issuer="a")
        self.refused("z may not serve", self.issue, request={"node_id": "z", "session_id": SESSION, "nonce": "11" * 32, **STATE})

    def test_partition_and_signer_outage_a_peer_without_a_live_heartbeat_issues_nothing(self):
        cut_off = self.peer("b", "-cut-off")             # a peer that never received a heartbeat
        self.refused("no heartbeat is held", self.issue, freshness=cut_off["freshness"])
        m2 = self.manifest(2, m.digest(self.m1), c="DRAINING")
        self.refused("the heartbeat is for epoch 1, the current manifest is epoch 2", self.issue, manifest=m2)   # new epoch, no heartbeat for it yet
        self.later(hb.MAX_LIFETIME)                      # no quorum signs for a day
        self.refused("EXPIRED: the heartbeat expired", self.issue)
        self.beat(self.m1, issued=self.now)
        self.assertEqual(lease.verify(self.issue(), self.m1, self.now), lease.MAX_LIFETIME)

    def test_time_must_be_authenticated_and_not_run_backwards(self):
        self.authenticated = False
        self.refused("time is not authenticated", self.issue)
        self.authenticated = True
        self.issue()
        self.now -= 3600
        self.refused("the clock went backwards", self.issue)

    def test_the_subject_re_attests_in_the_call_as_the_node_the_manifest_names(self):
        b = self.peers["b"]
        self.refused("has not re-attested", self.issue, evidence=None)
        # recency: the quote answers a nonce the peer issued just now, once
        used = self.evidence(b["attester"], self.m1)
        self.issue(evidence=used)
        self.refused("attestation is refused: the nonce is not outstanding", self.issue, evidence=used)       # an earlier attestation, replayed
        stale = self.evidence(b["attester"], self.m1)
        self.later(attest.NONCE_TTL + 1)
        self.refused("attestation is refused: the nonce expired", self.issue, evidence=stale)                  # a quote from minutes ago
        to_c = self.evidence(self.peers["c"]["attester"], self.m1)
        self.refused("attestation is refused: the nonce is not outstanding", self.issue, evidence=to_c)        # a quote made for another peer
        # what the quote is over: this node, this epoch, the boot session in the request
        for field, value in (("session_id", bytes.fromhex(OTHER_SESSION)), ("epoch", 7), ("node_id", "c")):
            with self.subTest(field=field):
                self.refused("attestation is refused: the quote is not bound to this transcript", self.issue,
                             evidence=self.evidence(b["attester"], self.m1, **{field: value}))
        self.refused("attestation is refused: the quote is not bound to this transcript", self.issue,
                     request=dict(self.holder.request(), session_id=OTHER_SESSION), evidence=self.evidence(b["attester"], self.m1))
        # and the identities attest.py checks are the manifest's
        b["attester"].nodes["a"]["ek_name"] = self.keys["c"].ek_name
        self.refused("does not pin the manifest's EK for a", self.issue)
        b["attester"].nodes["a"]["ek_name"] = self.keys["a"].ek_name
        # another AK enrolled for a on this peer (in a's own TPM or not): a quote that verifies under it is
        # still not a quote by the AK the manifest names
        self.enroll(b["attester"], self.keys["c"].ak_public)
        self.refused("attestation is refused: the quote's signature does not verify", self.issue)
        self.refused("the attested AK is not the AK the manifest names for a", self.issue,
                     evidence=self.evidence(b["attester"], self.m1, signed_by="c"))
        self.enroll(b["attester"], self.keys["a"].ak_public)
        # ... also when it is enrolled between the lease code looking and the verifier verifying
        swapped = self.evidence(b["attester"], self.m1, signed_by="c")
        real = b["attester"].verify

        def enroll_then_verify(*args, **kw):
            with open(b["attester"].state_path) as f:
                state = json.load(f)
            state["nodes"]["a"]["ak_public"] = self.keys["c"].ak_public.hex()
            with open(b["attester"].state_path, "w") as f:
                json.dump(state, f)
            # a lease is asked for by a booted node, and its quote binds the request's state and session key (D32)
            self.assertEqual(kw, {"phase": "system", "binding": lease.request_binding(dict(STATE, state_revision=self.revision))})
            return real(*args, **kw)
        b["attester"].verify = enroll_then_verify
        self.refused("the attested AK is not the AK the manifest names for a", self.issue, evidence=swapped)
        b["attester"].verify = real
        self.enroll(b["attester"], self.keys["a"].ak_public)
        good = self.evidence(b["attester"], self.m1)
        for label, reason, change in (("an extra field", "attestation evidence fields mismatch", lambda e: e.update(verdict="ok")),
                                      ("uppercase", "evidence.quote must be lowercase hex", lambda e: e.update(quote=e["quote"].upper())),
                                      ("an oversized key", "evidence.ephemeral_public must be lowercase hex, at most 512 bytes", lambda e: e.update(ephemeral_public="00" * 513)),
                                      ("an altered signature", "attestation is refused: the quote's signature does not verify", lambda e: e.update(signature=e["signature"][:-2] + "%02x" % (int(e["signature"][-2:], 16) ^ 0xff))),   # never the byte it was
                                      # the optional PCR values (the unlock exchange's version 2): checked here for form, by the verifier for meaning
                                      ("pcr_values not a map", "evidence.pcr_values must map PCR indices 0-23", lambda e: e.update(pcr_values=["7"])),
                                      ("pcr_values empty", "evidence.pcr_values must map PCR indices 0-23", lambda e: e.update(pcr_values={})),
                                      ("PCR 24", "evidence.pcr_values must map PCR indices 0-23", lambda e: e.update(pcr_values={"24": "00" * 32})),
                                      ("PCR 07", "evidence.pcr_values must map PCR indices 0-23", lambda e: e.update(pcr_values={"07": "00" * 32})),
                                      ("a short value", "evidence.pcr_values must map PCR indices 0-23", lambda e: e.update(pcr_values={"7": "00" * 31})),
                                      ("an uppercase value", "evidence.pcr_values must map PCR indices 0-23", lambda e: e.update(pcr_values={"7": "AB" * 32})),
                                      ("a null", "evidence.pcr_values must map PCR indices 0-23", lambda e: e.update(pcr_values=None))):
            with self.subTest(label):
                evidence = dict(good)
                change(evidence)
                self.refused(reason, self.issue, evidence=evidence)
        # values that are not the quoted ones reach the verifier and are refused there (fresh evidence: a nonce is good once)
        self.refused("the reported PCR values do not match the quote", self.issue,
                     evidence=dict(self.evidence(b["attester"], self.m1), pcr_values={"7": "11" * 32}))
        # the values that ARE the quoted ones are taken, and the evidence without them is the same request as before
        self.issue(evidence=dict(self.evidence(b["attester"], self.m1), pcr_values={"7": "00" * 32}))
        with open(b["attester"].state_path, "w") as f:
            f.write("{")
        self.refused("the subject's attestation is refused", self.issue, evidence=good)
        del b["attester"].nodes["a"]
        self.refused("does not pin the manifest's EK for a", self.issue, evidence=good)

    def test_a_slow_attestation_cannot_carry_the_lease_past_the_heartbeat(self):
        self.later(hb.MAX_LIFETIME - 60 - 20)            # the heartbeat has 20 s left
        heartbeat_expiry = self.now + 20
        b = self.peers["b"]
        real = b["attester"].verify

        def slow(*args, **kw):
            self.later(10)                               # the attestation takes 10 s
            return real(*args, **kw)
        b["attester"].verify = slow
        envelope = self.issue()
        self.assertEqual(envelope["lease"]["expires_at"], hbt.stamp(heartbeat_expiry))
        self.assertEqual(envelope["lease"]["issued_at"], hbt.stamp(heartbeat_expiry - 20))   # 30 s from then would pass it

    def test_a_malformed_request_is_refused(self):
        for label, reason, request in (("extra field", "lease request fields mismatch", {"node_id": "a", "session_id": SESSION, "nonce": "11" * 32, "ttl": 9, **STATE}),
                                       ("node id", "node_id must be a node ID", {"node_id": "A!", "session_id": SESSION, "nonce": "11" * 32, **STATE}),
                                       ("session", "session_id must be 64 lowercase hex", {"node_id": "a", "session_id": "x", "nonce": "11" * 32, **STATE}),
                                       ("nonce", "nonce must be 64 lowercase hex", {"node_id": "a", "session_id": SESSION, "nonce": "11", **STATE})):
            with self.subTest(label):
                self.refused(reason, self.issue, request=request)

    def test_a_tpm_that_cannot_sign_is_a_refusal(self):
        for failing in ("tpm2_readpublic", "tpm2_quote"):
            with self.subTest(failing=failing):
                run = lambda argv, **kw: subprocess.CompletedProcess(argv, 1 if argv[0] == failing else 0, b"", b"no")
                self.refused("%s failed: the lease cannot be signed" % failing, self.issue, signer=lease.TpmSigner(run=run))


class Hold(Case):
    """The running node's side."""

    def test_only_a_lease_that_answers_this_node_s_own_request_is_installed_and_only_once(self):
        self.refused("no runtime lease is held", self.holder.check, self.m1)
        envelope = self.issue()
        self.assertEqual(self.holder.install(envelope, self.m1), lease.MAX_LIFETIME)
        self.refused("answers no request this node has outstanding", self.holder.install, envelope, self.m1)          # replayed
        foreign = self.issue(request={"node_id": "a", "session_id": SESSION, "nonce": "ab" * 32, **STATE})                       # asked for by someone else
        self.refused("answers no request this node has outstanding", self.holder.install, foreign, self.m1)
        self.assertEqual(self.holder.check(self.m1), lease.MAX_LIFETIME)

    def test_a_lease_does_not_survive_the_subject_s_reboot(self):
        envelope = self.issue()
        self.holder.install(envelope, self.m1)
        rebooted = lease.Holder("a", OTHER_SESSION, self.clock, lambda: self.ticks, self.holder.state_path, **SOURCES)
        self.refused("another boot session of this node", rebooted.check, self.m1)      # even if /run had survived
        fresh = lease.Holder("a", OTHER_SESSION, self.clock, lambda: self.ticks, os.path.join(self.d, "after-reboot.json"), **SOURCES)
        request = self.holder.request()                  # a request made before the reboot, answered after it
        self.refused("another boot session of this node", fresh.install, self.issue(request=request), self.m1)
        self.refused("no runtime lease is held", fresh.check, self.m1)
        new = fresh.request()
        self.assertEqual(new["session_id"], OTHER_SESSION)
        self.assertEqual(fresh.install(self.issue(request=new, reset=2), self.m1), lease.MAX_LIFETIME)

    def test_a_lease_for_another_node_is_not_installed(self):
        other = lease.Holder("c", SESSION, self.clock, lambda: self.ticks, os.path.join(self.d, "c.json"), **SOURCES)
        request = other.request()
        self.refused("the lease is for a, not for this node", other.install, self.issue(request=dict(request, node_id="a")), self.m1)

    def test_poc_14_2_when_one_peer_stops_the_other_renews_and_nothing_else_changes(self):
        before = copy.deepcopy(self.m1)
        self.holder.install(self.issue("b"), self.m1)
        self.later(lease.MAX_LIFETIME // 3)
        self.assertTrue(self.holder.due(self.m1))        # a third used: renew
        request = self.holder.request()
        self.refused("no heartbeat is held", self.issue, "b", request=request, freshness=self.peer("b", "-gone")["freshness"])   # b is gone
        renewed = self.issue("c", request=request)
        self.assertEqual(self.holder.install(renewed, self.m1), lease.MAX_LIFETIME)
        self.assertFalse(self.holder.due(self.m1))
        with open(self.holder.state_path) as f:
            self.assertEqual(json.load(f)["envelope"]["lease"]["issuer"], "c")
        # c vouching changed no membership and named no site: a lease has no field that could promote anyone
        self.assertEqual(self.m1, before)
        self.assertEqual(set(renewed["lease"]) & {"site", "state", "role", "active", "fencing_epoch"}, set())

    def test_conflicting_renewals_keep_the_later_expiry(self):
        to_b, to_c = self.holder.request(), self.holder.request()
        from_b = self.issue("b", request=to_b)
        self.later(10)
        from_c = self.issue("c", request=to_c)
        self.assertEqual(self.holder.install(from_c, self.m1), lease.MAX_LIFETIME)
        # the answer to the EARLIER request arrives late: c's answer retired that request, so it is refused
        self.refused("answers no request this node has outstanding", self.holder.install, from_b, self.m1)
        with open(self.holder.state_path) as f:
            state = json.load(f)
        self.assertEqual((state["envelope"]["lease"]["issuer"], state["nonces"]), ("c", []))
        self.later(lease.MAX_LIFETIME - 9)
        self.refused("EXPIRED", lease.verify, from_b, self.m1, self.now)
        self.assertEqual(self.holder.check(self.m1), 9)

    def test_on_a_tie_the_lease_just_asked_for_is_held_and_it_must_still_answer_an_outstanding_request(self):
        """Two leases that expire at the same instant. The later-installed one wins: the daemon serves a token
        only under a lease asked for after its own start, so a renewal asked for that reason must not be
        dropped for an older lease of the same length. Winning a tie is no way around the nonce."""
        first = self.issue("b")
        self.assertEqual(self.holder.install(first, self.m1), lease.MAX_LIFETIME)
        second = self.issue("c")                                         # the same second: the same expiry
        self.assertEqual(second["lease"]["expires_at"], first["lease"]["expires_at"])
        self.assertEqual(self.holder.install(second, self.m1), lease.MAX_LIFETIME)
        self.assertEqual(self.holder.held()["lease"]["nonce"], second["lease"]["nonce"])
        self.refused("answers no request this node has outstanding", self.holder.install, first, self.m1)    # the first one again: a replay
        self.refused("answers no request this node has outstanding", self.holder.install, second, self.m1)
        self.assertEqual(self.holder.held()["lease"]["nonce"], second["lease"]["nonce"])
        # a strictly shorter one is still not taken over a longer one held (the later request, answered by a
        # peer whose own heartbeat runs out sooner)
        self.later(10)
        self.holder.install(self.issue("c"), self.m1)
        body = dict(self.issue("b")["lease"], expires_at=hbt.stamp(self.now + lease.MAX_LIFETIME // 2))
        short = {"lease": body, "signature": self.keys["b"].signer()(lease.signed_digest(body))}
        self.assertEqual(self.holder.install(short, self.m1), lease.MAX_LIFETIME)
        self.assertEqual(self.holder.held()["lease"]["issuer"], "c")

    def test_a_preferred_lease_is_held_whatever_its_life_and_is_verified_like_any_other(self):
        self.holder.install(self.issue("c"), self.m1)
        body = dict(self.issue("b")["lease"], expires_at=hbt.stamp(self.now + lease.MAX_LIFETIME // 2))
        short = sign(body, self.keys["b"])
        self.assertEqual(self.holder.install(short, self.m1, prefer=True), lease.MAX_LIFETIME // 2)
        self.assertEqual(self.holder.held()["lease"]["issuer"], "b")
        self.refused("answers no request this node has outstanding", self.holder.install, short, self.m1, prefer=True)   # a replay, preferred or not
        forged = sign(dict(self.issue("b")["lease"], node_id="c"), self.keys["b"])
        with self.assertRaises(m.Refused):
            self.holder.install(forged, self.m1, prefer=True)
        self.assertEqual(self.holder.held()["lease"]["issuer"], "b")

    def test_a_late_answer_to_an_older_request_never_displaces_the_lease_held(self):
        """Found by an independent read of #160. r1 is asked, then r2; r2's lease is installed; r1's answer
        arrives afterwards with the same expiry (the common case when both are cut at the issuer's heartbeat
        expiry) or a longer one. The held lease must stay r2's: the daemon serves on the request time."""
        r1, r2 = self.holder.request(), self.holder.request()
        for label, wait in (("the same expiry", 0), ("a longer life", 5)):
            with self.subTest(label):
                newer = self.issue("b", request=r2)
                self.later(wait)
                older = self.issue("c", request=r1)
                self.assertEqual(self.holder.install(newer, self.m1), lease.MAX_LIFETIME - wait)
                self.refused("answers no request this node has outstanding", self.holder.install, older, self.m1)
                self.assertEqual(self.holder.held()["lease"]["nonce"], r2["nonce"])
                r1, r2 = self.holder.request(), self.holder.request()
        # in order, each is taken: the older first, then the newer over it
        self.holder.install(self.issue("b", request=r1), self.m1)
        self.holder.install(self.issue("c", request=r2), self.m1)
        self.assertEqual(self.holder.held()["lease"]["nonce"], r2["nonce"])
        with open(self.holder.state_path) as f:
            self.assertEqual(json.load(f)["nonces"], [])

    def test_poc_14_3_a_revoked_running_node_is_refused_renewal_and_stops_within_the_lease_bound(self):
        self.holder.install(self.issue("b"), self.m1)
        revoked = self.manifest(2, m.digest(self.m1), a="REVOKED_STOLEN")
        self.beat(revoked, issued=self.now)                              # b and c have the revoking manifest and a heartbeat for it
        for peer in ("b", "c"):
            self.refused("a may not serve under epoch 2: no lease", self.issue, peer, manifest=revoked)
        # wherever the manifest has arrived, the lease is dead already
        self.refused("a may not serve under epoch 2", self.holder.check, revoked)
        with open(self.holder.state_path) as f:
            held = json.load(f)["envelope"]
        self.refused("a may not serve under epoch 2", lease.verify, held, revoked, self.now)
        # a node that never took the manifest runs out at the lease's expiry, and no later
        self.later(lease.MAX_LIFETIME - 1)
        self.assertEqual(self.holder.check(self.m1), 1)
        self.later(1)
        self.refused("EXPIRED: the runtime lease expired", self.holder.check, self.m1)
        self.assertTrue(self.holder.due(self.m1))

    def test_poc_14_4_stale_authorization_is_refused_by_the_node_and_by_everyone_else(self):
        self.holder.install(self.issue("b"), self.m1)
        with open(self.holder.state_path) as f:
            stale = json.load(f)["envelope"]
        self.later(lease.MAX_LIFETIME + 5)
        self.refused("EXPIRED", self.holder.check, self.m1)
        # cooperative control: the local clock set back does not revive it,
        self.now -= lease.MAX_LIFETIME
        self.refused("the clock went backwards", self.holder.check, self.m1)
        self.authenticated = False
        self.refused("time is not authenticated", self.holder.check, self.m1)
        self.authenticated = True
        # nor does deleting the node's own floor (a local process with root can do that) ...
        with open(self.holder.state_path) as f:
            state = json.load(f)
        state["floor"] = None
        with open(self.holder.state_path, "w") as f:
            json.dump(state, f)
        self.assertGreater(self.holder.check(self.m1), 0)                # ... the LOCAL check is then fooled: it is cooperative
        # external control: a verifier with its own authenticated clock is not
        self.refused("EXPIRED", lease.verify, stale, self.m1, T0 + 60 + lease.MAX_LIFETIME + 5)
        forged = copy.deepcopy(stale)
        forged["lease"].update(issued_at=hbt.stamp(T0 + 60 + lease.MAX_LIFETIME), expires_at=hbt.stamp(T0 + 60 + 2 * lease.MAX_LIFETIME))
        self.refused("the quote is not over this lease", lease.verify, forged, self.m1, T0 + 60 + lease.MAX_LIFETIME + 5)
        self_signed = sign(self.body(issuer="a", issued_at=hbt.stamp(T0 + 400), expires_at=hbt.stamp(T0 + 400 + lease.MAX_LIFETIME)), self.keys["a"])
        self.refused("a node does not vouch for itself", lease.verify, self_signed, self.m1, T0 + 410)

    def test_every_method_waits_for_the_state_lock(self):
        """A renewal thread's install() and the daemon's check() each read, decide and rewrite the state.
        Held from outside as another process would hold it, the lock makes each of them wait."""
        import fcntl
        import threading
        self.holder.install(self.issue(), self.m1)
        self.later(10)
        envelope = self.issue()                          # a renewal, expiring later than the held lease
        with open(self.holder.state_path, "rb") as f:
            before = f.read()
        lock = os.open(self.holder.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)
        results = {}
        calls = {"install": lambda: self.holder.install(envelope, self.m1), "check": lambda: self.holder.check(self.m1),
                 "request": self.holder.request, "due": lambda: self.holder.due(self.m1)}
        workers = {name: threading.Thread(target=lambda name=name, fn=fn: results.update({name: fn()})) for name, fn in calls.items()}
        for worker in workers.values():
            worker.start()
        for name, worker in workers.items():
            worker.join(1)
            self.assertTrue(worker.is_alive(), "%s did not wait for the lock" % name)
        with open(self.holder.state_path, "rb") as f:
            self.assertEqual(f.read(), before)
        fcntl.flock(lock, fcntl.LOCK_UN)
        for worker in workers.values():
            worker.join(30)
        self.assertEqual(sorted(results), ["check", "due", "install", "request"])
        with open(self.holder.state_path) as f:
            state = json.load(f)
        # nothing was lost: the new lease is held, its nonce is spent, and the request made meanwhile is outstanding
        self.assertEqual(state["envelope"], envelope)
        self.assertEqual(state["nonces"], [results["request"]["nonce"]])

    def test_a_failed_write_leaves_no_temporary_file_and_the_state_as_it_was(self):
        self.holder.install(self.issue(), self.m1)
        with open(self.holder.state_path, "rb") as f:
            before = f.read()
        with unittest.mock.patch.object(lease.os, "fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.holder.request()
        self.assertEqual(sorted(n for n in os.listdir(self.d) if n.startswith(".lease-")), [])
        with open(self.holder.state_path, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_renewal_is_due_at_a_third_of_the_lifetime(self):
        self.assertTrue(self.holder.due(self.m1))        # nothing held
        self.holder.install(self.issue(), self.m1)
        self.later(lease.MAX_LIFETIME // 3 - 1)
        self.assertFalse(self.holder.due(self.m1))
        self.later(1)
        self.assertTrue(self.holder.due(self.m1))

    def test_the_state_file_is_strict_private_and_bounded(self):
        for _ in range(lease.MAX_OUTSTANDING + 3):
            last = self.holder.request()
        with open(self.holder.state_path) as f:
            good = json.load(f)
        self.assertEqual(len(good["nonces"]), lease.MAX_OUTSTANDING)
        self.assertEqual(good["nonces"][-1], last["nonce"])
        self.assertEqual(os.stat(self.holder.state_path).st_mode & 0o777, 0o600)
        for label, reason, doc in (("unknown field", "lease state fields mismatch", dict(good, extra=1)),
                                   ("too many nonces", "nonces must be a short list", dict(good, nonces=["11" * 32] * 5)),
                                   ("bad nonce", "a stored nonce must be 64 lowercase hex", dict(good, nonces=["x"])),
                                   ("bad floor", "floor fields mismatch", dict(good, floor={"time": 1}))):
            with self.subTest(label):
                with open(self.holder.state_path, "w") as f:
                    json.dump(doc, f)
                self.refused(reason, self.holder.check, self.m1)
        with open(self.holder.state_path, "w") as f:
            f.write(" " * (lease.MAX_BYTES + 1))
        self.refused("oversized", self.holder.request)
        self.refused("node_id must be a node ID", lease.Holder, "A", SESSION, self.clock, lambda: 0, "x")
        self.refused("session_id must be 64 lowercase hex", lease.Holder, "a", "x", self.clock, lambda: 0, "x")


class StateAndSessionKey(Case):
    """D32 (#432, regalia-kms-95 with 48 and d9; 24's decision): the request states the subject's etcd cluster and applied
    revision and its daemon's session key, its re-attestation binds them, the issuer refuses state older than what it
    held a lease ago, and the lease names all three."""

    def test_the_lease_names_what_the_request_stated(self):
        lease_ = self.issue()["lease"]
        self.assertEqual({k: lease_[k] for k in lease.STATE_KEYS}, STATE)

    def test_a_quote_that_binds_another_state_or_key_is_refused(self):
        """The three are the subject TPM's statement: a request whose fields differ from what its quote binds is refused."""
        b = self.peers["b"]
        # (another cluster or state epoch is refused earlier, by the floor: test_another_cluster_is_refused,
        # test_another_state_epoch_is_another_history)
        for label, change in (("revision", dict(state_revision=REVISION + 1)), ("session key", dict(session_key=OTHER_SESSION_KEY))):
            with self.subTest(label):
                request = dict(self.holder.request(), **change)
                bound = self.evidence(b["attester"], self.m1)             # binds the subject's real state
                self.refused("the quote is not bound to this transcript", self.issue, request=request, evidence=bound)

    def test_the_issuer_refuses_state_older_than_it_held_a_lease_ago(self):
        self.peers["b"]["floor"] = self.floor(held=REVISION + 1)
        self.refused("STALE STATE: the subject has applied etcd revision 7, below the 8 this issuer had applied one lease", self.issue)
        self.peers["b"]["floor"] = self.floor(held=REVISION)
        self.issue()                                                       # equal is enough: it is at least that recent

    def test_the_issuer_fails_closed_until_it_has_watched_for_one_lease(self):
        self.peers["b"]["floor"] = self.floor(watched=lease.MAX_LIFETIME - 1)
        self.refused("less than one lease", self.issue)
        self.refused("not a fault: ask again in", self.issue)        # what the operator reads through update apply's WAIT
        # and ONLY there (05 on #489): a real refusal never tells the operator to ignore it
        self.peers["b"]["floor"] = self.floor(held=REVISION + 1)
        with self.assertRaises(m.Refused) as caught:
            self.issue()
        self.assertIn("STALE STATE", str(caught.exception))
        self.assertNotIn("not a fault", str(caught.exception))
        self.assertEqual(open(lease.__file__).read().count("not a fault"), 1, "the expected-WAIT line is on the warm-up refusal alone")

    def test_another_cluster_is_refused(self):
        b = self.peers["b"]
        request = dict(self.holder.request(), cluster_id=OTHER_CLUSTER)
        evidence = self.evidence(b["attester"], self.m1, binding=lease.request_binding(dict(STATE, cluster_id=OTHER_CLUSTER)))
        self.refused("the subject is in etcd cluster %s, not this issuer's %s" % (OTHER_CLUSTER, CLUSTER), self.issue, request=request,
                     evidence=evidence)

    def test_the_floor_is_what_was_applied_a_lease_ago(self):
        """applied() keeps the newest revision at or before the cutoff and everything after; revisions only rise; one
        cluster; a revision applied only recently does not count until a lease has passed."""
        floor = lease.RevisionFloor(clock=lambda: self.boottime)
        floor.started = self.boottime - 1000
        for t, rev in ((self.boottime - 400, 3), (self.boottime - 350, 5), (self.boottime - 10, 9)):
            self.boottime, saved = t, self.boottime
            floor.applied(CLUSTER, STATE_EPOCH, rev)
            self.boottime = saved
        floor.require(CLUSTER, STATE_EPOCH, 5)                                          # held 5 a lease ago (at -350 <= -300)
        self.refused("below the 5 this issuer had applied", floor.require, CLUSTER, STATE_EPOCH, 4)
        self.refused("the applied etcd revision went back (8 after 9)", floor.applied, CLUSTER, STATE_EPOCH, 8)
        self.refused("names cluster %s, not %s" % (OTHER_CLUSTER, CLUSTER), floor.applied, OTHER_CLUSTER, STATE_EPOCH, 10)

    def test_the_lease_an_issuer_waits_out_starts_at_its_watchs_first_report(self):
        """regalia-t78 (three-node-recovery §1b, run 41337182171): the watch first reports 40 s after the floor is made.
        One lease after construction, but before one lease after that first report, the issuer gives the start-up gap's
        refusal, which says when to ask again, not "its watch had not reported"; it issues at first report + one lease.
        A watch that has never reported still issues nothing (it knows no cluster)."""
        made = self.boottime
        floor = lease.RevisionFloor(clock=lambda: self.boottime)
        self.boottime = made + 40
        floor.applied(CLUSTER, STATE_EPOCH, 7)
        self.assertEqual(floor.started, made + 40)
        for at in (made + lease.MAX_LIFETIME, made + 40 + lease.MAX_LIFETIME - 1):
            with self.subTest(at - made):
                self.boottime = at
                floor.applied(CLUSTER, STATE_EPOCH, 7)
                self.refused("less than one lease (%d s): it issues no lease until it knows what it held a lease ago" % lease.MAX_LIFETIME,
                             floor.require, CLUSTER, STATE_EPOCH, 7)
        self.boottime = made + 40 + lease.MAX_LIFETIME
        floor.require(CLUSTER, STATE_EPOCH, 7)                             # one lease after the first report: issues
        later = self.boottime = made + 40 + lease.MAX_LIFETIME + 5
        floor.applied(CLUSTER, STATE_EPOCH, 8)                             # a later report never moves the start again
        self.assertEqual((floor.started, self.boottime), (made + 40, later))
        never = lease.RevisionFloor(clock=lambda: self.boottime)            # a watch that never reported, a lease on
        self.boottime += lease.MAX_LIFETIME
        self.refused("not this issuer's None", never.require, CLUSTER, STATE_EPOCH, 7)

    def test_another_state_epoch_is_another_history(self):
        """#432 item (e): etcd's --force-new-cluster keeps the cluster ID and the revision, so the epoch names the
        history: a subject of another epoch than the issuer's is refused, whichever is ahead (the quote binds it)."""
        b = self.peers["b"]
        for epoch in (STATE_EPOCH - 1, STATE_EPOCH + 1):
            with self.subTest(epoch):
                request = dict(self.holder.request(), state_epoch=epoch)
                evidence = self.evidence(b["attester"], self.m1, binding=lease.request_binding(dict(STATE, state_epoch=epoch)))
                self.refused("ANOTHER HISTORY: the subject's etcd state is of state epoch %d, this issuer's of %d" % (epoch, STATE_EPOCH),
                             self.issue, request=request, evidence=evidence)

    def test_a_rise_of_the_issuers_epoch_starts_its_floor_again(self):
        """A force-new-cluster's history may lack a tail the old one had: the old revisions say nothing about it, so the
        floor forgets them and fails closed for one lease; the epoch never goes back, nor does a revision within it."""
        floor = lease.RevisionFloor(clock=lambda: self.boottime)
        floor.started = self.boottime - 1000
        self.boottime, saved = self.boottime - 400, self.boottime
        floor.applied(CLUSTER, STATE_EPOCH, 50)
        self.boottime = saved
        floor.require(CLUSTER, STATE_EPOCH, 50)
        floor.applied(CLUSTER, STATE_EPOCH + 1, 40)                        # below 50: the new history's own numbers
        self.assertEqual((floor.epoch, floor.seen, floor.started), (STATE_EPOCH + 1, [(self.boottime, 40)], self.boottime))
        self.refused("less than one lease", floor.require, CLUSTER, STATE_EPOCH + 1, 40)
        self.boottime += lease.MAX_LIFETIME
        floor.applied(CLUSTER, STATE_EPOCH + 1, 41)
        floor.require(CLUSTER, STATE_EPOCH + 1, 40)                        # a lease on: the new history's floor, 40
        self.refused("ANOTHER HISTORY", floor.require, CLUSTER, STATE_EPOCH, 99)
        self.refused("the applied state epoch went back (%d after %d)" % (STATE_EPOCH, STATE_EPOCH + 1), floor.applied, CLUSTER, STATE_EPOCH, 99)
        self.refused("the applied etcd revision went back", floor.applied, CLUSTER, STATE_EPOCH + 1, 40)

    def test_a_node_that_cannot_state_its_revision_or_key_asks_for_nothing(self):
        def missing():
            raise m.Refused("no file")
        for label, kw in (("state", dict(state=missing, session_key=lambda: SESSION_KEY)),
                          ("session key", dict(state=lambda: (CLUSTER, STATE_EPOCH, REVISION), session_key=missing))):
            with self.subTest(label):
                holder = lease.Holder("a", SESSION, self.clock, lambda: self.ticks, os.path.join(self.d, label + ".json"), **kw)
                self.refused("no file", holder.request)
                self.assertFalse(os.path.exists(os.path.join(self.d, label + ".json")))      # no nonce was spent either

    def test_a_malformed_state_in_the_request_is_refused(self):
        for label, change, reason in (("cluster", dict(cluster_id="xx"), "cluster_id must be 16 lowercase hex"),
                                      ("revision", dict(state_revision=-1), "state_revision must be an integer from 0"),
                                      ("revision type", dict(state_revision=True), "state_revision must be an integer from 0"),
                                      ("epoch", dict(state_epoch=-1), "state_epoch must be an integer from 0"),
                                      ("epoch type", dict(state_epoch="1"), "state_epoch must be an integer from 0"),
                                      ("key", dict(session_key="ab" * 31), "session_key must be 64 lowercase hex")):
            with self.subTest(label):
                self.refused(reason, lease.validate_request, dict(self.holder.request(), **change))


class LiveHeartbeat:
    """A heartbeat.Freshness stand-in that holds until `until` on `clock`: the single-node node's own, self-signed heartbeat
    (decision Q2; heartbeat.py's own tests judge it). Only live_until is asked by an issuer."""

    def __init__(self, clock, until):
        self.clock, self.until = clock, until

    def live_until(self, manifest):
        return self.clock()[0], self.until()


class SelfIssued(Case):
    """regalia-kms-dx7.3 (docs/design/single-node.md 4.3): under the single-node profile the node issues its own runtime
    lease, keeping every binding but the second party; under any other manifest a self-issued lease is refused."""

    def setUp(self):
        super().setUp()
        self.self_issuing()

    def test_under_single_node_the_node_holds_its_own_thirty_second_lease_bound_to_quote_and_state(self):
        envelope = self.issue_self()
        held = envelope["lease"]
        self.assertEqual((held["issuer"], held["node_id"], held["ak_name"]), ("a", "a", self.keys["a"].ak_name))
        self.assertEqual({k: held[k] for k in lease.STATE_KEYS}, STATE)
        self.assertEqual((held["epoch"], held["manifest_digest"], held["session_id"]), (1, m.digest(self.s1), SESSION))
        self.assertEqual(lease.verify(envelope, self.s1, self.now), lease.MAX_LIFETIME)
        self.assertEqual(self.holder.install(envelope, self.s1), lease.MAX_LIFETIME)
        self.assertEqual(self.holder.check(self.s1), lease.MAX_LIFETIME)
        self.later(lease.MAX_LIFETIME)                      # nobody renews it: it lapses as a peer's would
        self.refused("EXPIRED", self.holder.check, self.s1)

    def test_under_multi_node_a_self_issued_lease_is_refused_to_issue_and_to_verify(self):
        for label, manifest in (("v1", self.m1), ("v5 multi-node", self.multi5())):
            with self.subTest(label):
                self.refused("a node issues its own lease only under the single-node profile; epoch 1 is multi-node",
                             self.issue_self, manifest)
                self_signed = sign(self.body(manifest, issuer="a"), self.keys["a"])
                self.refused("a node does not vouch for itself: a self-issued lease is the single-node profile's alone, and epoch 1 "
                             "is multi-node", lease.verify, self_signed, manifest, self.now)
        # the very envelope that holds under single-node, shown to a multi-node verifier at the same epoch
        envelope = self.issue_self()
        self.refused("a node does not vouch for itself", lease.verify, envelope, self.multi5(), self.now)

    def test_a_peer_s_issue_never_takes_the_self_issued_path(self):
        self.refused("a node does not vouch for itself", self.issue, "a", manifest=self.s1, attester=self.own["attester"],
                     freshness=self.own["freshness"], signer=self.own["signer"], floor=self.own["floor"])

    def test_it_is_for_the_node_that_issues_it(self):
        request = dict(self.holder.request(), node_id="b")
        self.refused("a self-issued lease is for the node that issues it (a), not b",
                     self.issue_self, request=request, evidence=None)

    def test_the_shared_vector(self):
        """tests/vectors/self-lease-v1.json, which internal/admission replays too: each lease verified here, the mode the lease
        service would write from it, and whether that mode fits the profile."""
        import pathlib
        from deploy.baremetal import admission
        vector = json.loads((pathlib.Path(__file__).resolve().parent / "vectors" / "self-lease-v1.json").read_text())
        self.assertEqual(vector["schema"], "regalia.test-vectors/self-lease-v1")
        manifests = {"v1": self.m1, "v5-multi": self.multi5(), "v5-single": self.s1}
        for case in vector["cases"]:
            with self.subTest(case["name"]):
                manifest = manifests[case["manifest"]]
                self.assertEqual(m.profile(manifest), case["profile"])
                mode = case["mode"]
                if case["issuer"] is not None:
                    envelope = sign(self.body(manifest, issuer=case["issuer"], node_id=case["subject"]), self.keys[case["issuer"]])
                    if case["lease"] == "accepted":
                        self.assertEqual(lease.verify(envelope, manifest, self.now), lease.MAX_LIFETIME)
                        self.assertEqual(mode, "single" if case["issuer"] == case["subject"] else "lease")
                    else:
                        self.refused(case["lease"], lease.verify, envelope, manifest, self.now)
                        self.assertIsNone(mode)
                if mode is not None:
                    if case["fits"]:
                        admission.mode_fits_profile(mode, case["profile"])
                    else:
                        self.refused("admission mode %s is refused under the %s profile" % (mode, case["profile"]),
                                     admission.mode_fits_profile, mode, case["profile"])

    def test_every_other_binding_is_kept(self):
        self.refused("STALE STATE", self.issue_self, floor=self.floor(held=REVISION + 1))
        self.refused("less than one lease", self.issue_self, floor=self.floor(watched=lease.MAX_LIFETIME - 1))
        other = dict(STATE, state_revision=REVISION + 1)
        self.refused("the subject's attestation is refused", self.issue_self,
                     evidence=self.evidence(self.own["attester"], self.s1, binding=lease.request_binding(other)))
        self.refused("the subject has not re-attested", self.issue_self, evidence=None)
        self.refused("may not authorize", self.issue_self, manifest=self.single(state="QUARANTINED"))
        # the lease never outlives the node's own heartbeat
        envelope = self.issue_self(freshness=LiveHeartbeat(self.clock, lambda: self.now + 7))
        self.assertEqual(lease.verify(envelope, self.s1, self.now), 7)


class RunFiles(unittest.TestCase):
    """The two /run inputs (D32): the etcd watcher's applied revision and the daemon's session key, each refused when
    absent, malformed, from another boot or stale."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def write(self, name, doc):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            json.dump(doc, f)
        os.chmod(path, 0o644)                     # as the daemon writes it: only its user may write
        return path

    def applied(self, **change):
        return self.write("applied.json", dict({"cluster_id": CLUSTER, "state_epoch": 3, "revision": 12, "boot_id": "boot-1", "boottime_ns": 1000 * 10 ** 9}, **change))

    def test_a_fresh_file_of_this_boot_reads(self):
        self.assertEqual(lease.read_applied(self.applied(), now=1005, boot_id="boot-1", owner=os.getuid()), (CLUSTER, 3, 12))

    def test_absent_another_boot_stale_or_ahead_is_refused(self):
        self.assertRaisesRegex(m.Refused, "does not exist, so there is no lease without it", lease.read_applied,
                               os.path.join(self.d, "none.json"), now=1005, boot_id="boot-1", owner=os.getuid())
        self.assertRaisesRegex(m.Refused, "from another boot", lease.read_applied, self.applied(), now=1005, boot_id="boot-2", owner=os.getuid())
        self.assertRaisesRegex(m.Refused, "STALE: the etcd watcher last wrote .* 11 s ago \\(more than 10 s\\)", lease.read_applied,
                               self.applied(), max_age=10, now=1011, boot_id="boot-1", owner=os.getuid())
        self.assertRaisesRegex(m.Refused, "dated 5 s ahead", lease.read_applied, self.applied(), now=995, boot_id="boot-1", owner=os.getuid())
        self.assertRaisesRegex(m.Refused, "fields mismatch", lease.read_applied, self.applied(extra=1), now=1005, boot_id="boot-1", owner=os.getuid())
        for bad in (-1, "3", True, None):                                  # the state epoch (#432 item (e)) is an integer from 0
            self.assertRaisesRegex(m.Refused, "applied.state_epoch must be an integer from 0", lease.read_applied, self.applied(state_epoch=bad),
                                   now=1005, boot_id="boot-1", owner=os.getuid())

    def test_only_the_daemon_s_own_unwritable_file_is_read(self):
        """ed: the file must be the daemon's user's, regular, and writable by no one else; a link is not followed."""
        path = self.applied()
        self.assertRaisesRegex(m.Refused, "is not a regular file of 0's", lease.read_applied, path, now=1005, boot_id="boot-1", owner=0)
        os.chmod(path, 0o666)
        self.assertRaisesRegex(m.Refused, "that only it may write", lease.read_applied, path, now=1005, boot_id="boot-1", owner=os.getuid())
        os.chmod(path, 0o644)
        link = os.path.join(self.d, "link.json")
        os.symlink(path, link)
        self.assertRaisesRegex(m.Refused, "cannot be opened", lease.read_applied, link, now=1005, boot_id="boot-1", owner=os.getuid())
        self.assertRaisesRegex(m.Refused, "there is no user no-such-user", lease.read_applied, path, now=1005, boot_id="boot-1",
                               owner="no-such-user")

    def test_the_session_key_file(self):
        path = self.write("key.json", {"boot_id": "boot-1", "daemon_started": 5, "session_key": SESSION_KEY})
        self.assertEqual(lease.read_session_key(path, boot_id="boot-1", owner=os.getuid()), SESSION_KEY)
        self.assertRaisesRegex(m.Refused, "from another boot", lease.read_session_key, path, boot_id="boot-2", owner=os.getuid())
        bad = self.write("bad.json", {"boot_id": "boot-1", "daemon_started": 5, "session_key": "ab" * 31})
        self.assertRaisesRegex(m.Refused, "session_key must be 64 lowercase hex", lease.read_session_key, bad, boot_id="boot-1", owner=os.getuid())


class NoNvWritePerLease(unittest.TestCase):
    """D32 (multi-active, 30 s leases renewed every 10 s; #432): signing a lease must cost no TPM NV write. NV endures a
    bounded number of writes and a TPM throttles them (TPM_RC_NV_RATE); a counter bumped per lease would wear it out
    within a year (95 on #432). TpmSigner asks the TPM for its AK's public area and a quote, nothing else."""

    def test_the_signer_reads_the_ak_and_quotes_only(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv[0])
            for i, a in enumerate(argv):                     # the outputs the signer reads back
                if a in ("-o", "-m", "-s") and i + 1 < len(argv) and argv[i + 1].startswith("/"):
                    with open(argv[i + 1], "wb") as f:
                        f.write(b"\x00")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        signer = lease.TpmSigner(run=run)
        for _ in range(5):
            signer(bytes(32))
        self.assertEqual(sorted(set(calls)), ["tpm2_quote", "tpm2_readpublic"])


class OnSwtpm(unittest.TestCase):
    """Two software TPMs: node a re-attests to peer b (attest.py), b signs the lease with its own TPM, a
    holds it; a is revoked; a reboots. Where the tools are provisioned (REGALIA_EXPECT_SWTPM=1) a missing
    one is a failure, not a skip."""
    # a node's hsm_serials when a caller names its own tokens (e2e/runtime-admission.py lists its SoftHSM token's: #72 G1)
    hsm_serials = {}

    def setUp(self):
        if not all(shutil.which(t) for t in ("swtpm", "tpm2_createak", "tpm2_quote", "tpm2_nvdefine", "openssl")):
            if os.environ.get("REGALIA_EXPECT_SWTPM") == "1":
                self.fail("swtpm, tpm2-tools and openssl are expected here and were not found")
            self.skipTest("needs swtpm, tpm2-tools and openssl")
        self.d = tempfile.mkdtemp(dir="/tmp")            # short: unix socket paths
        self.addCleanup(shutil.rmtree, self.d, True)
        self.socks = {name: swtpm_socket(self, "%s.sock" % name) for name in ("a", "b")}
        self.pids = {}
        self.addCleanup(lambda: [os.kill(pid, 15) for pid in self.pids.values()])
        self.tcti = {name: self.boot(name) for name in ("a", "b")}
        for name in ("a", "b"):
            os.mkdir(self.d + "/" + name)
            self.on(name, attest.node_init, self.d + "/" + name)
        self.now = T0 + 60
        self.clock = lambda: (self.now, True)
        names = {n: {k: attest.name_of(attest.public_area(slurp("%s/%s/%s.pub" % (self.d, n, k)), k)).hex()
                     for k in ("ek", "ak")} for n in ("a", "b")}
        self.manifest = lambda epoch=1, prev="", **states: {
            "schema": m.SCHEMA, "epoch": epoch, "prev_digest": prev, "policy_version": "p1", "issued_at": "2026-09-21T09:00:00Z",
            "revocation_keys": [hbt.pub(hbt.REVOKE)],
            "nodes": [{"node_id": n, "state": states.get(n, "ACTIVE"), "ek_name": names[n]["ek"], "ak_name": names[n]["ak"],
                       "wg_boot_pub": ("%02x" % (0x70 + i)) * 32, "wg_service_pub": ("%02x" % (0xa0 + i)) * 32,
                       "hsm_serials": self.hsm_serials.get(n, ["DENK04041%02d" % i])} for i, n in enumerate(("a", "b"))]}
        self.m1 = self.manifest()
        # peer b: its heartbeat counter and clock on its own TPM, and its attestation verifier for a (intake + enrollment)
        counter = hb.Counter("0x1500018", tcti=self.tcti["b"], lock_path=self.d + "/lock")
        counter.define()
        self.freshness = hb.Freshness(counter, self.clock, hbt.simulated_ticks(self, self.tcti["b"]), self.d + "/freshness.json")
        self.freshness.accept(hbt.beat(self.m1, 1), self.m1)
        probe = self.quote("a", "00" * 32, "00" * 32)[0]
        policy = {"schema": attest.POLICY_SCHEMA, "nodes": {"a": {"ek_name": names["a"]["ek"], "pcrs": {"7": "00" * 32},
                                                                  "tpm_firmware_version": attest.parse_quote(probe)["firmware_version"]}}}
        self.attester = attest.Verifier(policy, self.d + "/attest.json")
        credential = self.attester.challenge("a", *(slurp("%s/a/%s.pub" % (self.d, k)) for k in ("ek", "ak")))
        with open(self.d + "/cred", "wb") as f:
            f.write(credential)
        self.on("a", attest.node_activate, self.d + "/cred", self.d + "/secret")
        with open(self.d + "/secret", "rb") as f:
            self.attester.enroll("a", f.read())
        self.signer = lease.TpmSigner(tcti=self.tcti["b"])

    def test_signing_leases_writes_nothing_to_the_tpm_s_nv(self):
        """D32 (#432): swtpm keeps a TPM's NV in tpm2-00.permall, so an NV write shows as that file changing (95 measured a
        plain counter's increment changing it every time, an orderly one's never). Ten lease signatures leave it as it was.
        (The TPM saves its clock to NV now and then, at an interval of its own; ten quotes within a second do not reach it.)"""
        permall = "%s/tpm-b/tpm2-00.permall" % self.d
        with open(permall, "rb") as f:
            before = hashlib.sha256(f.read()).hexdigest()
        for i in range(10):
            self.signer(hashlib.sha256(b"lease %d" % i).digest())
        with open(permall, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), before)

    def boot(self, name):
        """Start (or restart) a node's TPM: TPM2_Startup(CLEAR), as a reboot does."""
        if name in self.pids:
            os.kill(self.pids.pop(name), 15)
            time.sleep(0.3)
        state, sock = "%s/tpm-%s" % (self.d, name), self.socks[name]
        os.makedirs(state, exist_ok=True)
        subprocess.run(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=" + state, "--server", "type=unixio,path=" + sock,
                        "--ctrl", "type=unixio,path=" + sock + ".ctrl", "--flags", "not-need-init,startup-clear", "--daemon",
                        "--pid", "file=%s/%s.pid" % (self.d, name)], check=True, capture_output=True)
        time.sleep(0.5)
        with open("%s/%s.pid" % (self.d, name)) as f:
            self.pids[name] = int(f.read())
        return "swtpm:path=" + sock

    def on(self, name, fn, *args, **kw):
        """attest.py's node-side calls talk to the TPM named by TPM2TOOLS_TCTI."""
        with unittest.mock.patch.dict(os.environ, TPM2TOOLS_TCTI=self.tcti[name]):
            return fn(*args, **kw)

    def quote(self, name, session, nonce, epoch=1, binding=None):
        paths = (self.d + "/q.msg", self.d + "/q.sig")
        self.on(name, attest.node_quote, name, epoch, bytes.fromhex(session), b"ephemeral key of boot " + bytes.fromhex(session), bytes.fromhex(nonce), [7], *paths,
                binding=binding)
        return tuple(slurp(p) for p in paths)

    def evidence(self, session, manifest):
        """Node a answers peer b's fresh nonce with a quote from its TPM over its boot session."""
        nonce = self.attester.nonce("a")
        quote, signature = self.quote("a", session, nonce.hex(), manifest["epoch"], binding=lease.request_binding(STATE))
        return {"ephemeral_public": (b"ephemeral key of boot " + bytes.fromhex(session)).hex(), "nonce": nonce.hex(),
                "quote": quote.hex(), "signature": signature.hex()}

    def issue(self, holder, manifest, session):
        return lease.issue(manifest, "b", holder.request(), self.attester, self.evidence(session, manifest), self.freshness, self.signer,
                           primed_floor())

    def refused(self, reason, fn, *args):
        with self.assertRaises(m.Refused) as caught:
            fn(*args)
        self.assertIn(reason, str(caught.exception))

    def test_issue_hold_revoke_and_reboot_on_real_tpm_quotes(self):
        holder = lease.Holder("a", SESSION, self.clock, hbt.simulated_ticks(self, self.tcti["a"]), self.d + "/lease.json", **SOURCES)
        # 14.1: b's TPM signs a lease for the re-attested a; a holds it
        envelope = self.issue(holder, self.m1, SESSION)
        self.assertEqual(holder.install(envelope, self.m1), lease.MAX_LIFETIME)
        self.assertEqual(lease.verify(envelope, self.m1, self.now), lease.MAX_LIFETIME)
        self.refused("answers no request this node has outstanding", holder.install, envelope, self.m1)
        altered = copy.deepcopy(envelope)
        altered["lease"]["expires_at"] = hbt.stamp(self.now + lease.MAX_LIFETIME - 1)
        self.refused("the quote is not over this lease", lease.verify, altered, self.m1, self.now)
        # a's own TPM signing for itself, as issuer b: not the AK the manifest names for b
        forged = {"lease": envelope["lease"], "signature": lease.TpmSigner(tcti=self.tcti["a"])(lease.signed_digest(envelope["lease"]))}
        self.refused("not signed by the AK the manifest names for b", lease.verify, forged, self.m1, self.now)
        # renewal
        self.now += lease.MAX_LIFETIME // 3
        self.assertTrue(holder.due(self.m1))
        self.assertEqual(holder.install(self.issue(holder, self.m1, SESSION), self.m1), lease.MAX_LIFETIME)
        # 14.3: a is revoked; b has the manifest and a heartbeat for it; no renewal, and the held lease is dead under it
        revoked = self.manifest(2, m.digest(self.m1), a="REVOKED_STOLEN")
        self.freshness.accept(hbt.beat(revoked, 2, issued=self.now), revoked)
        self.refused("a may not serve under epoch 2: no lease", self.issue, holder, revoked, SESSION)
        self.refused("a may not serve under epoch 2", holder.check, revoked)
        self.now += lease.MAX_LIFETIME
        self.refused("EXPIRED: the runtime lease expired", holder.check, self.m1)

    def test_a_reboot_of_the_subject_needs_a_new_attested_session(self):
        holder = lease.Holder("a", SESSION, self.clock, hbt.simulated_ticks(self, self.tcti["a"]), self.d + "/lease.json", **SOURCES)
        old_request = holder.request()
        holder.install(self.issue(holder, self.m1, SESSION), self.m1)
        self.tcti["a"] = self.boot("a")                  # a reboots: /run is gone, the TPM's resetCount moves on
        rebooted = lease.Holder("a", OTHER_SESSION, self.clock, hbt.simulated_ticks(self, self.tcti["a"]), self.d + "/lease-after-reboot.json", **SOURCES)
        self.refused("no runtime lease is held", rebooted.check, self.m1)
        # the old boot session cannot be re-attested after the reboot, so a request from the old boot gets nothing
        self.refused("attestation is refused: a boot session or ephemeral key from an earlier boot", lease.issue, self.m1, "b",
                     old_request, self.attester, self.evidence(SESSION, self.m1), self.freshness, self.signer, primed_floor())
        # nor does the new boot's attestation answer the old boot's request: the sessions differ
        self.refused("attestation is refused: the quote is not bound to this transcript", lease.issue, self.m1, "b",
                     old_request, self.attester, self.evidence(OTHER_SESSION, self.m1), self.freshness, self.signer, primed_floor())
        self.assertEqual(rebooted.install(self.issue(rebooted, self.m1, OTHER_SESSION), self.m1), lease.MAX_LIFETIME)


if __name__ == "__main__":
    unittest.main()
