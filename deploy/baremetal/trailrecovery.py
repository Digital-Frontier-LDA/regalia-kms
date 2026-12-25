#!/usr/bin/env python3
"""The owner's statement for a trail whose collector is behind the trail's own mark (the procedure
is AUDIT-COLLECTOR.md, 4.4).

The trail's shipper refuses to re-ship to such a collector: it cannot tell a rolled-back one from a
replacement built from an old copy. The owner can. The node writes what is to be signed
(regalia-audit-ship -trail-recovery-request), the owner signs it here, off the nodes
(owner.py sign-trail-recovery), and the node checks it and re-ships from the named position
(regalia-audit-ship ... -owner-step). Nothing is dropped or rewritten.

THE STATEMENT names one position of one collector, one trail and one hour, so it is good for nothing
else:

    {"schema": "regalia.trail-recovery/v1", "node_id", "site", "trail", "acknowledged_sequence",
     "collector_sequence", "collector_hash", "collector_origin", "collector_cert_sha256",
     "client_cert_sha256", "previous_client_cert_sha256", "manifest_epoch", "manifest_digest",
     "issued_at", "expires_at"}

previous_client_cert_sha256 is the certificate the trail's own mark was written under (the shipper's
head file), or "unknown" when it names none: a client certificate rotated without a hand-over shows
in what the owner signs. signed over DOMAIN + canonical, {"party": "owner", "key", "sig"}. The node's
request has every field but the two times, which are this machine's clock's. cmd/regalia-audit-ship
checks the same bytes, and the pass that acts on the step pins the collector to its certificate.
"""
import re
import time

from deploy.baremetal import membership

Refused, require = membership.Refused, membership.require

SCHEMA = "regalia.trail-recovery/v1"
DOMAIN = b"regalia-trail-recovery/v1\x00"
LIFE_S = 3600                                                # trailRecoveryMaxLife on the node
TIMES = ("issued_at", "expires_at")
MAX_SEQUENCE = 2 ** 63 - 1

HASH = r"sha256:[0-9a-f]{64}"
CERTIFICATE = r"[0-9a-f]{64}"
# Every text field's one form. None of them can hold a control character, so what is shown is what is signed.
TEXTS = {"schema": re.escape(SCHEMA), "node_id": r"[a-z0-9][a-z0-9-]{0,31}", "site": r"[A-Za-z0-9._-]{1,64}",
         "trail": r"[a-z0-9][a-z0-9-]{0,31}", "collector_hash": "(%s)?" % HASH,
         "collector_origin": r"https://[A-Za-z0-9._:\[\]-]{1,255}", "collector_cert_sha256": CERTIFICATE,
         "client_cert_sha256": CERTIFICATE, "previous_client_cert_sha256": "(%s|unknown)" % CERTIFICATE,
         "manifest_digest": CERTIFICATE}
NUMBERS = ("acknowledged_sequence", "collector_sequence", "manifest_epoch")

QUESTIONS = """BEFORE YOU SIGN, ask the collector's operator, by another route than this node:
  - the fingerprint of the collector's certificate: is it the one above?
  - every stream it holds for this site, under any certificate, with its last sequence and hash;
  - what was lost, or restored from which backup;
  - its alarm log.
A higher sequence for this trail's stream than the mark, anywhere, means STOP: this host's trail is
then the one that was rolled back."""


def message(statement):
    return DOMAIN + membership.canonical(statement)


def validate(request):
    """The node's request: every field but the two times, each in its one form."""
    membership.exact(request, tuple(TEXTS) + NUMBERS, "the trail recovery request")
    for name, form in TEXTS.items():
        require(isinstance(request[name], str) and re.fullmatch(form, request[name]) is not None, "the request's %s is malformed" % name)
    for name in NUMBERS:
        least = 1 if name in ("acknowledged_sequence", "manifest_epoch") else 0
        require(type(request[name]) is int and least <= request[name] <= MAX_SEQUENCE,
                "the request's %s must be a whole number from %d" % (name, least))
    require(request["collector_sequence"] <= request["acknowledged_sequence"], "the request's collector_sequence is after the trail's own mark")
    require((request["collector_sequence"] == 0) == (request["collector_hash"] == ""),
            "the request's collector_sequence and collector_hash disagree: an empty collector has 0 and no hash, any other has both")
    return request


def line(request):
    """What the owner types: each part they compared, so that none is confirmed unread, the trail
    named among them (a node carries many, and this one is the one being recovered)."""
    return "recover %s %s trail %s mark %d collector %d collector-certificate %s" % (
        request["site"], request["node_id"], request["trail"], request["acknowledged_sequence"],
        request["collector_sequence"], request["collector_cert_sha256"][:8])


def shown(statement):
    held = "EMPTY (0 lines)" if statement["collector_sequence"] == 0 else "line %d" % statement["collector_sequence"]
    rows = ["A TRAIL RECOVERY for site %s, node %s, trail %s: the collector is re-shipped from where the owner names." % (
        statement["site"], statement["node_id"], statement["trail"]),
            "  the trail's own mark: line %d was acknowledged  |  the collector now holds: %s" % (
                statement["acknowledged_sequence"], held)]
    rows += ["  %-28s %s" % (name, statement[name] if statement[name] != "" else "(none)") for name in sorted(statement)]
    return "\n".join(rows + [QUESTIONS, "Type exactly: " + line(statement)])


def make(tip, request, now, confirm, open_signer):
    """The owner's signed statement {"recovery", "signature"} for the node's `request`, under the manifest `tip` (the last of
    the owner's own copy of the chain). The card is opened only after the line is typed, and signs only if it is the owner's."""
    validate(request)
    require(request["manifest_epoch"] == tip["epoch"] and request["manifest_digest"] == membership.digest(tip),
            "the request names the manifest of epoch %d, which is not this chain's last (epoch %d): bring the older side's chain up to date"
            % (request["manifest_epoch"], tip["epoch"]))
    states = {node["node_id"]: node["state"] for node in tip["nodes"]}
    require(states.get(request["node_id"], "REVOKED_STOLEN") not in membership.NOT_COUNTING,
            "%s does not count under epoch %d: it recovers nothing" % (request["node_id"], tip["epoch"]))
    statement = dict(request, issued_at=_stamp(now), expires_at=_stamp(now + LIFE_S))
    require((confirm(shown(statement)) or "").strip() == line(statement), "the line typed is not this statement's: nothing is signed")
    owners = {entry["key"] for entry in tip["owner_keys"] if entry["alg"] == "ed25519"}
    signer = open_signer()
    require(signer.public() in owners, "the token's key is not one of the tip manifest's owner_keys: nothing is signed")
    signature = {"party": membership.OWNER, "key": signer.public(), "sig": signer.sign(message(statement)).hex()}
    parties = membership.counting_parties(tip, message(statement), [signature], "trail recovery statement")
    require(parties == {membership.OWNER}, "the statement is not signed by the owner")
    return {"recovery": statement, "signature": signature}


def _stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(seconds)))
