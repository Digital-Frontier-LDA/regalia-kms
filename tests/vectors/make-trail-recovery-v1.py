#!/usr/bin/env python3
"""The owner's statement for a trail whose collector stands behind the trail's own mark (the
procedure is AUDIT-COLLECTOR.md, 4.4): each case is a statement and the exact bytes signed for
it, in hex. deploy/baremetal/trailrecovery.py makes them, and internal/audit must check the same
ones (TestTheStatementBytesAreTheOwnersTools).

    python3 -Es tests/vectors/make-trail-recovery-v1.py > tests/vectors/trail-recovery-v1.json

No signature is here: it is Ed25519 or P-256 over these bytes, which each side's own tests make with test keys.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from deploy.baremetal import trailrecovery  # noqa: E402


def statement(**over):
    body = {"schema": trailrecovery.SCHEMA, "node_id": "a", "site": "sitea", "trail": "sync",
            "acknowledged_sequence": 42, "collector_sequence": 12, "collector_hash": "sha256:" + "7c" * 32,
            "collector_origin": "https://collector.example:8443", "collector_cert_sha256": "c0" * 32,
            "client_cert_sha256": "d1" * 32, "previous_client_cert_sha256": "d1" * 32,
            "manifest_epoch": 2, "manifest_digest": "ab" * 32,
            "issued_at": "2026-10-05T12:00:00Z", "expires_at": "2026-10-05T13:00:00Z"}
    body.update(over)
    trailrecovery.validate({name: value for name, value in body.items() if name not in trailrecovery.TIMES})
    return body


CASES = [
    ("a trail whose collector stands behind the trail's own mark", statement()),
    ("a rolled-back collector, and a mark that names no certificate",
     statement(acknowledged_sequence=1, collector_sequence=0, collector_hash="",
               previous_client_cert_sha256="unknown")),
    ("a trail re-rolled back to the same position within the hour",
     statement(acknowledged_sequence=42, collector_sequence=12, collector_hash="sha256:" + "7c" * 32,
               issued_at="2026-10-05T12:30:00Z", expires_at="2026-10-05T13:30:00Z")),
    ("another trail of the same site, written under an earlier client certificate",
     statement(trail="admission", acknowledged_sequence=1234567890123, collector_sequence=1234567890122,
               collector_hash="sha256:" + "5e" * 32, previous_client_cert_sha256="e2" * 32,
               manifest_epoch=4096)),
]

print(json.dumps({"about": __doc__.strip().split("\n\n")[0], "cases": [
    {"name": name, "statement": body, "message": trailrecovery.message(body).hex()} for name, body in CASES]},
                 indent=1, ensure_ascii=False))
