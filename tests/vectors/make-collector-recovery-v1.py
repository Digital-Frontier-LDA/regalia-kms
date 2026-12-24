#!/usr/bin/env python3
"""The statement an owner signs so that an audit collector which is empty, or lost events it had confirmed, is sent the
journal again (regalia-kms-l7kx): each case is a statement and the exact bytes signed for it, in hex. deploy/baremetal/
collectorrecovery.py makes them, and cmd/regalia-kms must check the same ones (TestTheStatementBytesAreTheOwnersTools).

    python3 -Es tests/vectors/make-collector-recovery-v1.py > tests/vectors/collector-recovery-v1.json

No signature is here: it is Ed25519 or P-256 over these bytes, which each side's own tests make with test keys.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from deploy.baremetal import collectorrecovery  # noqa: E402


def statement(**over):
    body = {"schema": collectorrecovery.SCHEMA, "node_id": "a", "site": "sitea", "journal_sequence": 8, "journal_hash": "sha256:" + "5e" * 32,
            "shipped_sequence": 6, "collector_sequence": 3, "collector_hash": "sha256:" + "7c" * 32,
            "collector_origin": "https://collector.example:8443", "collector_cert_sha256": "c0" * 32, "client_cert_sha256": "d1" * 32,
            "previous_client_cert_sha256": "d1" * 32, "manifest_epoch": 2, "manifest_digest": "ab" * 32,
            "issued_at": "2026-10-05T12:00:00Z", "expires_at": "2026-10-05T13:00:00Z"}
    body.update(over)
    collectorrecovery.validate({name: value for name, value in body.items() if name not in collectorrecovery.TIMES})
    return body


CASES = [
    ("a collector that lost events it had confirmed", statement()),
    ("an empty collector that never confirmed any, and a mark that names no certificate",
     statement(shipped_sequence=0, collector_sequence=0, collector_hash="", previous_client_cert_sha256="unknown")),
    ("an empty collector that lost everything, the mark written under an earlier certificate",
     statement(shipped_sequence=8, collector_sequence=0, collector_hash="", previous_client_cert_sha256="e2" * 32)),
    ("long numbers, and every character a site and a node ID may have",
     statement(node_id="node-1-b2", site="Site-A.b_3", journal_sequence=1234567890123, shipped_sequence=1234567890122,
               collector_sequence=1234567890121, manifest_epoch=4096)),
]

print(json.dumps({"about": __doc__.strip().split("\n\n")[0], "cases": [
    {"name": name, "statement": body, "message": collectorrecovery.message(body).hex()} for name, body in CASES]}, indent=1, ensure_ascii=False))
