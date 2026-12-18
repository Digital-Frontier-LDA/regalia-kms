"""regalia-manifest: propose, compare, sign and verify membership manifests (#156).

The membership root is an Ed25519 software key, Shamir-split and reconstructed only in the RAM of the air-gapped
ceremony laptop (ADR-0002 D28, the owner's decision of 2026-10-04, superseding the Nitrokey of #156), and handed to
this tool by regalia-ceremony's offline-keys.py on a file descriptor (--key-fd; deploy/baremetal/keyfd.py). A
PKCS#11 token (--key) remains the path for a P-256 key on a card. This is the tool the root's operator runs at a ceremony to sign the next manifest,
e.g. the two a kernel update needs (approve, then retire; KERNEL-UPDATE.md). It adds no cryptography and no
rule of its own: every rule is membership.py's, run BEFORE a signature exists and again on the finished
envelope, so nothing a node would refuse is ever signed.

    python3 -Es -m deploy.baremetal.manifest verify  --chain CHAIN.json --root-key ROOT
    python3 -Es -m deploy.baremetal.manifest propose --chain CHAIN.json --root-key ROOT (--from-rollout R.json | --set-state NODE=STATE ...)
                                                     [--issued-at YYYY-MM-DDTHH:MM:SSZ] --out PROPOSAL.json
                                                     [--old OLD.json --new NEW.json [--state NODE=STATE.json]...]
    python3 -Es -m deploy.baremetal.manifest propose --genesis --topology single-node|multi-node --root-key ROOT
                                                     --card-record CARDS.json --measurements DOC.json --system-pub SYSTEM-PCR-KEY.pem
                                                     --node A-BUNDLE A-KEEP A-ACTIVATION ... --out EPOCH1.json
    python3 -Es -m deploy.baremetal.manifest diff    --chain CHAIN.json --root-key ROOT --proposal PROPOSAL.json
    python3 -Es -m deploy.baremetal.manifest sign    --chain CHAIN.json --root-key ROOT --expected-epoch N --proposal PROPOSAL.json
                                                     --signer root|revocation --key 'pkcs11:serial=…;token=…;id=%01;type=private'
                                                     --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so [--opensc-conf FILE]
                                                     [--pin-env NAME] --state-dir DIR --out ENVELOPE.json [--chain-out NEXT.json]
                                                     (or, the offline root: --signer root --key-fd N --offline-session ID, no --key/--module)
    python3 -Es -m deploy.baremetal.manifest sign --genesis --root-key ROOT --proposal EPOCH1.json --signer root --key-fd N
                                                     --offline-session ID --state-dir DIR --out E1.json [--chain-out CHAIN.json]
                                                     [--old OLD.json --new NEW.json [--state NODE=STATE.json]... [--emergency] [--locked-out NODE]...]
    python3 -Es -m deploy.baremetal.manifest clear-pin-latch --state-dir DIR

ROOT is the pinned root as rollout.py takes it: 64 hex (an Ed25519 root), or JSON (a typed entry
{"alg": "ecdsa-p256", "key": …} or a list of entries). CHAIN.json is a signed chain (a JSON list of
envelopes), verified from ROOT every time.

`sign` stops at the first refusal, and signs only at step 6:
  1. the chain verifies from ROOT and ends at --expected-epoch (the signing machine has no TPM anchor: the
     operator states which epoch the fleet is at, and a shorter or longer chain is refused);
  2. the proposal passes membership.transition() from the chain's last manifest, for --signer;
  2a. a proposal that changes the measurements is judged from --old, --new and --state, never from its own word:
     one step measurements.transition allows, and none that locks out a node still running the set that goes
     except an --emergency naming exactly the nodes it locks out with --locked-out (rollout.check_lockout, #75);
  3. --key is a PKCS#11 URI naming the card by serial= and token= and the key by object= or id=, with
     type=private and nothing else (p11uri.parse, the UKI build's rule); or --key-fd N, the offline root: an
     Ed25519 PKCS#8 key on a pipe or a sealed memfd (never a file on disk, keyfd.read), --signer root only, with
     --offline-session (the ID offline-keys.py records too). The key is read into a bytearray, loaded, and the
     buffer zeroed; the typed confirmation then comes from /dev/tty (offline-keys.py runs this with /dev/null
     on stdin), and the signing record names "offline-keys session <ID>" as its provenance;
  4. the token is opened in process (p11sign.Pkcs11Signer, #262): exactly one token attached, its serial
     and label read again in the session that logs in; its P-256 public key must be a pinned root key
     (--signer root) or a revocation key the current manifest names (--signer revocation);
  5. the diff, the epoch and the manifest digest are printed, and the operator types the epoch and the first
     eight hex digits of the digest;
  6. the token signs: CKM_ECDSA over SHA-256 of DOMAIN + canonical(manifest), r||s, low-S. The PIN is TYPED
     at the console with no echo, never an argument (regalia-kms-24's decision: at a ceremony the root PIN
     is never in an environment, a runbook or a shell history). --pin-env exists for tests and bench runs
     only: it is refused unless REGALIA_MANIFEST_TEST=1 is also set, and the signing record says which
     source gave the PIN. A PIN the token refuses latches (DIR/pin-latch.json) and is never presented
     again until `clear-pin-latch`;
  7. the signature is verified and membership.accept() takes the finished envelope; THEN, whatever that found, one
     line is appended to DIR/signing-record.jsonl for the signature the token made: the digest it was asked to
     sign, "verified" true or false, and the reason if false (every use of the root key is recorded, as an HSM's
     own audit records each sign operation). Only a verified signature whose line is on the record is written
     (--out, and with --chain-out the chain plus it, from which the next proposal of the session is made): a
     signature that does not verify, or a record that cannot be written, leaves nothing but the refusal.

GENESIS (`sign --genesis`, the first ceremony): there is no chain yet, so step 1 is replaced. The proposal must be
a fresh epoch-1 manifest of the current schema (v5, with its topology) with no prev_digest, passing membership.validate and the
first-manifest rule; --chain and --expected-epoch are refused; only the offline root (--key-fd) signs it. At this
one moment the pin vouches for itself (nothing earlier names the root), so before the epoch and digest the operator
types the root key's FULL SHA-256 fingerprint, 64 hex, read from the ceremony's own record of the generated key and
never from this screen: the line `ROOT-FINGERPRINT <64 hex>  (sha256 of the raw 32-byte Ed25519 key, as enrol check and
manifest sign --genesis take it)` that offline-keys.py generate prints and records as `root_fingerprint`, which the
operator copied onto the ceremony sheet (regalia-ceremony#119; the format `enrol check` takes, #243). NOT its
`spki-sha256`, which is another hash of the same key. The key must be --root-key's and have that
fingerprint. The finished envelope must pass membership.accept(None, ...); the record line carries "genesis": true.

TOPOLOGY (regalia-kms-dx7.2, docs/design/single-node.md 4.2 and 6): `propose --genesis` takes a required --topology,
single-node or multi-node, never a default and never deduced from the --node count; one --node with multi-node, or
three with single-node, is refused. The signer rules come from it (genesis_signers). single-node prints
docs/single-node-limits.md verbatim (refused unless its bytes are the ones this tool ships, SINGLE_NODE_LIMITS_SHA256)
and reads, at the console (keyfd.tty_line: never an argument, refused without a terminal), the phrase
`single node: I accept the limits <first 8 hex of its SHA-256>`; the full digest goes into
topology.single_node_limits_sha256, which the root's signature covers. `sign --genesis` shows the profile and that
digest once the root fingerprint is confirmed, and refuses a digest other than the shipped one.

A key in a file is not a signing backend here: the root signs on its token, or from the offline session's
descriptor, and every step above runs either way.

CURRENT LIMITATIONS (stated, not hidden; the cross-cutting list is LIMITATIONS.md):
  * The node entries `propose --genesis` takes are UNSIGNED files (#399). It checks their shape, the bench serials and
    that no key is reused, but cannot tell an entry from the node from one edited on the way. Each node's `enrol check`
    compares its entry field by field with its own bundle and refuses a mismatch, but only AFTER the root signed: a
    tampered entry costs a redone genesis, not a silently accepted node. Until #399, the operator carries each entry
    from the node's console and reads every field of the printed proposal.
  * The owner's and the release card's keys come only from the card ceremony's record, verified under the pinned root
    and required to be the newest the root signed on THIS laptop's signing record (cardrecord.py, #403): see its
    limitations (attestation not yet captured, #400; the record is laptop-scoped and not hash-chained, #405, #406).
  * Signing needs the laptop's state directory marked by the card ceremony (regalia-signing-state.json): this tool
    never writes the marker, and until regalia-ceremony#111's writer lands, no real laptop can sign here. The marker
    and log path is unit-tested only; nothing end to end runs `manifest sign` with a state directory before the
    first-ceremony rehearsal (#297). A multi-key root pin (a rollover) is refused for signing: not modelled.
  * The bench tokens refused are a hand-kept list (membership.BENCH_TOKENS): a new bench token must be added there.
  * The genesis policy is GENESIS_POLICY's defaults plus two lifetime flags; the proposed D31 director party is not
    modelled.
  * Run only with software keys, software TPMs and CI: no ceremony has run, and nothing here has signed on the
    production hardware yet (#297)."""
import argparse
import base64
import contextlib
import datetime
import getpass
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import time

from deploy.baremetal import attest, cardrecord, enrol, keyfd, measurements, membership, p11uri, rollout
from deploy.baremetal.membership import Refused, require

RECORD = cardrecord.SIGNING_RECORD              # the laptop's one ordered record of the root's uses (#403)
LATCH = "pin-latch.json"


# ---- reading ----

def root_key(value):
    """--root-key: 64 hex, or a typed entry or list as JSON. Checked here, so a malformed pin fails at once."""
    if isinstance(value, str) and value.startswith(("{", "[")):
        value = json.loads(value)
    membership.root_entries(value, "--root-key")
    return value


def read_json(path, limit):
    with open(path, "rb") as f:
        return membership.load(f.read(limit + 1), limit)


def verify_chain(chain, root):
    """The last manifest of a signed chain, every envelope accepted in order from nothing. Returns it."""
    require(isinstance(chain, list) and chain, "the chain must be a non-empty list of signed manifests")
    return membership.accept_chain(None, chain, root)


# ---- proposing ----

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def propose_states(current, changes, issued_at):
    """The next manifest: `current` with the nodes' states changed ({node_id: state}), the epoch moved on and
    chained to it. Validated; whether a signer may make the change is transition()'s, at `sign`."""
    require(changes, "no change given")
    candidate = json.loads(json.dumps(current))
    nodes = {n["node_id"]: n for n in candidate["nodes"]}
    for nid, state in changes.items():
        require(nid in nodes, "%s is not a node of epoch %d" % (nid, current["epoch"]))
        require(state in membership.CAPABILITIES, "%r is not a state (%s)" % (state, ", ".join(membership.CAPABILITIES)))
        require(nodes[nid]["state"] != state, "%s is already %s" % (nid, state))
        nodes[nid]["state"] = state
    candidate.update(epoch=current["epoch"] + 1, prev_digest=membership.digest(current), issued_at=issued_at)
    membership.validate(candidate)
    return candidate


# ---- the genesis: epoch 1, built from recorded facts (the first ceremony) ----

# The policy of a genesis manifest (regalia-kms-24, 2026-10-04), printed in full in every proposal for the owner to
# review before `sign --genesis`. Overridden only by explicit flags (--heartbeat-max-lifetime-s,
# --owner-heartbeat-lifetime-s); membership.validate still refuses a value below its floors. The owner is ONE party,
# so "2 of {a, b, c, owner}" already means at least one node signs every heartbeat and activation lease. The proposed
# D31 director party (not decided) would make that floor explicit; there is deliberately no director field here.
GENESIS_POLICY = {"heartbeat_max_lifetime_s": 21600, "owner_heartbeat_lifetime_s": 3600}
OWNER_PARTY = membership.OWNER
# what `enrol entry` prints for a node (#358, #371 and its ssh_host_pub): the v4 entry is these and state ACTIVE
ENTRY_FIELDS = ("node_id", "ek_name", "ak_name", "wg_service_pub", "wg_boot_pub", "signing_key", "hsm_serials", "ssh_host_pub")
# the bench's tokens (membership.BENCH_TOKENS: its Nitrokeys and YubiKeys, in every form hsm_serials pins): never a
# production node's (ADR-0002 D28.5, D30). Genesis is where the root first vouches for a node's tokens, so refused here.
BENCH_SERIALS = membership.BENCH_TOKENS


# ---- the topology (regalia-kms-dx7.2, docs/design/single-node.md 4.2 and 6) ----

# The designed size of each profile a genesis may name: chosen by the operator (--topology, required), never inferred
# from how many --node are given; each --node count other than the profile's is refused.
TOPOLOGY_NODES = {membership.SINGLE_NODE: 1, membership.MULTI_NODE: 3}
# The single-node limits text the operator acknowledges, as this tool ships it (dx7.11; regalia.single-node-limits/v2,
# #736). Its SHA-256 goes into topology.single_node_limits_sha256: `propose --genesis` refuses a file on disk with any
# other digest, and `sign --genesis` a proposal naming any other. tests/test_baremetal_genesis_topology.py holds this
# constant equal to the file's bytes: a new version of the text changes both, in one commit.
SINGLE_NODE_LIMITS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                                  "docs", "single-node-limits.md")
SINGLE_NODE_LIMITS_SHA256 = "5a496c71c57747ff86fa3596244a581fc401d6f0caf30a3cc31ae43a64885f54"
SINGLE_NODE_LIMITS_MAX = 64 * 1024
# What the operator types at the console (never an argument): the first 8 hex of the text's digest bind the phrase to
# the text printed above it.
ACKNOWLEDGEMENT = "single node: I accept the limits %s"


def genesis_topology(profile, count):
    """The topology field of a genesis of `count` nodes under `profile` (--topology). Refused unless the profile is one
    of the two and `count` is its designed size: one --node with multi-node, three with single-node, are refused."""
    require(profile in TOPOLOGY_NODES, "--topology is required, %s or %s: it is never inferred from the --node count"
            % (membership.SINGLE_NODE, membership.MULTI_NODE))
    nodes = TOPOLOGY_NODES[profile]
    require(count == nodes, "--topology %s is a %d-node genesis: %d --node given (a different size is a different "
            "--topology, never a fallback)" % (profile, nodes, count))
    topology = {"profile": profile, "nodes": nodes}
    if profile == membership.SINGLE_NODE:
        topology["single_node_limits_sha256"] = SINGLE_NODE_LIMITS_SHA256
    return topology


def genesis_signers(topology, ids):
    """The signer rules of a genesis, from its topology (membership 4.1), replacing the three-node literals: single-node,
    the node alone signs its heartbeats and its activation and the owner alone revokes; multi-node, a majority of the
    designed nodes (the owner as one more party), as membership.node_floor computes it."""
    if topology["profile"] == membership.SINGLE_NODE:
        return {"heartbeat_signers": {"threshold": 1, "parties": list(ids)},
                "activation_signers": {"threshold": 1, "parties": list(ids)},
                "revocation_signers": [{"threshold": 1, "parties": [OWNER_PARTY]}]}
    floor = topology["nodes"] // 2 + 1
    return {"heartbeat_signers": {"threshold": floor, "parties": list(ids) + [OWNER_PARTY]},
            "activation_signers": {"threshold": floor, "parties": list(ids) + [OWNER_PARTY]},
            "revocation_signers": [{"threshold": floor, "parties": list(ids)}, {"threshold": 1, "parties": [OWNER_PARTY]}]}


def single_node_limits(path=None):
    """The shipped single-node limits text, as str. Refused unless the file's bytes are the ones this tool ships
    (SINGLE_NODE_LIMITS_SHA256): what is printed is exactly what the digest in the manifest names."""
    path = path or SINGLE_NODE_LIMITS
    try:
        with open(path, "rb") as f:
            data = f.read(SINGLE_NODE_LIMITS_MAX + 1)
    except OSError as error:
        raise Refused("the single-node limits text %s cannot be read (%s): a single-node genesis prints it" % (path, error.strerror)) from None
    require(len(data) <= SINGLE_NODE_LIMITS_MAX, "the single-node limits text %s is over %d bytes" % (path, SINGLE_NODE_LIMITS_MAX))
    digest = hashlib.sha256(data).hexdigest()
    require(hmac.compare_digest(digest, SINGLE_NODE_LIMITS_SHA256), "the single-node limits text %s has SHA-256 %s, not the "
            "%s this tool ships: nothing is acknowledged but the shipped text" % (path, digest, SINGLE_NODE_LIMITS_SHA256))
    return data.decode("ascii")


def acknowledge_single_node(confirm, say, path=None):
    """Prints the shipped limits text verbatim, then reads the acknowledgement phrase through `confirm` (the console,
    keyfd.tty_line: never an argument, refused without a terminal). Refused unless the phrase is typed exactly, with no
    whitespace around it."""
    text = single_node_limits(path)
    say(text[:-1] if text.endswith("\n") else text)
    phrase = ACKNOWLEDGEMENT % SINGLE_NODE_LIMITS_SHA256[:8]
    say("SINGLE-NODE GENESIS: the text above is the single-node limits, SHA-256 %s; this genesis records that digest, "
        "under the root's signature" % SINGLE_NODE_LIMITS_SHA256)
    typed = confirm("type, to accept these limits: %s\n> " % phrase)       # exactly: tty_line already drops the line end
    require(hmac.compare_digest(typed.encode(), phrase.encode()), "the acknowledgement typed is not \"%s\": nothing was written" % phrase)


def describe_topology(topology):
    """One line naming the profile (in capitals) and, for single-node, the acknowledged text's digest."""
    if topology["profile"] == membership.SINGLE_NODE:
        return "SINGLE-NODE (1 node); single-node limits acknowledged, SHA-256 %s" % topology["single_node_limits_sha256"]
    return "MULTI-NODE (%d nodes)" % topology["nodes"]


def _raw_ed25519(value, what):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None, "%s is not a raw Ed25519 public key (64 lowercase hex)" % what)
    return value


def card_record_keys(envelope, root, signing_state):
    """The owner's two keys and the release card's, from the card ceremony's record (regalia-ceremony#111, ADR-0002 D30)
    and nowhere else: verified by cardrecord.verify under the PINNED root first, so a key is never typed, and only if it
    is the NEWEST card record the root signed by the laptop's signing record in `signing_state` (--state-dir, #403). The
    genesis root is one Ed25519 key (D28); a pin naming anything else is refused here. Returns cardrecord.verify's result."""
    entries = membership.root_entries(root)
    require(len(entries) == 1 and entries[0][0] == "ed25519",
            "the genesis root is one Ed25519 key (D28): a card record is verified under that key only, not %s"
            % ", ".join(alg for alg, _ in entries))
    return cardrecord.verify(envelope, entries[0][1], cardrecord.read_signing_state(signing_state, entries[0][1]))


def judge_enrolled(document, enrolled):
    """The PCR values each node's AK quoted at `enrol activate` ({node_id: {"7": hex, "11": hex}}, #399), judged against
    the genesis measurements `document`. Enrolment runs on a BOOTED host, so PCR 11 must be the system-phase value of one
    of the node's accepted sets (a genesis document may approve two, CURRENT and NEXT: either is the reviewed image); its
    initrd-phase value, or any image the measurements do not accept, is refused, a bench image too. PCR 7 (the Secure
    Boot state) is judged against THAT set where it gives one; where it does not, the nodes must agree on it (a stated
    limitation: compared, not judged). Without this, the identity quote says only that SOME code on that TPM vouched for
    the fields; with it, the reviewed image did (regalia-kms-d9). Returns {node_id: whether PCR 7 was judged}."""
    sets = measurements.validate(document)
    judged = {}
    for node_id, quoted in sorted(enrolled.items()):
        require(node_id in sets, "the measurements have no entry for %s" % node_id)
        expected = [attest.values(s, "system") for s in sets[node_id]]
        require(all("11" in e for e in expected), "the measurements give %s no PCR 11: the image it was enrolled on cannot be judged" % node_id)
        matching = [e for e in expected if e["11"] == quoted["11"]]
        require(matching, "%s was enrolled booted on PCR 11 %s, not a system-phase value the genesis measurements accept for it (%s): it was "
                "not the reviewed image, or it had not finished booting (an initrd-phase or bench image is refused; if `systemctl "
                "is-system-running` was not yet running or degraded, run `enrol activate` again once it is)"
                % (node_id, quoted["11"], ", ".join(e["11"] for e in expected)))
        given = [e["7"] for e in matching if "7" in e]
        if given:
            require(quoted["7"] in given, "%s was enrolled with PCR 7 (Secure Boot state) %s, not %s as the measurements give"
                    % (node_id, quoted["7"], " or ".join(given)))
        judged[node_id] = bool(given)
    unjudged = sorted(n for n, j in judged.items() if not j)
    require(len({enrolled[n]["7"] for n in unjudged}) <= 1, "the nodes %s were enrolled with different Secure Boot states (PCR 7): "
            "the measurements give no PCR 7 to judge them by, and they must at least agree" % ", ".join(unjudged))
    return judged


# regalia-ceremony's offline-keys generation record (rc#129, offline-keys.record.json): signed by the ROOT, in the very session
# that generated and sealed K_A beside it, after every key signed a fresh challenge that verified under its published public
# key ("operation_proof"). K_A is taken from it and nowhere else (regalia-kms-95 on #438): never typed, never a loose file.
OFFLINE_KEYS_SCHEMA = "regalia.offline-keys-record/v1"
# regalia-avz (regalia-ceremony#178, merged 04255c29): each root-signed record kind signs under its own schema, NUL-terminated,
# so no card or ownerauth record's signature verifies as a generation record. The domain all kinds shared until then
# ("regalia-ceremony-record/v1", RETIRED_RECORD_DOMAIN: tests only) is accepted nowhere, never as a fallback.
RETIRED_RECORD_DOMAIN = b"regalia-ceremony-record/v1\x00"
OFFLINE_KEYS_DOMAIN = OFFLINE_KEYS_SCHEMA.encode() + b"\x00"
OFFLINE_KEYS_FIELDS = ("schema", "event", "threshold", "shares", "slip39_identifier", "master_id", "publics", "root_entry",
                       "anchor_policy_entry", "root_fingerprint", "files", "operation_proof", "tool", "at")


def offline_keys_record(envelope, root):
    """K_A (#361) as the manifest's typed entry, from the offline-keys generation record verified under the PINNED root
    (as card_record_keys takes the owner's keys from the card record): exactly {record, signature}; schema
    OFFLINE_KEYS_SCHEMA, event "generate", every top-level field by name; root_entry the pinned Ed25519 root and
    root_fingerprint its SHA-256; the root's signature over OFFLINE_KEYS_DOMAIN + canonical(record); then
    anchor_policy_entry a P-256 key equal to the published "anchor-policy" public key, whose generation proof is
    "verified". That binds K_A to this ceremony's sealed set and shows its private half signed when it was sealed; a
    wrong entry (a rehearsal's, another set's) or one never sealed is refused here, not found at the first rotation.
    Returns (the typed entry, the record)."""
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    entries = membership.root_entries(root)
    require(len(entries) == 1 and entries[0][0] == "ed25519", "the genesis root is one Ed25519 key (D28): the offline-keys record is "
            "verified under that key only")
    root_key = entries[0][1]
    require(isinstance(envelope, dict), "the offline-keys record is not an object")
    membership.exact(envelope, ("record", "signature"), "the offline-keys record")
    record, signature = envelope["record"], envelope["signature"]
    require(isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{128}", signature) is not None, "the offline-keys record's signature is not 128 hex")
    require(isinstance(record, dict), "the offline-keys record's record is not an object")
    membership.exact(record, OFFLINE_KEYS_FIELDS, "the offline-keys record")
    require(record["root_entry"] == {"alg": "ed25519", "key": root_key},
            "the offline-keys record names another root than the pinned one: it is not this network's sealed set")
    require(record["root_fingerprint"] == hashlib.sha256(bytes.fromhex(root_key)).hexdigest(), "the offline-keys record's root_fingerprint is not the root's")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(root_key)).verify(bytes.fromhex(signature),
                                                                           OFFLINE_KEYS_DOMAIN + membership.canonical(record))
    except (InvalidSignature, ValueError):
        raise Refused("the offline-keys record's signature is not the pinned root's") from None
    # the offline-keys tool signs four events under OFFLINE_KEYS_DOMAIN (generate, forms-verified, session, ownerauth-verified):
    # THIS check is what tells a generation record from the others under it (regalia-kms-95), never redundant with the signature
    require(record["schema"] == OFFLINE_KEYS_SCHEMA and record["event"] == "generate",
            "the offline-keys record is not a %s generation record" % OFFLINE_KEYS_SCHEMA)
    require(all(type(record[k]) is int for k in ("threshold", "shares")) and 1 <= record["threshold"] <= record["shares"],
            "the offline-keys record's threshold and shares are not counts with threshold <= shares")
    require(isinstance(record["at"], str) and isinstance(record["master_id"], str),
            "the offline-keys record's at and master_id are not strings")
    alg, key = membership.typed_key(record["anchor_policy_entry"], "the offline-keys record's anchor_policy_entry", membership.ANCHOR_POLICY_KEY_ALGS)
    published = record["publics"].get("anchor-policy") if isinstance(record["publics"], dict) else None
    require(isinstance(published, dict) and published.get("alg") == "ecdsa-p256" and isinstance(published.get("spki"), str),
            "the offline-keys record publishes no ecdsa-p256 anchor-policy key")
    try:
        point = serialization.load_der_public_key(base64.b64decode(published["spki"], validate=True))
        require(isinstance(point, ec.EllipticCurvePublicKey) and isinstance(point.curve, ec.SECP256R1), "")
        point = point.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
    except (ValueError, TypeError, Refused):
        raise Refused("the offline-keys record's published anchor-policy key is not a P-256 public key") from None
    require(point == key, "the offline-keys record's anchor_policy_entry is not its published anchor-policy key")
    proof = record["operation_proof"]
    require(isinstance(proof, dict) and proof.get("anchor-policy") == "verified",
            "the offline-keys record shows no generation proof for K_A (operation_proof[\"anchor-policy\"] is not \"verified\")")
    return {"alg": alg, "key": key}, record


def propose_genesis(entries, document, owners, release_key, root, issued_at, policy=None, anchor_policy=None, card_record=None,
                    topology=None, owner_wg_pub=None):
    """Epoch 1 (v5), unsigned, of the `topology` profile (--topology: single-node or multi-node, required; the signer
    rules from it, genesis_topology and genesis_signers): every node from its `enrol entry` output (state ACTIVE), the measurements `document` it
    commits to, the owner's two keys, K_A (`anchor_policy`, offline_keys_record's typed entry), the card record that names the
    owner's keys (`card_record`, {"sequence", "digest"} from card_record_keys), and GENESIS_POLICY (with `policy`
    overrides). Refused unless it is a manifest a
    node would accept from the root at genesis (validate, transition(None, ..., "root"), measurements.bind), and unless
    the release card's key, the root's and every node's signing key are each other than the owner keys. `owners`
    ({card serial: key}) and `release_key` come from the card record (card_record_keys); checked here again, as a
    library caller may give them otherwise."""
    require(isinstance(owners, dict) and len(owners) == 2, "the owner's keys are exactly the two owner cards' SIG keys (D30.7), not %r" % (owners,))
    for serial, key in sorted(owners.items()):
        _raw_ed25519(key, "the owner card %s's key" % serial)
        require(isinstance(serial, str) and serial.upper() not in membership.BENCH_TOKENS,
                "the owner card %s is a bench token: the ceremony never uses a bench serial (D28.5, D30)" % serial)
    require(len(set(owners.values())) == 2, "the two owner cards have the same key: they are one card")
    require(isinstance(entries, list) and entries, "no node entry given (--node, one per node: its bundle, kept challenge and activation)")
    nodes = []
    for i, entry in enumerate(entries):
        require(isinstance(entry, dict), "entry %d is not an object" % i)
        missing = [k for k in ENTRY_FIELDS if k not in entry]
        require(not missing, "the entry of %s lacks %s: re-run `enrol entry` on a bundle made by this release's enrol init"
                % (entry.get("node_id", "entry %d" % i), ", ".join(missing)))
        membership.exact(entry, ENTRY_FIELDS, "entry of %s" % entry["node_id"])
        require(isinstance(entry["hsm_serials"], list) and entry["hsm_serials"], "the entry of %s names no token serial" % entry["node_id"])
        bench = sorted(s for s in entry["hsm_serials"] if isinstance(s, str) and s.upper() in BENCH_SERIALS)
        require(not bench, "the entry of %s names a bench token (%s): never a production node's (D28.5)" % (entry["node_id"], ", ".join(bench)))
        nodes.append(dict(entry, state="ACTIVE"))
    nodes.sort(key=lambda n: n["node_id"])
    release_key = _raw_ed25519(release_key, "the release key")
    require(release_key not in owners.values(), "the release key is one of the owner keys: the release card is never an owner key")
    require(isinstance(anchor_policy, dict) and isinstance(card_record, dict),
            "a v4 genesis names K_A (the anchor-policy key) and the card record (#361, #405)")
    roots = {key for _, key in membership.root_entries(root)}
    require(anchor_policy.get("key") not in roots and anchor_policy.get("key") != release_key,
            "the anchor-policy key is the pinned root's or the release card's: K_A is its own key (D28)")
    for name, key in [("owner card %s" % s, k) for s, k in sorted(owners.items())] + [("release card", release_key)]:
        require(key not in roots, "the %s's key is the pinned root's" % name)
        for node in nodes:
            require(key != node["signing_key"].get("key"), "the %s's key is %s's signing key" % (name, node["node_id"]))
    ids = [n["node_id"] for n in nodes]
    shape = genesis_topology(topology, len(nodes))
    # dx7.6: the owner's WireGuard key, the single-node boot mesh's only peer, pinned as each node's wg_boot_pub is
    if shape["profile"] == membership.SINGLE_NODE:
        require(isinstance(owner_wg_pub, str) and re.fullmatch(r"[0-9a-f]{64}", owner_wg_pub) is not None,
                "a single-node genesis pins the owner's WireGuard public key: --owner-wg-pub, 64 lowercase hex (`wg pubkey` "
                "of the owner's boot-mesh key, as hex)")
    else:
        require(owner_wg_pub is None, "--owner-wg-pub is the single-node profile's alone: a multi-node boot mesh's peers are its nodes")
    candidate = dict(GENESIS_POLICY, **(policy or {}))
    candidate.update(genesis_signers(shape, ids))
    candidate.update({
        "schema": membership.SCHEMA_V5, "topology": shape, "epoch": 1, "prev_digest": "", "policy_version": measurements.version(document), "issued_at": issued_at,
        "owner_keys": [{"alg": "ed25519", "key": owners[serial]} for serial in sorted(owners)],
        "anchor_policy_key": anchor_policy, "card_record": {"sequence": card_record.get("sequence"), "digest": card_record.get("digest")},
        "nodes": nodes})
    if owner_wg_pub is not None:
        candidate["owner_wg_pub"] = owner_wg_pub
    membership.validate(candidate)
    membership.transition(None, candidate, "root")
    measurements.bind(candidate, document)
    return candidate


def measurement_step(current, candidate, step=None):
    """A proposal that changes the measurements (another policy_version) is judged HERE, from the documents
    and the peers' state files, never from what a proposal says of itself: `step` is {"old": the document
    `current` commits to, "new": the one `candidate` commits to, "states": {node: verifier state},
    "emergency": bool, "locked_out": [node, ...]}. The step must be one measurements.transition allows, and
    if it takes a set away, rollout.check_lockout's rule holds: no node that may still run the set that goes
    is locked out except in an emergency, and every node locked out is named. Returns {"transition",
    "locked_out"}, or None when the measurements do not change (and then `step` must be absent)."""
    if candidate.get("policy_version") == current.get("policy_version"):
        require(step is None, "the proposal keeps the measurements (policy_version unchanged): --old, --new, --state, "
                "--emergency and --locked-out are not read")
        return None
    require(step is not None and step.get("old") is not None and step.get("new") is not None,
            "the proposal changes the measurements (policy_version %s -> %s): give --old (the document the chain commits to), "
            "--new (the one the proposal commits to) and, if it takes a set away, --state for every authorizing node, so that "
            "this tool judges the step itself" % (current.get("policy_version"), candidate.get("policy_version")))
    old, new = step["old"], step["new"]
    measurements.bind(current, old)
    measurements.bind(candidate, new)
    gone = sorted(set(measurements.validate(old)) - set(measurements.validate(new)))
    kind = measurements.transition(old, new, emergency=bool(step.get("emergency")), dropped=gone)
    require(kind != "unchanged", "the two documents differ only in name: there is no step to sign")
    locked = rollout.check_lockout(current, old, new, kind, step.get("states") or {}, bool(step.get("emergency")),
                                   list(step.get("locked_out") or []))
    return {"transition": kind, "locked_out": locked}


def propose_from_rollout(current, output, step=None):
    """rollout.py `propose --json`'s unsigned manifest, if it follows `current` AND this tool, judging the
    step itself (measurement_step, with the output's own emergency and locked-out list as the operator's
    words), finds the same transition and the same nodes locked out. An edited output is refused."""
    require(isinstance(output, dict) and "unsigned_manifest" in output, "not the output of `rollout propose --json`")
    candidate = output["unsigned_manifest"]
    membership.validate(candidate)
    require(candidate["epoch"] == current["epoch"] + 1 and candidate["prev_digest"] == membership.digest(current),
            "the proposal does not follow epoch %d of this chain (it was made from another chain or epoch)" % current["epoch"])
    if candidate.get("policy_version") != current.get("policy_version"):
        require(step is not None, "the proposal changes the measurements: give --old, --new and --state so that this tool judges "
                "the step itself")
        step = dict(step, emergency=output.get("emergency") is True, locked_out=output.get("locked_out") or [])
    judged = measurement_step(current, candidate, step)
    if judged is not None:
        require(output.get("transition") == judged["transition"], "the proposal says %r, but the documents make it %r: it was "
                "edited, or made from other documents" % (output.get("transition"), judged["transition"]))
        require(output.get("locked_out") == judged["locked_out"], "the proposal says it locks out %s, but it locks out %s: it "
                "was edited, or made from other state files" % (output.get("locked_out"), judged["locked_out"]))
    return candidate


# ---- comparing ----

def _show(value):
    return json.dumps(value, sort_keys=True)


def diff(current, candidate):
    """Every difference, field by field, nothing summarised away. A list of lines."""
    lines = []
    for k in sorted(set(current) | set(candidate)):
        if k == "nodes":
            continue
        if current.get(k) != candidate.get(k):
            lines.append("%s: %s -> %s" % (k, _show(current.get(k)), _show(candidate.get(k))))
    old = {n["node_id"]: n for n in current["nodes"]}
    new = {n["node_id"]: n for n in candidate["nodes"]}
    for nid in sorted(set(old) | set(new)):
        if nid not in new:
            lines.append("node %s: REMOVED (was %s)" % (nid, old[nid]["state"]))
        elif nid not in old:
            lines.append("node %s: ADDED, %s" % (nid, _show(new[nid])))
        else:
            for k in sorted(set(old[nid]) | set(new[nid])):
                if old[nid].get(k) != new[nid].get(k):
                    lines.append("node %s: %s: %s -> %s" % (nid, k, _show(old[nid].get(k)), _show(new[nid].get(k))))
    return lines or ["no difference"]


# ---- signing ----

def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


@contextlib.contextmanager
def _new_output_parent(path):
    """Hold the operator-selected output directory through the no-clobber write."""
    parent, name = os.path.split(path)
    require(name, "%s does not name a new output file" % path)
    directory = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        try:
            os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused("%s exists: nothing is overwritten" % path)
        yield directory, name
    finally:
        os.close(directory)


def _write_new(path, data, mode=0o644, *, dir_fd=None):
    """Write and flush a new file without replacing an existing one. On failure, remove the partial file
    or report that cleanup failed (regalia-kms-48)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, mode, dir_fd=dir_fd)
    try:
        _write_all(fd, data)
        os.fsync(fd)
        if dir_fd is not None:
            os.fsync(dir_fd)
    except BaseException:
        try:
            os.unlink(path, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        except OSError as cleanup:
            print("regalia-manifest: INCOMPLETE output %s could not be removed (%s)" % (path, cleanup), file=sys.stderr)
        raise
    finally:
        os.close(fd)


@contextlib.contextmanager
def _open_record(state):
    directory = contextlib.nullcontext(state) if isinstance(state, int) else state_dir(state)
    with directory as parent:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(RECORD, flags, 0o600, dir_fd=parent)
        try:
            held = os.fstat(fd)
            require(stat.S_ISREG(held.st_mode) and held.st_uid == os.geteuid() and held.st_mode & 0o077 == 0,
                    "the signing record must be a regular file of this user's, mode 0600")
            # A newly created directory entry must survive a crash before this key is used.
            os.fsync(parent)
            yield fd
        finally:
            os.close(fd)


def _append_record(fd, line):
    _write_all(fd, (json.dumps(line, sort_keys=True) + "\n").encode())
    os.fsync(fd)
    require(os.fstat(fd).st_nlink > 0,
            "the signing record was unlinked while signing epoch %d (%s): no envelope was written. "
            "Record this signature by hand in the ceremony log" % (line["epoch"], line["digest"]))


@contextlib.contextmanager
def state_dir(path):
    """Open and hold the operator's private directory for the signing record and PIN latch."""
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(directory)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
                "--state-dir %s must be a directory of this user's, mode 0700" % path)
        yield directory
    finally:
        os.close(directory)


@contextlib.contextmanager
def signing_state(path, root):
    """Hold the directory whose marker names the pinned root (#403) through the signature and its audit append."""
    with state_dir(path) as directory:
        _check_state_marker(directory, path, root)
        yield directory


def _check_state_marker(directory, path, root):
    """The card ceremony creates the marker. Only one root's pinned signing history is accepted."""
    entries = membership.root_entries(root)
    require(len(entries) == 1, "a signing state directory is one root's: the pinned root names %d keys (a root rollover is not "
            "modelled)" % len(entries))
    held = cardrecord._read_own(directory, cardrecord.SIGNING_STATE, 4096, "the state directory's marker %s" % cardrecord.SIGNING_STATE)
    require(held is not None, "--state-dir %s has no %s: it is not the root's signing state (the card ceremony makes it; wrong "
            "--state-dir?), and nothing is signed" % (path, cardrecord.SIGNING_STATE))
    try:
        state = json.loads(held.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("the state directory's marker %s is not JSON" % cardrecord.SIGNING_STATE) from None
    require(isinstance(state, dict), "the state directory's marker is not an object")
    membership.exact(state, ("schema", "root"), "the state directory's marker")
    require(state["schema"] == cardrecord.SIGNING_STATE_SCHEMA, "the state directory's marker is not a %s" % cardrecord.SIGNING_STATE_SCHEMA)
    require(state["root"] == entries[0][1], "--state-dir %s is another root's signing state: nothing is signed" % path)


def token_signer(uri, module, opensc_conf, pin, latch_path, pkcs11=None, *, latch_dir_fd=None):
    """The token the URI names, opened through p11sign.Pkcs11Signer (#262) with the operator's opt-ins."""
    from deploy.baremetal import p11sign
    attributes = p11uri.parse(uri, "--key")
    require(module.startswith("/"), "--module must be an absolute path")
    return p11sign.Pkcs11Signer(module, attributes["serial"], p11uri.key_id(attributes), None, opensc_conf=opensc_conf,
                                  pkcs11=pkcs11, latch_path=latch_path, label=attributes["token"], only_token=True,
                                  key_label=attributes.get("object"), pin=pin, latch_dir_fd=latch_dir_fd)


class OfflineSigner:
    """The offline root (ADR-0002 D28): an Ed25519 key read from a descriptor (keyfd.read), the buffer zeroed once
    the key is loaded. `provenance` is what the signing record names: "offline-keys session <ID>". The bytes copy that
    loading makes, and the key object, cannot be cleared: they last until this process exits (keyfd.py says why that
    is the ceremony laptop's RAM, and what a pipe cannot prove)."""
    alg, serial, label = "ed25519", None, None

    def __init__(self, fd, provenance):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.provenance = provenance
        buffer = keyfd.read(fd, "--key-fd")
        try:
            try:
                key = serialization.load_pem_private_key(bytes(buffer), password=None)
            except (ValueError, TypeError) as error:
                raise Refused("--key-fd: not an unencrypted PKCS#8 PEM key (%s)" % type(error).__name__) from None
        finally:
            keyfd.zero(buffer)
        require(isinstance(key, Ed25519PrivateKey), "--key-fd: the offline root is an Ed25519 key")
        self._key = key

    def public(self):
        from cryptography.hazmat.primitives import serialization
        return self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def sign(self, message):
        signature = self._key.sign(message)
        self._key = None                        # one signature per session's key
        return signature


def check_signer_key(current, root, signer_role, public, alg="ecdsa-p256"):
    """The signer's key may sign as `signer_role`: a pinned root key of `alg` (the token's ecdsa-p256, or the offline
    root's ed25519), or a revocation key `current` names."""
    if signer_role == "root":
        algs = [a for a, key in membership.root_entries(root) if key == public]
        require(algs, "the signer's key %s… is not the pinned root" % public[:16])
        require(algs[0] == alg, "the pinned entry for the signer's key is not %s" % alg)
    else:
        require(membership.revocation_alg(current, public) == "ecdsa-p256",
                "the token's key %s… is not an ecdsa-p256 revocation key of epoch %d" % (public[:16], current["epoch"]))


def sign(chain, root, expected_epoch, candidate, signer_role, open_signer, confirm, out, state, chain_out=None, say=print,
         pin_source="terminal", step=None, offline=False, genesis=False):
    """Steps 1 to 7 of the module's docstring. `open_signer()` gives the token's signer (step 4's opening);
    `confirm(prompt)` returns what the operator typed. Returns the envelope written."""
    require(signer_role in ("root", "revocation"), "--signer must be root or revocation")
    if genesis:                                                                                # 1 and 2, the first ceremony
        require(offline and signer_role == "root", "the genesis is signed by the offline root only (--signer root --key-fd)")
        require(chain == [] and expected_epoch is None and step is None, "the genesis takes no chain, no expected epoch and no "
                "measurements step: nothing comes before it")
        membership.validate(candidate)
        require(candidate["schema"] == membership.SCHEMA_V5 and candidate["epoch"] == 1 and candidate["prev_digest"] == "",
                "the genesis is a fresh epoch-1 %s manifest with no prev_digest" % membership.SCHEMA_V5)
        topology = candidate["topology"]                                                       # validate checked its shape
        require(topology["profile"] != membership.SINGLE_NODE
                or hmac.compare_digest(topology["single_node_limits_sha256"], SINGLE_NODE_LIMITS_SHA256),
                "the genesis names single-node limits SHA-256 %s, not the %s this tool ships: the acknowledgement is of "
                "another text, nothing is signed" % (topology.get("single_node_limits_sha256"), SINGLE_NODE_LIMITS_SHA256))
        current, judged = None, None
        membership.transition(None, candidate, "root")
    else:
        current = verify_chain(chain, root)                                                    # 1
        require(current["epoch"] == expected_epoch, "the chain ends at epoch %d, not the %d expected: fetch the fleet's chain"
                % (current["epoch"], expected_epoch))
        membership.validate(candidate)                                                         # 2
        require(offline or candidate["schema"] == membership.SCHEMA_V3, "the token's key is ecdsa-p256, which signs only schema %s"
                % membership.SCHEMA_V3)
        membership.transition(current, candidate, signer_role)
        require(candidate["epoch"] == current["epoch"] + 1, "the proposal is epoch %d, already in the chain" % candidate["epoch"])
        judged = measurement_step(current, candidate, step)                                     # 2a
    require(not offline or signer_role == "root", "--key-fd is the offline root's: a revocation key signs on its token")
    with contextlib.ExitStack() as opened:
        out_dir, out_name = opened.enter_context(_new_output_parent(out))
        if chain_out:
            chain_dir, chain_name = opened.enter_context(_new_output_parent(chain_out))
        record = opened.enter_context(_open_record(state))
        envelope = _sign_and_record(current, root, candidate, signer_role, open_signer, confirm, record, say, pin_source, judged, genesis)
        payload = membership.canonical(envelope) + b"\n"
        try:
            _write_new(out_name, payload, dir_fd=out_dir)
        except (OSError, Refused, KeyboardInterrupt) as error:
            # Only the verified public manifest, signer public key and signature are in the envelope.
            print("-----BEGIN REGALIA MANIFEST ENVELOPE-----\n" + payload.decode("ascii")
                  + "-----END REGALIA MANIFEST ENVELOPE-----", file=sys.stderr, flush=True)
            raise Refused("the signature for epoch %d was recorded in the audit (manifest digest %s). The signed envelope %s "
                          "could not be written (%s). Preserve the audit record, proposal and any input chain for the ceremony owner. "
                          "Save the signed envelope printed to stderr and verify it against the audit digest. Stop the ceremony and "
                          "do not sign this epoch again" % (candidate["epoch"], membership.digest(candidate), out,
                                                           str(error) or type(error).__name__)) from None
        if chain_out:
            try:
                _write_new(chain_name, json.dumps(chain + [envelope], sort_keys=True).encode() + b"\n", dir_fd=chain_dir)
            except (OSError, Refused, KeyboardInterrupt) as error:
                raise Refused("the signed envelope %s was written and its signature recorded. --chain-out %s could not be "
                              "written (%s). To recover, append the envelope to the verified input chain by hand and do not sign this "
                              "epoch again" % (out, chain_out, str(error) or type(error).__name__)) from None
    say("signed epoch %d: %s" % (candidate["epoch"], out))
    return envelope


def _sign_and_record(current, root, candidate, signer_role, open_signer, confirm, record, say, pin_source, judged, genesis):
    signer = open_signer()                                                                     # 3, 4
    public = signer.public()
    check_signer_key(current, root, signer_role, public, getattr(signer, "alg", "ecdsa-p256"))
    if genesis:
        # the pin vouches for itself here: the operator types the full fingerprint from the ceremony record, never shown
        fingerprint = hashlib.sha256(bytes.fromhex(public)).hexdigest()
        typed_fp = confirm("GENESIS: type the root key's ROOT-FINGERPRINT from the ceremony sheet (64 hex, not the spki-sha256): ").strip().lower()
        require(hmac.compare_digest(typed_fp.encode(), fingerprint.encode()), "the fingerprint typed is not this key's: nothing was signed")
        say("root fingerprint confirmed; GENESIS topology: %s" % describe_topology(candidate["topology"]))
    digest = membership.digest(candidate)                                                      # 5
    for line in diff(current or {"nodes": []}, candidate):
        say("  " + line)
    say("signer %s, key %s…, %s" % (signer_role, public[:16], getattr(signer, "provenance", None) or "token serial %s" % signer.serial))
    say("epoch %s -> %d, manifest digest %s" % (current["epoch"] if current else "none (genesis)", candidate["epoch"], digest))
    if judged is not None:
        say("measurements: %s%s" % (judged["transition"], "; LOCKS OUT %s (each refused its next unlock and lease until it boots an "
            "approved image)" % ", ".join(judged["locked_out"]) if judged["locked_out"] else ""))
    typed = confirm("type the new epoch and the first 8 hex digits of the digest (e.g. %d abcd1234): " % candidate["epoch"]).split()
    require(typed == [str(candidate["epoch"]), digest[:8]], "the confirmation does not match: nothing was signed")
    require(os.fstat(record).st_nlink > 0, "the signing record was unlinked before signing: nothing was signed")
    message = membership.DOMAIN + membership.canonical(candidate)                              # 6
    signature = signer.sign(message)
    envelope = {"manifest": candidate, "signature": {"signer": signer_role, "key": public, "sig": signature.hex()}}
    # 7. EVERY signature the token made is recorded, once, AFTER the software verification has run, whatever it
    # found: a signature that does not verify is still a use of the root key (as an HSM's own audit logs each sign
    # operation), and the line names the digest it was asked to sign. The envelope leaves this tool only when the
    # signature verified AND its line is on the record (regalia-kms-95 on #156).
    verified, reason, failed = False, "", None
    try:
        accepted = membership.accept(current, envelope, root)       # current None at genesis: the first-manifest rule
        require(membership.digest(accepted) == digest, "the accepted manifest is not the one signed")
        verified = True
    except Exception as failure:          # noqa: BLE001 - recorded as the reason; raised again below
        reason, failed = str(failure) or type(failure).__name__, failure
    try:
        # "kind": the laptop's one ordered record of the root's uses also holds the card ceremony's card-record lines (#403)
        line = {"kind": "manifest", "epoch": candidate["epoch"], "digest": digest, "signer": signer_role, "key": public,
                "token_serial": signer.serial, "token_label": signer.label, "pin_source": pin_source,
                "verified": verified, "reason": reason, "at": int(time.time())}
        if getattr(signer, "provenance", None):
            line["provenance"] = signer.provenance                 # "offline-keys session <ID>": the ceremony's record names it too
        if genesis:
            line["genesis"] = True
        _append_record(record, line)
    except (OSError, Refused) as unrecorded:
        if failed is not None:            # both: say both (regalia-kms-95)
            raise Refused("the token's signature did not verify (%s) AND it could not be recorded (%s): nothing was written; "
                          "note this signature by hand in the ceremony log" % (reason, unrecorded)) from None
        raise
    if failed is not None:
        raise failed
    return envelope


# ---- the command ----

def _propose_genesis(args, root, confirm=None, say=print):
    """`propose --genesis`: epoch 1 written after the operator types the two owner cards' serials, as printed on the
    cards, at the console (never on the command line), having read every field of it. Nothing is written otherwise.
    The owner's keys and the release card's come from the card ceremony's record (--card-record), verified under the
    pinned root before anything else is read: never typed, so there is no second way to give them."""
    require(args.chain is None and not args.from_rollout and not args.set_state and not (args.old or args.new or args.state),
            "--genesis takes no --chain, --from-rollout, --set-state or measurements step: nothing comes before it")
    require(args.measurements and args.card_record and args.state_dir,
            "--genesis needs --measurements, --card-record and --state-dir (the laptop's root signing record, #403)")
    require(args.node and args.system_pub, "--genesis needs --node BUNDLE KEEP ACTIVATION for each node, and --system-pub (#399)")
    require(args.offline_keys_record, "--genesis needs --offline-keys-record (offline-keys.record.json, signed by the pinned root: "
            "K_A is taken from it, #361)")
    genesis_topology(args.topology, len(args.node))           # before anything is read: the profile is the operator's choice
    if args.topology == membership.SINGLE_NODE:
        single_node_limits()                                  # the shipped text, refused before the ceremony goes further
    cards = card_record_keys(read_json(args.card_record, membership.MAX_BYTES), root, args.state_dir)
    owners, release_key = cards["owners"], cards["release_key"]
    with open(args.system_pub, "rb") as f:
        system_pub = f.read(65536)
    entries, enrolled = [], {}
    for bundle_path, keep_path, activation_path in args.node:    # each node proven here: no unsigned entry file in between
        entry, quoted = enrol.proven_entry(read_json(bundle_path, membership.MAX_BYTES), system_pub, read_json(keep_path, 4096),
                                           read_json(activation_path, 65536))
        require(entry["node_id"] not in enrolled, "--node names %s twice" % entry["node_id"])
        entries.append(entry)
        enrolled[entry["node_id"]] = quoted
    document = measurements.load(_raw(args.measurements, measurements.MAX_BYTES))
    pcr7_judged = judge_enrolled(document, enrolled)
    policy = {k: v for k, v in (("heartbeat_max_lifetime_s", args.heartbeat_max_lifetime_s),
                                ("owner_heartbeat_lifetime_s", args.owner_heartbeat_lifetime_s)) if v is not None}
    anchor_policy, generated = offline_keys_record(read_json(args.offline_keys_record, membership.MAX_BYTES), root)
    candidate = propose_genesis(entries, document, owners, release_key, root, args.issued_at or utc_now(), policy, anchor_policy, cards,
                                args.topology, args.owner_wg_pub)
    require(not os.path.lexists(args.out), "%s exists: nothing is overwritten" % args.out)
    for line in diff({"nodes": []}, candidate):
        say("  " + line)
    say("measurements: %s (%s)" % (candidate["policy_version"], document["name"]))
    for node_id, quoted in sorted(enrolled.items()):
        say("node %s enrolled booted on PCR 7 %s, PCR 11 %s (its AK's quote at activation; PCR 11 judged against the measurements' "
            "system phase%s)" % (node_id, quoted["7"], quoted["11"], ", PCR 7 too" if pcr7_judged[node_id] else
                                 ", PCR 7 compared across the nodes only"))
    say("card record: session %s, made %s, signed by the pinned root" % (cards["session"], cards["at"]))
    say("card record %d of %d (%s), digest %s, supersedes %s: check both against "
        "the ceremony sheet" % (cards["sequence"], cards["of"], "pinned by the chain" if cards.get("pinned") else
                                "the newest on this laptop's signing record", cards["digest"], cards["supersedes"] or "nothing (the first)"))
    if cards["baseline"] is not None:
        # a rebuilt state directory (#406): the history before its baseline is the sheet's or the chain's, not this laptop's
        say("this laptop's signing record was REBUILT: card records 1..%d stand as one baseline from the %s, digest %s: check it "
            "against the ceremony sheet" % (cards["baseline"]["sequence"], cards["baseline"]["source"], cards["baseline"]["digest"]))
    if cards["supersedes_checked"] is False and cards["baseline"] is not None:
        say("supersedes not checked: history before %d rebuilt from %s" % (cards["baseline"]["sequence"], cards["baseline"]["source"]))
    roles = {serial: role for role, serial in cards["roles"].items()}
    order = sorted(owners)
    for serial in order:
        say("owner card %s (%s): key %s, SHA-256 %s" % (serial, roles[serial], owners[serial],
                                                        hashlib.sha256(bytes.fromhex(owners[serial])).hexdigest()))
    say("release card key (not in the manifest; refused as an owner, root or node key): %s" % release_key)
    say("anchor-policy key K_A (#361; fixed for the life of this genesis: a new one is a new genesis): %s, SHA-256 %s"
        % (anchor_policy["key"], hashlib.sha256(bytes.fromhex(anchor_policy["key"])).hexdigest()))
    say("K_A is from the offline-keys generation record of %s (sealed set %s, %d of %d shares), signed by the pinned root; its "
        "private half signed a challenge when it was sealed" % (generated["at"], generated["master_id"], generated["threshold"], generated["shares"]))
    say("topology: %s" % describe_topology(candidate["topology"]))
    if candidate["topology"]["profile"] == membership.SINGLE_NODE:
        say("owner WireGuard key (the boot mesh's only peer, dx7.6): %s: check it against the owner's `wg pubkey`"
            % base64.b64encode(bytes.fromhex(candidate["owner_wg_pub"])).decode())
        acknowledge_single_node(confirm or keyfd.tty_line, say)
    typed = (confirm or keyfd.tty_line)("type the two owner cards' serials, as printed ON THE CARDS, in the order above: ").split()
    require(typed == order, "the serials typed are not the owner cards above: nothing was written")
    _write_new(args.out, json.dumps(candidate, indent=2, sort_keys=True).encode() + b"\n")
    say("UNSIGNED genesis (epoch 1, %s, %s) written to %s, digest %s: `sign --genesis` it on the offline laptop"
        % (membership.SCHEMA_V5, describe_topology(candidate["topology"]), args.out, membership.digest(candidate)))
    return 0


def _step(args):
    """--old/--new/--state (and for sign --emergency/--locked-out) as measurement_step's `step`, or None if none was given."""
    given = args.old or args.new or args.state or getattr(args, "emergency", False) or getattr(args, "locked_out", [])
    if not given:
        return None
    states = {}
    for item in args.state:
        node_id, sep, path = item.partition("=")
        require(sep and node_id and path, "--state takes NODE=FILE, not %r" % item)
        require(node_id not in states, "--state names %s twice" % node_id)
        states[node_id] = read_json(path, 4 * 1024 * 1024)
    return {"old": measurements.load(_raw(args.old, measurements.MAX_BYTES)) if args.old else None,
            "new": measurements.load(_raw(args.new, measurements.MAX_BYTES)) if args.new else None,
            "states": states, "emergency": getattr(args, "emergency", False), "locked_out": getattr(args, "locked_out", [])}


def _raw(path, limit):
    with open(path, "rb") as f:
        return f.read(limit + 1)


def _states(pairs):
    changes = {}
    for pair in pairs:
        nid, sep, state = pair.partition("=")
        require(sep and nid and state and nid not in changes, "--set-state takes NODE=STATE, each node once")
        changes[nid] = state
    return changes


TEST_SWITCH = "REGALIA_MANIFEST_TEST"


def _pin_reader(name):
    """The PIN typed at the terminal; or, for a test or bench run only (TEST_SWITCH=1), from the variable
    `name`, read once and then removed from this process's environment."""
    if name:
        require(os.environ.get(TEST_SWITCH) == "1", "--pin-env is for tests and bench runs only (set %s=1): at a ceremony "
                "the root PIN is typed at the console" % TEST_SWITCH)
        require(re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", name) is not None, "--pin-env names an environment variable")
        require(name in os.environ, "--pin-env %s: the variable is not set" % name)
        pin = os.environ.pop(name)
        return lambda: pin
    return lambda: getpass.getpass("PIN of the token: ")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="regalia-manifest", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    # regalia-kms-51, 95: offline-keys allow-lists the exact flags; an abbreviation (--sig, --key-f) or a second occurrence
    # of a flag after the allowed one would otherwise be taken (argparse: the last one wins). keyfd.exact refuses both,
    # for the parser and every subcommand.
    keyfd.exact(parser, sub)

    def chain(c):
        c.add_argument("--chain", required=True, metavar="CHAIN.json", help="the signed chain (a JSON list of envelopes)")
        c.add_argument("--root-key", required=True, metavar="ROOT", help="the pinned root: 64 hex, or a typed entry or list as JSON")

    def step_args(c, acknowledge):
        c.add_argument("--old", metavar="OLD.json", help="a measurements change: the document the chain's last manifest commits to")
        c.add_argument("--new", metavar="NEW.json", help="a measurements change: the document the proposal commits to")
        c.add_argument("--state", action="append", default=[], metavar="NODE=STATE.json",
                       help="a step that takes a set away: an authorizing node's attestation verifier state; one per node")
        if acknowledge:
            c.add_argument("--emergency", action="store_true", help="the step drops a set some node may still run (an emergency)")
            c.add_argument("--locked-out", action="append", default=[], metavar="NODE",
                           help="a node this step locks out; repeat, name each (as `rollout propose` listed them)")
    chain(sub.add_parser("verify", help="verify a chain from the pinned root"))
    c = sub.add_parser("propose", help="write the UNSIGNED next manifest (or, with --genesis, epoch 1)")
    c.add_argument("--chain", metavar="CHAIN.json", help="the signed chain (a JSON list of envelopes); not with --genesis")
    c.add_argument("--root-key", required=True, metavar="ROOT", help="the pinned root: 64 hex, or a typed entry or list as JSON")
    c.add_argument("--genesis", action="store_true", help="the first ceremony: epoch 1 from the nodes' entries, the measurements and the owner's two keys")
    c.add_argument("--node", action="append", default=[], nargs=3, metavar=("BUNDLE", "KEEP", "ACTIVATION"),
                   help="--genesis, once per node: its bundle.json (enrol init), the kept challenge (enrol challenge) and its "
                        "activation (enrol activate): each proven here, the AK's quote of its identity included (#399)")
    c.add_argument("--system-pub", metavar="PEM", help="--genesis: the root's own copy of the system-phase PCR key's public half")
    c.add_argument("--measurements", metavar="DOC.json", help="--genesis: the measurements document epoch 1 commits to")
    c.add_argument("--card-record", metavar="CARDS.json",
                   help="--genesis: the card ceremony's record (regalia-ceremony#111, cards.record.json), signed by the pinned "
                        "root: the owner's two keys and the release card's, from it and never typed")
    c.add_argument("--state-dir", metavar="DIR", help="--genesis: the ceremony laptop's state directory (its root signing record "
                   "and regalia-signing-state.json): the card record must be the newest the root signed (#403)")
    c.add_argument("--offline-keys-record", metavar="RECORD.json", help="--genesis: regalia-ceremony's offline-keys.record.json "
                   "(the generation record, signed by the pinned root): K_A (#361) is taken from it and pinned in epoch 1 for the "
                   "life of the genesis")
    c.add_argument("--heartbeat-max-lifetime-s", type=int, help="--genesis: override the default %d" % GENESIS_POLICY["heartbeat_max_lifetime_s"])
    c.add_argument("--owner-heartbeat-lifetime-s", type=int, help="--genesis: override the default %d" % GENESIS_POLICY["owner_heartbeat_lifetime_s"])
    c.add_argument("--topology", choices=sorted(TOPOLOGY_NODES), help="--genesis, required: the designed size, single-node (one "
                   "--node, after the limits text is acknowledged at the console) or multi-node (three); never inferred")
    c.add_argument("--owner-wg-pub", metavar="HEX", help="--genesis with --topology single-node, required: the owner's WireGuard "
                   "public key (64 hex), the boot mesh's only peer (dx7.6)")
    c.add_argument("--from-rollout", metavar="R.json", help="the output of `rollout propose --json`")
    c.add_argument("--set-state", action="append", default=[], metavar="NODE=STATE", help="change a node's state; repeat")
    c.add_argument("--issued-at", metavar="YYYY-MM-DDTHH:MM:SSZ")
    c.add_argument("--out", required=True)
    step_args(c, acknowledge=False)
    c = sub.add_parser("diff", help="the proposal against the chain's last manifest, field by field")
    chain(c)
    c.add_argument("--proposal", required=True)
    c = sub.add_parser("sign", help="sign the proposal on the token (see the steps above)")
    c.add_argument("--chain", metavar="CHAIN.json", help="the signed chain (a JSON list of envelopes); not with --genesis")
    c.add_argument("--root-key", required=True, metavar="ROOT", help="the pinned root: 64 hex, or a typed entry or list as JSON")
    c.add_argument("--genesis", action="store_true", help="the first ceremony: sign epoch 1, with no chain (the offline root only)")
    c.add_argument("--expected-epoch", type=int, help="the epoch the fleet is at; the chain must end there (not with --genesis)")
    c.add_argument("--proposal", required=True)
    c.add_argument("--signer", required=True, choices=("root", "revocation"))
    c.add_argument("--key", metavar="PKCS11-URI", help="the key on a token (with --module)")
    c.add_argument("--module", help="the PKCS#11 module (OpenSC's opensc-pkcs11.so)")
    c.add_argument("--key-fd", type=int, metavar="N", help="the offline root (ADR-0002 D28): an Ed25519 PKCS#8 key on descriptor N, "
                   "a pipe or a sealed memfd from offline-keys.py, never a file; --signer root only")
    c.add_argument("--offline-session", metavar="ID", help="with --key-fd: the offline-keys session ID (32 hex), recorded")
    c.add_argument("--opensc-conf", help="an OpenSC configuration, e.g. one that ignores YubiKey readers")
    c.add_argument("--pin-env", metavar="NAME", help="TESTS AND BENCH RUNS ONLY (needs %s=1): read the PIN from this "
                   "environment variable instead of the terminal" % TEST_SWITCH)
    c.add_argument("--state-dir", required=True, help="this user's 0700 directory: the signing record and the PIN latch")
    c.add_argument("--out", required=True, help="the signed envelope (a new file)")
    c.add_argument("--chain-out", help="the chain with the new envelope appended (a new file), for the next proposal")
    step_args(c, acknowledge=True)
    c = sub.add_parser("clear-pin-latch", help="after fixing the PIN: allow the token to be tried again")
    c.add_argument("--state-dir", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "clear-pin-latch":
            with state_dir(args.state_dir) as directory:
                try:
                    os.unlink(LATCH, dir_fd=directory)
                except FileNotFoundError:
                    raise Refused("no PIN latch in %s" % args.state_dir) from None
                os.fsync(directory)
            print("PIN latch cleared; the token's counter may still be low: one correct login resets it")
            return 0
        root = root_key(args.root_key)
        if args.command == "propose" and args.genesis:
            return _propose_genesis(args, root)
        if args.command == "propose":
            require(args.chain is not None, "give --chain (or --genesis)")
            require(not (args.node or args.system_pub or args.measurements or args.card_record or args.state_dir or args.offline_keys_record
                         or args.heartbeat_max_lifetime_s or args.topology or args.owner_wg_pub
                         or args.owner_heartbeat_lifetime_s), "--node, --system-pub, --measurements, --card-record, --state-dir, "
                    "--offline-keys-record, --topology, --owner-wg-pub and the lifetimes are for --genesis only")
        if args.command == "sign" and args.genesis:
            # the first ceremony: no chain at all, the offline root only (see GENESIS above)
            require(args.chain is None and args.expected_epoch is None, "--genesis takes no --chain and no --expected-epoch")
            require(args.key_fd is not None and args.key is None and args.module is None and args.pin_env is None
                    and args.opensc_conf is None, "--genesis is signed by the offline root: --key-fd and --offline-session only")
            require(not (args.old or args.new or args.state or args.emergency or args.locked_out), "--genesis takes no measurements step")
            provenance = keyfd.session(args.offline_session)
            with signing_state(args.state_dir, root) as state:
                sign([], root, None, read_json(args.proposal, membership.MAX_BYTES), args.signer, lambda: OfflineSigner(args.key_fd, provenance),
                     keyfd.tty_line, args.out, state, args.chain_out, pin_source="none (offline key)", offline=True, genesis=True)
            return 0
        if args.command == "sign":
            require(args.chain is not None and args.expected_epoch is not None, "give --chain and --expected-epoch (or --genesis)")
        chain_doc = read_json(args.chain, membership.MAX_CHAIN_BYTES)
        current = verify_chain(chain_doc, root)
        if args.command == "verify":
            print("chain verified: %d envelopes, epoch %d, digest %s" % (len(chain_doc), current["epoch"], membership.digest(current)))
            if "card_record" in current:
                # the verified tip's pin of the card ceremony's record (#405, #406): one line for regalia-ceremony's readers
                # (--pin SEQ:DIGEST), who accept only this record after genesis. A chain before v4 has no pin: no line.
                print("CARD-RECORD-PIN %d %s" % (current["card_record"]["sequence"], current["card_record"]["digest"]))
            return 0
        if args.command == "propose":
            require(bool(args.from_rollout) != bool(args.set_state), "give --from-rollout or --set-state, not both")
            if args.from_rollout:
                candidate = propose_from_rollout(current, read_json(args.from_rollout, membership.MAX_BYTES), _step(args))
            else:
                candidate = propose_states(current, _states(args.set_state), args.issued_at or utc_now())
            _write_new(args.out, json.dumps(candidate, indent=2, sort_keys=True).encode() + b"\n")
            print("\n".join(diff(current, candidate)))
            print("UNSIGNED epoch %d written to %s" % (candidate["epoch"], args.out))
            return 0
        candidate = read_json(args.proposal, membership.MAX_BYTES)
        if args.command == "diff":
            print("\n".join(diff(current, candidate)))
            return 0
        with signing_state(args.state_dir, root) as state:
            if args.key_fd is not None:                  # the offline root: no token, no PIN; the descriptor and the session
                require(args.key is None and args.module is None and args.pin_env is None and args.opensc_conf is None,
                        "--key-fd is not given with --key, --module, --pin-env or --opensc-conf")
                provenance = keyfd.session(args.offline_session)
                sign(chain_doc, root, args.expected_epoch, candidate, args.signer, lambda: OfflineSigner(args.key_fd, provenance),
                     keyfd.tty_line, args.out, state, args.chain_out, pin_source="none (offline key)", step=_step(args), offline=True)
                return 0
            require(args.key and args.module and args.offline_session is None, "give --key and --module (a token), or --key-fd and "
                    "--offline-session (the offline root)")
            pin = _pin_reader(args.pin_env)              # before any token is opened
            sign(chain_doc, root, args.expected_epoch, candidate, args.signer,
                 lambda: token_signer(args.key, args.module, args.opensc_conf, pin, LATCH, latch_dir_fd=state),
                 input, args.out, state, args.chain_out, pin_source="env (test)" if args.pin_env else "terminal", step=_step(args))
        return 0
    except (Refused, attest.Refused, OSError, ValueError) as error:
        print("regalia-manifest: refused: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
