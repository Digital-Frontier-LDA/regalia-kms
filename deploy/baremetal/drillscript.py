"""The signed scripts of the production drills (regalia-kms-fvg): what a drill does, as data the image ships.

A drill used to be typed on a workstation, its parameters with it, and sent to a server through a remote shell. Now the
operator names a drill at the node's own console, and everything it does is in two files the image holds under DIRECTORY:

    <name>.json   {"schema": "regalia-drill-script/v1", "name", "parameters": {...}}: the whole of what may vary
    <name>.sig    {"schema": "regalia-drill-signature/v1", "name", "script_sha256", "issued", "expires", "sig"}

THE SIGNATURE is by the IMAGE KEY: the system-phase PCR key the image itself carries (.pcrpkey) and is signed with (uki.py sign).
RSA-2048, PKCS#1 v1.5, SHA-256, over DOMAIN and the canonical {name, script_sha256, issued, expires}: the script's exact bytes,
for a stated time. A node takes that key only when the root-signed measurements approve it for this node (node.image_key), so an
image with another key, and scripts signed by it, runs no drill. DOMAIN keeps these signatures apart from the key's PCR policies:
a policy signed for a TPM begins with a digest, and is authorized under an empty policyRef.

A SCRIPT IS NOT CODE. It names one of SCRIPTS and gives that drill's parameters, each checked here; what a drill then does is
drill.py's, which /usr's dm-verity covers. Nothing in a script reaches a shell, and an operator gives no parameter.

opened() is what a node uses: DIRECTORY only, on a read-only /usr, signed and inside its time. A script with no signature is
refused, and this repository ships none.

SIGNING, off the nodes, before the image is built. This tool never holds the key: it writes the bytes to sign, and takes back a
signature it verifies. Whoever holds the image key signs in between, as they sign the image:

    python3 -Es -m deploy.baremetal.drillscript statement --script partition --valid-days 30 --out partition.tosign
    openssl dgst -sha256 -sign SYSTEM-KEY -out partition.raw partition.tosign
    python3 -Es -m deploy.baremetal.drillscript attach --statement partition.tosign --signature partition.raw \\
        --image-key SYSTEM-KEY.pub --out deploy/baremetal/drills/partition.sig

WHAT THIS DOES NOT DO: a signature is good for every run until it expires, on every node whose approved image carries the key.
Who ran it, and when, is the drill trail's.
"""
import argparse
import collections
import hashlib
import os
import stat
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from deploy.baremetal import membership

Refused, require = membership.Refused, membership.require

SCHEMA, SIGNATURE_SCHEMA = "regalia-drill-script/v1", "regalia-drill-signature/v1"
DOMAIN = b"regalia-drill-script/v1\0"
DIRECTORY = "/usr/lib/regalia-kms/deploy/baremetal/drills"                              # the image's, whatever tree this runs from
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "drills")            # this tree's: what is signed for the next image
MAX_BYTES = 16 * 1024
SIG_BYTES = 256                            # RSA-2048: the only size a PCR key has (signkey.pcr_key_name)
MAX_VALID_S = 90 * 86400                   # OWNER'S TO DECIDE: the longest a signature may be good for
TTL_MIN, TTL_MAX = 60, 3600                # the partition's dead-man timer: a cut longer than an hour is not a drill
MARGIN_S = 60                              # the timer outlasts the hold by this much, so it never ends a cut being judged

Script = collections.namedtuple("Script", "name parameters sha256 issued expires")


def _integer(value, label, low, high):
    require(type(value) is int and low <= value <= high, "%s must be an integer from %d to %d, not %r" % (label, low, high, value))
    return value


def _partition(parameters):
    membership.exact(parameters, ("ttl_s", "hold_s"), "the partition drill's parameters")
    ttl = _integer(parameters["ttl_s"], "ttl_s", TTL_MIN, TTL_MAX)
    hold = _integer(parameters["hold_s"], "hold_s", 1, TTL_MAX)
    require(hold + MARGIN_S <= ttl, "hold_s %d leaves the dead-man timer (ttl_s %d) less than %d s: it could end the cut while it is judged"
            % (hold, ttl, MARGIN_S))


SCRIPTS = {"partition": _partition}        # every drill a console can run, each with the check of its parameters


def _read(path, what):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise Refused("%s: there is no %s" % (what, path)) from None
    except OSError as failure:
        raise Refused("%s cannot be read: %s" % (what, failure)) from failure
    with os.fdopen(fd, "rb") as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "%s is not a regular file" % path)
        raw = f.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "%s is larger than %d bytes" % (path, MAX_BYTES))
    return raw


def _known(name):
    require(isinstance(name, str) and name in SCRIPTS, "%r is not a drill: one of %s (a name, never a path)" % (name, ", ".join(sorted(SCRIPTS))))


def parse(name, raw):
    """The parameters of the script `raw`, which must be drill `name`'s, each checked."""
    _known(name)
    doc = membership.load(raw, MAX_BYTES)
    membership.exact(doc, ("schema", "name", "parameters"), "the drill script")
    require(doc["schema"] == SCHEMA, "the drill script's schema must be %s" % SCHEMA)
    require(doc["name"] == name, "the script of the drill %s names another drill" % name)
    SCRIPTS[name](doc["parameters"])
    return doc["parameters"]


def script(name, directory):
    """(raw bytes, parameters) of the script `name` in `directory`, not yet judged by any signature."""
    _known(name)
    raw = _read(os.path.join(directory, name + ".json"), "the script of the drill %s" % name)
    return raw, parse(name, raw)


def message(name, sha256, issued, expires):
    """The bytes the image key signs."""
    _known(name)
    membership.hex_field(sha256, 64, "script_sha256")
    require(type(issued) is int and type(expires) is int and 0 <= issued < expires, "a drill signature is issued before it expires, both in seconds")
    require(expires - issued <= MAX_VALID_S, "a drill signature is good for at most %d s, not %d" % (MAX_VALID_S, expires - issued))
    return DOMAIN + membership.canonical({"name": name, "script_sha256": sha256, "issued": issued, "expires": expires})


def encode(name, sha256, issued, expires, sig):
    return membership.canonical({"schema": SIGNATURE_SCHEMA, "name": name, "script_sha256": sha256, "issued": issued, "expires": expires, "sig": sig})


def in_window(script_, now):
    require(script_.issued <= now < script_.expires, "the signature of the drill %s is not good now (issued %d, expires %d, now %d): it "
            "is signed again for the next image" % (script_.name, script_.issued, script_.expires, now))


def verify(image_key, signed, sig):
    """Refused unless `sig` (hex) is the image key's (PEM) over exactly `signed`."""
    membership.hex_field(sig, 2 * SIG_BYTES, "the drill script's signature")
    try:
        key = serialization.load_pem_public_key(image_key)
    except ValueError:
        raise Refused("the image key is not a PEM public key") from None
    require(isinstance(key, rsa.RSAPublicKey) and key.key_size == 8 * SIG_BYTES, "the image key is not RSA-2048")
    try:
        key.verify(bytes.fromhex(sig), signed, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise Refused("the drill script's signature does not verify under the image key") from None


def judged(name, raw, signature, image_key, now):
    """The Script in the bytes `raw`, if `signature` is the image key's (PEM) over exactly them, and good at `now`."""
    doc = membership.load(signature, MAX_BYTES)
    membership.exact(doc, ("schema", "name", "script_sha256", "issued", "expires", "sig"), "the drill signature")
    require(doc["schema"] == SIGNATURE_SCHEMA, "the drill signature's schema must be %s" % SIGNATURE_SCHEMA)
    require(doc["name"] == name, "the signature of the drill %s names another drill" % name)
    sha256 = hashlib.sha256(raw).hexdigest()
    require(doc["script_sha256"] == sha256, "the script of the drill %s is not the one that was signed: it was changed" % name)
    verify(image_key, message(name, sha256, doc["issued"], doc["expires"]), doc["sig"])
    found = Script(name, parse(name, raw), sha256, doc["issued"], doc["expires"])
    in_window(found, now)
    return found


def read_only(directory):
    """Whether `directory` is on a file system nothing here can write: the image's /usr is (erofs, dm-verity)."""
    return bool(os.statvfs(directory).f_flag & os.ST_RDONLY)


def opened(name, image_key, now):
    """The drill `name` as this node's image ships it, signed by the image key and good at `now`, or Refused."""
    _known(name)
    try:
        sealed = read_only(DIRECTORY)
    except OSError as failure:
        raise Refused("this node's image ships no drills: %s" % failure) from failure
    require(sealed, "%s can be written: a production drill runs only from the image's read-only /usr" % DIRECTORY)
    raw = _read(os.path.join(DIRECTORY, name + ".json"), "the script of the drill %s" % name)
    signature = _read(os.path.join(DIRECTORY, name + ".sig"), "the drill %s is not signed" % name)
    return judged(name, raw, signature, image_key, now)


# ---- signing, off the nodes: the bytes out, a signature in ----

def attach(statement, raw_signature, image_key, now):
    """The .sig file for this tree's script, from the `statement` bytes and the image key's signature over them: judged here as
    a node will judge it, so nothing a node would refuse is written."""
    require(statement.startswith(DOMAIN), "this is not a drill statement")
    signed = membership.load(statement[len(DOMAIN):], MAX_BYTES)
    membership.exact(signed, ("name", "script_sha256", "issued", "expires"), "the drill statement")
    raw, _ = script(signed["name"], SOURCE)
    signature = encode(signed["name"], signed["script_sha256"], signed["issued"], signed["expires"], raw_signature.hex())
    judged(signed["name"], raw, signature, image_key, now)
    return signature


def _write_new(path, data):
    with open(path, "xb") as f:
        f.write(data)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -Es -m deploy.baremetal.drillscript", description=__doc__.splitlines()[0], allow_abbrev=False)
    sub = ap.add_subparsers(dest="op", required=True)
    p = sub.add_parser("statement", allow_abbrev=False, help="write the bytes the image key signs for one drill of this tree")
    p.add_argument("--script", required=True, choices=sorted(SCRIPTS))
    p.add_argument("--valid-days", type=int, default=30, help="how long the signature is good for (default %%(default)s, at most %d)" % (MAX_VALID_S // 86400))
    p.add_argument("--out", required=True, help="a new file")
    p = sub.add_parser("attach", allow_abbrev=False, help="verify the image key's signature over a statement, and write the .sig")
    p.add_argument("--statement", required=True)
    p.add_argument("--signature", required=True, help="the raw signature, as openssl dgst writes it")
    p.add_argument("--image-key", required=True, help="the PUBLIC half (PEM) the image is built with (uki.py build --pcrpkey)")
    p.add_argument("--out", required=True, help="a new file: deploy/baremetal/drills/NAME.sig")
    args = ap.parse_args(argv)
    try:
        if args.op == "statement":
            raw, parameters = script(args.script, SOURCE)
            now, sha256 = int(time.time()), hashlib.sha256(raw).hexdigest()
            _write_new(args.out, message(args.script, sha256, now, now + args.valid_days * 86400))
            print("WRITTEN: %s, for the drill %s with %r (script SHA-256 %s), good for %d days" % (args.out, args.script, parameters, sha256, args.valid_days))
        else:
            _write_new(args.out, attach(_read(args.statement, "the statement"), _read(args.signature, "the signature"), _read(args.image_key, "the image key"),
                                        int(time.time())))
            print("WRITTEN: %s; commit it beside the script, then build the image" % args.out)
    except (Refused, OSError) as refusal:
        print("drillscript: %s refused: %s" % (args.op, refusal), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
