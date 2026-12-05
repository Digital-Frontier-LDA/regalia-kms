"""Verify the boot packages and the actual files selected from them."""
import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

from deploy.baremetal import debverify, membership

PIN_FILE = Path(__file__).with_name("boot-inputs.json")
ROLES = ("linux", "microcode", "stub")
METADATA = ("version", "package_sha256", "sha256")


def validate_metadata(entry, label):
    version = entry["version"]
    membership.require(isinstance(version, str) and re.fullmatch(r"[0-9][A-Za-z0-9.:+~_-]*", version),
                       "%s needs an exact version" % label)
    for field in ("package_sha256", "sha256"):
        digest = entry[field]
        membership.require(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest),
                           "%s needs a lowercase SHA-256 for %s" % (label, field))


def load():
    with PIN_FILE.open("rb") as f:
        pins = membership.load(f.read(8193), limit=8192)
    membership.exact(pins, ROLES, PIN_FILE.name)
    for role, pin in pins.items():
        label = "boot pin for %s" % role
        membership.exact(pin, METADATA + ("url",) + (("uname",) if role == "linux" else ()), label)
        validate_metadata(pin, label)
        membership.require(isinstance(pin["url"], str) and re.fullmatch(r"https://[^\s]+", pin["url"]),
                           "%s needs an HTTPS package URL" % label)
    uname = pins["linux"]["uname"]
    membership.require(isinstance(uname, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}", uname),
                       "boot pin for linux needs a kernel release")
    return pins


def _check_digest(label, actual, expected):
    membership.require(actual == expected, "%s SHA-256 mismatch (got %s, pinned %s)" % (label, actual, expected))


def verify(role, pin, path):
    with open(path, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    _check_digest("boot input %s" % role, digest, pin["sha256"])
    return {field: pin[field] for field in METADATA}


def fetch(role, pin, output):
    with tempfile.TemporaryDirectory() as cache:
        data = debverify.fetch(pin["url"], cache)
    _check_digest("boot package %s" % role, debverify.sha256(data), pin["package_sha256"])
    with open(output, "xb") as f:
        f.write(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("kernel-release", help="print the release used by dracut and ukify")
    for command in ("fetch", "verify"):
        action = sub.add_parser(command)
        action.add_argument("role", choices=ROLES)
        action.add_argument("path")
    args = parser.parse_args(argv)
    try:
        pins = load()
        if args.command == "kernel-release":
            print(pins["linux"]["uname"])
        elif args.command == "fetch":
            fetch(args.role, pins[args.role], args.path)
        else:
            print(json.dumps(verify(args.role, pins[args.role], args.path), sort_keys=True))
    except (OSError, membership.Refused, debverify.Refused) as exc:
        print("bootpins: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
