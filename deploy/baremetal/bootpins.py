"""Verify the boot packages and the actual files selected from them."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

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


def _validate_url(url, label):
    message = "%s needs an HTTPS package URL with a host" % label
    membership.require(isinstance(url, str) and not re.search(r"[\x00-\x20\x7f\\]", url), message)
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise membership.Refused(message) from exc
    membership.require(parsed.scheme == "https" and parsed.hostname and not parsed.username and "@" not in parsed.netloc
                       and port in (None, 443) and parsed.path.startswith("/") and not parsed.query and not parsed.fragment,
                       message)


def load():
    with PIN_FILE.open("rb") as f:
        pins = membership.load(f.read(8193), limit=8192)
    membership.exact(pins, ROLES, PIN_FILE.name)
    for role, pin in pins.items():
        label = "boot pin for %s" % role
        membership.exact(pin, METADATA + ("url",) + (("uname",) if role == "linux" else ()), label)
        validate_metadata(pin, label)
        _validate_url(pin["url"], label)
    uname = pins["linux"]["uname"]
    membership.require(isinstance(uname, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}", uname),
                       "boot pin for linux needs a kernel release")
    return pins


def _check_digest(label, actual, expected):
    membership.require(actual == expected, "%s SHA-256 mismatch (got %s, pinned %s)" % (label, actual, expected))


def _digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(role, pin, path):
    _check_digest("boot input %s" % role, _digest(path), pin["sha256"])


def _extract_payload(role, pin, archive, output):
    if role == "microcode":
        result = subprocess.run(["tar", "--zstd", "-xOf", archive, "boot/intel-ucode.img"], stdout=output)
        membership.require(result.returncode == 0, "could not extract pinned microcode")
        return
    member = "./boot/vmlinuz-" + pin["uname"] if role == "linux" else "./usr/lib/systemd/boot/efi/linuxx64.efi.stub"
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", archive], stdout=subprocess.PIPE) as deb:
        with deb.stdout:
            result = subprocess.run(["tar", "-xOf", "-", member], stdin=deb.stdout, stdout=output)
        status = deb.wait()
    membership.require(result.returncode == 0 and status == 0, "could not extract pinned %s" % role)


def unpack(role, pin, archive, output):
    """Write the verified payload from a private copy of the exact verified package."""
    with tempfile.TemporaryDirectory(dir=Path(output).parent) as work:
        staged = Path(work) / "archive"
        shutil.copyfile(archive, staged)
        archive_digest = _digest(staged)
        _check_digest("boot package %s" % role, archive_digest, pin["package_sha256"])
        payload = Path(work) / "payload"
        with payload.open("wb") as stream:
            _extract_payload(role, pin, staged, stream)
        digest = _digest(payload)
        _check_digest("boot input %s" % role, digest, pin["sha256"])
        os.link(payload, output)
    return {"version": pin["version"], "package_sha256": archive_digest, "sha256": digest}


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
    fetch_cmd = sub.add_parser("fetch")
    fetch_cmd.add_argument("role", choices=ROLES)
    fetch_cmd.add_argument("path")
    extract = sub.add_parser("unpack")
    extract.add_argument("role", choices=ROLES)
    extract.add_argument("archive")
    extract.add_argument("path")
    args = parser.parse_args(argv)
    try:
        pins = load()
        if args.command == "kernel-release":
            print(pins["linux"]["uname"])
        elif args.command == "fetch":
            fetch(args.role, pins[args.role], args.path)
        else:
            print(json.dumps(unpack(args.role, pins[args.role], args.archive, args.path), sort_keys=True))
    except (OSError, membership.Refused, debverify.Refused) as exc:
        print("bootpins: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
