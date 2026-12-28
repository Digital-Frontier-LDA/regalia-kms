#!/usr/bin/env python3
"""Ensure no two staging nodes share an SSH host key.

Operates on a single operator-maintained file kept outside the checkout (its path is always passed as
an argument, never fixed in the repository). Each line holds one node and its Ed25519 SHA-256
fingerprint as `ssh-keygen -l` prints it:

    <node> SHA256:<43-char-unpadded-base64>

This format matches the exact `SHA256:...` fingerprint `ssh-keygen -l` prints, so the uniqueness file
is also the operator's fingerprint pin at first login with no second file or conversion. `add` parses
the `.pub` file through the canonical `ssh-ed25519` wire blob check (matching the existing
membership SSH host key helpers) and refuses any non-Ed25519 key.

    python3 -Es deploy/baremetal/staging_hostkeys.py add HOSTKEYS_FILE NODE PUBKEY_FILE
    python3 -Es deploy/baremetal/staging_hostkeys.py check HOSTKEYS_FILE

Standard library only (so it runs on a live ISO with no third-party packages). Fails closed on any
read error, malformed line, empty file, duplicate node, shared fingerprint, or non-Ed25519 key.
"""
import argparse
import base64
import hashlib
import os
import re
import stat
import sys
import tempfile


class Refused(ValueError):
    """Raised when a staging host-key check or update is refused."""


def require(ok, reason):
    if not ok:
        raise Refused(reason)


KEY_TYPE = "ssh-ed25519"
_BLOB_PREFIX = len(KEY_TYPE).to_bytes(4, "big") + KEY_TYPE.encode("ascii") + (32).to_bytes(4, "big")
NODE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
FINGERPRINT_B64_RE = re.compile(r"[A-Za-z0-9+/]{43}")
MAX_BYTES = 256 * 1024
MAX_PUBKEY_BYTES = 4096
_NON_ED25519_PREFIXES = ("ssh-rsa", "ecdsa-", "sk-")
_NON_ED25519_MARKERS = ("(RSA)", "(ECDSA)", "(DSA)")


def raw_host_key(line):
    """The raw Ed25519 key (64 lowercase hex) of an ssh-ed25519 public key line."""
    require(isinstance(line, str), "an SSH host key line must be text")
    if line.endswith("\n"):
        line = line[:-1]
    require("\n" not in line and "\r" not in line and "\0" not in line,
            "the SSH host key must be a single line")
    fields = line.split()
    require(len(fields) >= 2 and fields[0] == KEY_TYPE,
            "the SSH host key must be %s" % KEY_TYPE)
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError:
        raise Refused("the SSH host key is not valid base64") from None
    require(len(blob) == len(_BLOB_PREFIX) + 32 and blob.startswith(_BLOB_PREFIX),
            "the SSH host key is not a canonical %s key" % KEY_TYPE)
    require(base64.b64encode(blob).decode("ascii") == fields[1],
            "the SSH host key is not canonically base64-encoded")
    return blob[len(_BLOB_PREFIX):].hex()


def host_key(raw_hex):
    """The canonical 'ssh-ed25519 <base64>' form of a 64-hex Ed25519 public key."""
    require(isinstance(raw_hex, str) and re.fullmatch(r"[0-9a-f]{64}", raw_hex) is not None,
            "ssh_host_pub must be 64 lowercase hex")
    blob = _BLOB_PREFIX + bytes.fromhex(raw_hex)
    return "%s %s" % (KEY_TYPE, base64.b64encode(blob).decode("ascii"))


def fingerprint_from_pub(line):
    """Return 'SHA256:<43-char-base64>' for a canonical ssh-ed25519 public key line."""
    raw = raw_host_key(line)
    blob = base64.b64decode(host_key(raw).split()[1])
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _validate_node(node, context):
    require(isinstance(node, str) and NODE_RE.fullmatch(node) is not None,
            "%s: invalid node name %r (expected lowercase letters, digits, hyphens)" % (context, node))


def _validate_fingerprint(token, lineno):
    if token.startswith(_NON_ED25519_PREFIXES):
        raise Refused("line %d: non-%s key is not allowed" % (lineno, KEY_TYPE))
    require(token.startswith("SHA256:"),
            "line %d: malformed fingerprint (expected SHA256:<base64>)" % lineno)
    b64 = token[len("SHA256:"):]
    require(FINGERPRINT_B64_RE.fullmatch(b64) is not None,
            "line %d: malformed SHA256 fingerprint" % lineno)
    try:
        raw = base64.b64decode(b64 + "=", validate=True)
    except ValueError:
        raise Refused("line %d: fingerprint is not valid base64" % lineno) from None
    require(len(raw) == 32 and base64.b64encode(raw).decode("ascii").rstrip("=") == b64,
            "line %d: fingerprint is not canonically base64-encoded" % lineno)


def _read_regular(path, limit, label):
    """Read a regular UTF-8 file up to limit bytes; fail closed on any error."""
    try:
        st = os.stat(path)
        require(stat.S_ISREG(st.st_mode), "%s %s is not a regular file" % (label, path))
        with open(path, "rb") as f:
            fst = os.fstat(f.fileno())
            require(stat.S_ISREG(fst.st_mode), "%s %s is not a regular file" % (label, path))
            data = f.read(limit + 1)
    except OSError as exc:
        raise Refused("cannot read %s %s: %s" % (label, path, exc)) from None
    require(len(data) <= limit, "%s %s exceeds %d bytes" % (label, path, limit))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("%s %s is not valid UTF-8" % (label, path)) from None


def parse_text(text):
    """Parse and validate host-key file text, returning [(node, fingerprint), ...]."""
    require(isinstance(text, str), "host-key file must be text")
    require("\r" not in text and "\0" not in text,
            "host-key file must use LF line endings and contain no NUL bytes")
    require(len(text) > 0, "host-key file is empty")
    raw_lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")
    entries, by_node, by_fp = [], {}, {}
    for lineno, line in enumerate(raw_lines, 1):
        require(line != "", "line %d: blank line is not allowed" % lineno)
        require(line == line.strip() and "\t" not in line,
                "line %d: malformed line (unexpected whitespace)" % lineno)
        fields = line.split(" ")
        if len(fields) != 2:
            if (len(fields) >= 2 and fields[1].startswith(_NON_ED25519_PREFIXES)) or any(
                f in _NON_ED25519_MARKERS for f in fields
            ):
                raise Refused("line %d: non-%s key is not allowed" % (lineno, KEY_TYPE))
            raise Refused("line %d: malformed line (expected '<node> SHA256:<fingerprint>')" % lineno)
        node, fp = fields
        _validate_node(node, "line %d" % lineno)
        _validate_fingerprint(fp, lineno)
        if node in by_node:
            raise Refused("duplicate node %s (lines %d and %d)" % (node, by_node[node], lineno))
        if fp in by_fp:
            raise Refused("duplicate SSH host key fingerprint %s shared by %s and %s" % (fp, by_fp[fp], node))
        by_node[node] = lineno
        by_fp[fp] = node
        entries.append((node, fp))
    require(entries, "host-key file is empty")
    return entries


def check_file(path):
    """Read and validate a staging host-key file."""
    return parse_text(_read_regular(path, MAX_BYTES, "host-key file"))


def _write_atomic(path, text):
    """Write text to a temp file in the same directory and rename over path."""
    target = os.path.abspath(path)
    directory = os.path.dirname(target)
    fd, tmp = tempfile.mkstemp(prefix=".staging-hostkeys-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def add_entry(path, node, pubkey_path):
    """Compute fingerprint from pubkey_path and append '<node> <fp>' if unique."""
    _validate_node(node, "node")
    pub_text = _read_regular(pubkey_path, MAX_PUBKEY_BYTES, "public key file")
    stripped = pub_text[:-1] if pub_text.endswith("\n") else pub_text
    require(bool(stripped) and "\n" not in stripped and "\r" not in stripped and "\0" not in stripped,
            "public key file %s must contain exactly one non-empty line" % pubkey_path)
    fp = fingerprint_from_pub(stripped)
    entries = check_file(path) if os.path.lexists(path) else []
    existing_nodes = {n for n, _ in entries}
    existing_fps = {f: n for n, f in entries}
    if node in existing_nodes:
        raise Refused("node %s is already listed in %s" % (node, path))
    if fp in existing_fps:
        raise Refused("SSH host key fingerprint %s is already used by %s (cannot also assign to %s)"
                      % (fp, existing_fps[fp], node))
    text = "".join("%s %s\n" % (n, f) for n, f in entries + [(node, fp)])
    _write_atomic(path, text)
    return fp


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    check_cmd = sub.add_parser("check", help="verify a staging host-key file")
    check_cmd.add_argument("file", help="operator-maintained staging host-key file")
    add_cmd = sub.add_parser("add", help="add a node's Ed25519 SSH host key fingerprint")
    add_cmd.add_argument("file", help="operator-maintained staging host-key file")
    add_cmd.add_argument("node", help="node name (lowercase letters, digits, hyphens)")
    add_cmd.add_argument("pubkey_file", help="path to the node's ssh-ed25519 .pub file")
    args = ap.parse_args(argv)
    try:
        if args.command == "check":
            entries = check_file(args.file)
            print("staging_hostkeys: %s: %d unique node(s) OK" % (args.file, len(entries)))
        else:
            fp = add_entry(args.file, args.node, args.pubkey_file)
            print("staging_hostkeys: added %s %s to %s" % (args.node, fp, args.file))
    except (OSError, Refused) as failure:
        print("staging_hostkeys: %s" % failure, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
