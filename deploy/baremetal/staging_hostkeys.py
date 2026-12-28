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

    python3 -Es deploy/baremetal/staging_hostkeys.py add [--new] HOSTKEYS_FILE NODE PUBKEY_FILE
    python3 -Es deploy/baremetal/staging_hostkeys.py check HOSTKEYS_FILE NODE PRIVATE_KEY_FILE

`check` derives the public key from `PRIVATE_KEY_FILE` with `ssh-keygen -y -P "" -f`, verifies the
adjacent `.pub` file matches it, and refuses unless `HOSTKEYS_FILE` is valid and lists exactly
`NODE` with that exact key and no other node with it.

Standard library only (so it runs on a live ISO with no third-party packages). Fails closed on any
read error, malformed line, empty file, duplicate node, shared fingerprint, non-Ed25519 key, or
key-pair mismatch. The host-key file and its directory (and the key files and theirs) must be the
operator's own, not writable by others, and the lock guards only cooperating runs of this tool.
"""
import argparse
import base64
import errno
import fcntl
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile


EXIT_UNCONFIRMED_DURABILITY = 3


class Refused(ValueError):
    """Raised when a staging host-key check or update is refused."""


class DurabilityUnconfirmed(Exception):
    """Raised when a file replacement succeeded, but directory sync failed."""


def require(ok, reason):
    if not ok:
        raise Refused(reason)


KEY_TYPE = "ssh-ed25519"
_BLOB_PREFIX = len(KEY_TYPE).to_bytes(4, "big") + KEY_TYPE.encode("ascii") + (32).to_bytes(4, "big")
NODE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
FINGERPRINT_B64_RE = re.compile(r"[A-Za-z0-9+/]{43}")
MAX_BYTES = 256 * 1024
MAX_PUBKEY_BYTES = 4096
MAX_PRIVKEY_BYTES = 16 * 1024
_NON_ED25519_PREFIXES = ("ssh-rsa", "ecdsa-", "sk-")
_NON_ED25519_MARKERS = ("(RSA)", "(ECDSA)", "(DSA)")
_PUBKEY_WS_RE = re.compile(r"[ \t]+")


def raw_host_key(line):
    """The raw Ed25519 key (64 lowercase hex) of an ssh-ed25519 public key line."""
    require(isinstance(line, str), "an SSH host key line must be text")
    if line.endswith("\n"):
        line = line[:-1]
    require("\n" not in line and "\r" not in line and "\0" not in line,
            "the SSH host key must be a single line")
    fields = _PUBKEY_WS_RE.split(line.strip(" \t"), maxsplit=2)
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


def _fingerprint_from_raw(raw_hex):
    """Return 'SHA256:<43-char-base64>' for a 64-hex Ed25519 public key."""
    blob = base64.b64decode(host_key(raw_hex).split()[1])
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def fingerprint_from_pub(line):
    """Return 'SHA256:<43-char-base64>' for a canonical ssh-ed25519 public key line."""
    return _fingerprint_from_raw(raw_host_key(line))


def _parse_pub_file(pubkey_path):
    """Read a single-line canonical ssh-ed25519 .pub file, returning (raw_hex, fingerprint)."""
    pub_text = _read_regular(pubkey_path, MAX_PUBKEY_BYTES, "public key file")
    stripped = pub_text[:-1] if pub_text.endswith("\n") else pub_text
    require(bool(stripped) and "\n" not in stripped and "\r" not in stripped and "\0" not in stripped,
            "public key file %s must contain exactly one non-empty line" % pubkey_path)
    raw = raw_host_key(stripped)
    return raw, _fingerprint_from_raw(raw)


def derive_pub_from_private(private_key_path):
    """Derive the Ed25519 fingerprint from private_key_path and verify its adjacent .pub file."""
    private_key_path = _resolve_target(private_key_path, "private key file")
    priv_text = _read_regular(private_key_path, MAX_PRIVKEY_BYTES, "private key file")
    require(bool(priv_text), "private key file %s is empty" % private_key_path)
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", private_key_path],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("cannot run ssh-keygen on private key file %s: %s" % (private_key_path, exc)) from None
    if proc.returncode != 0:
        raw_err = proc.stderr or b""
        detail = raw_err.decode("utf-8", errors="replace").strip() if isinstance(raw_err, bytes) else raw_err.strip()
        suffix = ": %s" % detail if detail else ""
        raise Refused("private key file %s is not a readable unencrypted private key%s" % (private_key_path, suffix))
    raw_out = proc.stdout if proc.stdout is not None else b""
    if isinstance(raw_out, bytes):
        try:
            derived_text = raw_out.decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("ssh-keygen output for %s is not valid UTF-8" % private_key_path) from None
    else:
        derived_text = raw_out
    derived = derived_text[:-1] if derived_text.endswith("\n") else derived_text
    require(bool(derived) and "\n" not in derived and "\r" not in derived and "\0" not in derived,
            "ssh-keygen output for %s must be a single non-empty line" % private_key_path)
    derived_raw = raw_host_key(derived)
    derived_fp = _fingerprint_from_raw(derived_raw)
    pub_path = private_key_path + ".pub"
    pub_raw, _ = _parse_pub_file(pub_path)
    require(pub_raw == derived_raw,
            "public key file %s does not match private key %s" % (pub_path, private_key_path))
    return derived_fp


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


def _open_regular_nofollow(path, label):
    """Open a regular file without following a symlink; return (fd, fstat)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise Refused("%s %s must not be a symlink" % (label, path)) from None
        raise Refused("cannot read %s %s: %s" % (label, path, exc)) from None
    try:
        fst = os.fstat(fd)
        require(stat.S_ISREG(fst.st_mode), "%s %s is not a regular file" % (label, path))
    except BaseException:
        os.close(fd)
        raise
    return fd, fst


def _read_regular_with_mode(path, limit, label):
    """Read a regular UTF-8 file up to limit bytes without following symlinks; return (text, mode)."""
    fd, fst = _open_regular_nofollow(path, label)
    transferred = False
    try:
        f = os.fdopen(fd, "rb")
        transferred = True
        with f:
            data = f.read(limit + 1)
    except OSError as exc:
        if not transferred:
            os.close(fd)
        raise Refused("cannot read %s %s: %s" % (label, path, exc)) from None
    require(len(data) <= limit, "%s %s exceeds %d bytes" % (label, path, limit))
    try:
        return data.decode("utf-8"), stat.S_IMODE(fst.st_mode)
    except UnicodeDecodeError:
        raise Refused("%s %s is not valid UTF-8" % (label, path)) from None


def _read_regular(path, limit, label):
    """Read a regular UTF-8 file up to limit bytes without following symlinks; fail closed on any error."""
    text, _ = _read_regular_with_mode(path, limit, label)
    return text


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


def check_file_with_mode(path):
    """Read and validate a staging host-key file, returning (entries, mode)."""
    text, mode = _read_regular_with_mode(path, MAX_BYTES, "host-key file")
    return parse_text(text), mode


def check_file(path):
    """Read and validate a staging host-key file."""
    entries, _ = check_file_with_mode(path)
    return entries


def check_node_key(path, node, private_key_path):
    """Verify path is valid and lists exactly node with the key from private_key_path."""
    _validate_node(node, "node")
    entries = check_file(path)
    fp = derive_pub_from_private(private_key_path)
    by_node = dict(entries)
    by_fp = {f: n for n, f in entries}
    if node not in by_node:
        if fp in by_fp:
            raise Refused("SSH host key fingerprint %s is already used by %s (cannot install for %s; not listed in %s)"
                          % (fp, by_fp[fp], node, path))
        raise Refused("node %s is not listed in %s" % (node, path))
    if by_node[node] != fp:
        if fp in by_fp:
            raise Refused("SSH host key fingerprint %s for %s is already used by %s (expected %s for %s)"
                          % (fp, node, by_fp[fp], by_node[node], node))
        raise Refused("SSH host key fingerprint %s for %s does not match %s (expected %s)"
                      % (fp, node, path, by_node[node]))
    require(by_fp.get(fp) == node,
            "SSH host key fingerprint %s is not uniquely assigned to %s in %s" % (fp, node, path))
    return entries, fp


def _resolve_target(path, label="host-key file"):
    """Resolve parent directories once and keep the final entry unfollowed so callers hit one target."""
    raw = os.fspath(path)
    require(isinstance(raw, str) and bool(raw) and "\0" not in raw,
            "invalid %s path %r" % (label, path))
    if raw.endswith(os.sep) or (os.altsep and raw.endswith(os.altsep)) or os.path.basename(raw) in ("", ".", ".."):
        raise Refused("%s %s is not a regular file" % (label, path))
    parent, name = os.path.split(raw)
    parent_dir = parent if parent else "."
    try:
        pst = os.stat(parent_dir)
    except OSError as exc:
        raise Refused("cannot stat directory for %s %s: %s" % (label, path, exc)) from None
    require(stat.S_ISDIR(pst.st_mode), "parent of %s %s is not a directory" % (label, path))
    real_parent = os.path.realpath(parent_dir)
    try:
        rpst = os.stat(real_parent)
    except OSError as exc:
        raise Refused("cannot stat directory for %s %s: %s" % (label, path, exc)) from None
    require(stat.S_ISDIR(rpst.st_mode) and os.path.samestat(pst, rpst),
            "directory for %s %s changed during resolution" % (label, path))
    return os.path.join(real_parent, name)


def _check_target_before_lock(target, path, new):
    """Fail fast on symlinks, non-regular files, or missing/existing mismatch before creating a lock file."""
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        require(new,
                "host-key file %s does not exist (pass --new only when creating the file for the first staging node)" % path)
        return
    except OSError as exc:
        raise Refused("cannot stat host-key file %s: %s" % (path, exc)) from None
    require(not stat.S_ISLNK(st.st_mode), "host-key file %s must not be a symlink" % path)
    require(stat.S_ISREG(st.st_mode), "host-key file %s is not a regular file" % path)
    require(not new,
            "host-key file %s already exists (omit --new to append to an existing file)" % path)


def _open_lock_file(lock_path):
    """Open or create lock_path without following symlinks and verify it is a regular file."""
    try:
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise Refused("lock file %s must not be a symlink" % lock_path) from None
        raise Refused("cannot open lock file %s: %s" % (lock_path, exc)) from None
    try:
        lst = os.fstat(lock_fd)
        require(stat.S_ISREG(lst.st_mode), "lock file %s is not a regular file" % lock_path)
    except BaseException:
        os.close(lock_fd)
        raise
    return lock_fd


def _write_atomic(target, text, mode=0o600):
    """Write text to a temp file in the same directory, preserve mode, rename, and fsync directory."""
    directory = os.path.dirname(target)
    fd, tmp = tempfile.mkstemp(prefix=".staging-hostkeys-", dir=directory)
    transferred = False
    try:
        f = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        transferred = True
        with f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        if not transferred:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise DurabilityUnconfirmed(
            "%s was updated, but directory sync failed (%s): the new line is in place, but its durability is not confirmed"
            % (target, exc)
        ) from exc


def add_entry(path, node, pubkey_path, new=False):
    """Compute fingerprint from pubkey_path and append '<node> <fp>' if unique under an exclusive lock."""
    _validate_node(node, "node")
    _, fp = _parse_pub_file(pubkey_path)
    target = _resolve_target(path)
    _check_target_before_lock(target, path, new)
    lock_fd = _open_lock_file(target + ".lock")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        if new:
            _check_target_before_lock(target, path, True)
            entries, mode = [], 0o600
        else:
            entries, mode = check_file_with_mode(target)
        existing_nodes = {n for n, _ in entries}
        existing_fps = {f: n for n, f in entries}
        if node in existing_nodes:
            raise Refused("node %s is already listed in %s" % (node, path))
        if fp in existing_fps:
            raise Refused("SSH host key fingerprint %s is already used by %s (cannot also assign to %s)"
                          % (fp, existing_fps[fp], node))
        text = "".join("%s %s\n" % (n, f) for n, f in entries + [(node, fp)])
        require(len(text.encode("utf-8")) <= MAX_BYTES,
                "host-key file %s would exceed %d bytes" % (path, MAX_BYTES))
        try:
            _write_atomic(target, text, mode=mode)
        except DurabilityUnconfirmed as exc:
            raise DurabilityUnconfirmed(
                "added %s %s to %s, but directory sync failed (%s): the new line is in place, but its durability is not confirmed"
                % (node, fp, path, exc.__cause__ or exc)
            ) from exc.__cause__
        return fp
    finally:
        os.close(lock_fd)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    check_cmd = sub.add_parser("check", help="verify a node's SSH host key pair against a staging host-key file")
    check_cmd.add_argument("file", help="operator-maintained staging host-key file")
    check_cmd.add_argument("node", help="node name (lowercase letters, digits, hyphens)")
    check_cmd.add_argument("private_key_file", help="path to the node's unencrypted ssh-ed25519 private key file")
    add_cmd = sub.add_parser("add", help="add a node's Ed25519 SSH host key fingerprint")
    add_cmd.add_argument("--new", action="store_true",
                         help="create the staging host-key file (use only for the first staging node)")
    add_cmd.add_argument("file", help="operator-maintained staging host-key file")
    add_cmd.add_argument("node", help="node name (lowercase letters, digits, hyphens)")
    add_cmd.add_argument("pubkey_file", help="path to the node's ssh-ed25519 .pub file")
    args = ap.parse_args(argv)
    try:
        if args.command == "check":
            entries, fp = check_node_key(args.file, args.node, args.private_key_file)
            print("staging_hostkeys: %s: %s %s OK (%d unique node(s))" % (args.file, args.node, fp, len(entries)))
        else:
            fp = add_entry(args.file, args.node, args.pubkey_file, new=args.new)
            print("staging_hostkeys: added %s %s to %s" % (args.node, fp, args.file))
    except DurabilityUnconfirmed as failure:
        print("staging_hostkeys: %s" % failure, file=sys.stderr)
        return EXIT_UNCONFIRMED_DURABILITY
    except (OSError, Refused) as failure:
        print("staging_hostkeys: %s" % failure, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
