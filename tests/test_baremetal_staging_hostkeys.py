"""deploy/baremetal/staging_hostkeys.py: refuse shared SSH host keys across staging nodes.

Tests use synthetic, made-up Ed25519 public keys and neutral node names (alder, birch, cedar).
No real host key or fingerprint is stored in this repository.
"""
import base64
import contextlib
import fcntl
import hashlib
import io
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from deploy.baremetal import ssh_trust
from deploy.baremetal import staging_hostkeys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGING_RUN = os.path.join(REPO, "deploy", "baremetal", "STAGING-RUN.md")
KEY_TYPE = "ssh-ed25519"
BLOB_PREFIX = len(KEY_TYPE).to_bytes(4, "big") + KEY_TYPE.encode("ascii") + (32).to_bytes(4, "big")
B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def make_pub(seed_byte, comment="root@staging"):
    """Return (pub_line, raw_hex, sha256_fp) for a synthetic Ed25519 public key."""
    raw = bytes([seed_byte]) * 32
    blob = BLOB_PREFIX + raw
    b64 = base64.b64encode(blob).decode("ascii")
    pub_line = "%s %s %s\n" % (KEY_TYPE, b64, comment) if comment else "%s %s\n" % (KEY_TYPE, b64)
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return pub_line, raw.hex(), fp


def non_canonical_fp(fp):
    """Flip the lowest bit of the 43rd base64 character so trailing padding bits are non-zero."""
    b64 = fp[len("SHA256:"):]
    return "SHA256:" + b64[:-1] + B64_ALPHABET[B64_ALPHABET.index(b64[-1]) ^ 1]


def run_cli(*args):
    """Run staging_hostkeys.main(args), returning (returncode, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = staging_hostkeys.main(list(args))
    return rc, out.getvalue(), err.getvalue()


class StagingHostKeysTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.pub1, self.raw1, self.fp1 = make_pub(0x11, "root@alder")
        self.pub2, self.raw2, self.fp2 = make_pub(0x22, "root@birch")
        self.pub3, self.raw3, self.fp3 = make_pub(0x33, "root@cedar")
        self.priv1, self.pub1_path = self.make_keypair("alder_key", self.pub1)
        self.priv2, self.pub2_path = self.make_keypair("birch_key", self.pub2)
        self.priv3, self.pub3_path = self.make_keypair("cedar_key", self.pub3)

    def make_keypair(self, name, pub_line, priv_content="-----BEGIN PRIVATE KEY-----\nsynthetic\n"):
        priv_path = self.write(name, priv_content)
        pub_path = self.write(name + ".pub", pub_line)
        return priv_path, pub_path

    def run_check(self, hostkeys_path, node, priv_path, derived_pub=None, returncode=0, stderr="", end_opts=False):
        sep = ("--",) if end_opts else ()
        if derived_pub is None:
            return run_cli("check", *sep, hostkeys_path, node, priv_path)
        proc = subprocess.CompletedProcess(
            ["ssh-keygen", "-y", "-P", "", "-f", priv_path],
            returncode,
            stdout=derived_pub,
            stderr=stderr,
        )
        with mock.patch.object(staging_hostkeys.subprocess, "run", return_value=proc):
            return run_cli("check", *sep, hostkeys_path, node, priv_path)

    def write(self, name, content):
        path = os.path.join(self.d, name)
        mode = "wb" if isinstance(content, bytes) else "w"
        kwargs = {} if isinstance(content, bytes) else {"encoding": "utf-8", "newline": ""}
        with open(path, mode, **kwargs) as f:
            f.write(content)
        return path

    def assert_no_temp_files(self):
        self.assertEqual([n for n in os.listdir(self.d) if n.startswith(".staging-hostkeys-")], [])

    def test_shared_key_between_two_nodes_is_refused(self):
        path = self.write("hostkeys.txt", "alder %s\nbirch %s\n" % (self.fp1, self.fp1))
        rc, _, err = self.run_check(path, "alder", self.priv1, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        self.assertIn("birch", err)

    def test_duplicate_node_name_is_refused(self):
        for label, body in (
            ("distinct keys", "alder %s\nalder %s\n" % (self.fp1, self.fp2)),
            ("same key", "alder %s\nalder %s\n" % (self.fp1, self.fp1)),
        ):
            with self.subTest(label=label):
                path = self.write("dup-node.txt", body)
                rc, _, err = self.run_check(path, "alder", self.priv1, self.pub1)
                self.assertNotEqual(rc, 0)
                self.assertIn("alder", err)

    def test_malformed_lines_are_refused(self):
        bad_b64_char = "SHA256:" + self.fp1[len("SHA256:"):][:10] + "*" + self.fp1[len("SHA256:"):][11:]
        cases = (
            ("missing fingerprint", "alder\n", "malformed line"),
            ("extra field", "alder %s extra\n" % self.fp1, "malformed line"),
            ("wrong hash prefix", "alder MD5:aa:bb:cc:dd\n", "expected SHA256:"),
            ("wrong base64 length", "alder SHA256:AAAA\n", "malformed SHA256 fingerprint"),
            ("invalid base64 char", "alder %s\n" % bad_b64_char, "malformed SHA256 fingerprint"),
            ("non-canonical trailing base64 bits", "alder %s\n" % non_canonical_fp(self.fp1), "canonically base64-encoded"),
            ("uppercase node name", "Alder %s\n" % self.fp1, "invalid node name"),
            ("leading hyphen in node name", "-bad %s\n" % self.fp1, "invalid node name"),
            ("underscore in node name", "bad_name %s\n" % self.fp1, "invalid node name"),
            ("leading space", " alder %s\n" % self.fp1, "unexpected whitespace"),
            ("trailing space", "alder %s \n" % self.fp1, "unexpected whitespace"),
            ("tab separator", "alder\t%s\n" % self.fp1, "unexpected whitespace"),
            ("blank line", "alder %s\n\nbirch %s\n" % (self.fp1, self.fp2), "blank line"),
            ("comment line", "# comment\nalder %s\n" % self.fp1, "invalid node name"),
            ("CRLF line ending", "alder %s\r\n" % self.fp1, "LF line endings"),
            ("non-UTF-8 bytes", b"\xff\xfe\n", "not valid UTF-8"),
        )
        for label, content, expected_err in cases:
            with self.subTest(label=label):
                path = self.write("malformed.txt", content)
                rc, _, err = self.run_check(path, "alder", self.priv1, self.pub1)
                self.assertNotEqual(rc, 0)
                self.assertIn(expected_err, err)

    def test_empty_and_unreadable_files_are_refused(self):
        empty = self.write("empty.txt", "")
        missing = os.path.join(self.d, "missing.txt")
        directory = os.path.join(self.d, "subdir")
        os.mkdir(directory)
        dangling = os.path.join(self.d, "dangling.txt")
        os.symlink(os.path.join(self.d, "nowhere.txt"), dangling)

        for label, path in (
            ("empty file", empty),
            ("missing file", missing),
            ("directory path", directory),
            ("dangling symlink", dangling),
        ):
            with self.subTest(label=label):
                rc, _, err = self.run_check(path, "alder", self.priv1, self.pub1)
                self.assertNotEqual(rc, 0)
                self.assertTrue(err.strip())

        valid = self.write("valid.txt", "alder %s\n" % self.fp1)
        real_os_open = os.open

        def deny_valid(file, *args, **kwargs):
            if os.path.abspath(os.fspath(file)) == os.path.abspath(valid):
                raise PermissionError("denied")
            return real_os_open(file, *args, **kwargs)

        with mock.patch.object(staging_hostkeys.os, "open", side_effect=deny_valid):
            rc, _, err = self.run_check(valid, "alder", self.priv1, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertTrue(err.strip())

    def test_non_ed25519_key_is_refused(self):
        rsa_b64 = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + b"\x00" * 32).decode("ascii")
        ecdsa_b64 = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBA=="
        truncated_b64 = base64.b64encode(BLOB_PREFIX + b"\x11" * 31).decode("ascii")
        wrong_inner_b64 = base64.b64encode(
            len("ssh-ed25518").to_bytes(4, "big") + b"ssh-ed25518" + (32).to_bytes(4, "big") + b"\x11" * 32
        ).decode("ascii")
        good_b64 = self.pub1.split()[1]

        check_cases = (
            ("ssh-rsa line", "alder ssh-rsa %s\n" % rsa_b64),
            ("ecdsa line", "alder ecdsa-sha2-nistp256 %s\n" % ecdsa_b64),
            ("ssh-keygen RSA summary", "alder 2048 %s (RSA)\n" % self.fp1),
        )
        for label, body in check_cases:
            with self.subTest(cmd="check", label=label):
                path = self.write("non-ed25519.txt", body)
                rc, _, err = self.run_check(path, "alder", self.priv1, self.pub1)
                self.assertNotEqual(rc, 0)
                self.assertTrue(err.strip())

        add_cases = (
            ("ssh-rsa pub", "ssh-rsa %s root@alder\n" % rsa_b64),
            ("ecdsa pub", "ecdsa-sha2-nistp256 %s root@alder\n" % ecdsa_b64),
            ("sk-ssh-ed25519 pub", "sk-ssh-ed25519@openssh.com %s root@alder\n" % good_b64),
            ("truncated 31-byte blob", "ssh-ed25519 %s root@alder\n" % truncated_b64),
            ("wrong inner key type", "ssh-ed25519 %s root@alder\n" % wrong_inner_b64),
            ("invalid base64", "ssh-ed25519 %s*%s root@alder\n" % (good_b64[:8], good_b64[9:])),
            ("empty pub", ""),
            ("multi-line pub", self.pub1 + self.pub2),
        )
        new_target = os.path.join(self.d, "new-hostkeys.txt")
        existing_body = ("alder %s\n" % self.fp1).encode("utf-8")
        existing_target = self.write("existing-hostkeys.txt", existing_body)
        for label, pub_text in add_cases:
            with self.subTest(cmd="add", label=label):
                pub_path = self.write("bad.pub", pub_text)
                rc, _, err = run_cli("add", "--new", new_target, "birch", pub_path)
                self.assertNotEqual(rc, 0)
                self.assertTrue(err.strip())
                self.assertFalse(os.path.exists(new_target))
                rc, _, err = run_cli("add", existing_target, "birch", pub_path)
                self.assertNotEqual(rc, 0)
                self.assertTrue(err.strip())
                with open(existing_target, "rb") as f:
                    self.assertEqual(f.read(), existing_body)
                self.assert_no_temp_files()

    def test_add_refuses_duplicate_key_and_leaves_file_unchanged(self):
        path = os.path.join(self.d, "hostkeys.txt")
        pub1_path = self.write("alder.pub", self.pub1)
        pub2_path = self.write("birch.pub", self.pub2)

        rc, _, err = run_cli("add", "--new", path, "alder", pub1_path)
        self.assertEqual(rc, 0, err)
        with open(path, "rb") as f:
            before = f.read()

        rc, _, err = run_cli("add", path, "birch", pub1_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        self.assertIn("birch", err)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assert_no_temp_files()

        rc, _, err = run_cli("add", path, "alder", pub2_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assert_no_temp_files()

    def test_add_fails_closed_on_read_errors_and_bad_existing_file(self):
        pub1_path = self.write("alder.pub", self.pub1)
        pub2_path = self.write("birch.pub", self.pub2)
        missing_pub = os.path.join(self.d, "missing.pub")
        dir_pub = os.path.join(self.d, "dir.pub")
        os.mkdir(dir_pub)

        target = os.path.join(self.d, "hostkeys.txt")
        rc, _, err = run_cli("add", "--new", target, "alder", pub1_path)
        self.assertEqual(rc, 0, err)
        with open(target, "rb") as f:
            before = f.read()

        for label, pub_path in (("missing pub", missing_pub), ("directory pub", dir_pub)):
            with self.subTest(label=label):
                rc, _, err = run_cli("add", target, "birch", pub_path)
                self.assertNotEqual(rc, 0)
                self.assertTrue(err.strip())
                with open(target, "rb") as f:
                    self.assertEqual(f.read(), before)
                self.assert_no_temp_files()

        real_os_open = os.open

        def deny_os_open(blocked):
            blocked_real = os.path.realpath(blocked)

            def _open(file, *args, **kwargs):
                if os.path.realpath(os.fspath(file)) == blocked_real:
                    raise PermissionError("denied")
                return real_os_open(file, *args, **kwargs)
            return _open

        with mock.patch.object(staging_hostkeys.os, "open", side_effect=deny_os_open(pub2_path)):
            rc, _, err = run_cli("add", target, "birch", pub2_path)
        self.assertNotEqual(rc, 0)
        self.assertTrue(err.strip())
        with open(target, "rb") as f:
            self.assertEqual(f.read(), before)

        with mock.patch.object(staging_hostkeys.os, "open", side_effect=deny_os_open(target)):
            rc, _, err = run_cli("add", target, "birch", pub2_path)
        self.assertNotEqual(rc, 0)
        self.assertTrue(err.strip())
        with open(target, "rb") as f:
            self.assertEqual(f.read(), before)

        for label, bad_content in (("empty existing file", b""), ("malformed existing file", b"bad line\n")):
            with self.subTest(label=label):
                bad_target = self.write("bad-existing.txt", bad_content)
                rc, _, err = run_cli("add", bad_target, "birch", pub2_path)
                self.assertNotEqual(rc, 0)
                self.assertTrue(err.strip())
                with open(bad_target, "rb") as f:
                    self.assertEqual(f.read(), bad_content)
                self.assert_no_temp_files()

        dangling = os.path.join(self.d, "dangling-target.txt")
        link_dest = os.path.join(self.d, "does-not-exist.txt")
        os.symlink(link_dest, dangling)
        rc, _, err = run_cli("add", dangling, "birch", pub2_path)
        self.assertNotEqual(rc, 0)
        self.assertTrue(err.strip())
        self.assertTrue(os.path.islink(dangling))
        self.assertEqual(os.readlink(dangling), link_dest)
        self.assert_no_temp_files()

    def test_clean_two_node_file_passes(self):
        path = os.path.join(self.d, "hostkeys.txt")
        pub1_path = self.write("alder.pub", self.pub1)
        pub2_path = self.write("birch.pub", self.pub2)

        rc, _, err = run_cli("add", "--new", path, "alder", pub1_path)
        self.assertEqual(rc, 0, err)
        rc, _, err = run_cli("add", path, "birch", pub2_path)
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_check(path, "alder", self.priv1, self.pub1)
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_check(path, "birch", self.priv2, self.pub2)
        self.assertEqual(rc, 0, err)

        with open(path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "alder %s\nbirch %s\n" % (self.fp1, self.fp2))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assert_no_temp_files()

    def test_check_refuses_shared_key_under_second_node_when_add_skipped(self):
        path = os.path.join(self.d, "hostkeys.txt")
        rc, _, err = run_cli("add", "--new", path, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)

        rc, _, err = self.run_check(path, "birch", self.priv1, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        self.assertIn("birch", err)

        rc, _, err = run_cli("add", path, "birch", self.pub2_path)
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_check(path, "birch", self.priv1, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        self.assertIn("birch", err)

    def test_check_refuses_unlisted_node_and_mismatched_key(self):
        path = self.write("hostkeys.txt", "alder %s\n" % self.fp1)

        rc, _, err = self.run_check(path, "birch", self.priv2, self.pub2)
        self.assertNotEqual(rc, 0)
        self.assertIn("not listed", err)

        rc, _, err = self.run_check(path, "alder", self.priv2, self.pub2)
        self.assertNotEqual(rc, 0)
        self.assertIn("does not match", err)

    def test_check_refuses_mismatched_or_missing_pub_and_bad_private_key(self):
        path = self.write("hostkeys.txt", "alder %s\n" % self.fp1)

        wrong_pub_priv, _ = self.make_keypair("wrong_pub", self.pub2)
        rc, _, err = self.run_check(path, "alder", wrong_pub_priv, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("does not match", err)

        no_pub_priv = self.write("no_pub", "-----BEGIN PRIVATE KEY-----\nsynthetic\n")
        rc, _, err = self.run_check(path, "alder", no_pub_priv, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertTrue(err.strip())

        rsa_b64 = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + b"\x00" * 32).decode("ascii")
        rc, _, err = self.run_check(path, "alder", self.priv1, "ssh-rsa %s root@alder\n" % rsa_b64)
        self.assertNotEqual(rc, 0)
        self.assertIn("ssh-ed25519", err)

        rc, _, err = self.run_check(path, "alder", self.priv1, "", returncode=1, stderr="bad key")
        self.assertNotEqual(rc, 0)
        self.assertIn("private key", err)

        with mock.patch.object(staging_hostkeys.subprocess, "run", side_effect=FileNotFoundError("no ssh-keygen")):
            rc, _, err = self.run_check(path, "alder", self.priv1)
        self.assertNotEqual(rc, 0)
        self.assertIn("ssh-keygen", err)

        empty_priv, _ = self.make_keypair("empty_priv", self.pub1, priv_content="")
        rc, _, err = self.run_check(path, "alder", empty_priv, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("empty", err)

        missing_priv = os.path.join(self.d, "missing_priv")
        rc, _, err = self.run_check(path, "alder", missing_priv, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertTrue(err.strip())

    def test_check_requires_node_and_private_key_args(self):
        path = self.write("hostkeys.txt", "alder %s\n" % self.fp1)
        with self.assertRaises(SystemExit) as cm:
            run_cli("check", path)
        self.assertNotEqual(cm.exception.code, 0)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_check_with_real_ssh_keygen(self):
        k1 = os.path.join(self.d, "real_k1")
        k2 = os.path.join(self.d, "real_k2")
        k_enc = os.path.join(self.d, "real_k_enc")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k1], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k2], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "secret", "-f", k_enc], check=True)

        path = os.path.join(self.d, "hostkeys.txt")
        rc, _, err = run_cli("add", "--new", path, "alder", k1 + ".pub")
        self.assertEqual(rc, 0, err)
        rc, _, err = run_cli("add", path, "birch", k2 + ".pub")
        self.assertEqual(rc, 0, err)

        rc, _, err = run_cli("check", path, "alder", k1)
        self.assertEqual(rc, 0, err)
        rc, _, err = run_cli("check", path, "birch", k2)
        self.assertEqual(rc, 0, err)

        rc, _, err = run_cli("check", path, "birch", k1)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        self.assertIn("birch", err)

        rc, _, err = run_cli("check", path, "cedar", k1)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        self.assertIn("cedar", err)

        rc, _, err = run_cli("check", path, "alder", k_enc)
        self.assertNotEqual(rc, 0)
        self.assertTrue(err.strip())

        with open(k2 + ".pub", "rb") as src, open(k1 + ".pub", "wb") as dst:
            dst.write(src.read())
        rc, _, err = run_cli("check", path, "alder", k1)
        self.assertNotEqual(rc, 0)
        self.assertIn("does not match", err)

    def test_staging_run_2_5_checks_node_and_private_key(self):
        with open(STAGING_RUN, "r", encoding="utf-8") as f:
            sheet = f.read()
        start = sheet.index("\n**2.5 Stage")
        end = sheet.index("\n**2.6 First boot", start + 1)
        step = sheet[start:end]
        direct_cmd = "staging_hostkeys.py check <per-host>/staging-hostkeys.txt <node> <per-host>/ssh_host_ed25519_key"
        copy_priv = 'install -m 0600 <per-host>/ssh_host_ed25519_key "$key_dir/ssh_host_ed25519_key"'
        copy_pub = 'install -m 0644 <per-host>/ssh_host_ed25519_key.pub "$key_dir/ssh_host_ed25519_key.pub"'
        copy_cmd = 'staging_hostkeys.py check <per-host>/staging-hostkeys.txt <node> "$key_dir/ssh_host_ed25519_key"'
        install_line = "regalia-staging/ssh/ssh_host_ed25519_key"
        self.assertIn(direct_cmd, step)
        # A failed directory check must prevent both copies, and a failed copy must prevent check.
        chain = " && \\\n".join((
            'key_dir="$HOME/staging-key-copy"',
            'mkdir -m 0700 "$key_dir"',
            '[ -d "$key_dir" ] && [ ! -L "$key_dir" ]',
            """[ "$(stat -c '%u:%a' -- "$key_dir")" = "$(id -u):700" ]""",
            copy_priv,
            copy_pub,
            "python3 -Es deploy/baremetal/" + copy_cmd,
        ))
        self.assertLess(step.index(direct_cmd), step.index(install_line))
        media_start = step.index("If `<per-host>/ssh_host_ed25519_key` came from removable media")
        removable = step[media_start:step.index(install_line)]
        self.assertIn(chain, removable)
        instructions = " ".join(removable.split())
        self.assertIn(
            "If any command fails, including if the directory already exists, STOP and do not install the pair.",
            instructions,
        )
        self.assertIn(
            "If any step after `mkdir` fails, including a refusal by `check`, remove only the directory you just "
            'created with `rm -rf -- "$HOME/staging-key-copy"` before retrying. Never install a pair from a failed attempt.',
            instructions,
        )
        self.assertIn("same copied pair from `$key_dir`", instructions)
        self.assertIn("/mnt/lib/", instructions)
        self.assertIn(
            "Before copying either file, verify that the directory is real, is owned by the operator and has mode `0700`.",
            instructions,
        )
        self.assertIn("instead of the pair on the media", instructions)
        self.assertIn(
            "For removable media, install the host key pair below from `$HOME/staging-key-copy/ssh_host_ed25519_key` and "
            "`$HOME/staging-key-copy/ssh_host_ed25519_key.pub`; once the listing below shows both on `/var`, "
            'remove the copy with `rm -rf -- "$HOME/staging-key-copy"`.',
            instructions,
        )
        stop = step[step.index("*STOP:*"):]
        self.assertIn("the directory check fails, either copy fails", stop)
        self.assertIn("staging_hostkeys.py check", stop)
        self.assertIn("do not install the pair", stop.lower())

    def test_add_missing_file_without_new_is_refused_and_with_new_works(self):
        path = os.path.join(self.d, "hostkeys.txt")

        rc, _, err = run_cli("add", path, "alder", self.pub1_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("--new", err)
        self.assertFalse(os.path.exists(path))
        self.assert_no_temp_files()

        rc, _, err = run_cli("add", "--new", path, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, "rb") as f:
            before = f.read()

        rc, _, err = run_cli("add", "--new", path, "birch", self.pub2_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("already exists", err)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assert_no_temp_files()

        rc, _, err = run_cli("add", path, "birch", self.pub2_path)
        self.assertEqual(rc, 0, err)
        with open(path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "alder %s\nbirch %s\n" % (self.fp1, self.fp2))

    def test_add_refuses_same_key_with_different_comment(self):
        path = os.path.join(self.d, "hostkeys.txt")
        pub_diff_comment, _, _ = make_pub(0x11, "root@birch")
        pub_no_comment, _, _ = make_pub(0x11, "")
        pub_diff_path = self.write("diff-comment.pub", pub_diff_comment)
        pub_no_path = self.write("no-comment.pub", pub_no_comment)

        rc, _, err = run_cli("add", "--new", path, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)
        with open(path, "rb") as f:
            before = f.read()

        for node, pub_path in (("birch", pub_diff_path), ("cedar", pub_no_path)):
            with self.subTest(node=node):
                rc, _, err = run_cli("add", path, node, pub_path)
                self.assertNotEqual(rc, 0)
                self.assertIn("alder", err)
                self.assertIn(node, err)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), before)
                self.assert_no_temp_files()

    def test_bad_node_name_is_refused(self):
        bad_nodes = ("Alder", "-bad", "bad_name", "", "a" * 33, "alder birch", "alder/birch", "../alder")
        new_path = os.path.join(self.d, "new-hostkeys.txt")
        existing_body = ("alder %s\n" % self.fp1).encode("utf-8")
        existing_path = self.write("existing-hostkeys.txt", existing_body)

        for node in bad_nodes:
            sep = ("--",) if node.startswith("-") else ()
            with self.subTest(node=node):
                rc, _, err = run_cli("add", "--new", *sep, new_path, node, self.pub2_path)
                self.assertNotEqual(rc, 0)
                self.assertIn("invalid node name", err)
                self.assertFalse(os.path.exists(new_path))

                rc, _, err = run_cli("add", *sep, existing_path, node, self.pub2_path)
                self.assertNotEqual(rc, 0)
                self.assertIn("invalid node name", err)
                with open(existing_path, "rb") as f:
                    self.assertEqual(f.read(), existing_body)

                rc, _, err = self.run_check(existing_path, node, self.priv1, self.pub1, end_opts=bool(sep))
                self.assertNotEqual(rc, 0)
                self.assertIn("invalid node name", err)

    def test_options_prefixed_pub_line_is_refused(self):
        path = os.path.join(self.d, "hostkeys.txt")
        opts_pub = self.write("opts.pub", 'from="10.0.0.1" ' + self.pub1)
        rc, _, err = run_cli("add", "--new", path, "alder", opts_pub)
        self.assertNotEqual(rc, 0)
        self.assertIn("ssh-ed25519", err)
        self.assertFalse(os.path.exists(path))

    def test_non_utf8_pub_comment_is_refused_without_traceback(self):
        bad_comment_pub_bytes = self.pub1.rstrip("\n").encode("ascii") + b" \xff\xfe\n"
        bad_pub_path = self.write("bad-comment.pub", bad_comment_pub_bytes)
        new_target = os.path.join(self.d, "new-utf8.txt")
        rc, _, err = run_cli("add", "--new", new_target, "alder", bad_pub_path)
        self.assertEqual(rc, 1)
        self.assertIn("not valid UTF-8", err)
        self.assertNotIn("Traceback", err)
        self.assertFalse(os.path.exists(new_target))
        self.assert_no_temp_files()

        existing_body = ("birch %s\n" % self.fp2).encode("utf-8")
        existing_target = self.write("existing-utf8.txt", existing_body)
        rc, _, err = run_cli("add", existing_target, "alder", bad_pub_path)
        self.assertEqual(rc, 1)
        self.assertIn("not valid UTF-8", err)
        self.assertNotIn("Traceback", err)
        with open(existing_target, "rb") as f:
            self.assertEqual(f.read(), existing_body)
        self.assert_no_temp_files()

        hostkeys = self.write("utf8-hostkeys.txt", ("alder %s\n" % self.fp1).encode("utf-8"))
        bad_adj_priv = self.write("bad_adj_key", "-----BEGIN PRIVATE KEY-----\nsynthetic\n")
        self.write("bad_adj_key.pub", bad_comment_pub_bytes)
        rc, _, err = self.run_check(hostkeys, "alder", bad_adj_priv, self.pub1)
        self.assertEqual(rc, 1)
        self.assertIn("not valid UTF-8", err)
        self.assertNotIn("Traceback", err)

        bad_stdout_proc = subprocess.CompletedProcess(
            ["ssh-keygen", "-y", "-P", "", "-f", self.priv1],
            0,
            stdout=bad_comment_pub_bytes,
            stderr=b"",
        )
        with mock.patch.object(staging_hostkeys.subprocess, "run", return_value=bad_stdout_proc):
            rc, _, err = run_cli("check", hostkeys, "alder", self.priv1)
        self.assertEqual(rc, 1)
        self.assertIn("not valid UTF-8", err)
        self.assertNotIn("Traceback", err)

        bad_stderr_proc = subprocess.CompletedProcess(
            ["ssh-keygen", "-y", "-P", "", "-f", self.priv1],
            1,
            stdout=b"",
            stderr=b"bad \xff\xfe\n",
        )
        with mock.patch.object(staging_hostkeys.subprocess, "run", return_value=bad_stderr_proc):
            rc, _, err = run_cli("check", hostkeys, "alder", self.priv1)
        self.assertEqual(rc, 1)
        self.assertIn("private key", err)
        self.assertNotIn("Traceback", err)

    def test_size_limits_are_refused(self):
        oversized_hostkeys = self.write("big-hostkeys.txt", b"a" * (staging_hostkeys.MAX_BYTES + 1))
        rc, _, err = self.run_check(oversized_hostkeys, "alder", self.priv1, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("exceeds", err)

        rc, _, err = run_cli("add", oversized_hostkeys, "birch", self.pub2_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("exceeds", err)

        oversized_pub = self.write("big.pub", self.pub1.rstrip("\n") + " " + "x" * staging_hostkeys.MAX_PUBKEY_BYTES + "\n")
        target = os.path.join(self.d, "hostkeys.txt")
        rc, _, err = run_cli("add", "--new", target, "alder", oversized_pub)
        self.assertNotEqual(rc, 0)
        self.assertIn("exceeds", err)
        self.assertFalse(os.path.exists(target))

    def test_add_refuses_completed_file_exceeding_size_limit(self):
        lines = []
        for i in range(3276):
            node = "n%027d" % i
            blob = BLOB_PREFIX + i.to_bytes(32, "big")
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
            lines.append("%s %s\n" % (node, fp))
        body = "".join(lines).encode("utf-8")
        self.assertEqual(len(body), staging_hostkeys.MAX_BYTES - 64)
        near_limit = self.write("near-limit.txt", body)

        rc, _, err = run_cli("add", near_limit, "a" * 13, self.pub2_path)
        self.assertEqual(rc, 1)
        self.assertIn("exceed", err)
        with open(near_limit, "rb") as f:
            self.assertEqual(f.read(), body)
        self.assert_no_temp_files()

        rc, _, err = run_cli("add", near_limit, "a" * 12, self.pub2_path)
        self.assertEqual(rc, 0, err)
        self.assertEqual(os.path.getsize(near_limit), staging_hostkeys.MAX_BYTES)
        rc, _, err = self.run_check(near_limit, "a" * 12, self.priv2, self.pub2)
        self.assertEqual(rc, 0, err)

        rc, _, err = run_cli("add", near_limit, "cedar", self.pub3_path)
        self.assertEqual(rc, 1)
        self.assertIn("exceed", err)
        self.assertEqual(os.path.getsize(near_limit), staging_hostkeys.MAX_BYTES)
        self.assert_no_temp_files()

        new_target = os.path.join(self.d, "new-over-limit.txt")
        with mock.patch.object(staging_hostkeys, "MAX_BYTES", 50):
            rc, _, err = run_cli("add", "--new", new_target, "alder", self.pub1_path)
        self.assertEqual(rc, 1)
        self.assertIn("exceed", err)
        self.assertFalse(os.path.exists(new_target))
        self.assert_no_temp_files()

    def test_staging_run_1_6_requires_new_for_first_node_and_stop_on_refusal(self):
        with open(STAGING_RUN, "r", encoding="utf-8") as f:
            sheet = f.read()
        start = sheet.index("\n**1.6 The per-host TEST inputs")
        end = sheet.index("\n**1.7 Name", start + 1)
        step = sheet[start:end]
        self.assertIn("staging_hostkeys.py add --new ~/staging-build/staging-hostkeys.txt <node> ~/staging-build/ssh_host_ed25519_key.pub", step)
        self.assertIn("first staging node", step.lower())
        self.assertIn("staging_hostkeys.py add ~/staging-build/staging-hostkeys.txt <node> ~/staging-build/ssh_host_ed25519_key.pub", step)
        self.assertIn("do not install the pair", step.lower())
        stop = step[step.index("*STOP:*"):]
        self.assertIn("add", stop)
        self.assertIn("check", stop)
        self.assertIn("do not install the pair", stop.lower())

    def test_staging_run_documents_hostkeys_file_location_and_transfer(self):
        with open(STAGING_RUN, "r", encoding="utf-8") as f:
            sheet = f.read()

        def section(start_marker, end_marker):
            start = sheet.index(start_marker)
            end = sheet.index(end_marker, start + 1)
            return " ".join(sheet[start:end].split())

        sec0 = section("\n## 0. The set you bring", "\n## 1. Before the day")
        self.assertIn("staging host-key file", sec0)

        sec16 = section("\n**1.6 The per-host TEST inputs", "\n**1.7 Name")
        self.assertIn("~/staging-build/staging-hostkeys.txt", sec16)
        self.assertIn("outside the checkout", sec16)
        self.assertIn("travels with the per-host files to the live ISO where section 2.5 runs", sec16)
        self.assertIn("not copied onto `/var`", sec16)

        sec23 = section("\n**2.3 Copy the set", "\n**2.3a Confirm")
        self.assertIn("~/staging-build/staging-hostkeys.txt", sec23)
        self.assertIn("per-host files", sec23)
        self.assertIn("2.5", sec23)

        sec25 = section("\n**2.5 Stage", "\n**2.6 First boot")
        self.assertIn("<per-host>/staging-hostkeys.txt", sec25)
        self.assertIn("~/staging-build/staging-hostkeys.txt", sec25)
        self.assertIn("not copied onto `/var`", sec25)

        sec4 = section("\n## 4. What the owner must bring", "\n## 5. After enrolment")
        self.assertIn("~/staging-build/staging-hostkeys.txt", sec4)
        self.assertIn("per-host files", sec4)
        self.assertIn("2.5", sec4)
        self.assertIn("not installed onto `/var`", sec4)

    def test_add_holds_exclusive_lock_around_read_check_write(self):
        target = os.path.join(self.d, "hostkeys.txt")
        lock_path = target + ".lock"
        rc, _, err = run_cli("add", "--new", target, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)

        events = []
        locked_fds = set()
        real_os_open = os.open
        real_os_close = os.close
        real_flock = fcntl.flock
        real_read = staging_hostkeys._read_regular_with_mode
        real_replace = os.replace

        def tracking_open(path, *args, **kwargs):
            fd = real_os_open(path, *args, **kwargs)
            if os.path.realpath(os.fspath(path)) == os.path.realpath(lock_path):
                locked_fds.add(fd)
            return fd

        def tracking_flock(fd, op):
            events.append(("flock", op))
            return real_flock(fd, op)

        def tracking_read(path, limit, label):
            if os.path.realpath(os.fspath(path)) == os.path.realpath(target):
                events.append(("read",))
            return real_read(path, limit, label)

        def tracking_replace(src, dst):
            events.append(("replace",))
            return real_replace(src, dst)

        def tracking_close(fd):
            if fd in locked_fds:
                events.append(("unlock",))
                locked_fds.remove(fd)
            return real_os_close(fd)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(staging_hostkeys.os, "open", side_effect=tracking_open))
            stack.enter_context(mock.patch.object(staging_hostkeys.fcntl, "flock", side_effect=tracking_flock))
            stack.enter_context(mock.patch.object(staging_hostkeys, "_read_regular_with_mode", side_effect=tracking_read))
            stack.enter_context(mock.patch.object(staging_hostkeys.os, "replace", side_effect=tracking_replace))
            stack.enter_context(mock.patch.object(staging_hostkeys.os, "close", side_effect=tracking_close))
            rc, _, err = run_cli("add", target, "birch", self.pub2_path)

        self.assertEqual(rc, 0, err)
        self.assertEqual(events, [("flock", fcntl.LOCK_EX), ("read",), ("replace",), ("unlock",)])

        with open(target, "rb") as f:
            before = f.read()
        os.unlink(lock_path)
        decoy = self.write("lock-decoy", b"")
        os.symlink(decoy, lock_path)
        rc, _, err = run_cli("add", target, "cedar", self.pub3_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("symlink", err)
        self.assertTrue(os.path.islink(lock_path))
        with open(target, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assert_no_temp_files()

    def test_symlink_and_non_regular_files_are_refused(self):
        real_body = ("alder %s\n" % self.fp1).encode("utf-8")
        real_file = self.write("real-hostkeys.txt", real_body)
        sym_to_file = os.path.join(self.d, "sym-hostkeys.txt")
        os.symlink(real_file, sym_to_file)
        dangling = os.path.join(self.d, "dangling-hostkeys.txt")
        os.symlink(os.path.join(self.d, "nowhere.txt"), dangling)
        directory = os.path.join(self.d, "hostkeys-dir")
        os.mkdir(directory)

        cases = [
            ("symlink to regular file", sym_to_file, "symlink"),
            ("dangling symlink", dangling, "symlink"),
            ("directory", directory, "not a regular file"),
        ]
        if hasattr(os, "mkfifo"):
            fifo = os.path.join(self.d, "hostkeys.fifo")
            os.mkfifo(fifo)
            cases.append(("fifo", fifo, "not a regular file"))

        for label, path, expected in cases:
            with self.subTest(label=label):
                rc, _, err = run_cli("add", path, "birch", self.pub2_path)
                self.assertNotEqual(rc, 0)
                self.assertIn(expected, err)

                rc, _, err = run_cli("add", "--new", path, "birch", self.pub2_path)
                self.assertNotEqual(rc, 0)
                self.assertIn(expected, err)

                rc, _, err = self.run_check(path, "alder", self.priv1, self.pub1)
                self.assertNotEqual(rc, 0)
                self.assertIn(expected, err)

        self.assertTrue(os.path.islink(sym_to_file))
        self.assertTrue(os.path.islink(dangling))
        with open(real_file, "rb") as f:
            self.assertEqual(f.read(), real_body)

        sym_priv = os.path.join(self.d, "sym_priv")
        os.symlink(self.priv1, sym_priv)
        rc, _, err = self.run_check(real_file, "alder", sym_priv, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("symlink", err)

        sym_pub_priv = self.write("sym_pub_priv", "-----BEGIN PRIVATE KEY-----\nsynthetic\n")
        os.symlink(self.pub1_path, sym_pub_priv + ".pub")
        rc, _, err = self.run_check(real_file, "alder", sym_pub_priv, self.pub1)
        self.assertNotEqual(rc, 0)
        self.assertIn("symlink", err)

    def test_add_preserves_existing_file_mode(self):
        target = os.path.join(self.d, "hostkeys.txt")
        rc, _, err = run_cli("add", "--new", target, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)

        os.chmod(target, 0o640)
        rc, _, err = run_cli("add", target, "birch", self.pub2_path)
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o640)

        os.chmod(target, 0o644)
        rc, _, err = run_cli("add", target, "cedar", self.pub3_path)
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o644)

    def test_write_and_rename_failure_leave_file_unchanged(self):
        target = os.path.join(self.d, "hostkeys.txt")
        rc, _, err = run_cli("add", "--new", target, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)
        os.chmod(target, 0o640)
        with open(target, "rb") as f:
            before = f.read()

        for attr, exc_msg in (("replace", "rename failed"), ("fsync", "fsync failed")):
            with self.subTest(failure=attr):
                with mock.patch.object(staging_hostkeys.os, attr, side_effect=OSError(exc_msg)):
                    rc, _, err = run_cli("add", target, "birch", self.pub2_path)
                self.assertNotEqual(rc, 0)
                self.assertIn(exc_msg, err)
                with open(target, "rb") as f:
                    self.assertEqual(f.read(), before)
                self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o640)
                self.assert_no_temp_files()

                missing = os.path.join(self.d, "new-%s.txt" % attr)
                with mock.patch.object(staging_hostkeys.os, attr, side_effect=OSError(exc_msg)):
                    rc, _, err = run_cli("add", "--new", missing, "alder", self.pub1_path)
                self.assertNotEqual(rc, 0)
                self.assertIn(exc_msg, err)
                self.assertFalse(os.path.exists(missing))
                self.assert_no_temp_files()

    def test_post_rename_directory_sync_failure_reports_unconfirmed_durability(self):
        expected = ("alder %s\nbirch %s\n" % (self.fp1, self.fp2)).encode("utf-8")
        real_open = os.open
        real_fsync = os.fsync
        real_close = os.close

        for failure, exc_msg in (
            ("dir open", "dir open failed"),
            ("dir fsync", "dir fsync failed"),
            ("dir close", "dir close failed"),
        ):
            with self.subTest(failure=failure):
                target = os.path.join(self.d, "durability-%s.txt" % failure.replace(" ", "-"))
                rc, _, err = run_cli("add", "--new", target, "alder", self.pub1_path)
                self.assertEqual(rc, 0, err)
                os.chmod(target, 0o640)

                dir_fds = set()

                def patched_open(path, flags, *args, **kwargs):
                    if flags & os.O_DIRECTORY:
                        if failure == "dir open":
                            raise OSError(exc_msg)
                        fd = real_open(path, flags, *args, **kwargs)
                        dir_fds.add(fd)
                        return fd
                    return real_open(path, flags, *args, **kwargs)

                def patched_fsync(fd):
                    if failure == "dir fsync" and fd in dir_fds:
                        raise OSError(exc_msg)
                    return real_fsync(fd)

                def patched_close(fd):
                    if failure == "dir close" and fd in dir_fds:
                        dir_fds.remove(fd)
                        real_close(fd)
                        raise OSError(exc_msg)
                    return real_close(fd)

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(staging_hostkeys.os, "open", side_effect=patched_open))
                    stack.enter_context(mock.patch.object(staging_hostkeys.os, "fsync", side_effect=patched_fsync))
                    stack.enter_context(mock.patch.object(staging_hostkeys.os, "close", side_effect=patched_close))
                    rc, out, err = run_cli("add", target, "birch", self.pub2_path)

                self.assertEqual(rc, staging_hostkeys.EXIT_UNCONFIRMED_DURABILITY)
                self.assertNotIn(rc, (0, 1, 2))
                self.assertEqual(out, "")
                self.assertIn("birch", err)
                self.assertIn(self.fp2, err)
                self.assertIn(exc_msg, err)
                self.assertIn("in place", err)
                self.assertIn("durability", err)
                with open(target, "rb") as f:
                    self.assertEqual(f.read(), expected)
                self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o640)
                self.assert_no_temp_files()

    def test_helpers_agree_with_ssh_trust(self):
        for pub, raw in ((self.pub1, self.raw1), (self.pub2, self.raw2), (self.pub3, self.raw3)):
            with self.subTest(raw=raw[:8]):
                self.assertEqual(staging_hostkeys.raw_host_key(pub), ssh_trust.raw_host_key(pub))
                self.assertEqual(staging_hostkeys.host_key(raw), ssh_trust.host_key(raw))
                blob = base64.b64decode(ssh_trust.host_key(raw).split()[1])
                expected_fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
                self.assertEqual(staging_hostkeys.fingerprint_from_pub(pub), expected_fp)

    def test_add_resolves_symlink_parent_with_dotdot_to_single_target(self):
        real_dir = os.path.join(self.d, "real")
        real_sub = os.path.join(real_dir, "sub")
        other_dir = os.path.join(self.d, "other")
        os.makedirs(real_sub)
        os.mkdir(other_dir)
        os.symlink(real_sub, os.path.join(other_dir, "link"))

        real_keys = os.path.join(real_dir, "keys")
        other_keys = os.path.join(other_dir, "keys")
        rc, _, err = run_cli("add", "--new", real_keys, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)
        rc, _, err = run_cli("add", "--new", other_keys, "birch", self.pub2_path)
        self.assertEqual(rc, 0, err)
        os.unlink(other_keys + ".lock")

        via_link = os.path.join(other_dir, "link", "..", "keys")
        rc, _, err = run_cli("add", via_link, "cedar", self.pub3_path)
        self.assertEqual(rc, 0, err)

        expected_real = "alder %s\ncedar %s\n" % (self.fp1, self.fp3)
        expected_other = "birch %s\n" % self.fp2
        with open(real_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_real)
        with open(other_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_other)
        self.assertFalse(os.path.exists(other_keys + ".lock"))
        for directory in (real_dir, other_dir):
            self.assertEqual([n for n in os.listdir(directory) if n.startswith(".staging-hostkeys-")], [])

        rc, _, err = run_cli("add", via_link, "alder", self.pub2_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        with open(real_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_real)
        with open(other_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_other)

        only_real = os.path.join(real_dir, "only_real")
        rc, _, err = run_cli("add", "--new", only_real, "alder", self.pub1_path)
        self.assertEqual(rc, 0, err)
        via_only_real = os.path.join(other_dir, "link", "..", "only_real")
        rc, _, err = run_cli("add", "--new", via_only_real, "cedar", self.pub3_path)
        self.assertNotEqual(rc, 0)
        self.assertIn("already exists", err)
        self.assertFalse(os.path.exists(os.path.join(other_dir, "only_real")))
        with open(only_real, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "alder %s\n" % self.fp1)

        sym_keys = os.path.join(real_dir, "sym_keys")
        os.symlink(real_keys, sym_keys)
        via_sym = os.path.join(other_dir, "link", "..", "sym_keys")
        for args in (
            ("add", via_sym, "cedar", self.pub3_path),
            ("add", "--new", via_sym, "cedar", self.pub3_path),
        ):
            rc, _, err = run_cli(*args)
            self.assertNotEqual(rc, 0)
            self.assertIn("symlink", err)
        self.assertTrue(os.path.islink(sym_keys))
        with open(real_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_real)
        with open(other_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_other)

        os.symlink(os.path.join(self.d, "missing_sub"), os.path.join(other_dir, "dangling_link"))
        via_dangling = os.path.join(other_dir, "dangling_link", "..", "keys")
        rc, _, err = run_cli("add", "--new", via_dangling, "cedar", self.pub3_path)
        self.assertNotEqual(rc, 0)
        self.assertFalse(os.path.exists(os.path.join(self.d, "keys")))
        with open(real_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_real)
        with open(other_keys, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), expected_other)

    def test_pubkey_splits_only_on_ascii_space_or_tab_and_allows_utf8_comment(self):
        b64_1 = self.pub1.split(" ")[1]
        b64_2 = self.pub2.split(" ")[1]
        new_target = os.path.join(self.d, "ws-new.txt")
        existing_body = ("alder %s\n" % self.fp1).encode("utf-8")
        existing_target = self.write("ws-existing.txt", existing_body)

        bad_cases = (
            ("nbsp between algorithm and blob", "ssh-ed25519\u00a0%s root@alder\n" % b64_1),
            ("nbsp without comment", "ssh-ed25519\u00a0%s\n" % b64_1),
            ("nbsp between blob and comment", "ssh-ed25519 %s\u00a0root@alder\n" % b64_1),
            ("leading nbsp", "\u00a0ssh-ed25519 %s root@alder\n" % b64_1),
        )
        for i, (label, bad_line) in enumerate(bad_cases):
            with self.subTest(bad=label):
                with self.assertRaises(staging_hostkeys.Refused):
                    staging_hostkeys.raw_host_key(bad_line)
                bad_pub = self.write("bad-ws-%d.pub" % i, bad_line)
                rc, _, err = run_cli("add", "--new", new_target, "alder", bad_pub)
                self.assertEqual(rc, 1)
                self.assertTrue(err.strip())
                self.assertFalse(os.path.exists(new_target))

                rc, _, err = run_cli("add", existing_target, "birch", bad_pub)
                self.assertEqual(rc, 1)
                self.assertTrue(err.strip())
                with open(existing_target, "rb") as f:
                    self.assertEqual(f.read(), existing_body)

                bad_priv, _ = self.make_keypair("bad_ws_key_%d" % i, bad_line)
                rc, _, err = self.run_check(existing_target, "alder", bad_priv, self.pub1)
                self.assertEqual(rc, 1)
                self.assertTrue(err.strip())

        ascii_space_line = "ssh-ed25519 %s root@alder\n" % b64_1
        utf8_comment_line = "ssh-ed25519 %s op\u00e9rateur@alder\u00a0staging\n" % b64_1
        tab_utf8_line = "ssh-ed25519\t%s\top\u00e9rateur@birch\n" % b64_2
        self.assertEqual(staging_hostkeys.raw_host_key(ascii_space_line), self.raw1)
        self.assertEqual(staging_hostkeys.raw_host_key(utf8_comment_line), self.raw1)
        self.assertEqual(staging_hostkeys.raw_host_key(tab_utf8_line), self.raw2)

        ok_target = os.path.join(self.d, "ws-ok.txt")
        utf8_priv, utf8_pub = self.make_keypair("utf8_alder_key", utf8_comment_line)
        tab_priv, tab_pub = self.make_keypair("tab_birch_key", tab_utf8_line)
        rc, _, err = run_cli("add", "--new", ok_target, "alder", utf8_pub)
        self.assertEqual(rc, 0, err)
        rc, _, err = run_cli("add", ok_target, "birch", tab_pub)
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_check(ok_target, "alder", utf8_priv, self.pub1)
        self.assertEqual(rc, 0, err)
        rc, _, err = self.run_check(ok_target, "birch", tab_priv, self.pub2)
        self.assertEqual(rc, 0, err)

    def test_staging_run_1_6_returns_to_checkout_root_before_both_add_commands(self):
        with open(STAGING_RUN, "r", encoding="utf-8") as f:
            sheet = f.read()
        start = sheet.index("\n**1.6 The per-host TEST inputs")
        end = sheet.index("\n**1.7 Name", start + 1)
        step = sheet[start:end]

        first_add = "python3 -Es deploy/baremetal/staging_hostkeys.py add --new ~/staging-build/staging-hostkeys.txt <node> ~/staging-build/ssh_host_ed25519_key.pub"
        later_add = "python3 -Es deploy/baremetal/staging_hostkeys.py add ~/staging-build/staging-hostkeys.txt <node> ~/staging-build/ssh_host_ed25519_key.pub"
        self.assertIn(first_add, step)
        self.assertIn(later_add, step)
        self.assertLess(step.index(first_add), step.index(later_add))

        before_first = step[step.index("**The staging SSH host key**"):step.index(first_add)]
        before_later = step[step.index(first_add) + len(first_add):step.index(later_add)]
        self.assertIn("~/staging-build/staging-artifacts", before_first)
        self.assertIn("checkout", before_first.lower())
        self.assertIn("cd ", before_first)
        self.assertIn("checkout", before_later.lower())
        self.assertIn("cd ", before_later)

    def test_check_resolves_symlink_parent_with_dotdot_to_single_private_key(self):
        real_dir = os.path.join(self.d, "real")
        real_sub = os.path.join(real_dir, "sub")
        other_dir = os.path.join(self.d, "other")
        os.makedirs(real_sub)
        os.mkdir(other_dir)
        os.symlink(real_sub, os.path.join(other_dir, "link"))

        hostkeys = self.write("hostkeys.txt", "alder %s\nbirch %s\n" % (self.fp1, self.fp2))
        priv1_body = "-----BEGIN PRIVATE KEY-----\nalder-synthetic\n"
        priv2_body = "-----BEGIN PRIVATE KEY-----\nbirch-synthetic\n"
        by_priv = {priv1_body: self.pub1, priv2_body: self.pub2}

        real_key = os.path.join(real_dir, "key")
        other_key = os.path.join(other_dir, "key")
        via_link = os.path.join(other_dir, "link", "..", "key")
        resolved_real_key = os.path.join(os.path.realpath(real_dir), "key")
        self.assertNotEqual(resolved_real_key, os.path.abspath(via_link))

        calls = []

        def fake_ssh_keygen(argv, **kwargs):
            calls.append(list(argv))
            key_arg = argv[argv.index("-f") + 1]
            with open(key_arg, "r", encoding="utf-8") as f:
                body = f.read()
            return subprocess.CompletedProcess(argv, 0, stdout=by_priv[body], stderr="")

        def write_file(path, text):
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)

        write_file(real_key, priv2_body)
        write_file(real_key + ".pub", self.pub1)
        write_file(other_key, priv1_body)
        write_file(other_key + ".pub", self.pub1)

        with mock.patch.object(staging_hostkeys.subprocess, "run", side_effect=fake_ssh_keygen):
            rc, _, err = run_cli("check", hostkeys, "alder", via_link)
        self.assertNotEqual(rc, 0)
        self.assertIn("does not match", err)
        self.assertEqual(calls, [["ssh-keygen", "-y", "-P", "", "-f", resolved_real_key]])

        write_file(real_key, priv1_body)
        write_file(real_key + ".pub", self.pub1)
        write_file(other_key, priv2_body)
        write_file(other_key + ".pub", self.pub2)

        calls.clear()
        with mock.patch.object(staging_hostkeys.subprocess, "run", side_effect=fake_ssh_keygen):
            rc, _, err = run_cli("check", hostkeys, "birch", via_link)
        self.assertNotEqual(rc, 0)
        self.assertIn("alder", err)
        self.assertEqual(calls, [["ssh-keygen", "-y", "-P", "", "-f", resolved_real_key]])

        calls.clear()
        with mock.patch.object(staging_hostkeys.subprocess, "run", side_effect=fake_ssh_keygen):
            rc, out, err = run_cli("check", hostkeys, "alder", via_link)
        self.assertEqual(rc, 0, err)
        self.assertIn("OK", out)
        self.assertEqual(calls, [["ssh-keygen", "-y", "-P", "", "-f", resolved_real_key]])

        sym_key = os.path.join(real_dir, "sym_key")
        os.symlink(real_key, sym_key)
        write_file(sym_key + ".pub", self.pub1)
        via_sym = os.path.join(other_dir, "link", "..", "sym_key")
        calls.clear()
        with mock.patch.object(staging_hostkeys.subprocess, "run", side_effect=fake_ssh_keygen):
            rc, _, err = run_cli("check", hostkeys, "alder", via_sym)
        self.assertNotEqual(rc, 0)
        self.assertIn("symlink", err)
        self.assertEqual(calls, [])

        sym_pub_priv = os.path.join(real_dir, "sym_pub_key")
        write_file(sym_pub_priv, priv1_body)
        os.symlink(real_key + ".pub", sym_pub_priv + ".pub")
        via_sym_pub = os.path.join(other_dir, "link", "..", "sym_pub_key")
        calls.clear()
        with mock.patch.object(staging_hostkeys.subprocess, "run", side_effect=fake_ssh_keygen):
            rc, _, err = run_cli("check", hostkeys, "alder", via_sym_pub)
        self.assertNotEqual(rc, 0)
        self.assertIn("symlink", err)
        self.assertEqual(calls, [["ssh-keygen", "-y", "-P", "", "-f", os.path.join(os.path.realpath(real_dir), "sym_pub_key")]])

        write_file(os.path.join(self.d, "key"), priv1_body)
        write_file(os.path.join(self.d, "key.pub"), self.pub1)
        os.symlink(os.path.join(self.d, "missing_sub"), os.path.join(other_dir, "dangling_link"))
        via_dangling = os.path.join(other_dir, "dangling_link", "..", "key")
        for node in ("alder", "birch"):
            calls.clear()
            with mock.patch.object(staging_hostkeys.subprocess, "run", side_effect=fake_ssh_keygen):
                rc, _, err = run_cli("check", hostkeys, node, via_dangling)
            self.assertNotEqual(rc, 0)
            self.assertEqual(calls, [])

    def test_staging_run_1_3_and_1_6_restrict_staging_build_dir_to_0700(self):
        with open(STAGING_RUN, "r", encoding="utf-8") as f:
            sheet = f.read()
        sec13 = sheet[sheet.index("\n**1.3 The TEST root key"):sheet.index("\n**1.4 Build the set")]
        sec16 = sheet[sheet.index("\n**1.6 The per-host TEST inputs"):sheet.index("\n**1.7 Name")]
        mkdir_cmd = "mkdir -p ~/staging-build"
        chmod_cmd = "chmod 0700 ~/staging-build"
        self.assertIn(mkdir_cmd + " && \\\n" + chmod_cmd, sec16)
        self.assertIn("If either command fails, STOP.", sec16)
        for section in (sec13, sec16):
            self.assertIn(mkdir_cmd, section)
            self.assertIn(chmod_cmd, section)
            self.assertLess(section.index(mkdir_cmd), section.index(chmod_cmd))
        self.assertLess(sec13.index(chmod_cmd), sec13.index("~/staging-build/root-key.json"))
        self.assertLess(sec16.index(chmod_cmd), sec16.index("~/staging-build/ssh_host_ed25519_key"))

        lines = sheet.splitlines()
        mkdir_indices = [i for i, line in enumerate(lines) if mkdir_cmd in line]
        self.assertEqual(len(mkdir_indices), 2)
        for i in mkdir_indices:
            line = lines[i]
            same_line = chmod_cmd in line and line.index(mkdir_cmd) < line.index(chmod_cmd)
            next_line = i + 1 < len(lines) and lines[i + 1].strip() == chmod_cmd
            self.assertTrue(
                same_line or next_line,
                "STAGING-RUN.md line %d: %r must be immediately followed by %r" % (i + 1, line, chmod_cmd),
            )


if __name__ == "__main__":
    unittest.main()
