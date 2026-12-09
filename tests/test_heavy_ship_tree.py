"""Keep the tracked tree shippable and test fixtures out of runtime code."""

import ast
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]

# Exact mirror of bin/heavy:2073-2087 (REFUSED_DIRS through refused_path).
REFUSED_DIRS = frozenset({"secrets", "secret", ".aws", ".docker"})
SSH_KEY = re.compile(r"id_(rsa|dsa|ecdsa|ed25519)(_sk)?(\..*|~)?")
REFUSED_NAMES = frozenset({".env", ".envrc", ".sops.yaml", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "kubeconfig"})


def refused_name(n):
    return (n in REFUSED_NAMES or n.startswith((".env.", ".env-", ".env_", "kubeconfig.")) or ".sops." in n
            or n.endswith((".sops", ".pem", ".key", ".p12", ".pfx", ".age", ".tfstate")) or ".pem." in n or ".key." in n
            or ".tfstate." in n
            or (n.startswith("id_") and "." not in n) or (SSH_KEY.fullmatch(n) is not None and not n.endswith(".pub")))


def refused_path(p):
    parts = p.lower().split("/")
    return any(d in REFUSED_DIRS for d in parts[:-1]) or any(refused_name(n) for n in parts)


FIXTURE_PATH = re.compile(r"(?:^|/)(?:fixtures|testdata|vectors)(?:/|$)")
GO_STRINGS = r'"(?:\\.|[^"\\\n])*"|`[^`]*`'
GO_TOKENS = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|" + GO_STRINGS + r"|'(?:\\.|[^'\\\n])*'")
GO_EMBED_PATTERNS = re.compile(GO_STRINGS + r"|\S+")
GO_ESCAPE = re.compile(rb"\\([0-7]{3}|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)")
GO_SIMPLE_ESCAPES = {
    b"a": b"\a", b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t", b"v": b"\v",
    b'"': b'"', b"\\": b"\\",
}
SHELL_WORDS = re.compile(r"""[^\s"'`=;|&<>()}]+""")
SHELL_PARAMETER_VALUE = re.compile(r"\$\{(?:[a-zA-Z_][a-zA-Z0-9_]*|[0-9]+|[@*#?$!-]):?[-=+?]")


def tracked_paths():
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True)
    return listed.stdout.rstrip("\0").split("\0")


def go_escape(match):
    escape = match[1]
    if escape in GO_SIMPLE_ESCAPES:
        return GO_SIMPLE_ESCAPES[escape]
    if len(escape) == 1:
        raise ValueError(f"invalid Go string escape {escape!r}")
    if escape.startswith((b"u", b"U")):
        return chr(int(escape[1:], 16)).encode("utf-8")
    if escape.startswith(b"x"):
        return bytes((int(escape[1:], 16),))
    return bytes((int(escape, 8),))


def go_unquote(token):
    """Interpret Go strings like strconv.Unquote, keeping hex and octal escapes as bytes."""
    if token.startswith("`"):
        return token[1:-1].replace("\r", "")
    value = GO_ESCAPE.sub(go_escape, token[1:-1].encode("utf-8"))
    return value.decode("utf-8", errors="surrogateescape")


def fixture_operands(path, source):
    """Find literal fixture paths and directory operands, including paths built from separate components."""
    if path.suffix == ".go":
        for token in GO_TOKENS.findall(source):
            if token.startswith(("//go:embed ", "//go:embed\t")):
                for pattern in GO_EMBED_PATTERNS.findall(token[len("//go:embed"):]):
                    if pattern.startswith(('"', "`")):
                        pattern = go_unquote(pattern)
                    yield pattern.removeprefix("all:")
            elif token.startswith(("//go:generate ", "//go:generate\t")):
                yield from SHELL_WORDS.findall(token)
            elif token.startswith(('"', "`")):
                yield go_unquote(token)
    elif path.suffix == ".py":
        nodes = list(ast.walk(ast.parse(source, filename=str(path))))
        prose = {id(node.value) for node in nodes if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}
        for node in nodes:
            if isinstance(node, ast.Constant) and id(node) not in prose and isinstance(node.value, str):
                yield node.value
    else:
        for line in source.splitlines():
            if not line.lstrip().startswith("#"):
                # The default or alternate is its own word for path matching, up to the closing brace.
                yield from SHELL_WORDS.findall(SHELL_PARAMETER_VALUE.sub(" ", line))


class HeavyShipTree(unittest.TestCase):
    def test_refused_rule_covers_key_suffixes_and_directory_components(self):
        for path in ("case.test.pem", "case.pem.backup", "case.KEY.backup", "inner/.AWS/config",
                     "inner/Secrets/reader.go", ".env-test", "example.tfstate.backup", "ssh/id_ecdsa_sk.pub.bak"):
            with self.subTest(path=path):
                self.assertTrue(refused_path(path))
        for path in ("test/root.crt", "test/signer.pub", "ssh/id_ed25519.pub", "test/secrets", "internal/sealing/key.go"):
            with self.subTest(path=path):
                self.assertFalse(refused_path(path))

    def test_heavy_ships_every_tracked_path(self):
        paths = tracked_paths()
        self.assertIn("go.mod", paths)
        refused = sorted(path for path in paths if refused_path(path))
        self.assertEqual(refused, [], "bin/heavy drops these tracked paths:\n" + "\n".join(refused))

    def test_runtime_fixture_guard_covers_literals_components_and_embed(self):
        examples = (
            ("main.go", 'os.ReadFile("../../tests/fixtures/example")', "../../tests/fixtures/example"),
            ("main.go", 'os.ReadFile(filepath.Join("testdata", name))', "testdata"),
            ("main.go", "//go:embed testdata/*", "testdata/*"),
            ("deploy/app.py", 'data = Path("tests") / "vectors" / name', "vectors"),
            ("deploy/setup.sh", 'cp "$repo/tests/fixtures/file" "$dest"', "$repo/tests/fixtures/file"),
        )
        for path, source, expected in examples:
            with self.subTest(path=path, source=source):
                self.assertIn(expected, [word for word in fixture_operands(Path(path), source) if FIXTURE_PATH.search(word)])
        self.assertEqual(list(fixture_operands(Path("main.go"), "// See testdata/example.")), [])
        self.assertEqual(list(fixture_operands(Path("deploy/app.py"), '"""See tests/vectors/example."""')), [])

    def test_runtime_fixture_guard_catches_standard_source_forms(self):
        fixtures = {
            "cmd/embed.go": "//go:embed all:testdata/*",
            "cmd/quoted_embed.go": '//go:embed "all:testdata/with a space"',
            "cmd/hex.go": r'os.ReadFile("\x74estdata/example")',
            "cmd/octal.go": r'os.ReadFile("tests/fi\170tures/example")',
            "cmd/unicode.go": r'os.ReadFile("tests/\u0076ectors/example")',
            "cmd/long_unicode.go": r'os.ReadFile("tests\U0000002ffixtures/example")',
            "deploy/default.sh": 'cp "${ROOT:-tests/fixtures}/file" "$dest"',
            "deploy/relative_default.sh": 'cp "${ROOT:-testdata}/file" "$dest"',
            "deploy/setup.bash": 'cp "tests/fixtures/file" "$dest"',
            "deploy/source-fragment": 'cp "tests/fixtures/file" "$dest"',
        }
        controls = {
            "cmd/read_test.go": 'os.ReadFile("testdata/example")',
            "cmd/raw.go": r'os.ReadFile(`\x74estdata/example`)',
            "scripts/helper.bash": 'cp "tests/fixtures/file" "$dest"',
            "deploy/README.md": "See tests/fixtures/example.",
        }
        with TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet"], cwd=root, check=True, capture_output=True)
            for name, source in (fixtures | controls).items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source + "\n", encoding="utf-8")
            subprocess.run(["git", "add", "--", *fixtures, *controls], cwd=root, check=True, capture_output=True)
            with mock.patch(f"{__name__}.ROOT", root), self.assertRaises(AssertionError) as refused:
                self.test_production_code_has_no_fixture_paths()
        for name in fixtures:
            with self.subTest(path=name):
                self.assertIn(f"{name}: ", str(refused.exception))
        for name in controls:
            with self.subTest(path=name):
                self.assertNotIn(f"{name}: ", str(refused.exception))

    def test_production_code_has_no_fixture_paths(self):
        offenders = []
        for name in tracked_paths():
            path = Path(name)
            go_source = path.suffix == ".go" and not name.endswith("_test.go")
            deploy_script = path.parts[0] == "deploy" and path.suffix in ("", ".py", ".sh", ".bash")
            if not (go_source or deploy_script):
                continue
            source = (ROOT / path).read_bytes().decode("utf-8")
            offenders.extend(f"{name}: {word!r}" for word in fixture_operands(path, source) if FIXTURE_PATH.search(word))
        self.assertEqual(offenders, [], "Production code refers to fixture paths:\n" + "\n".join(offenders))

    def test_renamed_fixtures_contain_only_public_pem_blocks(self):
        ek = "tests/fixtures/ekchain/"
        pcr = "tests/fixtures/pcr-keys/"
        certificates = [ek + name + ".crt" for name in
                        ("root", "root-other", "ica-2017", "ica-2023", "ica-other", "ek", "ek-other")]
        public_keys = [pcr + f"system-{n}.pub" for n in (1, 2, 3)]
        public_keys += [ek + "swtpm-ek-rsa-spki.pub", "tests/vectors/anchor-policy-ksys.pub"]
        for paths, label in ((certificates, b"CERTIFICATE"), (public_keys, b"PUBLIC KEY")):
            for name in paths:
                with self.subTest(path=name):
                    data = (ROOT / name).read_bytes()
                    self.assertNotRegex(data, rb"-----BEGIN[ \t]+[^\r\n]*PRIVATE KEY(?: BLOCK)?-----")
                    self.assertEqual(re.findall(rb"^-----(?:BEGIN|END) ([A-Z0-9 ]+)-----\r?$", data, re.MULTILINE),
                                     [label, label])
