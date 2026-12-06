"""Keep the tracked tree shippable and test fixtures out of runtime code."""

import ast
from pathlib import Path
import re
import subprocess
import unittest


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
GO_TOKENS = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])*\'')
SHELL_WORDS = re.compile(r"""[^\s"'`=;|&<>()]+""")


def tracked_paths():
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True)
    return listed.stdout.rstrip("\0").split("\0")


def fixture_operands(path, source):
    """Find literal fixture paths and directory operands, including paths built from separate components."""
    if path.suffix == ".go":
        for token in GO_TOKENS.findall(source):
            if token.startswith(("//go:embed ", "//go:embed\t", "//go:generate ", "//go:generate\t")):
                yield from SHELL_WORDS.findall(token)
            elif token.startswith(('"', "`")):
                yield token[1:-1]
    elif path.suffix == ".py":
        nodes = list(ast.walk(ast.parse(source, filename=str(path))))
        prose = {id(node.value) for node in nodes if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}
        for node in nodes:
            if isinstance(node, ast.Constant) and id(node) not in prose and isinstance(node.value, str):
                yield node.value
    else:
        for line in source.splitlines():
            if not line.lstrip().startswith("#"):
                yield from SHELL_WORDS.findall(line)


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

    def test_production_code_has_no_fixture_paths(self):
        offenders = []
        for name in tracked_paths():
            path = Path(name)
            if path.suffix == ".go" and not name.endswith("_test.go"):
                source = (ROOT / path).read_text(encoding="utf-8")
            elif path.parts[0] == "deploy" and path.suffix in ("", ".py", ".sh"):
                source = (ROOT / path).read_text(encoding="utf-8")
                if not path.suffix and not source.startswith("#!"):
                    continue
            else:
                continue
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
