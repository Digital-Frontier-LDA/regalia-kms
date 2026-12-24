"""The one-node test never writes a file only the product writes (regalia-kms-2kmi).

Its fixture wrote the daemon's etcd state and session key for weeks, so a green run said a single-node host serves while no
host's daemon could write either. e2e/lib/product_files.py names the files and holds the check at run time; this is the check on
the source, on every pull request, with no TPM and no root:

  * Scan reads every e2e/ and tests/ file e2e/one-node.py reaches (test_node_units_filter's walk) and finds each write of a listed
    file: a path is followed through assignments, loops, os.path.basename, the deploy modules' constants (lease.APPLIED_PATH) and
    into a function that writes what it is given. THE OLD FIXTURE'S OWN CODE is planted below and must be found;
  * EXEMPT names the writes that may stay, each with its reason. One that no longer matches a write fails the test, so the list
    only shrinks; and the multi-node writers must refuse, first thing, under the single-node topology;
  * Guard's rules are tried on CPython's real audit events, in a process of its own (an audit hook cannot be taken off).

NOT SEEN by the source check: a name built from data at run time, and what a program given only a directory writes there. The
first is the guard's to refuse; the second is seen by the proof of origin, one-node.py's own checks."""
import ast
import collections
import importlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "lib"))
import product_files  # noqa: E402
import threenode  # noqa: E402
from deploy.baremetal import enrol, etcdconf, lease  # noqa: E402
from tests.etc_writes import OWN_WRITERS, WRITING_FLAGS  # noqa: E402
from tests.test_node_units_filter import reached  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = "e2e/one-node.py"
MULTI_NODE_ONLY = "stands in for the daemon under multi-node only: no three-node scenario runs one"
EXEMPT = {
    ("e2e/lib/threenode.py", "Cluster._state_files"): MULTI_NODE_ONLY,
    ("e2e/lib/threenode.py", "Cluster._write_applied"): MULTI_NODE_ONLY,
    ("e2e/lib/product_files.py", "Guard.live"): "the guard's own positive control: the write it plants is refused",
}
WRITERS = ("_write_as_daemon", "_state_files", "_write_applied", "_state_writer")      # threenode.py's four

Finding = collections.namedtuple("Finding", "file where name how line")
UNKNOWN = "?"
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
RECEIVER_WRITES = {"write_text", "write_bytes", "touch", "symlink_to", "hardlink_to"}
COMMAND_CALLS = {"sh", "run", "Popen", "call", "check_call", "check_output", "system", "in_ns", "as_root", "on_node"}
# deploy's own writing helpers; not a bare .write(), whose argument is the data
HELPERS = OWN_WRITERS - {"write"}


def _own(body):
    """Every node of these statements, the functions and classes among them but nothing inside those."""
    todo = list(body)
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, FUNCTIONS + (ast.ClassDef,)):
            todo += list(ast.iter_child_nodes(node))


def _called(node):
    """The last name of what a call calls: f, x.f, m.x.f."""
    return node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id if isinstance(node.func, ast.Name) else ""


def _module_of(node):
    """The name a call's receiver starts with, for os.x and shutil.x; else ""."""
    value = node.func.value if isinstance(node.func, ast.Attribute) else None
    return value.id if isinstance(value, ast.Name) else ""


class Scan:
    """Every write of a product file in `sources` ({repository path: text})."""

    def __init__(self, sources):
        trees = {rel: ast.parse(text, rel) for rel, text in sources.items()}
        self.modules = {rel: self._imports(tree) for rel, tree in trees.items()}
        self.functions = [n for tree in trees.values() for n in ast.walk(tree) if isinstance(n, FUNCTIONS)]
        self.places = []                              # (file, qualified name, its own nodes, the names it knows)
        for rel, tree in trees.items():
            self._place(rel, "<module>", tree, {}, {})
        self.helpers = collections.defaultdict(set)
        self._find_helpers()

    def _place(self, rel, where, node, outer, attributes):
        """`node` (a module, a class or a function) with what it knows: its own names over `outer`'s, a parameter hiding an
        outer name. A function inside it is a place of its own, which sees these; a class's functions see its self.x."""
        if isinstance(node, FUNCTIONS):
            outer = {name: texts for name, texts in outer.items() if name not in {a.arg for a in ast.walk(node.args) if isinstance(a, ast.arg)}}
            outer.update(attributes)
        own = list(_own(node.body))
        scope = self._names(own, outer, rel)
        self.places.append((rel, where, own, scope))
        prefix = "" if where == "<module>" else where + "."
        if isinstance(node, ast.ClassDef):
            attributes = {}
            for method in [n for n in own if isinstance(n, FUNCTIONS)]:
                for name, texts in self._names(list(ast.walk(method)), outer, rel).items():
                    if name.startswith("self."):
                        attributes.setdefault(name, set()).update(texts)
            scope = outer                                 # a class's own names are not its methods'
        for inner in [n for n in own if isinstance(n, FUNCTIONS + (ast.ClassDef,))]:
            self._place(rel, prefix + inner.name, inner, scope, attributes)

    # ---- the text an expression may have ----

    @staticmethod
    def _imports(tree):
        """{name: the deploy module it is bound to}."""
        bound = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "deploy.baremetal":
                bound.update({a.asname or a.name: importlib.import_module("deploy.baremetal." + a.name) for a in node.names})
        return bound

    def _names(self, nodes, outer, rel):
        """{name: the texts it may hold} given `nodes`, whatever their order: assignments, loop variables and with-targets,
        "self.x" too. Twice over, so that a name assigned from a later one is known."""
        scope = {name: set(texts) for name, texts in outer.items()}

        def bind(target, texts):
            if isinstance(target, (ast.Tuple, ast.List)):
                for element in target.elts:
                    bind(element, texts)
            elif isinstance(target, ast.Starred):
                bind(target.value, texts)
            elif isinstance(target, ast.Name):
                scope.setdefault(target.id, set()).update(texts)
            elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                scope.setdefault("self." + target.attr, set()).update(texts)

        for _ in range(2):
            for node in nodes:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        bind(target, self.texts(node.value, scope, rel))
                elif isinstance(node, (ast.AnnAssign, ast.NamedExpr, ast.AugAssign)) and node.value is not None:
                    bind(node.target, self.texts(node.value, scope, rel))
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    bind(node.target, self.texts(node.iter, scope, rel))
                elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                    bind(node.optional_vars, self.texts(node.context_expr, scope, rel))
        return scope

    def texts(self, node, scope, rel):
        """The texts `node` may have, "?" for a part not known. A container has its elements' texts; so has one of them."""
        def of(n):
            return self.texts(n, scope, rel)

        def joined(parts, by=""):
            out = {""}
            for i, part in enumerate(parts):
                out = {a + (by if i else "") + b for a in out for b in (part or {UNKNOWN})}
                out = set(sorted(out, key=lambda text: (product_files.NAMED.search(text) is None, text))[:64])
            return out
        if isinstance(node, ast.Constant):
            return {node.value} if isinstance(node.value, str) else set()
        if isinstance(node, ast.Name):
            return scope.get(node.id, set())
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return set().union(*[of(e) for e in node.elts]) if node.elts else set()
        if isinstance(node, ast.Dict):
            return set().union(*[of(e) for e in list(node.keys) + node.values if e is not None])
        if isinstance(node, (ast.Subscript, ast.Starred)):
            return of(node.value)
        if isinstance(node, ast.IfExp):
            return of(node.body) | of(node.orelse)
        if isinstance(node, ast.BoolOp):
            return set().union(*[of(v) for v in node.values])
        if isinstance(node, ast.NamedExpr):
            return of(node.value)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name):
                if node.value.id == "self":
                    return scope.get("self." + node.attr, set())
                value = getattr(self.modules[rel].get(node.value.id), node.attr, None)
                return {value} if isinstance(value, str) else {v for v in value if isinstance(v, str)} if isinstance(value, tuple) else set()
            return set()
        if isinstance(node, ast.JoinedStr):
            return joined([of(v.value) if isinstance(v, ast.FormattedValue) else of(v) for v in node.values])
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Div):
                return joined([of(node.left), of(node.right)], "/")
            if isinstance(node.op, ast.Add):
                return joined([of(node.left), of(node.right)])
            if isinstance(node.op, ast.Mod):
                given = [of(v) or {UNKNOWN} for v in (node.right.elts if isinstance(node.right, ast.Tuple) else [node.right])]
                # each argument in turn into each %s: enough to see a name in any place of the format
                return {fmt.replace("%s", value).replace("%d", "0") for fmt in of(node.left) for values in given for value in values}
        if isinstance(node, ast.Call):
            name = _called(node)
            if name == "basename" and node.args:
                return {os.path.basename(text) for text in of(node.args[0])}
            if name == "join" and _module_of(node) in ("path", "posixpath") or ast.unparse(node.func) == "os.path.join":
                return joined([of(a) for a in node.args], "/")
            if name in ("Path", "PurePath", "joinpath"):
                return joined([of(a) for a in node.args], "/")
            if name in ("with_name", "str", "fspath", "stored", "persistent", "abspath", "realpath", "resolve", "sorted", "list", "tuple", "set",
                        "enumerate", "zip", "items", "keys", "values", "encode") and (node.args or isinstance(node.func, ast.Attribute)):
                return set().union(*[of(a) for a in node.args], *([of(node.func.value)] if not node.args else []))
        return set()

    # ---- the calls that write ----

    @staticmethod
    def sinks(call):
        """[(how, the expression naming what is written)] of one call; how "command" when it is a command's words."""
        name, module, args = _called(call), _module_of(call), call.args
        mode = next((k.value for k in call.keywords if k.arg == "mode"), None)

        def writes(m):
            return isinstance(m, ast.Constant) and isinstance(m.value, str) and set(m.value) & set("wax+")
        if module == "os":
            if name == "open" and len(args) > 1:
                flags = {n.attr for n in ast.walk(args[1]) if isinstance(n, ast.Attribute)}
                return [("os.open", args[0])] if flags & WRITING_FLAGS else []
            if name in ("rename", "replace", "link", "symlink", "renames"):
                return [("os." + name, a) for a in args[1:2] + [k.value for k in call.keywords if k.arg == "dst"]]
            if name in ("truncate", "mknod", "mkfifo"):
                return [("os." + name, a) for a in args[:1]]
            if name in ("system", "execv", "execvp", "execve", "posix_spawn", "posix_spawnp"):
                return [("command", a) for a in args[:2]]
            return []
        if module == "shutil":
            return [("shutil." + name, a) for a in args[1:2] + [k.value for k in call.keywords if k.arg == "dst"]] \
                if name in ("copy", "copy2", "copyfile", "copytree", "move") else []
        if name == "open":
            if isinstance(call.func, ast.Name) or module in ("io", "builtins"):
                path = args[:1] or [k.value for k in call.keywords if k.arg == "file"]
                return [("open", p) for p in path] if writes(args[1] if len(args) > 1 else mode) else []
            return [("open", call.func.value)] if writes(args[0] if args else mode) else []
        if name in RECEIVER_WRITES and isinstance(call.func, ast.Attribute):
            return [(name, call.func.value)]
        if name in ("rename", "replace") and isinstance(call.func, ast.Attribute) and len(args) == 1:
            return [(name, args[0])]
        if name in COMMAND_CALLS:
            return [("command", a) for a in args] + [("command", k.value) for k in call.keywords if k.arg == "args"]
        if name in HELPERS:
            return [(name, a) for a in args]
        return []

    @staticmethod
    def _parameters(function):
        return [a.arg for a in function.args.posonlyargs + function.args.args + function.args.kwonlyargs]

    def _given(self, call):
        """[(how, argument)] for a call of a function that writes what it is given."""
        out = []
        for parameters, written in self.helpers.get(_called(call), ()):
            offset = 1 if parameters[:1] in (("self",), ("cls",)) and isinstance(call.func, ast.Attribute) else 0
            out += [("%s()" % _called(call), a) for i, a in enumerate(call.args) if i + offset < len(parameters) and parameters[i + offset] in written]
            out += [("%s()" % _called(call), k.value) for k in call.keywords if k.arg in written]
        return out

    def _find_helpers(self):
        """self.helpers: {name: {(its parameters, those that name a file it writes)}}, until a round finds no more: a helper may
        hand its parameter to another."""
        while True:
            before = {name: set(found) for name, found in self.helpers.items()}
            for function in self.functions:
                parameters = self._parameters(function)
                derived = {p: {p} for p in parameters}               # a local name -> the parameters it is made from
                for _ in range(2):
                    for node in ast.walk(function):
                        if isinstance(node, ast.Assign) and all(isinstance(t, ast.Name) for t in node.targets):
                            made = set().union(*[derived.get(n.id, set()) for n in ast.walk(node.value) if isinstance(n, ast.Name)])
                            for target in node.targets:
                                derived.setdefault(target.id, set()).update(made)
                written = set()
                for call in [n for n in ast.walk(function) if isinstance(n, ast.Call)]:
                    for how, target in self.sinks(call) + self._given(call):
                        if how != "command":
                            written |= set().union(*[derived.get(n.id, set()) for n in ast.walk(target) if isinstance(n, ast.Name)])
                written -= {"self", "cls"}
                if written:
                    known = {w for p, w in self.helpers[function.name] if p == tuple(parameters)}
                    self.helpers[function.name] = {(p, w) for p, w in self.helpers[function.name] if p != tuple(parameters)}
                    self.helpers[function.name].add((tuple(parameters), frozenset(written).union(*known)))
            if {name: set(found) for name, found in self.helpers.items() if found} == {n: f for n, f in before.items() if f}:
                return

    def findings(self):
        found = set()
        for rel, where, nodes, scope in self.places:
            for call in [n for n in nodes if isinstance(n, ast.Call)]:
                for how, target in self.sinks(call) + self._given(call):
                    for name in self._named(how, call, target, scope, rel):
                        found.add(Finding(rel, where, name, how, call.lineno))
        return sorted(found)

    def _named(self, how, call, target, scope, rel):
        texts = self.texts(target, scope, rel)
        if how != "command":
            return {os.path.basename(text) for text in texts} & set(product_files.PRODUCT_FILES)
        first = call.args[0] if call.args else target
        first = first.elts[0] if isinstance(first, (ast.List, ast.Tuple)) and first.elts else first
        if {os.path.basename(text) for text in self.texts(first, scope, rel)} & set(product_files.HARMLESS):
            return set()
        return {name for text in texts for name in product_files.NAMED.findall(text)}


def sources():
    """Every e2e/ and tests/ file the one-node test reaches; deploy/ is the product, whose writes are the point."""
    return {rel: (ROOT / rel).read_text() for rel in sorted(reached(ENTRY)) if rel.startswith(("e2e/", "tests/")) and rel.endswith(".py")}


# e2e/lib/threenode.py's four functions as they were when the fixture hid the defect (1705d08b), whole
OLD_FIXTURE = '''import hashlib, json, os, threading, time
from deploy.baremetal import lease


class Cluster:
    def _write_as_daemon(self, path, doc):
        """`doc` at `path` as the daemon writes it: a temporary file renamed over, the daemon's user's, mode 0644."""
        import pwd
        user = pwd.getpwnam(lease.DAEMON_USER)
        # serialized, each write its own temporary file: _state_writer's thread and the main thread (build, replace)
        # both write applied.json, and one's replace must never pull the other's file away (a review finding on #489)
        with self._state_lock:
            tmp = path.with_name(".%s.%d.tmp" % (path.name, threading.get_ident()))
            tmp.write_text(json.dumps(doc))
            os.chown(tmp, user.pw_uid, user.pw_gid)
            os.chmod(tmp, 0o644)               # 0644 as the KMS daemon writes it: the regalia-sync and regalia-admission units read it as their own users
            os.replace(tmp, path)

    def _state_files(self, n):
        """The node's stand-ins for /run/regalia-state and /run/regalia-kms (bound in its units: properties, as_root),
        the daemon's user's: its session key (one per node, as one daemon start) and its applied etcd revision."""
        import pwd
        user = pwd.getpwnam(lease.DAEMON_USER)
        for d in (n.dir / "run-state", n.dir / "run-kms"):
            d.mkdir(exist_ok=True)
            os.chown(d, user.pw_uid, user.pw_gid)
            os.chmod(d, 0o755)                 # 0755 as regalia-kms.service's RuntimeDirectoryMode=: the regalia-sync and regalia-admission units read them
        key = n.dir / "run-kms" / os.path.basename(lease.SESSION_KEY_PATH)
        if not key.exists():
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            public = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"e2e3 session key " + n.name.encode()).digest()).public_key()
            self._write_as_daemon(key, {"boot_id": lease.this_boot(), "daemon_started": 0, "session_key": public.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()})
        self._write_applied(n)

    def _write_applied(self, n):
        self._write_as_daemon(n.dir / "run-state" / os.path.basename(lease.APPLIED_PATH),
                              {"cluster_id": self.STATE_CLUSTER, "state_epoch": 0, "revision": self.state_revision, "boot_id": lease.this_boot(),
                               "boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)})

    def _state_writer(self):
        """The daemon's etcd watch stand-in: every node's applied.json rewritten every 3 s, so it is never older than a
        renewal interval (lease.read_applied refuses past 10 s). A node whose stand-ins are not made yet is skipped."""
        while not self.stop_threads:
            for n in list(self.nodes.values()):
                if (n.dir / "run-state").is_dir():
                    try:
                        self._write_applied(n)
                    except OSError:
                        pass
            time.sleep(3)
'''

PLANTED = {
    "write_text on a joined path": 'import pathlib\ndef f(d):\n    (pathlib.Path(d) / "applied.json").write_text("{}")\n',
    "open for writing, the name from a constant": 'from deploy.baremetal import lease\ndef f():\n    open(lease.APPLIED_PATH, "w").close()\n',
    "open by mode=": 'def f(d):\n    open(d + "/peer.crt", mode="a")\n',
    "os.open with a writing flag": 'import os\ndef f(d):\n    os.open(os.path.join(d, "session-key.json"), os.O_WRONLY | os.O_CREAT)\n',
    "os.replace onto it": 'import os\ndef f(d):\n    os.replace(d + "/x.tmp", "%s/%s" % (d, "etcd.conf.yml"))\n',
    "Path.rename onto it": 'def f(p):\n    p.rename(p.parent / "peers.pem")\n',
    "shutil.copy onto it": 'import shutil\ndef f(d):\n    shutil.copy("/x", f"{d}/regalia-etcd-peer.key")\n',
    "a loop over the names": 'def f(d):\n    for name in ("applied.json", "x"):\n        (d / name).write_bytes(b"")\n',
    "a command": 'def f(d, sh):\n    sh("install", "-m", "0644", "/x", d + "/etcd.conf.yml")\n',
    "a shell line": 'import os\ndef f():\n    os.system("echo {} > /run/regalia-state/applied.json")\n',
    "through two helpers": 'def g(path, text):\n    path.write_text(text)\ndef h(where, name):\n    g(where / name, "")\n'
                           'def f(d):\n    h(d, "peer.crt")\n',
    "at module level": 'open("/run/regalia-state/applied.json", "w")\n',
    "a method kept on self": 'class C:\n    def a(self, d):\n        self.p = d / "applied.json"\n        self.p.write_text("")\n',
}
CLEAN = {
    "a read": 'import json\nfrom deploy.baremetal import lease\ndef f():\n    return json.load(open(lease.APPLIED_PATH))\n',
    "a removal": 'import os, shutil\ndef f(d):\n    os.unlink(d + "/applied.json")\n    (d / "peer.crt").unlink()\n    shutil.rmtree(d)\n',
    "a read by command": 'def f(sh):\n    sh("cat", "/run/regalia-state/applied.json")\n',
    "named in what is written elsewhere": 'def f(p):\n    (p / "drop-in.conf").write_text("ConditionPathExists=/etc/regalia/etcd.conf.yml")\n',
    "a copy from it": 'import shutil\ndef f(d):\n    shutil.copy(d + "/peer.crt", d + "/kept")\n',
    "another file of a like name": 'def f(d):\n    (d / "my-applied.json").write_text("")\n    (d / ".applied.json.123").write_text("")\n',
}


class TheSource(unittest.TestCase):
    def test_the_one_node_test_writes_none_of_the_product_s_files(self):
        found = Scan(sources()).findings()
        for finding in found:
            if (finding.file, finding.where) not in EXEMPT:
                with self.subTest(finding=finding):
                    self.fail("%s:%d (%s) writes %s (%s): only the product writes it, so that the test shows what a host does "
                              "(regalia-kms-2kmi)" % (finding.file, finding.line, finding.where, finding.name, finding.how))
        # an exemption no write needs any more is taken out, not kept for the next one
        self.assertEqual(set(EXEMPT) - {(f.file, f.where) for f in found}, set())

    def test_the_scan_reads_the_test_its_fixture_and_the_guard(self):
        self.assertLessEqual({ENTRY, "e2e/lib/threenode.py", "e2e/lib/product_files.py"}, set(sources()))

    def test_the_old_fixture_s_own_code_is_found(self):
        found = {(f.where, f.name) for f in Scan({"e2e/lib/threenode.py": OLD_FIXTURE}).findings()}
        self.assertEqual(found, {("Cluster._state_files", "session-key.json"), ("Cluster._write_applied", "applied.json")})

    def test_each_way_to_write_one_is_found(self):
        for label, text in PLANTED.items():
            with self.subTest(label):
                self.assertTrue(Scan({"planted.py": text}).findings(), text)

    def test_what_does_not_write_one_is_not(self):
        for label, text in CLEAN.items():
            with self.subTest(label):
                self.assertEqual(Scan({"clean.py": text}).findings(), [])


class TheFixture(unittest.TestCase):
    """The four writers of e2e/lib/threenode.py under each topology."""

    def test_each_refuses_first_thing_under_single_node(self):
        cluster = object.__new__(threenode.Cluster)
        cluster.single = True
        for name, args in zip(WRITERS, (("/nonexistent/x", {}), (None,), (None,), ())):
            with self.subTest(name), self.assertRaisesRegex(RuntimeError, "only the KMS daemon does"):
                getattr(cluster, name)(*args)

    def test_single_node_units_see_the_host_s_own_directories(self):
        """Nothing is bound over /run/regalia-state and /run/regalia-kms: what a's services read is what the daemon's unit made."""
        node = threenode.NodeHere(pathlib.Path("/w"), "a", 1)
        cluster = object.__new__(threenode.Cluster)
        for single, want in ((True, 0), (False, 2)):
            cluster.single = single
            with self.subTest(single=single):
                self.assertEqual(len(cluster._state_binds(node)), want)

    def test_the_guard_s_names_are_the_product_s_own(self):
        """The list is typed in product_files.py, which imports nothing of the product: held here to the paths it uses."""
        self.assertEqual(set(product_files.STATE_FILES), {os.path.basename(lease.APPLIED_PATH), os.path.basename(lease.SESSION_KEY_PATH)})
        self.assertEqual(set(product_files.ENROLMENT_FILES), {
            os.path.basename(etcdconf.CONFIG_PATH), os.path.basename(enrol.ETCD_PEER_CREDENTIAL), "peer.crt", "peers.pem"})


# run in a process of its own, with a directory: every operation, and whether the guard refused it
AUDITED = r'''
import json, os, pathlib, shutil, subprocess, sys, threading
import product_files
d = pathlib.Path(sys.argv[1])
(d / "x").write_text("x")
(d / "sub").mkdir()
(d / "sub" / "applied.json").write_text("{}")          # before the guard: what a test may read and remove


def enrolment(act):
    return act()


guard = product_files.Guard(enrolment).install()
said = {}


def attempt(label, act):
    before = len(guard.refused)
    try:
        act()
        raised = False
    except product_files.ProductFileWritten:
        raised = True
    except OSError as error:
        raised = "OSError %s" % error
    said[label] = [raised, len(guard.refused) - before]


def threaded():
    caught = []

    def body():
        try:
            (d / "applied.json").write_text("")
        except product_files.ProductFileWritten as refused:
            caught.append(refused)
    t = threading.Thread(target=body)
    t.start()
    t.join()
    if caught:
        raise caught[0]


attempt("write_text", lambda: (d / "applied.json").write_text(""))
attempt("open w", lambda: open(d / "session-key.json", "w"))
attempt("open r+", lambda: open(d / "sub" / "applied.json", "r+"))
attempt("os.open", lambda: os.open(d / "etcd.conf.yml", os.O_WRONLY | os.O_CREAT))
attempt("os.replace", lambda: os.replace(d / "x", d / "applied.json"))
attempt("os.rename", lambda: os.rename(d / "x", d / "applied.json"))
attempt("os.link", lambda: os.link(d / "x", d / "peer.crt"))
attempt("os.symlink", lambda: os.symlink(d / "x", d / "peers.pem"))
attempt("os.truncate", lambda: os.truncate(d / "sub" / "applied.json", 0))
attempt("shutil.copy", lambda: shutil.copy(d / "x", d / "applied.json"))
attempt("a command", lambda: subprocess.run(["cp", str(d / "x"), str(d / "applied.json")]))
attempt("a shell line", lambda: subprocess.run("echo > %s" % (d / "applied.json"), shell=True))
attempt("os.system", lambda: os.system("echo > %s" % (d / "applied.json")))
attempt("os.posix_spawn", lambda: os.posix_spawn("/bin/cp", ["cp", str(d / "x"), str(d / "applied.json")], {}))
attempt("a thread", threaded)
attempt("enrolment: applied.json", lambda: enrolment(lambda: (d / "applied.json").write_text("")))
attempt("enrolment: a command", lambda: enrolment(lambda: subprocess.run(["cp", str(d / "x"), str(d / "peer.crt")])))
attempt("after enrolment", lambda: (d / "peer.crt").write_text(""))
attempt("ok: live", lambda: guard.live(str(d)) or 1 / 0)
attempt("ok: enrolment: peer.crt", lambda: enrolment(lambda: (d / "peer.crt").write_text("")))
attempt("ok: enrolment: renamed", lambda: enrolment(lambda: os.replace(d / "peer.crt", d / "etcd.conf.yml")))
attempt("ok: read", lambda: (d / "sub" / "applied.json").read_text())
attempt("ok: os.open read", lambda: os.close(os.open(d / "sub" / "applied.json", os.O_RDONLY)))
attempt("ok: cat", lambda: subprocess.run(["cat", str(d / "sub" / "applied.json")], check=True, capture_output=True))
attempt("ok: another name", lambda: (d / ".applied.json.123").write_text(""))
attempt("ok: unlink", lambda: os.unlink(d / "sub" / "applied.json"))
attempt("ok: rmtree", lambda: shutil.rmtree(d / "sub"))
print(json.dumps(said))
'''


class TheGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            done = subprocess.run([sys.executable, "-c", textwrap.dedent(AUDITED), d], capture_output=True, text=True, timeout=60,
                                  env=dict(os.environ, PYTHONPATH=str(ROOT / "e2e" / "lib")))
        if done.returncode != 0:
            raise AssertionError(done.stderr[-2000:])
        cls.said = json.loads(done.stdout.splitlines()[-1])

    def test_each_write_is_refused_and_kept(self):
        refused = {label: got for label, got in self.said.items() if not label.startswith("ok: ")}
        self.assertGreaterEqual(len(refused), 18)
        for label, (raised, kept) in refused.items():
            with self.subTest(label):
                self.assertIs(raised, True)
                self.assertEqual(kept, 1)

    def test_a_read_a_removal_and_enrolment_s_own_write_are_not(self):
        allowed = {label: got for label, got in self.said.items() if label.startswith("ok: ")}
        self.assertGreaterEqual(len(allowed), 9)
        for label, got in allowed.items():
            with self.subTest(label):
                self.assertEqual(got, [False, 0])

    def test_without_an_enrolment_function_nothing_is_let_through(self):
        guard = product_files.Guard(None)
        with self.assertRaises(product_files.ProductFileWritten):
            guard.judge("open", ("/x/peer.crt", "w", 0))
        self.assertEqual(guard.refused, ["peer.crt by open"])


if __name__ == "__main__":
    unittest.main()
