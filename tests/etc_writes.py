"""Find every WRITE to one of this host's own /etc paths in deploy/ and the units (#61, the dm-verity design).

On a verity-/usr host / is a tmpfs and /etc is made from the image at every boot: a file written under /etc is gone
at the next boot. This host's own files live on /var, their /etc names are links made by
units/00-regalia-etc.tmpfiles.conf, and a writer must write the /var name (deploy/baremetal/hostpaths.persistent). The
per-host /etc paths are hostpaths.PER_HOST (held equal to image/etc-inventory.txt by test_baremetal_etc_inventory).

WHAT COUNTS AS A WRITE, by kind of file:
  Python   a call that writes, makes, moves or removes a file (open() with a writing mode, os.open() with a writing
           flag, os.mkdir/rename/replace/link/symlink/unlink/chmod/..., shutil.copy*/move/rmtree (a copy READS its
           source, it writes its destination), Path.write_*,
           the deploy package's own writers: _install, _write_private, _atomic_json, wg_key, _ensure_trusted_dir,
           and any `.write(path, ...)`), or an argv list whose command writes (cp, mv, install, tee, ...), whose
           path argument RESOLVES to a per-host /etc path: a literal, a module constant (this module's or another
           deploy module's), a parameter's default, a local assignment, +, %, f-strings and os.path.join of those.
           A value only partly known (CONFIG_DIR + name) counts when its known prefix is already inside a per-host
           directory. hostpaths.persistent(x) is the /var name, never a finding.
  shell    a redirection (>, >>, &>) found OUTSIDE quotes (one in quoted data is data), or a writing command (cp, mv,
           install, ln, mkdir, mktemp, tee, touch, rm, chmod, chown, truncate, systemd-creds, ssh-keygen) with an
           argument that expands to a per-host /etc path, through the file's own assignments and ${VAR:-default}.
           A copy READS its source: cp and install write their DESTINATION
  units    ReadWritePaths=, BindPaths=, ConfigurationDirectory= naming a per-host /etc path, and the Exec*= command
           lines read as shell (sh -c bodies included)
  tmpfiles any line on a per-host /etc path, except 00-regalia-etc.conf's L/L+ line linking it to its /var name
AND ANY WRITE UNDER /etc/systemd/system (regalia-kms-r1s.8), by the same rules, and a `systemctl` that writes there
(enable, disable, mask, link, preset, edit, set-property, revert, add-wants, set-default, ... without --runtime or a
--root= that names another tree; --root=/ is this host's own root), its arguments expanded through the file's own
assignments (regalia-kms-r1s.11): PID 1 loads units while /etc is empty, so a link or drop-in there is never seen and
is gone at the next boot.
What a host starts is the image's, under /usr (image/units-enabled.txt [per-host], gated on per-host files).
NOT SEEN (a limitation, stated): a path built at run time from data (node.json's "site" is a value read from a file;
enrol._install guards that one itself, by writing only hostpaths' /var names); prose procedures in the .md files
(image/etc-inventory.txt lists the operator's writes)."""

from __future__ import annotations

import ast
import collections
import functools
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))

from source_lexing import shell_code  # noqa: E402
from deploy.baremetal import hostpaths  # noqa: E402

DEPLOY = ROOT / "deploy"
UNIT_DIRS = (DEPLOY / "baremetal" / "units", DEPLOY / "systemd", DEPLOY / "baremetal" / "initrd")
LINKS = "00-regalia-etc.tmpfiles.conf"

Finding = collections.namedtuple("Finding", "file line path entry how")

UNKNOWN = None   # a segment of a value not known statically
CAPPED = object()  # sentinel segment when a Python value product exceeds its cap (fail-safe)


# /etc/systemd/system (regalia-kms-r1s.8): PID 1 loads units while /etc is still EMPTY (a tmpfs, made from the image
# later), so a unit, a link or a drop-in written there is never seen at unit load and is gone at the next boot. What a
# host starts is the image's, under /usr (image/units-enabled.txt, [per-host] gated on per-host files); deploy code
# writes nothing there. Refused like a per-host path, with its own reason (describe).
SYSTEMD_ETC = "/etc/systemd/system"
# systemctl verbs that write /etc/systemd/system (links, masks, drop-ins, presets, the default target) unless given
# --runtime (/run) or a --root=/--image= that names ANOTHER tree (as build-rootfs.sh's chroot preset pass). --root=/ is
# THIS host's own root (regalia-kms-r1s.10), so a systemctl with it writes THIS host's /etc/systemd/system
SYSTEMCTL_WRITES = frozenset(("enable", "disable", "reenable", "mask", "unmask", "link", "preset", "preset-all", "edit",
                              "set-property", "revert", "add-wants", "add-requires", "set-default"))


def per_host(text, complete):
    """The PER_HOST entry a resolved value writes to (or SYSTEMD_ETC), or None. A partial value counts only if its known
    prefix is already strictly inside a per-host DIRECTORY (CONFIG_DIR + name), never a mere prefix of a name."""
    if not text.startswith("/etc"):
        return None
    if complete:
        path = os.path.normpath(text) if text.startswith("/etc/") else text
        if path == SYSTEMD_ETC or path.startswith(SYSTEMD_ETC + "/"):
            return SYSTEMD_ETC
        return hostpaths.covering(path)
    for entry in tuple(hostpaths.PER_HOST) + (SYSTEMD_ETC,):
        if text.startswith(entry + "/"):
            return entry
    return None


def systemctl_writes(words):
    """The verb, when a systemctl command line (its arguments, literal words or None) writes /etc/systemd/system.

    --runtime writes to /run and --image= names another image, so neither writes here; but --root=/ is THIS host's
    own root (regalia-kms-r1s.10), so a systemctl with it writes THIS host's /etc/systemd/system. Option parsing
    stops at -- (regalia-kms-wrsh): words after -- are operands, never --runtime/--root/--image. A bare --root/--image
    followed by a run of consecutive Nones (regalia-kms-wrsh.9) is judged in the original reading plus per-option
    one-word and whole-run drops and one combined reading dropping every such run at once, because unquoted unset/empty
    shell expansions may supply NO word so the following non-None word becomes the option's value (e.g. --runtime or
    --root=/). No partial drops are needed: a partial drop that leaves at least one None after the option is judged
    exactly like the original reading (the first remaining None is still the option's value, and any further None is
    never an option, a value, or the verb), so it can add nothing. A None may instead be exactly one word (a quoted
    unknown in shell, and every non-literal element in the Python-argv path), where the extra readings can only
    over-report (fail-safe); any reading writing wins."""
    readings, runs = [words], []
    for i, w in enumerate(words):
        if w in ("--root", "--image") and i + 1 < len(words) and words[i + 1] is None:
            end = i + 1
            while end < len(words) and words[end] is None:
                end += 1
            runs.append((i + 1, end))
            readings.append(words[:i + 1] + words[i + 2:])    # one-word drop (legacy)
            if end > i + 2:
                readings.append(words[:i + 1] + words[end:])  # whole-run drop
    if len(runs) > 1:
        # runs are sorted and disjoint by construction (a run holds only Nones, so it never contains an option)
        combined, pos = [], 0
        for start, end in runs:
            combined.extend(words[pos:start])
            pos = end
        combined.extend(words[pos:])
        readings.append(combined)
    for reading in readings:
        verb = _systemctl_write_verb(reading)
        if verb is not None:
            return verb
    if len(runs) >= 3:
        if len(runs) <= 8:
            for mask in range(1, (1 << len(runs)) - 1):
                if mask & (mask - 1) == 0:
                    continue
                subset, pos = [], 0
                for bit, (start, end) in enumerate(runs):
                    if mask & (1 << bit):
                        subset.extend(words[pos:start])
                        pos = end
                subset.extend(words[pos:])
                verb = _systemctl_write_verb(subset)
                if verb is not None:
                    return verb
        elif any(w in SYSTEMCTL_WRITES for w in words):
            return "(unparsed)"
    return None


def _systemctl_write_verb(words):
    """The verb, when this reading of the words (a bare --root/--image's next word, a None value, kept as its value)
    writes /etc/systemd/system: --runtime writes to /run and --image= names another image, so neither writes here;
    but --root=/ is THIS host's own root (regalia-kms-r1s.10), so a systemctl with it writes THIS host's
    /etc/systemd/system. Option parsing stops at -- (regalia-kms-wrsh): words after -- are operands, never
    --runtime/--root/--image."""
    # the words with None kept: --root/--image pair with the word that FOLLOWS them, and a None value (a variable,
    # not known statically) is still that option's value -- it must not fall off so the option's value shifts onto
    # the verb's index (regalia-kms-r1s.10)
    root, seen, values = None, False, set()
    for i, w in enumerate(words):
        if i in values:
            continue
        if w == "--":
            break
        if w == "--runtime":
            return None
        if w in ("--root", "--image"):
            if i + 1 < len(words):
                values.add(i + 1)                     # the option's value is not the verb
            if w == "--image":
                return None
            root = words[i + 1] if i + 1 < len(words) else ""
            seen = True
        elif w is not None and w.startswith("--root="):
            root = w[len("--root="):]
            seen = True
        elif w is not None and w.startswith("--image="):
            return None
    if seen and not _is_this_host_root(root):
        return None                                  # another tree (--root=/mnt): not this host's /etc/systemd/system
    verb = None
    for i, w in enumerate(words):
        if i in values or w is None:
            continue
        if w == "--":
            verb = next((x for x in words[i + 1:] if x is not None), None)
            break
        if not w.startswith("-"):
            verb = w
            break
    return verb if verb in SYSTEMCTL_WRITES else None


def _is_this_host_root(value):
    """Whether a --root value names THIS host's own root: "/", an empty value, or an equivalent spelling of it
    ("//", "///", "/.", "/a/.."), or a value not known statically (None: not provably another tree, so it counts --
    the scanner stays fail-safe, never misses a write). A real other directory (/mnt) is another tree, whose
    /etc/systemd/system is not this host's."""
    if value is None:
        return True
    v = value.strip()
    if v == "" or set(v) <= {"/", "."}:
        return True                                  # no path component: a spelling of the root (/, //, ///, /., ./)
    return os.path.normpath(v) in ("/", "//")


# ------------------------------------------------------------------------------------------------ Python


def _segments_text(segments):
    """(the known prefix, complete?)"""
    out = []
    for s in segments:
        if s is UNKNOWN or s is CAPPED:
            return "".join(out), False
        out.append(s)
    return "".join(out), True


class Resolver:
    """Static values of str expressions: a value is a set of segment tuples (several assignments, several values)."""

    def __init__(self, modules):
        self.modules = modules        # {module name: {CONST: values}}

    def values(self, node, scope, depth=0):
        if depth > 12:
            return {(UNKNOWN,)}
        v = lambda n: self.values(n, scope, depth + 1)          # noqa: E731
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {(node.value,)}
        if isinstance(node, ast.Name):
            return scope.get(node.id) or {(UNKNOWN,)}
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = scope.get(("module", node.value.id))
            if module is not None and node.attr in self.modules.get(module, {}):
                return self.modules[module][node.attr]
            return {(UNKNOWN,)}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return {a + b for a in v(node.left) for b in v(node.right)}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            args = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
            combos, capped = _product([v(a) for a in args])
            results = set()
            for fmt in v(node.left):
                for values in combos:
                    results.add(_percent(fmt, values))
            if capped:
                results.add((CAPPED,))
            return results
        if isinstance(node, ast.JoinedStr):
            parts = []
            for part in node.values:
                parts.append(v(part.value) if isinstance(part, ast.FormattedValue) else v(part))
            combos, capped = _product(parts)
            results = {sum(combo, ()) for combo in combos}
            if capped:
                results.add((CAPPED,))
            return results
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in ("hostpaths.persistent", "persistent", "stored", "enrol.stored"):
                # the /var name: whatever it was, it is not an /etc path any more
                return {("/var/(persistent)",)}
            if name in ("os.path.join", "posixpath.join") and node.args:
                combos, capped = _product([v(a) for a in node.args])
                results = set()
                for combo in combos:
                    joined = ()
                    for i, seg in enumerate(combo):
                        joined = seg if i == 0 or (seg and seg[0] is not UNKNOWN and seg[0] is not CAPPED and str(seg[0]).startswith("/")) else joined + ("/",) + seg
                    results.add(joined)
                if capped:
                    results.add((CAPPED,))
                return results
            if name in ("str", "os.fspath") and node.args:
                return v(node.args[0])
            if name in ("Path", "pathlib.Path", "PurePath") and node.args:
                return self.values(ast.Call(func=ast.Name(id="os.path.join"), args=node.args, keywords=[]), scope, depth + 1) \
                    if len(node.args) > 1 else v(node.args[0])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):         # Path / "x"
            return {a + ("/",) + b for a in v(node.left) for b in v(node.right)}
        if isinstance(node, ast.IfExp):
            return v(node.body) | v(node.orelse)
        if isinstance(node, ast.BoolOp):
            out = set()
            for value in node.values:
                out |= v(value)
            return out
        return {(UNKNOWN,)}


def _product(lists):
    combos = [()]
    capped = False
    for options in lists:
        opts = list(options)
        if len(opts) > 8:
            capped = True
            opts = opts[:8]
        if len(combos) * len(opts) > 64:
            capped = True
        combos = [c + (o,) for c in combos for o in opts][:64]
    return combos, capped


def _percent(fmt, values):
    out, args = [], list(values)
    text_parts = []
    for seg in fmt:
        if seg is UNKNOWN or seg is CAPPED:
            return tuple(out) + (seg,)
        text_parts.append(seg)
    pieces = re.split(r"(%[-#0 +]*\d*(?:\.\d+)?[sdrxi%])", "".join(text_parts))
    for piece in pieces:
        if re.fullmatch(r"%[-#0 +]*\d*(?:\.\d+)?[sdrxi%]", piece or "x"):
            if piece == "%%":
                out.append("%")
            elif args:
                out.extend(args.pop(0))
            else:
                out.append(UNKNOWN)
        elif piece:
            out.append(piece)
    return tuple(out)


def _call_name(node):
    f = node.func
    parts = []
    while isinstance(f, ast.Attribute):
        parts.append(f.attr)
        f = f.value
    if isinstance(f, ast.Name):
        parts.append(f.id)
    elif parts:
        parts.append("?")
    return ".".join(reversed(parts))


OS_WRITES = {"mkdir", "makedirs", "rename", "renames", "replace", "link", "symlink", "unlink", "remove", "rmdir",
             "removedirs", "chmod", "chown", "lchown", "mknod", "mkfifo", "truncate", "utime"}
SHUTIL_WRITES = {"copy", "copy2", "copyfile", "copytree", "move", "rmtree", "copymode", "copystat"}
# a copy READS its source and writes its destination (regalia-kms-r1s.7); a move writes both, rmtree the tree it names
SHUTIL_COPIES = {"copy", "copy2", "copyfile", "copytree", "copymode", "copystat"}
PATH_WRITES = {"write_text", "write_bytes", "touch", "symlink_to", "hardlink_to"}
OWN_WRITERS = {"_install", "_write_private", "_atomic_json", "_atomic_write", "atomic_write", "wg_key",
               "_ensure_trusted_dir", "_safe_directory", "write"}
WRITING_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}
SHELL_WRITERS = {"cp", "mv", "install", "ln", "mkdir", "mktemp", "tee", "touch", "rm", "chmod", "chown", "truncate",
                 "systemd-creds", "ssh-keygen", "rsync", "dd", "sed", "find"}
# a copy READS its source and writes its destination (regalia-kms-r1s.7); a move writes both
COPY_COMMANDS = {"cp", "install"}


def _writes(node, modules=frozenset()):
    """How this call writes, or None: (how, [the argument nodes that name the written path]). modules: the names the
    file binds by `import` (a module's open is not a path's)."""
    name = _call_name(node)
    last = name.rsplit(".", 1)[-1]
    args = list(node.args) + [k.value for k in node.keywords if k.arg not in ("data", "text", "content", "encoding", "mode")]
    if name in ("open", "io.open", "builtins.open", "os.fdopen") or (last == "open" and name.endswith("Path.open")):
        mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and set(mode.value) & set("wax+"):
            # the file positionally, or as file= (open(file="/etc/...", mode="w"): #723 review)
            return "open(..., %r)" % mode.value, node.args[:1] or [k.value for k in node.keywords if k.arg == "file"]
        return None
    if name == "os.open":
        flags = node.args[1] if len(node.args) > 1 else None
        names = {n.attr for n in ast.walk(flags) if isinstance(n, ast.Attribute)} if flags is not None else set()
        return ("os.open(%s)" % "|".join(sorted(names & WRITING_FLAGS)), node.args[:1]) if names & WRITING_FLAGS else None
    if last == "open" and isinstance(node.func, ast.Attribute):
        root = node.func.value
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name) and root.id in modules:
            # a MODULE's open, a name this file imports (gzip.open, lzma.open, tarfile.open, codecs.open, as aliased):
            # the file first, the mode second (#723 review: gzip.open's filename was read as a mode)
            mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and set(mode.value.split(":")[0]) & set("wax+"):
                return "%s(..., %r)" % (name, mode.value), \
                    node.args[:1] or [k.value for k in node.keywords if k.arg in ("filename", "file", "name")]
            return None
        # a method open on a path: Path("/etc/...").open("w"), p.open(mode="w") (#723 review). The receiver is the
        # path, the mode its first argument
        mode = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "mode"), None)
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and set(mode.value) & set("wax+"):
            return "%s(%r)" % (name, mode.value), [node.func.value]
        return None
    if name.startswith("os.") and last in OS_WRITES:
        return name, args
    if name.startswith("shutil.") and last in SHUTIL_WRITES:
        if last in SHUTIL_COPIES:
            return name, _copy_destination(node)     # a copy READS its source: it writes its destination
        return name, args
    if last in PATH_WRITES or (last in ("mkdir", "unlink", "rename", "replace", "chmod", "rmdir") and not name.startswith("os.")):
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        return (name, [receiver] + args) if receiver is not None else None
    if last in OWN_WRITERS:
        if last == "write":                       # host.write(path, text): the path only, never the data
            return (name, node.args[:1]) if node.args else None
        return name, args
    return None


def _copy_destination(node):
    """The node(s) naming where a copy writes: its destination, never its source (a copy READS its source, so a copy
    of a per-host /etc file to /tmp is not a write to it). The destination is the SECOND positional argument when
    there are at least two (shutil.copytree(src, dst, symlinks=...) takes dst positionally, so the LAST argument can
    be a flag, regalia-kms-r1s.7). If a starred argument (*args) appears at or before the destination position,
    positions after it are unknown, so every argument from the starred one onward is judged."""
    for keyword in node.keywords:
        if keyword.arg == "dst":
            return [keyword.value]
    for i, arg in enumerate(node.args[:2]):
        if isinstance(arg, ast.Starred):
            return list(node.args[i:])
    return [node.args[1]] if len(node.args) >= 2 else ([node.args[0]] if node.args else [])


def _argv_writes(node):
    """An argv literal ([cmd, ...]) whose command writes: (how, the argument nodes); a sh -c body: (how, None, text)."""
    if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
        return None
    first = node.elts[0]
    if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
        return None
    command = os.path.basename(first.value)
    words = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in node.elts[1:]]
    if command == "systemctl":
        verb = systemctl_writes(words)
        return ("argv systemctl %s" % verb, [ast.Constant(SYSTEMD_ETC)]) if verb else None
    if command in SHELL_WRITERS:
        written = _written_args(command, words)
        return ("argv %s" % command, [node.elts[1 + i] for i in written]) if written else None
    return None


def _written_args(command, words):
    """The indices (into words, the arguments) a writing command writes; words: str, or None where not literal."""
    if command == "systemd-creds":          # only `encrypt` writes, its last argument (decrypt's output is ours to judge too)
        if "encrypt" in words or "decrypt" in words:
            return [len(words) - 1] if words and words[-1] != "/dev/null" and words[-1] != "-" else []
        return []
    if command == "sed":                    # only in place
        return [i for i, w in enumerate(words) if w is None or not w.startswith("-")] if any(
            w and (w == "-i" or w.startswith("-i") or w == "--in-place") for w in words) else []
    if command == "find":                   # only -delete writes, on its starting-point paths (regalia-kms-jm0l)
        if "-delete" not in words:
            return []
        paths = []
        for i, w in enumerate(words):
            if not paths and w in ("-H", "-L", "-P"):
                continue
            if w is not None and (w.startswith("-") or w in ("(", ")", "!", ",")):
                break
            paths.append(i)
        return paths
    if command in COPY_COMMANDS:            # a copy READS its source: it writes its destination (regalia-kms-r1s.7)
        return _copy_written(command, words)
    return [i for i, w in enumerate(words) if w is None or not w.startswith("-") or "/" in w]


# options that carry a VALUE (not a path) in the next word: the value is not an operand. GNU coreutils install: -m/--mode,
# -g/--group, -o/--owner, -S/--suffix, --strip-program; cp: -S/--suffix, --sparse, --no-preserve (--backup, --preserve,
# --reflink, --update and --context take theirs only attached, with "="). -p (--preserve-timestamps), -s (--strip),
# -D, -C, -v, -b and cp's --strip-trailing-slashes are FLAGS: the word after one is an operand (regalia-kms-r1s.7)
INSTALL_VALUE_OPTIONS = frozenset(("-m", "--mode", "-g", "--group", "-o", "--owner", "-S", "--suffix", "--strip-program"))
CP_VALUE_OPTIONS = frozenset(("-S", "--suffix", "--sparse", "--no-preserve"))
# unambiguous GNU long-option (min_prefix, full_option) pairs taking a separate value (regalia-kms-wrsh)
INSTALL_VALUE_LONG = (("--m", "--mode"), ("--g", "--group"), ("--o", "--owner"), ("--su", "--suffix"), ("--strip-", "--strip-program"))
CP_VALUE_LONG = (("--su", "--suffix"), ("--sp", "--sparse"), ("--no-p", "--no-preserve"))
# the short options whose value is the rest of the cluster or the next word (-t is read on its own: it names the target)
INSTALL_SHORT_VALUES, CP_SHORT_VALUES = "mgoS", "S"


def _is_target_directory_option(opt):
    """Any unambiguous GNU prefix of --target-directory (--t .. --target-directory); both cp and install have no
    other --t* long option (regalia-kms-r1s.7)."""
    return len(opt) >= 3 and "--target-directory".startswith(opt)


def _is_value_long_option(opt, prefixes):
    """Whether opt is an exact or unambiguous abbreviated GNU long option taking a separate value (regalia-kms-wrsh)."""
    return "=" not in opt and any(opt.startswith(p) and full.startswith(opt) for p, full in prefixes)


def _copy_written_pass(command, words, stop_at_amp=False, posix=False):
    value_options = INSTALL_VALUE_OPTIONS if command == "install" else CP_VALUE_OPTIONS
    value_long = INSTALL_VALUE_LONG if command == "install" else CP_VALUE_LONG
    short_values = INSTALL_SHORT_VALUES if command == "install" else CP_SHORT_VALUES
    directory = False
    target = []
    operands = []
    unsure = False
    skip = False
    ended = False
    for i, w in enumerate(words):
        if skip:
            skip = False                       # the value of the preceding option: not an operand
            continue
        if stop_at_amp and w == "&":
            break                              # trailing shell background operator is not a copy destination
        if not ended and w == "--":
            ended = True                       # -- ends the options: every later word is an operand
            continue
        if w is None or w.startswith(("$", "`")) or any(ch in w for ch in "*?["):
            unsure = True                      # unresolved/glob word may expand to zero words or an option (regalia-kms-wrsh)
            operands.append(i)
            if posix:
                ended = True                   # POSIXLY_CORRECT: option parsing stops at the first operand (regalia-kms-wrsh.5)
            continue
        if ended or w == "-" or not w.startswith("-"):
            operands.append(i)
            if posix:
                ended = True                   # POSIXLY_CORRECT: option parsing stops at the first operand (regalia-kms-wrsh.5)
            continue
        if operands:
            unsure = True                      # an option after an operand
        if _is_target_directory_option(w):
            target.append(i + 1)
            skip = True
        elif ("=" in w and _is_target_directory_option(w.partition("=")[0])) \
                or ("/" in w and _is_target_directory_option(w.partition("/")[0])):
            target.append(i)                   # the path is attached to the option
        elif command == "install" and len(w) >= 4 and "--directory".startswith(w):
            directory = True
        elif w in value_options or _is_value_long_option(w, value_long):
            skip = True                        # its value follows; neither is an operand
        elif not w.startswith("--"):
            for k in range(1, len(w)):         # a short-option cluster, letter by letter
                letter = w[k]
                if letter == "d" and command == "install":
                    directory = True           # (cp's -d is --no-dereference --preserve=links: a flag)
                elif letter == "t":
                    if k + 1 < len(w):
                        target.append(i)       # -t/etc/x, -at/etc/x, -t$D/x: the path is attached
                    else:
                        target.append(i + 1)   # -t /etc/x, -at /etc/x: the path is the next word
                        skip = True
                    break
                elif letter in short_values:
                    skip = k + 1 == len(w)     # -m0644 carries its value; -m (or -dm) takes the next word
                    break
    target = [t for t in target if t < len(words)]
    if directory or unsure:
        return sorted(set(target + operands)) if target else operands
    if target:
        return target
    return [operands[-1]] if operands else []


def _copy_written(command, words):
    """The indices of the arguments a copy writes: its destination, never its source (regalia-kms-r1s.7). A copy
    writes its destination (the last operand, or the -t/--target-directory it names); install -d/--directory writes
    EVERY operand (it makes each a directory). GNU coreutils forms: a short-option cluster is read letter by letter as
    getopt reads it (-dm 0755, -Dt /x, -at/x, -t$D/x: a -t with its path attached names it), and an option with a
    value may come after the operands (install x dst -m 0644). FAIL-SAFE: an option AFTER an operand leaves the roles
    unsure (an abbreviated --mod takes a value, an unknown option may too), so then every operand counts. Under
    POSIXLY_CORRECT, GNU option parsing stops at the first operand, so a value option after the operands (--suf) and
    the word after it are both operands: union the pass where option parsing stops at the first operand, so such an
    option cannot hide a destination (regalia-kms-wrsh.5). When "&" appears in words, union the pass without
    stopping at "&" and the pass stopping at "&" so a trailing background operator cannot hide the destination and a
    quoted/argv "&" cannot drop later destinations (regalia-kms-wrsh)."""
    indices = set(_copy_written_pass(command, words, stop_at_amp=False))
    indices |= set(_copy_written_pass(command, words, stop_at_amp=False, posix=True))
    if "&" in words:
        indices |= set(_copy_written_pass(command, words, stop_at_amp=True))
        indices |= set(_copy_written_pass(command, words, stop_at_amp=True, posix=True))
    return sorted(indices)


# a short-option cluster up to its -t, with the target's path attached after it (a "/" or a variable's "$")
_ATTACHED_TARGET = re.compile(r"-[A-Za-z]*?t=?(?=[/$])")


def _strip_path_prefix(word):
    """The path an argument names, with a path-naming option's value prefix (--target-directory=, -t/, of=, ...)
    and any quotes stripped so the path is judged: a quoted option is still that option (regalia-kms-r1s.7)."""
    w = word.strip("\"'")
    if w.startswith("-t="):
        return w[len("-t="):]
    if "=" in w and _is_target_directory_option(w.partition("=")[0]):
        return w.partition("=")[2]
    if "/" in w and _is_target_directory_option(w.partition("/")[0]):
        return "/" + w.partition("/")[2]            # the option's name only: the path keeps its "/"
    attached = _ATTACHED_TARGET.match(w)            # -t/etc/x, -at/etc/x, -t$D/x: the cluster up to its -t only
    if attached:
        return w[attached.end():]
    if w.startswith("of="):
        return w[len("of="):]
    return w


def module_constants(tree, resolver, modules_by_alias):
    scope = dict(modules_by_alias)
    consts = {}
    for stmt in tree.body:
        targets = []
        if isinstance(stmt, ast.Assign):
            targets = [t for t in stmt.targets if isinstance(t, ast.Name)]
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            targets, value = [stmt.target], stmt.value
        for t in targets:
            values = resolver.values(value, scope)
            if any(seg is not UNKNOWN for vals in values for seg in vals[:1]):
                scope[t.id] = consts[t.id] = values
    return consts


_ALIASES = {}


def _aliases(tree):
    """{("module", local name): deploy module name} for `from deploy.baremetal import x [as y]` and `import ...`."""
    if id(tree) in _ALIASES:
        return _ALIASES[id(tree)][1]
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("deploy"):
            for a in node.names:
                out[("module", a.asname or a.name)] = a.name
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name.startswith("deploy."):
                    out[("module", a.asname or a.name.rsplit(".", 1)[-1])] = a.name.rsplit(".", 1)[-1]
    _ALIASES[id(tree)] = (tree, out)          # the tree is kept alive with it: _parse caches it
    return out


class _Scanner(ast.NodeVisitor):
    def __init__(self, name, resolver, module_scope, findings):
        self.name, self.resolver, self.findings = name, resolver, findings
        self.scopes = [module_scope]
        self.modules = frozenset()

    def visit_Module(self, node):
        # the names `import x` / `import x as y` bind, anywhere in the file (import a.b binds a)
        self.modules = frozenset(a.asname or a.name.split(".")[0] for n in ast.walk(node) if isinstance(n, ast.Import)
                                 for a in n.names)
        self.generic_visit(node)

    def _scope(self):
        return self.scopes[-1]

    def visit_FunctionDef(self, node):
        scope = dict(self._scope())
        a = node.args
        positional = a.posonlyargs + a.args
        for arg, default in zip(positional[len(positional) - len(a.defaults):], a.defaults):
            scope[arg.arg] = self.resolver.values(default, self._scope())
        for arg, default in zip(a.kwonlyargs, a.kw_defaults):
            if default is not None:
                scope[arg.arg] = self.resolver.values(default, self._scope())
        for stmt in ast.walk(node):                     # local assignments, all of them (a set of possible values)
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name):
                        values = self.resolver.values(stmt.value, scope)
                        if any(seg is not UNKNOWN for vals in values for seg in vals[:1]):
                            scope[t.id] = scope.get(t.id, set()) | values
        self.scopes.append(scope)
        self.generic_visit(node)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _judge(self, how, nodes, line, strip_prefix=False):
        for arg in nodes:
            for segments in self.resolver.values(arg, self._scope()):
                if CAPPED in segments:
                    f = Finding(self.name, line, "(unparsed)", "(unparsed)", how + " (value product cap)")
                    if f not in self.findings:
                        self.findings.append(f)
                    continue
                text, complete = _segments_text(segments)
                if strip_prefix:
                    text = _strip_path_prefix(text)     # an argv option's value (cp --target-directory=/etc/x)
                entry = per_host(text, complete)
                if entry:
                    self.findings.append(Finding(self.name, line, text + ("" if complete else "..."), entry, how))

    def visit_Call(self, node):
        found = _writes(node, self.modules)
        if found:
            self._judge(found[0], found[1], node.lineno)
        for arg in node.args:
            argv = _argv_writes(arg)
            if argv:
                self._judge(argv[0], argv[1], node.lineno, strip_prefix=True)
            if isinstance(arg, (ast.List, ast.Tuple)) and len(arg.elts) >= 3 \
                    and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in arg.elts[:2]) \
                    and os.path.basename(arg.elts[0].value) in ("sh", "bash") and arg.elts[1].value == "-c":
                for segments in self.resolver.values(arg.elts[2], self._scope()):
                    if CAPPED in segments:
                        f = Finding(self.name, node.lineno, "(unparsed)", "(unparsed)", "sh -c (value product cap)")
                        if f not in self.findings:
                            self.findings.append(f)
                        continue
                    text, _ = _segments_text(segments)
                    for f in scan_shell(text, self.name):
                        self.findings.append(f._replace(line=node.lineno, how="sh -c: " + f.how))
        self.generic_visit(node)


@functools.lru_cache(maxsize=None)
def _parse(text):
    return ast.parse(text)          # read only below: one parse per distinct text, for the mutants' many scans


def _parse_file(rel, text):
    try:
        return _parse(text)
    except SyntaxError as e:
        raise AssertionError("%s does not parse: %s" % (rel, e)) from e


def scan_python_tree(texts, focus=None):
    """{relative path: text} of every deploy module -> findings; in `focus` only (None: all), the constants of all."""
    trees = {rel: _parse_file(rel, text) for rel, text in texts.items()}
    modules = {}
    resolver = Resolver(modules)
    for _ in range(3):                                # constants that name another module's, to a fixed point
        for rel, tree in trees.items():
            modules[Path(rel).stem] = module_constants(tree, resolver, _aliases(tree))
    findings = []
    for rel, tree in sorted(trees.items()):
        if focus is not None and rel not in focus:
            continue
        scope = dict(_aliases(tree))
        scope.update(modules[Path(rel).stem])
        _Scanner(rel, resolver, scope, findings).visit(tree)
    return findings


# ------------------------------------------------------------------------------------------------ shell

ASSIGN = re.compile(r"(?:^|[\s;])(?:export\s+|local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\s;&|]*)")
REDIRECT = re.compile(r"(?:\d|&)?>>?\|?\s*(\"[^\"]*\"|'[^']*'|[^\s;&|<>()]+)")
# any unquoted shell redirection (output, input, fd duplication) and its target, to strip before choosing command operands
_REDIR_STRIP = re.compile(
    r"(?:(?:^|(?<=[\s;&|<>()]))\d+(?:>>|>&|>\|?|<<<|<<-|<<|<&|<>|<)"
    r"|&>>?"
    r"|>>|>&|>\|?|<<<|<<-|<<|<&|<>|<)"
    r"\s*(?:\"(?:\\.|[^\"\\])*\"|'[^']*'|\\.|[^\s;&|<>()\"'\\])+"
)
# trailing dangling redirection whose target was carved out by `_commands` at `$(...)` or backticks (regalia-kms-wrsh)
_REDIR_DANGLING = re.compile(
    r"(?:(?:^|(?<=[\s;&|<>()]))\d+(?:>>|>&|>\|?|<<<|<<-|<<|<&|<>|<)"
    r"|&>>?"
    r"|>>|>&|>\|?|<<<|<<-|<<|<&|<>|<)"
    r"\s*(?:[^\s;&|<>()\"'\\]|\\.|\"(?:\\.|[^\"\\])*\"|'[^']*')*"
    r"(?:\"[\s\S]*)?$"
)
# a newline separates commands too: a multi-line string kept on one logical line (_logical_lines) may hold a multi-line
# $( ... ) whose body is several commands (regalia-kms-r1s.7); a newline in QUOTED data is skipped with its span
SEPARATOR = re.compile(r"&&|\|\||;|(?<!>)\||\$\(|`|\n|\bthen\b|\bdo\b")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.S)
DECLARATIONS = {"export", "local", "readonly", "declare", "typeset", "else", "{"}
WRAPPERS = {"sudo", "env", "command", "exec", "nice", "nohup", "time", "!", "then", "do", "else", "if", "while", "{", "("}


_WORD_CAP = 128
_FOR_CAP = 128
_ARRAY_ELEM_CAP = 128
_ARGV_CAP = 256
_PY_CANDIDATE_CAP = 128


def _cap_keep_concrete(seq, cap):
    """Cut a list of `(text, complete)` choices to `cap`, stably partitioning complete (`True`) items ahead of
    incomplete ones so an unknown choice cannot evict a concrete path at the cap (regalia-kms-wrsh.10)."""
    if len(seq) <= cap:
        return seq
    concrete = [item for item in seq if item[1]]
    incomplete = [item for item in seq if not item[1]]
    return (concrete + incomplete)[:cap]


def _match_brace_param(word, start):
    """Index of the closing '}' matching '${' at `start`, or -1 if unclosed."""
    depth = 0
    i, n = start, len(word)
    while i < n:
        if word[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if word[i:i + 2] == "${":
            depth += 1
            i += 2
            continue
        if word[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _expand_all(word, variables, assigned, _depth=0, _cap=None):
    """List of (the known prefix, complete?) values of a shell word (multiple when a for-loop or array variable
    holds several values, regalia-kms-jm0l)."""
    def _cap_word(seq):
        if len(seq) > _WORD_CAP:
            if _cap is not None:
                _cap.append("shell expansion cap")
            return _cap_keep_concrete(seq, _WORD_CAP)
        return seq

    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        if word[0] == "'":
            return [(word[1:-1], True)]
        word = word[1:-1]
    results = [("", True)]
    i = 0
    while i < len(word):
        brace_end = _match_brace_param(word, i) if word[i:i + 2] == "${" else -1
        inner = word[i + 2:brace_end] if brace_end != -1 else None
        am = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\](?::?-([\s\S]*))?", inner) if inner is not None else None
        if am:
            arr_name, idx_str = am.group(1), am.group(2)
            if _cap is not None and (variables.get(("truncated_array", arr_name)) or variables.get(("truncated", arr_name))):
                _cap.append("shell array cap")
            arr = variables.get(("array", arr_name))
            if arr is not None:
                if idx_str in ("@", "*"):
                    flat = _cap_word(list(dict.fromkeys(el for snap in arr for slot in snap for el in slot)))
                    choices = flat if flat else [("", True)]
                elif re.fullmatch(r"-?\d+", idx_str):
                    if len(idx_str) <= 10:
                        if variables.get(("array_unindexed", arr_name)):
                            flat = _cap_word(list(dict.fromkeys(el for snap in arr for slot in snap for el in slot)))
                            choices = _cap_word(list(dict.fromkeys((flat or []) + [("", True)])))
                        else:
                            idx = int(idx_str)
                            slot_reordered = bool(variables.get(("truncated_array", arr_name)) or variables.get(("truncated", arr_name)))
                            picked = []
                            for snap in arr:
                                picked.extend(snap[idx] if -len(snap) <= idx < len(snap) else (("", True),))
                                flat = [el for slot in snap for el in slot]
                                if -len(flat) <= idx < len(flat):
                                    picked.append(flat[idx])
                                    if slot_reordered:
                                        # a capped slot may hold its complete choices ahead of incomplete ones, so the
                                        # original-order flat[idx..] span is not reproducible by position alone; union in
                                        # every complete element of the flat so nothing the plain slice picked is lost
                                        # (regalia-kms-wrsh.10)
                                        picked.extend(el for el in flat if el[1])
                                if idx >= 0:
                                    extra = sum(max(0, len(slot) - 1) for slot in snap[:idx])
                                    picked.extend(flat[idx:min(len(flat), idx + extra + 1)])
                            choices = _cap_word(list(dict.fromkeys(picked))) or [("", True)]
                    else:
                        if _cap is not None:
                            _cap.append("shell expansion cap")
                        choices = [("", False)]
                else:
                    flat = _cap_word(list(dict.fromkeys(el for snap in arr for slot in snap for el in slot)))
                    choices = flat if flat else [("", False)]
                if am.group(3) is not None and variables.get(("may_be_unset", arr_name)):
                    if _depth < 8:
                        choices = _cap_word(list(dict.fromkeys(_expand_all(am.group(3), variables, assigned, _depth + 1, _cap) + choices)))
                    elif _cap is not None:
                        _cap.append("shell expansion cap")
                elif am.group(3) is None and variables.get(("may_be_unset", arr_name)):
                    choices = _cap_word(list(dict.fromkeys(choices + [("", False)])))
            elif am.group(3) is not None and arr_name not in assigned:
                if _depth < 8:
                    choices = _expand_all(am.group(3), variables, assigned, _depth + 1, _cap)
                else:
                    if _cap is not None:
                        _cap.append("shell expansion cap")
                    choices = [("", False)]
            else:
                choices = [("", False)]
            nxt = []
            for prefix, complete in results:
                if not complete:
                    nxt.append((prefix, False))
                else:
                    for text, whole in choices:
                        nxt.append((prefix + text, whole))
            results = _cap_word(list(dict.fromkeys(nxt)))
            i = brace_end + 1
            continue
        bm = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*|[1-9])(?:(:?)-([\s\S]*))?", inner) if inner is not None else None
        sm = None if bm else re.match(r"\$([A-Za-z_][A-Za-z0-9_]*|[1-9])", word[i:])
        if bm or sm:
            if bm:
                name, colon, default = bm.group(1), bm.group(2), bm.group(3)
                end_i = brace_end + 1
            else:
                name, colon, default = sm.group(1), None, None
                end_i = i + sm.end()
            if _cap is not None and variables.get(("truncated", name)):
                _cap.append("shell variable cap")
            if name in variables:
                val = variables[name]
                choices = list(val) if isinstance(val, list) else [val]
                if default is not None and (
                        variables.get(("may_be_unset", name))
                        or (colon == ":" and any(t == "" for t, _ in choices))):
                    if _depth < 8:
                        choices = _cap_word(list(dict.fromkeys(_expand_all(default, variables, assigned, _depth + 1, _cap) + choices)))
                    elif _cap is not None:
                        _cap.append("shell expansion cap")
                elif default is None and variables.get(("may_be_unset", name)):
                    choices = _cap_word(list(dict.fromkeys(choices + [("", False)])))
            elif default is not None and name not in assigned and not name.isdigit():
                if _depth < 8:
                    choices = _expand_all(default, variables, assigned, _depth + 1, _cap)   # ${VAR:-default}: the default, VAR unset
                else:
                    if _cap is not None:
                        _cap.append("shell expansion cap")
                    choices = [("", False)]
            else:
                choices = [("", False)]
            nxt = []
            for prefix, complete in results:
                if not complete:
                    nxt.append((prefix, False))
                else:
                    for text, whole in choices:
                        nxt.append((prefix + text, whole))
            results = _cap_word(list(dict.fromkeys(nxt)))
            i = end_i
            continue
        if word[i] in "$`*?[":
            return _cap_word(list(dict.fromkeys((p, False) for p, _ in results)))
        if word[i] == "\\" and i + 1 < len(word):
            ch = word[i + 1]
            results = [(p + ch, True) if c else (p, False) for p, c in results]
            i += 2
            continue
        if word[i] in "\"'":
            i += 1
            continue
        ch = word[i]
        results = [(p + ch, True) if c else (p, False) for p, c in results]
        i += 1
    return results


def _expand_floor(word, floor_vars, assigned):
    """622a077's exact scalar word expansion for the FLOOR environment: (the known prefix, complete?).
    Never expands array subscripts, positional parameters, or multi-valued for-loop/array bindings."""
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        if word[0] == "'":
            return word[1:-1], True
        word = word[1:-1]
    out, complete, i = [], True, 0
    while i < len(word):
        m = re.match(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)", word[i:])
        if m:
            name = m.group(1) or m.group(3)
            if name in floor_vars:
                text, whole = floor_vars[name]
                out.append(text)
                if not whole:
                    return "".join(out), False
            elif m.group(2) is not None and name not in assigned:
                text, whole = _expand_floor(m.group(2), floor_vars, assigned)   # ${VAR:-default}: the default, VAR unset
                out.append(text)
                if not whole:
                    return "".join(out), False
            else:
                return "".join(out), False
            i += m.end()
            continue
        if word[i] in "$`*?[":
            return "".join(out), False
        if word[i] == "\\" and i + 1 < len(word):
            out.append(word[i + 1])
            i += 2
            continue
        if word[i] in "\"'":
            i += 1
            continue
        out.append(word[i])
        i += 1
    return "".join(out), complete


def _expand(word, variables, assigned):
    """(the known prefix, complete?) of a shell word."""
    return _expand_all(word, variables, assigned)[0]


def _skip_ansi_c_quoted(text, k):
    """From '$' at k starting $'...', return (index just past closing "'", closed?)."""
    n, j = len(text), k + 2
    while j < n:
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == "'":
            return j + 1, True
        j += 1
    return n, False


def _quoted_spans(text):
    """The spans of QUOTED DATA in a text: a single-quoted string (all of it is data) and the data parts of a
    double-quoted string. A command substitution -- $( ... ) or `...` -- EXECUTES even inside a double quote, so it
    is code, not data: its span is left out, so a ';' or a '>' or '$(' inside it is still shell syntax (a write that
    df4f54e caught must not be missed, regalia-kms-r1s.7). Single quotes stay pure data. Only a balanced pair is a
    span: an unbalanced quote is an ordinary character."""
    spans, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "$":
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            end, closed = _skip_ansi_c_quoted(text, i)
            if closed:
                spans.append((i, end))
                i = end
            else:
                i += 1
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                i += 1
                continue
            spans.append((i, end + 1))
            i = end + 1
            continue
        if c == '"':
            # the data parts are BUFFERED until the closing quote: an unbalanced double quote keeps none (what follows
            # it is code, regalia-kms-r1s.7)
            data_start, pending = i, []
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                if text[j] == "$" and j + 1 < n and text[j + 1] == "$":
                    j += 2
                    continue
                if text[j] == "$" and j + 1 < n and text[j + 1] == "(":
                    if j > data_start:
                        pending.append((data_start, j))
                    j = _skip_substitution(text, j)
                    data_start = j
                    continue
                if text[j] == "`":
                    if j > data_start:
                        pending.append((data_start, j))
                    j = _skip_backticks(text, j)
                    data_start = j
                    continue
                j += 1
            if j >= n:
                i += 1
                continue
            if j > data_start:
                pending.append((data_start, j))
            spans.extend(pending)
            i = j + 1
            continue
        i += 1
    return spans


# a case / esac WORD (not $case, ${case}, a path's or a longer word's part)
_CASE_WORD = re.compile(r"(?<![\w${/.-])(case|esac)(?![\w}/.-])")


def _skip_substitution_checked(text, j):
    """From a '$(' at j, (the index just past the matching ')', closed?): the substitution's own quotes and nested
    $( ) hold their own, so a ')' inside them does not close it. Inside a case ... esac, a ')' ends a PATTERN
    (foo) cmd;;), not the substitution: from a case to its esac no parenthesis counts, and a case with no esac runs
    to the text's end (FAIL-SAFE: its arms are code, regalia-kms-r1s.7)."""
    n, depth, k, cases = len(text), 0, j, 0
    while k < n:
        c = text[k]
        if c == "\\":
            k += 2
            continue
        if c in "ce":
            m = _CASE_WORD.match(text, k)
            if m:
                if m.group(1) == "case":
                    cases += 1
                elif cases:
                    cases -= 1
                k = m.end()
                continue
        if c == "$" and k + 1 < n and text[k + 1] == "$":
            k += 2
            continue
        if c == "$" and k + 1 < n and text[k + 1] == "'":
            end, closed = _skip_ansi_c_quoted(text, k)
            if not closed:
                return n, False
            k = end
            continue
        if c == "'":
            end = text.find("'", k + 1)
            if end < 0:
                return n, False
            k = end + 1
            continue
        if c == '"':
            k = _skip_double_quoted(text, k)
            continue
        if c == "`":
            k, ok = _skip_backticks_checked(text, k)
            if not ok:
                return n, False
            continue
        if cases:
            pass                               # inside a case ... esac no parenthesis counts: a ')' ends a pattern
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return k + 1, True
        k += 1
    return n, False


def _skip_substitution(text, j):
    """From a '$(' at j, the index just past the matching ')' (or len(text) if unclosed)."""
    return _skip_substitution_checked(text, j)[0]


def _skip_double_quoted(text, k):
    """From a '"' at k, the index just past its closing '"', over its own $( ) and `...` (which may hold quotes)."""
    n, j = len(text), k + 1
    while j < n:
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == '"':
            return j + 1
        if text[j] == "$" and j + 1 < n and text[j + 1] == "$":
            j += 2
            continue
        if text[j] == "$" and j + 1 < n and text[j + 1] == "(":
            j = _skip_substitution(text, j)
            continue
        if text[j] == "`":
            j = _skip_backticks(text, j)
            continue
        j += 1
    return n


def _skip_backticks_checked(text, k):
    """From a '`' at k, (the index just past its closing '`', closed?) (a backtick inside it must be escaped)."""
    n, j = len(text), k + 1
    while j < n:
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == "`":
            return j + 1, True
        j += 1
    return n, False


def _skip_backticks(text, k):
    """From a '`' at k, the index just past its closing '`' (or len(text) if unclosed)."""
    return _skip_backticks_checked(text, k)[0]


def _unclosed_substitutions(text):
    """Reasons ('unclosed command substitution' / 'unclosed backtick') for any $( or ` that never closes in text."""
    reasons, i, n, in_double = [], 0, len(text), False
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if in_double:
            if c == '"':
                in_double = False
                i += 1
            elif c == "$" and i + 1 < n and text[i + 1] == "$":
                i += 2
            elif c == "$" and i + 1 < n and text[i + 1] == "(":
                end, closed = _skip_substitution_checked(text, i)
                if not closed:
                    reasons.append("unclosed command substitution")
                i = end
            elif c == "`":
                end, closed = _skip_backticks_checked(text, i)
                if not closed:
                    reasons.append("unclosed backtick")
                i = end
            else:
                i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "$":
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            end, closed = _skip_ansi_c_quoted(text, i)
            if not closed:
                break
            i = end
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                break
            i = end + 1
            continue
        if c == '"':
            in_double = True
            i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            end, closed = _skip_substitution_checked(text, i)
            if not closed:
                reasons.append("unclosed command substitution")
            i = end
            continue
        if c == "`":
            end, closed = _skip_backticks_checked(text, i)
            if not closed:
                reasons.append("unclosed backtick")
            i = end
            continue
        i += 1
    return list(dict.fromkeys(reasons))


def _mask_cmdsubst(text):
    """Replace closed $(...) and `...` command substitutions (outside single quotes) with `$?` so surrounding
    commands keep words after the substitution and assignments record an unknown value rather than empty
    (regalia-kms-wrsh.1)."""
    out, i, n, in_double = [], 0, len(text), False
    while i < n:
        c = text[i]
        if c == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        if in_double:
            if c == '"':
                in_double = False
                out.append(c)
                i += 1
            elif c == "$" and i + 1 < n and text[i + 1] == "$":
                out.append(text[i:i + 2])
                i += 2
            elif c == "$" and i + 1 < n and text[i + 1] == "(":
                # also masks $(( )) arithmetic to unknown (additive pass by design)
                end, closed = _skip_substitution_checked(text, i)
                if closed:
                    out.append("$?")
                    i = end
                else:
                    out.append(c)
                    i += 1
            elif c == "`":
                end, closed = _skip_backticks_checked(text, i)
                if closed:
                    out.append("$?")
                    i = end
                else:
                    out.append(c)
                    i += 1
            else:
                out.append(c)
                i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "$":
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            end, closed = _skip_ansi_c_quoted(text, i)
            if not closed:
                out.append(text[i:])
                break
            out.append(text[i:end])
            i = end
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                out.append(text[i:])
                break
            out.append(text[i:end + 1])
            i = end + 1
            continue
        if c == '"':
            in_double = True
            out.append(c)
            i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            # also masks $(( )) arithmetic to unknown (additive pass by design)
            end, closed = _skip_substitution_checked(text, i)
            if closed:
                out.append("$?")
                i = end
                continue
        if c == "`":
            end, closed = _skip_backticks_checked(text, i)
            if closed:
                out.append("$?")
                i = end
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _in_spans(spans, position):
    """Whether a position is inside one of the spans."""
    return any(start <= position < end for start, end in spans)


def _strip_redirections(command, spans):
    """Remove unquoted shell redirections and their targets so they are not read as command operands
    (redirection targets are judged separately by REDIRECT, regalia-kms-r1s.7). Also strips a trailing
    dangling redirection whose target was carved out by `_commands` at `$(...)` or backticks (regalia-kms-wrsh)."""
    out, last = [], 0
    for m in _REDIR_STRIP.finditer(command):
        if _in_spans(spans, m.start()):
            continue
        bs, p = 0, m.start() - 1
        while p >= 0 and command[p] == "\\":
            bs += 1
            p -= 1
        if bs % 2 == 1:
            continue
        end = m.end()
        if end < len(command) and command[end] == '"' and not _double_quote_closed(command, end, _skip_double_quoted(command, end)):
            end = len(command)
        out.append(command[last:m.start()])
        out.append(" ")
        last = end
    pos = last
    while pos < len(command):
        m = _REDIR_DANGLING.search(command, pos)
        if not m:
            break
        bs, p = 0, m.start() - 1
        while p >= 0 and command[p] == "\\":
            bs += 1
            p -= 1
        if _in_spans(spans, m.start()) or bs % 2 == 1:
            pos = m.start() + 1
            continue
        out.append(command[last:m.start()])
        out.append(" ")
        last = len(command)
        break
    if last == 0:
        return command
    out.append(command[last:])
    return "".join(out)


def _match_case_in(line, pos):
    """If line[pos:] starts with `case <word> in` (followed by whitespace, ';', or EOF), return index after `in`."""
    m = re.match(r"case(?=\s)", line[pos:])
    if not m:
        return None
    j, n = pos + m.end(), len(line)
    while j < n and line[j] in " \t":
        j += 1
    word_start = j
    while j < n and not line[j].isspace() and line[j] not in ";&|":
        c = line[j]
        if c == "\\":
            j += 2
        elif c == "'":
            end = line.find("'", j + 1)
            if end < 0:
                return None
            j = end + 1
        elif c == '"':
            end = _skip_double_quoted(line, j)
            if not _double_quote_closed(line, j, end):
                return None
            j = end
        elif c == "$" and j + 1 < n and line[j + 1] == "(":
            j = _skip_substitution(line, j)
        elif c in "<>" and j + 1 < n and line[j + 1] == "(":
            j = _skip_substitution(line, j)
        elif c == "`":
            j = _skip_backticks(line, j)
        else:
            j += 1
    if j == word_start:
        return None
    while j < n and line[j] in " \t":
        j += 1
    m_in = re.match(r"in(?=$|[\s;])", line[j:])
    return j + m_in.end() if m_in else None


def _match_case_pattern(line, pos):
    """If line[pos:] starts with a case arm pattern `pat)` or `pat1|pat2)`, return index after `)` (regalia-kms-1ry4)."""
    j, n = pos, len(line)
    while j < n:
        c = line[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            end = line.find("'", j + 1)
            if end < 0:
                return None
            j = end + 1
            continue
        if c == '"':
            end = _skip_double_quoted(line, j)
            if not _double_quote_closed(line, j, end):
                return None
            j = end
            continue
        if c == "$" and j + 1 < n and line[j + 1] == "(":
            end, closed = _skip_substitution_checked(line, j)
            if not closed:
                return None
            j = end
            continue
        if c in "<>" and j + 1 < n and line[j + 1] == "(":
            end, closed = _skip_substitution_checked(line, j)
            if not closed:
                return None
            j = end
            continue
        if c == "`":
            end, closed = _skip_backticks_checked(line, j)
            if not closed:
                return None
            j = end
            continue
        if c == ")":
            return j + 1 if j > pos else None
        if c == "|":
            j += 1
            while j < n and line[j] in " \t":
                j += 1
            continue
        if c in " \t":
            k = j
            while k < n and line[k] in " \t":
                k += 1
            if k < n and line[k] in "|)":
                j = k
                continue
            return None
        if c in ";\n&(<>":
            return None
        j += 1
    return None


def _extract_substitutions(text):
    """Extract top-level $(...), `...`, <(...), and >(...) substitution bodies (outside single quotes) as isolated chunks."""
    out, i, n, in_double = [], 0, len(text), False
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if in_double:
            if c == '"':
                in_double = False
                i += 1
            elif c == "$" and i + 1 < n and text[i + 1] == "$":
                i += 2
            elif c == "$" and i + 1 < n and text[i + 1] == "(":
                end = _skip_substitution(text, i)
                closed = end - 1 >= i + 2 and text[end - 1] == ")"
                body = text[i + 2:end - 1 if closed else end]
                if body.strip():
                    out.append((body, True))
                i = end
            elif c == "`":
                end = _skip_backticks(text, i)
                closed = end - 1 >= i + 1 and text[end - 1] == "`"
                body = text[i + 1:end - 1 if closed else end]
                if body.strip():
                    out.append((body, True))
                i = end
            else:
                i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "$":
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            end, closed = _skip_ansi_c_quoted(text, i)
            i = end if closed else i + 1
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                i += 1
            else:
                i = end + 1
            continue
        if c == '"':
            in_double = True
            i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            end = _skip_substitution(text, i)
            closed = end - 1 >= i + 2 and text[end - 1] == ")"
            body = text[i + 2:end - 1 if closed else end]
            if body.strip():
                out.append((body, True))
            i = end
            continue
        if c in "<>" and i + 1 < n and text[i + 1] == "(":
            end = _skip_substitution(text, i)
            closed = end - 1 >= i + 2 and text[end - 1] == ")"
            body = text[i + 2:end - 1 if closed else end]
            if body.strip():
                out.append((body, True))
            i = end
            continue
        if c == "`":
            end = _skip_backticks(text, i)
            closed = end - 1 >= i + 1 and text[end - 1] == "`"
            body = text[i + 1:end - 1 if closed else end]
            if body.strip():
                out.append((body, True))
            i = end
            continue
        i += 1
    return out


_FUNC_PREFIX = re.compile(
    r"(?:function\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:\(\s*\))?|[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\))\s*\{?"
)
_FUNC_HEADER = re.compile(
    r"^\s*(?:function\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*\))?|([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\))\s*(\{)?(.*)$"
)


def _brace_delta(text):
    """Net change in unquoted `{` / `}` depth across a line of shell code."""
    delta, i, n = 0, 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            end = text.find("'", i + 1)
            i = end + 1 if end >= 0 else n
            continue
        if c == '"':
            i = _skip_double_quoted(text, i)
            continue
        if c == "{":
            delta += 1
        elif c == "}":
            delta -= 1
        i += 1
    return delta


def _extract_functions(lines):
    """{fn_name: [(line_no, body_text), ...]} for shell function definitions in logical lines (regalia-kms-jm0l)."""
    functions = {}
    current_name, depth, body, awaiting_brace = None, 0, [], None
    for number, line in lines:
        if awaiting_brace is not None:
            stripped = line.lstrip()
            if stripped.startswith("{"):
                current_name = awaiting_brace
                awaiting_brace = None
                rest = stripped[1:]
                depth = 1 + _brace_delta(rest)
                body = [(number, rest)] if rest.strip() else []
                if depth <= 0:
                    if body:
                        last_no, last_txt = body[-1]
                        idx = last_txt.rfind("}")
                        if idx >= 0:
                            body[-1] = (last_no, last_txt[:idx])
                    functions[current_name] = body
                    current_name, depth, body = None, 0, []
                continue
            awaiting_brace = None
        if current_name is not None:
            depth += _brace_delta(line)
            if depth <= 0:
                idx = line.rfind("}")
                head = line[:idx] if idx >= 0 else line
                if head.strip():
                    body.append((number, head))
                functions[current_name] = body
                current_name, depth, body = None, 0, []
            else:
                body.append((number, line))
            continue
        m = _FUNC_HEADER.match(line)
        if m:
            fn_name = m.group(1) or m.group(2)
            has_brace, rest = m.group(3), m.group(4)
            if not has_brace:
                if not rest.strip():
                    awaiting_brace = fn_name
                continue
            depth = 1 + _brace_delta(rest)
            if depth <= 0:
                idx = rest.rfind("}")
                head = rest[:idx] if idx >= 0 else rest
                functions[fn_name] = [(number, head)] if head.strip() else []
                depth = 0
            else:
                current_name = fn_name
                body = [(number, rest)] if rest.strip() else []
    return functions


def _commands(line):
    """The (chunk, isolated, conditional) command chunks in a line: the runs of code between the separators that are
    OUTSIDE quotes. A command substitution ($( ... ) or `...`), a process substitution (<(...)), a subshell (( ... )),
    or a pipeline stage (a | b) executes in a child shell: each body is emitted with isolated=True so its assignments
    cannot overwrite the parent's variables; a ';' or a '|' inside a QUOTED word is data, not a separator
    (regalia-kms-r1s.7). Each substitution's or subshell's body is carved out at its own closing ')' / '`' so a
    stray ')' is not glued to its last word. `conditional` is True when a leading function header, `case ... in`,
    or case arm pattern was stripped from the chunk so FLOOR ignores its assignments (matching main) and RICH unions
    them with prior bindings (regalia-kms-jm0l)."""
    spans = _quoted_spans(line)
    parts, cur, start, i, n = [], [], 0, 0, len(line)
    in_pipe, stage_start, conditional = False, 0, False
    while i < n:
        if i == start and not cur:
            while i < n and line[i] in " \t":
                i += 1
            start = i
            if i >= n:
                break
            fn_m = _FUNC_PREFIX.match(line, i)
            if fn_m:
                conditional = True
                start = i = fn_m.end()
                continue
            case_end = _match_case_in(line, i)
            if case_end is not None:
                parts.extend((b, iso, False) for b, iso in _extract_substitutions(line[i:case_end]))
                conditional = True
                start = i = case_end
                continue
            pat_end = _match_case_pattern(line, i)
            if pat_end is not None:
                parts.extend((b, iso, False) for b, iso in _extract_substitutions(line[i:pat_end]))
                conditional = True
                start = i = pat_end
                continue
        c = line[i]
        if c == "\\":
            i += 2
            continue
        if _in_spans(spans, i):
            for s, e in spans:
                if s <= i < e:
                    i = e
                    break
            continue
        if c in "<>" and i + 1 < n and line[i + 1] == "(":
            if i > start:
                cur.append(line[start:i])
            cur.append("/dev/fd/0")
            end = _skip_substitution(line, i)
            closed = end - 1 >= i + 2 and line[end - 1] == ")"
            parts.append((line[i + 2:end - 1 if closed else end], True, False))
            start = i = end
            continue
        if (c == "$" and i + 1 < n and line[i + 1] == "(") or c == "`":
            # the prefix before the substitution (an assignment, as in x="$(...)") stays its own part; then the body
            # is scanned in an isolated child scope so its assignments never overwrite the parent's
            chunk = "".join(cur) + line[start:i]
            cur = []
            if chunk:
                parts.append((chunk, in_pipe, conditional))
            conditional = False
            open_len = 2 if c == "$" else 1
            end = _skip_substitution(line, i) if c == "$" else _skip_backticks(line, i)
            # the body ends before its closing ')' / '`' only when it CLOSES: an unclosed one runs to the line's end,
            # and its last character is the body's own (a path's, regalia-kms-r1s.7)
            closed = end - 1 >= i + open_len and line[end - 1] == (")" if c == "$" else "`")
            parts.append((line[i + open_len:end - 1 if closed else end], True, False))
            start = i = end
            continue
        if c == "(" and not (i + 1 < n and line[i + 1] == "("):
            prefix = ("".join(cur) + line[start:i]).strip()
            if not prefix or prefix in WRAPPERS:
                chunk = "".join(cur) + line[start:i]
                cur = []
                if chunk:
                    parts.append((chunk, in_pipe, conditional))
                conditional = False
                end = _skip_substitution(line, i)
                closed = end - 1 >= i + 1 and line[end - 1] == ")"
                parts.append((line[i + 1:end - 1 if closed else end], True, False))
                start = i = end
                continue
        m = SEPARATOR.match(line, i)
        if m:
            is_pipe = m.group(0) == "|"
            chunk = "".join(cur) + line[start:i]
            cur = []
            parts.append((chunk, in_pipe or is_pipe, conditional))
            conditional = False
            if is_pipe:
                for k in range(stage_start, len(parts)):
                    parts[k] = (parts[k][0], True, parts[k][2])
            in_pipe = is_pipe
            stage_start = len(parts)
            start = i = m.end()
            continue
        i += 1
    parts.append(("".join(cur) + line[start:], in_pipe, conditional))
    return [(p, iso, cond) for p, iso, cond in parts if p.strip()]


SHELLS = {"sh", "bash", "dash", "ash", "ksh", "zsh"}
PYTHONS = {"python", "python3"}


def _double_quote_closed(text, k, end):
    """Whether _skip_double_quoted(text, k) -> end actually found a closing '"' (not an escaped '\\"' or EOF)."""
    if end <= k + 1 or text[end - 1] != '"':
        return False
    bs, p = 0, end - 2
    while p > k and text[p] == "\\":
        bs += 1
        p -= 1
    return bs % 2 == 0


def _split_words(text):
    """Split a shell command into words while keeping quotes intact and honoring shell escape rules
    (unlike shlex.split(..., posix=False), where \\" inside double quotes ends the word prematurely,
    regalia-kms-r1s.7)."""
    words, cur, i, n = [], [], 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            if cur:
                words.append("".join(cur))
                cur = []
            i += 1
            continue
        if c == "\\":
            cur.append(text[i:i + 2])
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "$":
            cur.append(text[i:i + 2])
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            end, closed = _skip_ansi_c_quoted(text, i)
            if not closed:
                cur.append(c)
                i += 1
            else:
                cur.append(text[i:end])
                i = end
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                cur.append(c)
                i += 1
            else:
                cur.append(text[i:end + 1])
                i = end + 1
            continue
        if c == '"':
            end = _skip_double_quoted(text, i)
            if _double_quote_closed(text, i, end):
                cur.append(text[i:end])
                i = end
            else:
                cur.append(c)
                i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            end = _skip_substitution(text, i)
            cur.append(text[i:end])
            i = end
            continue
        if c == "`":
            end = _skip_backticks(text, i)
            cur.append(text[i:end])
            i = end
            continue
        cur.append(c)
        i += 1
    if cur:
        words.append("".join(cur))
    return words


# IFS=$'\t' as a whole word that ends its command or is followed, after plain assignments, by read
_IFS_TAB_USE = re.compile(
    r"\$'\\t'(?:[ \t]+[A-Za-z_][A-Za-z0-9_]*=[^\s'\"$`\\;&|()<>]*)*"
    r"(?:[ \t]*(?:$|[;&|)\n])|[ \t]+(?:#|read(?=$|[\s;&|)<>])))"
)
# a ${...} whose operator takes a pattern: there a single quote quotes, even inside a double quote
_PARAM_PATTERN_OP = re.compile(
    r"\$\{!?(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(?:\[[^\]]*\])?[#%/^,]"
)


# words a shell keyword may follow in its command (elif, until: not stripped by _scan_code, so not in WRAPPERS)
_BEFORE_KEYWORD = (WRAPPERS - {"sudo", "env", "command", "exec", "nice", "nohup"}) | {"elif", "until"}


def _is_ifs_tab(text, start, word, i):
    """Whether the `$'` at i is the value of IFS=$'\\t' as a pure assignment or a binding on `read`, in the command that
    starts at `start` and the word that starts at `word`: the only `$'` form deploy/ uses, and one every quote scanner
    reads the same way."""
    return text[word:i] == "IFS=" and bool(_IFS_TAB_USE.match(text, i)) and all(
        w in WRAPPERS or _ASSIGNMENT.fullmatch(w) for w in _split_words(text[start:word]))


def _is_case_keyword(text, start, i, word):
    """Whether the word case or esac at i, where a word starts, is the shell keyword in the command that starts at
    `start`, and not an argument or a name."""
    after = text[i + 4:i + 5]
    if not (after.isspace() or text.startswith("\\\n", i + 4) or (word == "esac" and after in ("", ";", "&", "|", "(", ")"))):
        return False
    before = _split_words(text[start:i])
    return all(w in _BEFORE_KEYWORD for w in before) or (word == "esac" and before[-1] == "in")


@functools.lru_cache(maxsize=None)
def _double_quoted_ansi_c(text, k):
    """From a '"' at k, (the index just past its closing '"', or None if it never closes; whether an active `$'` is
    inside). `$'` is plain text in a double quote, but not in its $( ), its `...` or its ${ }: bash decodes
    "${x:-$'...'}"."""
    n, j, params = len(text), k + 1, []      # params: one entry per open ${, True when a single quote quotes in it
    while j < n:
        c, pair = text[j], text[j:j + 2]
        if c == "\\" or pair == "$$":
            j += 2
            continue
        if pair == "$(":
            j, found = _code_ansi_c(text, j + 2, True)
            if found or j is None:
                return j, found
            continue
        if c == "`":
            end, closed = _skip_backticks_checked(text, j)
            if _has_active_ansi_c(text[j + 1:end - 1 if closed else end]):
                return end, True
            j = end
            continue
        if pair == "${":
            params.append(bool(_PARAM_PATTERN_OP.match(text, j)))
            j += 2
            continue
        if params and pair == "$'":
            return j, True
        if params and c == "'" and params[-1] and text.find("'", j + 1) >= 0:
            j = text.find("'", j + 1) + 1
            continue
        if params and c == '"':
            end, found = _double_quoted_ansi_c(text, j)
            if found:
                return end, True
            if end is not None:
                j = end
                continue
        if c == '"':
            return j + 1, False
        if params and c == "}":
            params.pop()
        j += 1
    return None, False


@functools.lru_cache(maxsize=None)
def _code_ansi_c(text, i, nested):
    """Read shell code from i: to the ')' that closes it when nested (the body of a $( ), <( ) or >( )), else to the end.
    (The index just past that ')', or None if there is none; whether an active `$'` is inside.)
    An unclosed quote is an ordinary character (a line of a multi-line string is also read on its own). The comments
    _extract_heredocs knows are blanked already. Whether a '#' left where a word may start, or right after a ')', is one
    depends on the syntax around it (a regex group, a subshell, an array), and so does what an apostrophe after it pairs
    with: so a `$'` anywhere after it is refused. Where a word starts is kept as state, never read from the character
    before, which may be escaped."""
    n, start, word_start = len(text), i, True      # start, word: where the current command and word start
    word = escaped = i                             # escaped: the index just past the last escape
    closed_at = -1                                 # the index just past the last ')'
    cases, parens = 0, []                          # parens: (a ')' here ends inside a word, cases when it opened)
    while i < n:
        c, pair = text[i], text[i:i + 2]
        if c == "\\":
            if pair != "\\\n":                       # an escaped newline is no character at all
                word, word_start = (i if word_start else word), False
            elif closed_at == i:
                closed_at += 2
            i += 2
            escaped = i
            continue
        if c == "#" and (word_start or closed_at == i):
            if "$'" in text[i:]:
                return i, True
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if c in " \t\n;|&":
            word_start = True
            i += 1
            if c in "\n;|&":
                start = i
            continue
        if c == "(":
            # a=( ) and @( ) are parts of a word
            parens.append((not word_start and i != escaped and text[i - 1] in "=@?*+!", cases))
            word_start = True
            i += 1
            start = i
            continue
        if c == ")":
            i += 1
            closed_at = i
            if parens and parens[-1][1] == cases:
                word_start = not parens.pop()[0]
            elif cases or not nested:
                word_start = True                            # it ends a case pattern
            else:
                return i, False
            start = i
            continue
        case_word = _CASE_WORD.match(text, i) if c in "ce" else None
        if case_word and not (word_start and _is_case_keyword(text, start, i, case_word.group(1))):
            # no keyword here, but the other scanners take it for one: which ')' closes what is in doubt, so refuse
            if (nested or parens) and "$'" in text[i:]:
                return i, True
            case_word = None
        if word_start:
            word, word_start = i, False
        if case_word:
            cases = cases + 1 if case_word.group(1) == "case" else max(cases - 1, 0)
            i = case_word.end()
        elif pair == "$$":
            i += 2
        elif pair == "$'":
            if not _is_ifs_tab(text, start, word, i):
                return i, True
            i += len("$'\\t'")
        elif pair in ("$(", "<(", ">("):
            i, found = _code_ansi_c(text, i + 2, True)
            if found or i is None:
                return i, found
        elif c == "'":
            i = max(text.find("'", i + 1), i) + 1
        elif c == '"':
            end, found = _double_quoted_ansi_c(text, i)
            if found:
                return end, True
            i = i + 1 if end is None else end
        elif c == "`":
            end, closed = _skip_backticks_checked(text, i)
            if closed and _has_active_ansi_c(text[i + 1:end - 1]):
                return end, True
            i = end if closed else i + 1
        else:
            i += 1
    return None, False


def _has_active_ansi_c(text):
    """Whether `text` holds a `$'` that the shell reads as ANSI-C quoting, other than IFS=$'\\t' (_is_ifs_tab). This
    scanner does not decode $'...', so such a text is refused (fail closed).
    It reads the WHOLE text, before anything is cut from it: the helpers that cut a case word, an arm pattern, an
    array, a function body or a word pair quotes their own way, and a `$'` they cut off or misread would go unseen."""
    return _code_ansi_c(text, 0, False)[1]


def _inline_script(words):
    """(script, isolated) a command runs as shell code from its words, or None. A shell's -c argument runs in a child
    shell (isolated=True); eval's words run in the current shell (isolated=False) (regalia-kms-r1s.7)."""
    def unquote(w):
        if len(w) >= 2 and w[0] == w[-1] and w[0] == "'":
            return w[1:-1]
        if len(w) >= 2 and w[0] == w[-1] and w[0] == '"':
            return re.sub(r'\\(["\\$`])', r"\1", w[1:-1])
        return w

    for i, w in enumerate(words[:-1]):
        # -c, or a short-flag cluster ending in it (-ec, -xc, -euc: letters only, never --); quoted is still -c
        if re.fullmatch(r"-[A-Za-z]*c", w.strip("\"'")) and any(os.path.basename(x.strip("\"'")) in SHELLS for x in words[:i]):
            return unquote(words[i + 1]), True
    # only the LEADING wrappers and VAR=val assignments go (as _scan_lines strips them): eval's own words keep if/do/!
    rest = list(words)
    while rest and (rest[0] in WRAPPERS or _ASSIGNMENT.fullmatch(rest[0])):
        rest = rest[1:]
    if rest and rest[0] == "eval":
        return " ".join(unquote(w) for w in rest[1:]), False
    return None


_PY_SHELL_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|\$\{[^}]*\}")


def _inline_python(words, variables, assigned):
    """Inline Python source candidate(s) from `python3 ... -c 'code'`, or ([], False) (regalia-kms-jm0l).
    For double-quoted bodies, verifies the closing quote is unescaped (so the line-by-line pass does not
    misparse an open multi-line double quote ending in `\\"`) and returns (candidates, capped), where
    `capped` is True when any referenced variable was truncated or the combination product exceeds _PY_CANDIDATE_CAP."""
    for i, w in enumerate(words[:-1]):
        if re.fullmatch(r"-[A-Za-z]*c", w.strip("\"'")) and any(
                os.path.basename(x.strip("\"'")) in PYTHONS for x in words[:i]):
            raw = words[i + 1]
            if raw and raw[0] == "'":
                if len(raw) < 2 or raw[-1] != "'":
                    return [], False
                return [raw[1:-1]], False
            if raw and raw[0] == '"':
                if _skip_double_quoted(raw, 0) != len(raw) or not _double_quote_closed(raw, 0, len(raw)):
                    return [], False
                body = re.sub(r'\\(["\\$`])', r"\1", raw[1:-1])
                referenced = list(dict.fromkeys(
                    m.group(1) or m.group(2) for m in _PY_SHELL_VAR.finditer(body) if m.group(1) or m.group(2)
                ))
                envs = [{}]
                capped = False
                for vname in referenced:
                    if variables.get(("truncated", vname)):
                        capped = True
                    if vname in variables:
                        val = variables[vname]
                        vals = list(val) if isinstance(val, list) else [val]
                        repls = list(dict.fromkeys(t if ok else "_shell_var" for t, ok in vals)) or ["_shell_var"]
                    else:
                        repls = ["_shell_var"]
                    if len(envs) * len(repls) > _PY_CANDIDATE_CAP:
                        capped = True
                    envs = [{**env, vname: r} for env in envs for r in repls][:_PY_CANDIDATE_CAP]
                return [
                    _PY_SHELL_VAR.sub(lambda m, e=env: e.get(m.group(1) or m.group(2), "_shell_var"), body)
                    for env in envs
                ], capped
            return [raw], False
    return [], False


def _has_unquoted_expansion(word):
    """Whether a shell word contains a $ or ` expansion outside single and double quotes."""
    spans = _quoted_spans(word)
    i, n = 0, len(word)
    while i < n:
        if word[i] == "\\":
            i += 2
            continue
        if _in_spans(spans, i):
            i += 1
            continue
        if word[i] in "$`":
            return True
        i += 1
    return False


def _ifs_split(text, ifs_str):
    """POSIX-style IFS field split (preserves empty fields for consecutive non-whitespace delimiters)."""
    if not ifs_str:
        return (text,)
    ws = "".join(c for c in ifs_str if c in " \t\n")
    nws = "".join(c for c in ifs_str if c not in " \t\n")
    if not nws:
        return tuple(p for p in re.split("[" + re.escape(ws) + "]+", text) if p)
    trimmed = text.strip(ws) if ws else text
    if not trimmed:
        return ()
    if trimmed[-1] in nws:
        trimmed = trimmed[:-1]
    ws_pat = re.compile("[" + re.escape(ws) + "]+") if ws else None
    out = []
    for chunk in re.split("[" + re.escape(nws) + "]", trimmed):
        c = chunk.strip(ws) if ws else chunk
        if not c:
            out.append("")
        elif ws_pat:
            out.extend(p for p in ws_pat.split(c) if p)
        else:
            out.append(c)
    return tuple(out)


def _expanded_choices(word, variables, assigned, _cap=None):
    """Alternative word tuples for a single shell word under RICH, one per `_expand_all` choice (an unquoted
    expansion splits on whitespace, as the shell does; an unresolved word yields `(None,)` so an unresolved --root
    value counts as possibly this host's root, regalia-kms-r1s.10). Keeping choices separate prevents a conditional
    `--runtime` or `--root=/mnt` choice from cancelling another choice's systemctl write (regalia-kms-jm0l)."""
    choices = []
    unquoted = _has_unquoted_expansion(word)
    ifs_assigned = bool(variables.get(("ifs_assigned",)))
    ifs_raw = variables.get("IFS") if (unquoted and ifs_assigned) else None
    ifs_list = ifs_raw if isinstance(ifs_raw, list) else ([ifs_raw] if ifs_raw is not None else [])
    ifs_vals = list(dict.fromkeys(v for v, c in ifs_list if c))
    ifs_unknown = ifs_assigned and (
        not ifs_list
        or any(not c for _, c in ifs_list)
        or bool(variables.get(("truncated", "IFS")))
        or bool(variables.get(("may_be_unset", "IFS")))
    )
    for text, complete in _expand_all(word, variables, assigned, _cap=_cap):
        if complete:
            w = tuple(text.split() if unquoted else [text])
            if unquoted and ifs_assigned:
                extras = [(text,)] + [_ifs_split(text, s) for s in ifs_vals if s]
                if ifs_unknown:
                    for verb in SYSTEMCTL_WRITES:
                        if verb in text:
                            extras.append(("--root=", verb))
                for extra in extras:
                    if extra not in choices:
                        choices.append(extra)
        elif text.startswith("--root="):
            w = ("--root=",)
        elif text.startswith("--image=") and not (unquoted and any(c.isspace() for c in text)):
            w = ("--image=",)
        else:
            w = (None,)
        if w not in choices:
            choices.append(w)
    if unquoted and ifs_assigned:
        for extra in ((None,), ("--root=",)):
            if extra not in choices:
                choices.append(extra)
    return choices or [(None,)]


def _systemctl_capped_verbs(per_args, known_complete=frozenset()):
    """Fail-safe fallback when the RICH systemctl argv product exceeds its cap (regalia-kms-jm0l): return every
    writing verb appearing in any argument choice unless every combination is guaranteed to pass --runtime,
    --image, or a non-root --root= before any -- and with no later --root option. Tracks whether a preceding
    bare --root/--image still expects its value (within a choice or at the next argument) so an option value
    is never mistaken for --runtime/--image/--root (regalia-kms-wrsh.7). A (None,) choice is any unresolved word
    (regalia-kms-wrsh.9): an unquoted expansion that may supply NO word (unset or empty -- a set-but-empty unquoted
    variable is the empty tuple (), not (None,)), so a pending value also carries over it to the next argument: the
    --runtime/--image flag there may be that value instead; or a quoted unknown, which supplies exactly one word,
    where the carry-over only over-reports (fail-safe)."""
    def _before_dashdash(w):
        return w[:w.index("--")] if "--" in w else w

    def _may_end_opts(per_word):
        return any("--" in w for w in per_word)

    def _advance_expect_val(w, states):
        cur = set(states)
        for tok in _before_dashdash(w):
            nxt = set()
            if True in cur:
                nxt.add(False)
            if False in cur:
                if tok in ("--root", "--image"):
                    nxt.add(True)
                elif tok is None:
                    nxt.update((False, True))
                else:
                    nxt.add(False)
            cur = nxt
        return cur

    def _choice_no_write(w, expect_val):
        cur = {expect_val}
        for tok in _before_dashdash(w):
            if cur == {False} and (tok in ("--runtime", "--image") or (tok is not None and tok.startswith("--image="))):
                return True
            nxt = set()
            if True in cur:
                nxt.add(False)
            if False in cur:
                if tok in ("--root", "--image"):
                    nxt.add(True)
                elif tok is None:
                    nxt.update((False, True))
                else:
                    nxt.add(False)
            cur = nxt
        return False

    states = {False}
    for per_word in per_args:
        if all(_choice_no_write(w, ev) for ev in states for w in per_word):
            return []
        if _may_end_opts(per_word):
            break
        states = {ns for w in per_word for ns in _advance_expect_val(w, states)} | (states if (None,) in per_word else set())

    def _choice_other_root(w, expect_val):
        root, seen, skip = None, False, expect_val
        head = _before_dashdash(w)
        for i, tok in enumerate(head):
            if skip:
                skip = False
                continue
            if tok is None:
                return False
            if tok == "--root":
                val = head[i + 1] if i + 1 < len(head) else ""
                if val == "--root" or (val is not None and val.startswith("--root=")):
                    return False
                root = val
                seen = True
                skip = True
            elif tok == "--image":
                if i + 1 < len(head):
                    val = head[i + 1]
                    if val == "--root" or (val is not None and val.startswith("--root=")):
                        return False
                skip = True
            elif tok.startswith("--root="):
                root = tok[len("--root="):]
                seen = True
        return seen and not _is_this_host_root(root)

    def _may_set_root(per_word, pos):
        allow_none = pos not in known_complete
        return any(
            any((allow_none and tok is None) or (tok is not None and (tok == "--root" or tok.startswith("--root="))) for tok in w)
            for w in per_word
        )

    states = {False}
    for idx, per_word in enumerate(per_args):
        if (all(_choice_other_root(w, ev) for ev in states for w in per_word)
                and not any(_may_set_root(pw, j) for j, pw in enumerate(per_args[idx + 1:], idx + 1))):
            return []
        if _may_end_opts(per_word):
            break
        states = {ns for w in per_word for ns in _advance_expect_val(w, states)} | (states if (None,) in per_word else set())
    return list(dict.fromkeys(
        tok for per_word in per_args for w in per_word for tok in w
        if tok in SYSTEMCTL_WRITES
    ))


def _copy_arg_choices(word, variables, assigned, _cap=None):
    """Alternative (token, text, complete) word tuples for a single shell argument to a copy command under RICH
    (regalia-kms-jm0l): `token` is passed to `_copy_written` (None when unresolved and possibly an option or
    multi-word expansion, keeping `_copy_written` fail-safe); `(text, complete)` is judged if selected."""
    choices = []
    unquoted = _has_unquoted_expansion(word)
    for text, complete in _expand_all(word, variables, assigned, _cap=_cap):
        if complete:
            w = tuple((p, p, True) for p in text.split()) if unquoted else ((text, text, True),)
        elif not unquoted and text and not text.startswith("-"):
            w = ((text, text, False),)
        else:
            w = ((None, text, False),)
        if w not in choices:
            choices.append(w)
    return choices or [((None, "", False),)]


def _heredoc_is_shell(prefix):
    """Whether the command prefix before `<<` invokes a shell (sh, bash, ...), including inside `$(...)`."""
    chunks = _commands(prefix)
    if not chunks:
        return False
    words = _split_words(chunks[-1][0])
    while words and (words[0] in WRAPPERS or _ASSIGNMENT.fullmatch(words[0])):
        words = words[1:]
    if not words:
        return False
    cmd = os.path.basename(words[0].strip("\"'"))
    if cmd in SHELLS:
        return True
    if cmd == "chroot" and len(words) >= 3:
        return os.path.basename(words[2].strip("\"'")) in SHELLS
    return False


def _extract_heredocs(text):
    """Strip here-document bodies and shell comments (preserving line numbers) and return
    (stripped, [(start_line, delimiter), ...], {line_no: body_line, ...}, [(prefix, body_start_line, body_text), ...]):
    the stripped text for fail-closed quote/substitution balance checks, any here-document that never terminates
    before EOF, every here-document body line so it is still scanned for writes line by line (regalia-kms-r1s.7),
    and each here-document block so shell-executed bodies (sh <<EOF, bash <<, "$(sh <<EOF ...)") can be scanned as
    full shell scripts (regalia-kms-jm0l).
    Tracks quotes and $(...) nesting so heredocs declared inside "$(...)" (such as "$(python3 - <<'PY' ... PY\n)")
    and comments following nested quotes inside "$(...)" are stripped cleanly without leaking into quote pairing."""
    output, heredocs, stack, body_lines, blocks = [], [], [], {}, []
    for line_no, line in enumerate(text.splitlines(keepends=True), 1):
        if heredocs:
            entry = heredocs[0]
            delimiter, dash = entry[0], entry[1]
            body = line[:-1] if line.endswith("\n") else line
            candidate = body.lstrip("\t") if dash else body
            output.append("\n" if line.endswith("\n") else "")
            if candidate == delimiter:
                heredocs.pop(0)
                if entry[5]:
                    blocks.append((entry[3], entry[4], "\n".join(entry[5])))
            else:
                body_lines[line_no] = candidate
                if entry[4] is None:
                    entry[4] = line_no
                entry[5].append(candidate)
            continue
        clean_spans = []
        i, n, at_word_start = 0, len(line), True
        while i < n:
            top = stack[-1] if stack else None
            c = line[i]
            if top == "'":
                if c == "'":
                    stack.pop()
                    at_word_start = False
                i += 1
                continue
            if top == "`":
                if c == "\\":
                    i += 2
                    continue
                if c == "`":
                    stack.pop()
                    at_word_start = False
                i += 1
                continue
            if top == '"':
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    stack.pop()
                    at_word_start = False
                    i += 1
                    continue
                if c == "$" and i + 1 < n and line[i + 1] == "$":
                    i += 2
                    continue
                if c == "$" and i + 1 < n and line[i + 1] == "(":
                    stack.append(["$(", 0, 0])
                    at_word_start = True
                    i += 2
                    continue
                if c == "`":
                    stack.append("`")
                    at_word_start = False
                    i += 1
                    continue
                i += 1
                continue
            if c == "\\":
                i += 2
                at_word_start = False
                continue
            if c == "#" and at_word_start:
                clean_spans.append((i, n - 1 if line.endswith("\n") else n))
                break
            if c == "'":
                stack.append("'")
                at_word_start = False
                i += 1
                continue
            if c == '"':
                stack.append('"')
                at_word_start = False
                i += 1
                continue
            if c == "`":
                stack.append("`")
                at_word_start = False
                i += 1
                continue
            if c == "$" and i + 1 < n and line[i + 1] == "(":
                stack.append(["$(", 0, 0])
                at_word_start = True
                i += 2
                continue
            if isinstance(top, list):
                if c in "ce":
                    m = _CASE_WORD.match(line, i)
                    if m:
                        if m.group(1) == "case":
                            top[2] += 1
                        elif top[2] > 0:
                            top[2] -= 1
                        at_word_start = False
                        i = m.end()
                        continue
                if c == "(" and top[2] == 0:
                    top[1] += 1
                    at_word_start = True
                    i += 1
                    continue
                if c == ")" and top[2] == 0:
                    if top[1] > 0:
                        top[1] -= 1
                    else:
                        stack.pop()
                    at_word_start = False
                    i += 1
                    continue
            if line[i:i + 3] == "<<<":
                i += 3
                at_word_start = False
                continue
            if line[i:i + 2] == "<<":
                cursor = i + 2
                dash = False
                if cursor < n and line[cursor] == "-":
                    dash = True
                    cursor += 1
                while cursor < n and line[cursor] in " \t":
                    cursor += 1
                delim_quote = line[cursor] if cursor < n and line[cursor] in "'\"" else None
                if delim_quote:
                    cursor += 1
                elif cursor < n and line[cursor] == "\\":
                    cursor += 1
                start = cursor
                while cursor < n and (line[cursor].isalnum() or line[cursor] in "_-"):
                    cursor += 1
                if cursor > start and (not delim_quote or (cursor < n and line[cursor] == delim_quote)):
                    heredocs.append([line[start:cursor], dash, line_no, line[:i], None, []])
                    if delim_quote:
                        cursor += 1
                    clean_spans.append((i, cursor))
                at_word_start = False
                i = cursor
                continue
            at_word_start = c.isspace() or c in ";|&()"
            i += 1
        if clean_spans:
            chars = list(line)
            for s, e in clean_spans:
                chars[s:e] = [" "] * (e - s)
            output.append("".join(chars))
        else:
            output.append(line)
    for entry in heredocs:
        if entry[5]:
            blocks.append((entry[3], entry[4], "\n".join(entry[5])))
    return "".join(output), [(entry[2], entry[0]) for entry in heredocs], body_lines, blocks


def _has_unquoted_comment(text):
    """Whether `text` contains an unquoted word-start `#` comment, respecting escapes, `'...'`,
    `$...'`, and `\"...\"`."""
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "$":
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            i, _ = _skip_ansi_c_quoted(text, i)
            continue
        if ch == "'":
            end = text.find("'", i + 1)
            if end < 0:
                return False
            i = end + 1
            continue
        if ch == '"':
            nxt = _skip_double_quoted(text, i)
            i = nxt if nxt > i else i + 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
            return True
        i += 1
    return False


def _unparsed_proc_subst(text, _depth=0):
    """Fail-closed reasons for any unquoted `<(` or `>(` process substitution in `text` (including
    recursively inside `$(...)` and backticks, both unquoted and inside double quotes) that does not
    clearly close on the same line, or contains constructs (`case`, `$'...'`, unquoted `#` comments)
    that can break single-line boundary detection. Also flags any `$(...)` / backtick containing an
    unquoted word-start `#` because `_skip_substitution_checked` does not skip comments. Reuses
    `_skip_double_quoted` and `_skip_substitution_checked` so legitimate nested `\"$(...)\"`
    (e.g. repo-git.sh:67) stays clean (regalia-kms-5kf3)."""
    if _depth > 16:
        return ["process substitution nesting limit"]
    reasons, i, n = [], 0, len(text)

    def check_inner(inner):
        if _has_unquoted_comment(inner):
            reasons.append("command substitution with comment")
        else:
            reasons.extend(_unparsed_proc_subst(inner, _depth + 1))

    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "$":
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            i, _ = _skip_ansi_c_quoted(text, i)
            continue
        if ch == "'":
            end = text.find("'", i + 1)
            if end < 0:
                break
            i = end + 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                dc = text[i]
                if dc == "\\" and i + 1 < n:
                    i += 2
                    continue
                if dc == '"':
                    i += 1
                    break
                if text[i:i + 2] == "$$":
                    i += 2
                    continue
                if text[i:i + 2] == "$(":
                    end, closed = _skip_substitution_checked(text, i)
                    if not closed:
                        reasons.append("unclosed command substitution")
                        i = n
                        break
                    check_inner(text[i + 2:end - 1])
                    i = end if end > i else i + 2
                    continue
                if dc == "`":
                    end, closed = _skip_backticks_checked(text, i)
                    if not closed:
                        reasons.append("unclosed backtick")
                        i = n
                        break
                    check_inner(text[i + 1:end - 1])
                    i = end if end > i else i + 1
                    continue
                i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        if text[i:i + 2] == "$(":
            end, closed = _skip_substitution_checked(text, i)
            if not closed:
                reasons.append("unclosed command substitution")
                break
            check_inner(text[i + 2:end - 1])
            i = end if end > i else i + 2
            continue
        if ch == "`":
            end, closed = _skip_backticks_checked(text, i)
            if not closed:
                reasons.append("unclosed backtick")
                break
            check_inner(text[i + 1:end - 1])
            i = end if end > i else i + 1
            continue
        if text[i:i + 2] in ("<(", ">("):
            end, closed = _skip_substitution_checked(text, i + 1)
            if not closed:
                reasons.append("unclosed process substitution")
                break
            inner = text[i + 2:end - 1]
            if "\n" in inner:
                reasons.append("multi-line process substitution")
            elif _CASE_WORD.search(inner):
                reasons.append("process substitution with case pattern")
            elif "$'" in inner:
                reasons.append("process substitution with $'...' quoting")
            elif _has_unquoted_comment(inner):
                reasons.append("process substitution with comment")
            else:
                reasons.extend(_unparsed_proc_subst(inner, _depth + 1))
            i = end if end > i else i + 2
            continue
        i += 1
    return list(dict.fromkeys(reasons))


def _logical_lines(code, join_strings=True):
    """(first line number, text) of each logical line; join_strings=False: line by line (a trailing backslash still
    continues a line), the reading df4f54e had."""
    lines, current, start = [], "", None
    for number, line in enumerate(code.splitlines(), 1):
        if start is None:
            start = number
        if line.endswith("\\") and not (join_strings and _open_quote(current)):
            current += line[:-1] + " "      # a trailing backslash continues the line (not inside a multi-line string)
            continue
        current += line
        if join_strings and (_open_quote(current) or _has_open_array_assign(current)):
            # a double/single quote or array assignment `arr=(` is still OPEN at the end: kept with the lines until it
            # closes, so its closing delimiter is not paired with a later line (regalia-kms-r1s.7, regalia-kms-jm0l)
            current += "\n"
            continue
        lines.append((start, current))
        current, start = "", None
    if current:
        lines.append((start, current))
    return lines


def _open_quote(text):
    """The quote ('"' or "'") left open at the end of a (possibly multi-line) text, or None. Inside a double quote a
    single quote is DATA (not an opener) and a command substitution holds its own quotes; inside a single quote
    everything including backslashes is DATA until the closing "'"."""
    i, n, double_depth, in_single = 0, len(text), 0, False
    while i < n:
        c = text[i]
        if in_single:                       # a backslash inside single quotes is a plain character (POSIX)
            if c == "'":
                in_single = False
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if double_depth > 0:
            if c == '"':
                double_depth -= 1
            elif c == "$" and i + 1 < n and text[i + 1] == "$":
                i += 1
            elif c == "$" and i + 1 < n and text[i + 1] == "(":
                i = _skip_substitution(text, i) - 1
            elif c == "`":
                i = _skip_backticks(text, i) - 1
            i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "$":
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            end, closed = _skip_ansi_c_quoted(text, i)
            if not closed:
                in_single = True
            i = end
            continue
        if c == "'":
            in_single = True
            i += 1
        elif c == '"':
            double_depth += 1
            i += 1
        elif c == "$" and i + 1 < n and text[i + 1] == "(":
            i = _skip_substitution(text, i)
            continue
        elif c == "`":
            i = _skip_backticks(text, i)
            continue
        else:
            i += 1
    if in_single:
        return "'"
    if double_depth > 0:
        return '"'
    return None


_ARRAY_ASSIGN_AT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\+?=)\(")


def _skip_array_paren_checked(text, j):
    """From the '(' of an array assignment `arr=(...)` at j, return (index just past matching ')', closed?).
    Honors quotes, backslash escapes, and nested $(...) / `...` substitutions."""
    n, k = len(text), j + 1
    while k < n:
        c = text[k]
        if c == "\\":
            k += 2
            continue
        if c == "'":
            end = text.find("'", k + 1)
            if end < 0:
                return n, False
            k = end + 1
            continue
        if c == '"':
            end = _skip_double_quoted(text, k)
            if not _double_quote_closed(text, k, end):
                return n, False
            k = end
            continue
        if c == "$" and k + 1 < n and text[k + 1] == "(":
            k, ok = _skip_substitution_checked(text, k)
            if not ok:
                return n, False
            continue
        if c == "`":
            k, ok = _skip_backticks_checked(text, k)
            if not ok:
                return n, False
            continue
        if c == ")":
            return k + 1, True
        k += 1
    return n, False


def _has_open_array_assign(text):
    """Whether `text` has an unquoted `arr=(` / `arr+=(` array assignment whose `(` is still open at EOF."""
    i, n, at_word_start = 0, len(text), True
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            at_word_start = False
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                return False
            i = end + 1
            at_word_start = False
            continue
        if c == '"':
            end = _skip_double_quoted(text, i)
            if not _double_quote_closed(text, i, end):
                return False
            i = end
            at_word_start = False
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            end, closed = _skip_substitution_checked(text, i)
            if not closed:
                return False
            i = end
            at_word_start = False
            continue
        if c == "`":
            end, closed = _skip_backticks_checked(text, i)
            if not closed:
                return False
            i = end
            at_word_start = False
            continue
        if c in "<>" and i + 1 < n and text[i + 1] == "(":
            end, closed = _skip_substitution_checked(text, i)
            if not closed:
                return False
            i = end
            at_word_start = False
            continue
        if at_word_start:
            m = _ARRAY_ASSIGN_AT.match(text, i)
            if m:
                end, closed = _skip_array_paren_checked(text, m.end() - 1)
                if not closed:
                    return True
                i = end
                at_word_start = False
                continue
        at_word_start = c.isspace() or c in ";|&(){}"
        i += 1
    return False


@functools.lru_cache(maxsize=None)
def _scan_shell_cached(text, name):
    return tuple(_scan_shell(text, name))


def scan_shell(text, name):
    return list(_scan_shell_cached(text, name))


def _scan_shell(text, name, depth=0):
    """FAIL-SAFE (regalia-kms-r1s.7): the text is read with here-document bodies and shell comments blanked
    (tracking nested quotes and $(...)) for fail-closed balance checks (unclosed quotes at EOF, unclosed $( or
    backticks at the end of a logical line, and unterminated here-documents) and multi-line string joining, then
    also line by line, and with every here-document body line restored for line-by-line write scanning (as ffb4fa2
    effectively did for bodies that leaked past shell_code).
    Within each pass, `_scan_code` maintains both the FLOOR (622a077 scalar semantics) and RICH (for-loop, array,
    and function call-site `$1`..`$9`) variable environments and reports the de-duplicated union of their findings.
    A write ANY reading or environment finds is reported."""
    if depth > 16:
        return [Finding(name, 1, "(unparsed)", "(unparsed)", "heredoc nesting limit")]
    code, unterminated, body_lines, heredoc_blocks = _extract_heredocs(text)
    joined = _logical_lines(code)
    findings = _scan_lines(joined, name)
    for line_no, delimiter in unterminated:
        findings.append(Finding(name, line_no, "(unparsed)", "(unparsed)", "unterminated here-document <<%s" % delimiter))
    if joined:
        last_line, last_text = joined[-1]
        unclosed = _open_quote(last_text)
        if unclosed == '"':
            findings.append(Finding(name, last_line, "(unparsed)", "(unparsed)", "unclosed double quote"))
        elif unclosed == "'":
            findings.append(Finding(name, last_line, "(unparsed)", "(unparsed)", "unclosed single quote"))
        elif _has_open_array_assign(last_text):
            findings.append(Finding(name, last_line, "(unparsed)", "(unparsed)", "unclosed array assignment"))
    for line_no, line_text in joined:
        for reason in _unclosed_substitutions(line_text) + _unparsed_proc_subst(line_text):
            findings.append(Finding(name, line_no, "(unparsed)", "(unparsed)", reason))
    for f in _scan_lines(_logical_lines(code, join_strings=False), name):
        if f not in findings:
            findings.append(f)
    if any("$(" in line or "`" in line for _, line in joined):
        for f in _scan_lines(joined, name, mask=True):
            if f not in findings:
                findings.append(f)
    if body_lines:
        code_lines = code.splitlines()
        total = max(len(code_lines), max(body_lines))
        merged = [shell_code(body_lines[n]) if n in body_lines else (code_lines[n - 1] if n <= len(code_lines) else "")
                  for n in range(1, total + 1)]
        for f in _scan_lines(_logical_lines("\n".join(merged), join_strings=False), name):
            if f not in findings:
                findings.append(f)
    for prefix, body_start, body_text in heredoc_blocks:
        if _heredoc_is_shell(prefix):
            for f in _scan_shell(body_text, name, depth + 1):
                adjusted = f._replace(line=body_start + f.line - 1)
                if adjusted not in findings:
                    findings.append(adjusted)
    return findings


def _next_word_end(text, i):
    """Index just past the shell word starting at i (honoring quotes, escapes, and substitutions)."""
    n = len(text)
    while i < n and not text[i].isspace():
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "'":
            end = text.find("'", i + 1)
            i = end + 1 if end >= 0 else n
        elif c == '"':
            end = _skip_double_quoted(text, i)
            i = end if _double_quote_closed(text, i, end) else i + 1
        elif c == "$" and i + 1 < n and text[i + 1] == "(":
            i = _skip_substitution(text, i)
        elif c == "`":
            i = _skip_backticks(text, i)
        else:
            i += 1
    return min(i, n)


def _extract_array_assigns(text, spans):
    """Extract leading `arr=(...)` / `arr+=(...)` assignments from a command, returning
    ([(arr_name, op, inner), ...], remainder_text) with array assignment spans blanked out."""
    assigns, remove_spans = [], []
    i, n, in_decl = 0, len(text), False
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        m = _ARRAY_ASSIGN_AT.match(text, i)
        if m and not _in_spans(spans, i):
            arr_name, op = m.group(1), m.group(2)
            paren_start = m.end() - 1
            end, closed = _skip_array_paren_checked(text, paren_start)
            if not closed:
                break
            inner = text[paren_start + 1:end - 1]
            assigns.append((arr_name, op, inner))
            remove_spans.append((i, end))
            i = end
            continue
        w_end = _next_word_end(text, i)
        word = text[i:w_end]
        if word in DECLARATIONS:
            in_decl = True
            i = w_end
            continue
        if (in_decl and word.startswith("-")) or _ASSIGNMENT.fullmatch(word):
            i = w_end
            continue
        break
    if not remove_spans:
        return [], text
    chars = list(text)
    for s, e in remove_spans:
        chars[s:e] = [" "] * (e - s)
    return assigns, "".join(chars)


_ARRAY_AT_EXP = re.compile(r"\$\{(?:[A-Za-z_][A-Za-z0-9_]*\[[@*]\][^}]*|[@*])\}|\$[@*]")


def _array_word_pos_unknown(raw):
    """True when a word in an array literal `arr=(...)` may expand to 0 or >1 elements (unquoted expansion/glob
    or quoted `${arr[@]}` / `$@`), so element indices at or after it cannot be statically trusted."""
    in_sq = False
    in_dq = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < len(raw):
            i += 2
            continue
        if in_dq:
            if ch == '"':
                in_dq = False
                i += 1
                continue
            if ch == "$" and _ARRAY_AT_EXP.match(raw, i):
                return True
            i += 1
            continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch in "$`*?[":
            return True
        i += 1
    return False


def _apply_array_assigns(assigns, variables, assigned):
    """Apply extracted `arr=(...)` and `arr+=(...)` assignments to `variables`.
    Stores historical array snapshots under `("array", arr_name)` as tuples of per-slot choice tuples so
    indexed expansions `${arr[i]}` preserve element positions and see every historical value at index `i`
    (regalia-kms-jm0l, regalia-kms-wrsh)."""
    for arr_name, op, inner in assigns:
        new_slots = []
        elem_cap = []
        truncated = False
        pos_unknown = False
        for raw in _split_words(inner):
            new_slots.append(tuple(_expand_all(raw, variables, assigned, _cap=elem_cap)))
            if _array_word_pos_unknown(raw):
                pos_unknown = True
        if len(new_slots) > _ARRAY_ELEM_CAP:
            truncated = True
            new_slots = new_slots[:_ARRAY_ELEM_CAP]
        prior = variables.get(arr_name)
        prior_list = list(prior) if isinstance(prior, list) else ([prior] if prior is not None else [])
        snaps = list(variables.get(("array", arr_name), []))
        if op == "+=":
            if snaps:
                for snap in list(snaps):
                    combined = list(snap) + new_slots
                    if len(combined) > _ARRAY_ELEM_CAP:
                        truncated = True
                    extended = tuple(combined[:_ARRAY_ELEM_CAP])
                    if extended not in snaps:
                        snaps.append(extended)
            else:
                base_slots = []
                if prior_list:
                    if len(prior_list) > _ARRAY_ELEM_CAP:
                        truncated = True
                    base_slots = [tuple(prior_list[:_ARRAY_ELEM_CAP])]
                    base_snap = tuple(base_slots)
                    if base_snap not in snaps:
                        snaps.append(base_snap)
                combined = base_slots + new_slots
                if len(combined) > _ARRAY_ELEM_CAP:
                    truncated = True
                extended = tuple(combined[:_ARRAY_ELEM_CAP])
                if extended not in snaps:
                    snaps.append(extended)
        else:
            snap = tuple(new_slots)
            if snap not in snaps:
                snaps.append(snap)
        if len(snaps) > 32:
            truncated = True
            snaps = snaps[:16] + snaps[-16:]
        variables[("array", arr_name)] = snaps
        if pos_unknown:
            variables[("array_unindexed", arr_name)] = True
        if variables.get(("array_unindexed", arr_name)):
            if new_slots:
                scalar_add = [el for slot in new_slots for el in slot]
            else:
                scalar_add = list(dict.fromkeys(el for snap in snaps for slot in snap for el in slot))
                if not snaps or any(not snap for snap in snaps):
                    scalar_add.append(("", True))
        else:
            if new_slots:
                scalar_add = list(new_slots[0])
            else:
                scalar_add = list(dict.fromkeys(el for snap in snaps if snap for el in snap[0]))
                if not snaps or any(not snap for snap in snaps):
                    scalar_add.append(("", True))
        merged_all = list(dict.fromkeys(prior_list + scalar_add))
        if len(merged_all) > _ARRAY_ELEM_CAP:
            truncated = True
        merged = _cap_keep_concrete(merged_all, _ARRAY_ELEM_CAP)
        variables[arr_name] = merged[0] if len(merged) == 1 else merged
        variables[("may_be_unset", arr_name)] = True
        if truncated or elem_cap:
            variables[("truncated_array", arr_name)] = True
            variables[("truncated", arr_name)] = True


def _pop_for_loop(loop_stack, rich_vars):
    """Pop one loop frame on `done`. If it was a scoped `for v in ...` loop, update `rich_vars[v]` to the
    conservative post-loop value: the loop's items unioned with any in-body reassignments and unconditionally
    unioned with `v`'s prior value (or marked may-be-unset when there was no prior), because the scanner
    cannot know whether the loop ran (regalia-kms-jm0l)."""
    if not loop_stack:
        return False
    frame = loop_stack.pop()
    if frame is None:
        return False
    vname, has_prior, prior_val, prior_unset, prior_trunc, items, loop_trunc = frame
    cur = rich_vars.get(vname)
    cur_list = list(cur) if isinstance(cur, list) else ([cur] if cur is not None else [])
    post_list = list(dict.fromkeys(items + cur_list))
    post_trunc = loop_trunc or prior_trunc or bool(rich_vars.get(("truncated", vname)))
    post_unset = bool(rich_vars.get(("may_be_unset", vname)))
    if has_prior:
        prior_list = list(prior_val) if isinstance(prior_val, list) else [prior_val]
        post_list = list(dict.fromkeys(prior_list + post_list))
        post_unset = post_unset or prior_unset
    else:
        post_unset = True
    if len(post_list) > _FOR_CAP:
        post_trunc = True
        post_list = _cap_keep_concrete(post_list, _FOR_CAP)
    if post_list:
        rich_vars[vname] = post_list[0] if len(post_list) == 1 else post_list
    else:
        rich_vars.pop(vname, None)
    if post_unset:
        rich_vars[("may_be_unset", vname)] = True
    else:
        rich_vars.pop(("may_be_unset", vname), None)
    if post_trunc:
        rich_vars[("truncated", vname)] = True
    else:
        rich_vars.pop(("truncated", vname), None)
    return True


def _skip_proc_subst(text, idx):
    """If `text` starts with `<(` or `>(` at `idx`, return the index just past its matching `)`,
    `-1` if unclosed, or `idx` otherwise. Reuses `_skip_substitution_checked` so nested quotes inside
    `\"$(...)\"` and `case ... esac` are handled consistently with the rest of the scanner."""
    if text[idx:idx + 2] not in ("<(", ">("):
        return idx
    end, closed = _skip_substitution_checked(text, idx + 1)
    return end if closed else -1


def _command_span(text, command, pos):
    """Locate `command` in `text` at or after `pos`, returning `(start, end)` or `(-1, -1)`.
    Handles `<(...)` / `>(...)` chunks where `_commands` substituted `/dev/fd/0`."""
    idx = text.find(command, pos)
    if idx >= 0:
        return idx, idx + len(command)
    parts = command.split("/dev/fd/0")
    if len(parts) < 2:
        return -1, -1
    head = parts[0]
    if head:
        start = text.find(head, pos)
    else:
        cands = [p for p in (text.find("<(", pos), text.find(">(", pos)) if p >= 0]
        start = min(cands) if cands else -1
    if start < 0:
        return -1, -1
    cursor = start + len(head)
    for mid in parts[1:]:
        skipped = _skip_proc_subst(text, cursor)
        if skipped > cursor:
            cursor = skipped
        elif skipped < 0:
            return -1, -1
        if mid:
            m_idx = text.find(mid, cursor)
            if m_idx < 0:
                return start, cursor
            cursor = m_idx + len(mid)
    return start, cursor


def _scan_code(text, number, name, floor_vars, rich_vars, assigned, findings, depth=0, functions=None, call_stack=frozenset(), loop_stack=None, mask=False):
    """Scan a shell line or inline script command by command under TWO variable environments (regalia-kms-jm0l):
    - FLOOR (`floor_vars`): exact 622a077 scalar semantics. Bindings from constructs added after 622a077
      (for-loop variables, array assignments `a=(...)`/`a+=(...)`, and function call-site `$1`..`$9` bindings)
      are NOT applied here; every other assignment is applied exactly as 622a077 applied it.
    - RICH (`rich_vars`): full semantics including for-loop variables, arrays, and function call-site `$1`..`$9`.
    Every redirection, writing command, and `systemctl` invocation is judged under BOTH environments and the
    de-duplicated union of findings is reported, so the 622a077 floor holds by construction (mirroring the
    'read twice, report either' design in `_scan_shell`).
    Child shells (sh -c, $( ), subshells) run in copies of both environments so their assignments never
    overwrite the parent's (regalia-kms-r1s.7)."""
    if depth > 16:
        f = Finding(name, number, "(nesting limit)", "(nesting limit)", "shell nesting limit")
        if f not in findings:
            findings.append(f)
        return
    if loop_stack is None:
        loop_stack = []

    def record(expanded, complete, how):
        entry = per_host(expanded, complete)
        if entry:
            f = Finding(name, number, expanded + ("" if complete else "..."), entry, how)
            if f not in findings:
                findings.append(f)

    def judge_floor(word, how):
        expanded, complete = _expand_floor(word, floor_vars, assigned)
        record(expanded, complete, how)

    def record_cap(cap_list):
        if cap_list:
            f = Finding(name, number, "(unparsed)", "(unparsed)", cap_list[0])
            if f not in findings:
                findings.append(f)

    def judge(word, how):
        candidates = [_expand_floor(word, floor_vars, assigned)]
        cap = []
        candidates.extend(_expand_all(word, rich_vars, assigned, _cap=cap))
        for expanded, complete in dict.fromkeys(candidates):
            record(expanded, complete, how)
        record_cap(cap)

    def judge_floor_unstripped(unstripped):
        """FLOOR-only reading of a function-header chunk before `_FUNC_PREFIX` stripping (regalia-kms-wrsh.2)."""
        u_spans = _quoted_spans(unstripped)
        u_words = _split_words(_strip_redirections(unstripped, u_spans))
        while u_words and (u_words[0] in WRAPPERS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", u_words[0])):
            u_words = u_words[1:]
        u_cmd = os.path.basename(u_words[0].strip("\"'")) if u_words else None
        if u_cmd == "systemctl":
            verb = systemctl_writes([w.strip("\"'") for w in u_words[1:]])
            if verb:
                f = Finding(name, number, SYSTEMD_ETC, SYSTEMD_ETC, "systemctl " + verb)
                if f not in findings:
                    findings.append(f)
        if u_cmd in SHELL_WRITERS:
            u_args = u_words[1:]
            for idx in _written_args(u_cmd, [w.strip("\"'") for w in u_args]):
                judge_floor(_strip_path_prefix(u_args[idx]), u_cmd)
        u_inline = _inline_script(u_words)
        if u_inline:
            u_script, _ = u_inline
            _scan_code(u_script, number, name, dict(floor_vars), dict(rich_vars), assigned, findings, depth + 1,
                       functions, call_stack, loop_stack=[])

    def scan_inline(cmd_words, cmd_temp_assigns):
        # a shell's -c script (sh -c '...', chroot "$R" bash -c "...") runs in a child scope (isolated=True);
        # eval's words run in this same scope (isolated=False), after the command's own redirections are judged
        # (the shell opens redirections before running eval's body, df4f54e read quoted text as code, regalia-kms-r1s.7)
        inline = _inline_script(cmd_words)
        if inline:
            script, child = inline
            raw_script = script
            if mask:
                script = _mask_cmdsubst(script)
            if cmd_temp_assigns:
                in_rich = dict(rich_vars)
                temp_names = []
                temp_arr_snaps = {}
                ifs_sentinel = None
                for assign_word in cmd_temp_assigns:
                    vname, _, raw_val = assign_word.partition("=")
                    temp_names.append(vname)
                    val_cap = []
                    vals_rich = _expand_all(raw_val, rich_vars, assigned, _cap=val_cap)
                    vals_in = _expand_all(raw_val, in_rich, assigned, _cap=val_cap)
                    vals = list(dict.fromkeys(vals_rich + vals_in))
                    if len(vals) > _WORD_CAP:
                        val_cap.append("shell expansion cap")
                        vals = _cap_keep_concrete(vals, _WORD_CAP)
                    in_rich[vname] = vals[0] if len(vals) == 1 else vals
                    in_rich.pop(("may_be_unset", vname), None)
                    if vname == "IFS" and not rich_vars.get(("ifs_assigned",)):
                        ifs_sentinel = object()
                        in_rich[("ifs_assigned",)] = ifs_sentinel
                    if val_cap:
                        in_rich[("truncated", vname)] = True
                    else:
                        in_rich.pop(("truncated", vname), None)
                    if ("array", vname) in rich_vars:
                        orig_snaps = list(rich_vars[("array", vname)])
                        new_slot0 = tuple(vals)
                        snaps = list(dict.fromkeys(
                            orig_snaps + [(new_slot0,) + snap[1:] for snap in orig_snaps]
                        ))
                        in_rich[("array", vname)] = snaps
                        temp_arr_snaps[("array", vname)] = snaps
                    else:
                        snaps = [(tuple(vals),)]
                        in_rich[("array", vname)] = snaps
                        temp_arr_snaps[("array", vname)] = snaps
                if mask and raw_script != script:
                    _scan_code(
                        raw_script, number, name,
                        dict(floor_vars),
                        dict(in_rich),
                        assigned, findings, depth + 1, functions, call_stack,
                        loop_stack=[],
                        mask=False,
                    )
                _scan_code(
                    script, number, name,
                    dict(floor_vars),
                    in_rich,
                    assigned, findings, depth + 1, functions, call_stack,
                    loop_stack=[] if child else loop_stack,
                    mask=mask,
                )
                if not child:
                    for k, v in in_rich.items():
                        # identity (not ==): skip only the untouched temp-binding list; an in-body mutation builds a new list
                        if k not in temp_names and temp_arr_snaps.get(k) is not v and not (k == ("ifs_assigned",) and v is ifs_sentinel):
                            rich_vars[k] = v
                    for vname in temp_names:
                        prior = rich_vars.get(vname)
                        prior_list = list(prior) if isinstance(prior, list) else ([prior] if prior is not None else [])
                        cur = in_rich.get(vname)
                        cur_list = list(cur) if isinstance(cur, list) else ([cur] if cur is not None else [])
                        merged_all = list(dict.fromkeys(prior_list + cur_list))
                        if len(merged_all) > 32:
                            rich_vars[("truncated", vname)] = True
                        merged = _cap_keep_concrete(merged_all, 32)
                        if merged:
                            rich_vars[vname] = merged[0] if len(merged) == 1 else merged
                        if prior is None:
                            rich_vars[("may_be_unset", vname)] = True
            else:
                if mask and raw_script != script:
                    _scan_code(
                        raw_script, number, name,
                        dict(floor_vars),
                        dict(rich_vars),
                        assigned, findings, depth + 1, functions, call_stack,
                        loop_stack=[],
                        mask=False,
                    )
                _scan_code(
                    script, number, name,
                    dict(floor_vars),
                    dict(rich_vars) if child else rich_vars,
                    assigned, findings, depth + 1, functions, call_stack,
                    loop_stack=[] if child else loop_stack,
                    mask=mask,
                )
        py_bodies, py_capped = _inline_python(cmd_words, rich_vars, assigned)
        if py_capped:
            f = Finding(name, number, "(unparsed)", "(unparsed)", "python3 -c candidate cap")
            if f not in findings:
                findings.append(f)
        for py_body in py_bodies:
            try:
                py_findings = scan_python_tree({name: py_body})
            except (AssertionError, SyntaxError, ValueError):
                f = Finding(name, number, "(unparsed)", "(unparsed)", "unparsed python3 -c")
                if f not in findings:
                    findings.append(f)
            else:
                for f in py_findings:
                    adjusted = f._replace(line=number, how="python3 -c: " + f.how)
                    if adjusted not in findings:
                        findings.append(adjusted)

    def bind_for_loop(for_words, has_cmdsubst, keep_prior=False):
        items = []
        loop_cap = []
        ifs_split = False
        for raw in for_words[3:]:
            unquoted = _has_unquoted_expansion(raw)
            for item_text, complete in _expand_all(raw, rich_vars, assigned, _cap=loop_cap):
                if complete and unquoted:
                    items.extend((part, True) for part in item_text.split())
                else:
                    items.append((item_text, complete))
            if unquoted and rich_vars.get(("ifs_assigned",)):
                # under an assigned IFS an unquoted expansion in the for-list is split on IFS, which this
                # scanner does not track: the loop variable may take a value the whitespace split above did not
                # produce, so mark the loop truncated (any write it reaches reports (unparsed)); the
                # whitespace-split words are kept, a union, never fewer (regalia-kms-wrsh.5)
                ifs_split = True
        if has_cmdsubst:
            items.append(("", False))
        items = list(dict.fromkeys(items))
        loop_trunc = has_cmdsubst or bool(loop_cap) or len(items) > _FOR_CAP or ifs_split
        if len(items) > _FOR_CAP:
            items = _cap_keep_concrete(items, _FOR_CAP)
        frame_items = list(items)
        if ifs_split and ("", False) not in items:
            # the unknown item is added only after the cap, so it can never evict a concrete item the cap kept;
            # and it stays out of the loop frame, whose items union with the in-body values on `done`, so it can
            # never evict an in-body value there either (regalia-kms-wrsh.5, review)
            items.append(("", False))
        vname = for_words[1]
        has_prior = vname in rich_vars
        prior_val = rich_vars.get(vname)
        prior_unset = bool(rich_vars.get(("may_be_unset", vname)))
        prior_trunc = bool(rich_vars.get(("truncated", vname)))
        loop_stack.append((vname, has_prior, prior_val, prior_unset, prior_trunc, frame_items, loop_trunc))
        if items:
            bound = items
            bound_trunc = loop_trunc
            if keep_prior and has_prior:
                # the isolated loop's body (pipeline stage, $( ), ( ), <( )) is scanned with the parent's variables, so
                # the variable's earlier value stays a candidate alongside the loop items (regalia-kms-wrsh.2)
                prior_list = list(prior_val) if isinstance(prior_val, list) else [prior_val]
                bound = list(dict.fromkeys(items + prior_list))
                bound_trunc = bound_trunc or prior_trunc
            rich_vars[vname] = bound[0] if len(bound) == 1 else list(bound)
            rich_vars.pop(("may_be_unset", vname), None)
            if bound_trunc:
                rich_vars[("truncated", vname)] = True
            else:
                rich_vars.pop(("truncated", vname), None)
        elif loop_trunc:
            rich_vars[("truncated", vname)] = True

    if "$'" in text and _has_active_ansi_c(text):
        record_cap(["ANSI-C quoting not supported"])
    cmd_pos = 0
    has_func_prefix = bool(_FUNC_PREFIX.search(text))
    for command, isolated, conditional in _commands(text):                           # >| is a redirection, not a pipe
        cmd_start, cmd_end = _command_span(text, command, cmd_pos)
        if cmd_start < 0 and cmd_pos > 0:
            cmd_start, cmd_end = _command_span(text, command, 0)
        if cmd_end >= 0:
            cmd_pos = cmd_end
        has_cmdsubst = cmd_end >= 0 and (text[cmd_end:cmd_end + 2] == "$(" or text[cmd_end:cmd_end + 1] == "`")
        if (conditional or isolated) and has_func_prefix and cmd_start >= 0:
            fn_prefix = None
            for m in _FUNC_PREFIX.finditer(text, 0, cmd_start):
                gap = text[m.end():cmd_start].strip(" \t")
                if (conditional and gap == "") or (isolated and gap == "(" and not m.group(0).rstrip(" \t").endswith("{")):
                    fn_prefix = text[m.start():cmd_start]
            if fn_prefix is not None:
                judge_floor_unstripped(fn_prefix + command)
        if isolated:
            iso_spans = _quoted_spans(command)
            iso_words = _split_words(_strip_redirections(command, iso_spans))
            while iso_words and (iso_words[0] in WRAPPERS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", iso_words[0])):
                if iso_words[0] == "while":
                    break
                iso_words = iso_words[1:]
            if iso_words and iso_words[0] == "done" and loop_stack:
                _pop_for_loop(loop_stack, rich_vars)
                for m in REDIRECT.finditer(command):
                    if not _in_spans(iso_spans, m.start()):
                        judge(m.group(1), "redirection")
                continue
            _scan_code(command, number, name, dict(floor_vars), dict(rich_vars), assigned, findings, depth + 1,
                       functions, call_stack, loop_stack=[], mask=mask)
            if not mask and ("$(" in command or "`" in command):
                masked_cmd = _mask_cmdsubst(command)
                if masked_cmd != command:
                    _scan_code(masked_cmd, number, name, dict(floor_vars), dict(rich_vars), assigned, findings, depth + 1,
                               functions, call_stack, loop_stack=[], mask=True)
            if iso_words and iso_words[0] in ("for", "while", "until", "select") and not re.search(r"\bdone\b", command):
                if (len(iso_words) >= 3 and iso_words[0] == "for"
                        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", iso_words[1]) and iso_words[2] == "in"):
                    bind_for_loop(iso_words, has_cmdsubst, keep_prior=True)
                else:
                    loop_stack.append(None)
            continue
        spans = _quoted_spans(command)
        for m in REDIRECT.finditer(command):
            if _in_spans(spans, m.start()):
                continue                      # a '>' in quoted data is data, not a redirection
            judge(m.group(1), "redirection")
        stripped = _strip_redirections(command, spans)
        floor_words = _split_words(stripped)
        array_assigns, remainder = _extract_array_assigns(stripped, _quoted_spans(stripped))
        words = _split_words(remainder)
        # an assignment persists only in a command that is nothing but assignments (export/local/... included):
        # DEST=/tmp/out cmd sets DEST for cmd alone, and its words and redirections expand the value before it
        # (#723 review); when no command word is present, POSIX lets the shell assign before or after opening
        # redirections (dash assigns first), so judge redirections both before and after applying assignments
        # (regalia-kms-r1s.7)
        applied = False
        # FLOOR: exact 622a077 assignment-only test and update on `stripped`, independent of array extraction.
        # Skip chunks whose leading function header or case pattern was stripped (in 622a077 that prefix stayed
        # words[0], so the assignment-only check did not fire, regalia-kms-jm0l).
        if not conditional and floor_words and all(
                _ASSIGNMENT.fullmatch(w) or w in DECLARATIONS or (w.startswith("-") and floor_words[0] in DECLARATIONS)
                for w in floor_words):
            for m in ASSIGN.finditer(stripped):
                floor_vars[m.group(1)] = _expand_floor(m.group(2), floor_vars, assigned)
                applied = True
        # RICH: array assignments + scalar assignments from `remainder`; when `conditional` (stripped case arm
        # or single-line function header), union with prior bindings instead of overwriting them.
        if (array_assigns or words) and all(
                _ASSIGNMENT.fullmatch(w) or w in DECLARATIONS or (w.startswith("-") and words[0] in DECLARATIONS)
                for w in words):
            if array_assigns:
                _apply_array_assigns(array_assigns, rich_vars, assigned)
                applied = True
            for m in ASSIGN.finditer(remainder):
                vname = m.group(1)
                val_cap = []
                vals = _expand_all(m.group(2), rich_vars, assigned, _cap=val_cap)
                if conditional:
                    prior = rich_vars.get(vname)
                    prior_list = list(prior) if isinstance(prior, list) else ([prior] if prior is not None else [])
                    merged_all = list(dict.fromkeys(prior_list + vals))
                    if len(merged_all) > 32 or val_cap:
                        rich_vars[("truncated", vname)] = True
                    merged = _cap_keep_concrete(merged_all, 32)
                    rich_vars[vname] = merged[0] if len(merged) == 1 else merged
                    if prior is None:
                        rich_vars[("may_be_unset", vname)] = True
                else:
                    rich_vars[vname] = vals[0] if len(vals) == 1 else vals
                    rich_vars.pop(("may_be_unset", vname), None)
                    if val_cap:
                        rich_vars[("truncated", vname)] = True
                    else:
                        rich_vars.pop(("truncated", vname), None)
                if ("array", vname) in rich_vars:
                    orig_snaps = list(rich_vars[("array", vname)])
                    new_slot0 = tuple(vals)
                    snaps = list(dict.fromkeys(
                        orig_snaps + [(new_slot0,) + snap[1:] for snap in orig_snaps]
                    ))
                    if len(snaps) > 32:
                        rich_vars[("truncated_array", vname)] = True
                        snaps = snaps[:16] + snaps[-16:]
                    rich_vars[("array", vname)] = snaps
                if vname == "IFS":
                    # a plain IFS=... statement (a command that is nothing but assignments), not a temporary
                    # binding such as `IFS= read`: from this command on, unquoted for-list expansions split on IFS
                    rich_vars[("ifs_assigned",)] = True
                applied = True
        if applied:
            for m in REDIRECT.finditer(command):
                if _in_spans(spans, m.start()):
                    continue
                judge(m.group(1), "redirection")
        temp_assigns = []
        while words and (words[0] in WRAPPERS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0])):
            if words[0] == "while":
                loop_stack.append(None)
            elif _ASSIGNMENT.fullmatch(words[0]):
                temp_assigns.append(words[0])
            words = words[1:]
        if words and words[0] == "done":
            if _pop_for_loop(loop_stack, rich_vars):
                for m in REDIRECT.finditer(command):
                    if not _in_spans(spans, m.start()):
                        judge(m.group(1), "redirection")
            continue
        if len(words) >= 3 and words[0] == "for" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", words[1]) and words[2] == "in":
            scan_inline(words, temp_assigns)
            bind_for_loop(words, has_cmdsubst)
            continue
        if words and words[0] in ("for", "select", "until"):
            loop_stack.append(None)
            if words[0] in ("for", "select"):
                scan_inline(words, temp_assigns)
                continue
        command_name = os.path.basename(words[0].strip("\"'")) if words else None
        if command_name == "unset":
            unset_func = False
            for raw_arg in words[1:]:
                tok = raw_arg.strip("\"'")
                if tok == "--":
                    continue
                if tok.startswith("-"):
                    if "f" in tok[1:]:
                        unset_func = True
                    continue
                if unset_func:
                    continue
                vname = tok.split("[", 1)[0]
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", vname):
                    rich_vars[("may_be_unset", vname)] = True
        if command_name == "systemctl":
            verbs = [systemctl_writes([w.strip("\"'") for w in words[1:]])]
            cap = []
            per_args = [_expanded_choices(raw, rich_vars, assigned, _cap=cap) for raw in words[1:]]
            record_cap(cap)
            arg_lists = [[]]
            capped = False
            for per_word in per_args:
                if len(arg_lists) * len(per_word) > _ARGV_CAP:
                    capped = True
                    break
                arg_lists = [prefix + list(w) for prefix in arg_lists for w in per_word]
            if capped:
                known_complete = set()
                for i, raw in enumerate(words[1:]):
                    if raw.startswith('"') == raw.endswith('"'):
                        am = re.fullmatch(r'"?\$\{([A-Za-z_][A-Za-z0-9_]*)\[[@*]\]\}"?', raw)
                        if am:
                            arr = rich_vars.get(("array", am.group(1)))
                            if (arr is not None and not rich_vars.get(("truncated_array", am.group(1)))
                                    and not rich_vars.get(("truncated", am.group(1)))
                                    and not (rich_vars.get(("ifs_assigned",)) and not raw.startswith('"'))
                                    and all(el[1] for snap in arr for slot in snap for el in slot)):
                                known_complete.add(i)
                verbs.extend(_systemctl_capped_verbs(per_args, known_complete))
            else:
                for argv in arg_lists:
                    verbs.append(systemctl_writes(argv))
            for verb in verbs:
                if verb:
                    f = Finding(name, number, SYSTEMD_ETC, SYSTEMD_ETC, "systemctl " + verb)
                    if f not in findings:
                        findings.append(f)
        if command_name in SHELL_WRITERS:
            args = words[1:]
            if command_name in COPY_COMMANDS:
                for i in _written_args(command_name, [w.strip("\"'") for w in args]):
                    judge_floor(_strip_path_prefix(args[i]), command_name)
                cap = []
                per_args = [_copy_arg_choices(raw, rich_vars, assigned, _cap=cap) for raw in args]
                record_cap(cap)
                arg_lists = [[]]
                capped = False
                for per_word in per_args:
                    if len(arg_lists) * len(per_word) > _ARGV_CAP:
                        capped = True
                        break
                    arg_lists = [prefix + list(w) for prefix in arg_lists for w in per_word]
                if capped:
                    for per_word in per_args:
                        for w in per_word:
                            for _, arg_text, complete in w:
                                record(_strip_path_prefix(arg_text), complete, command_name)
                else:
                    for argv in arg_lists:
                        for i in _copy_written(command_name, [tok for tok, _, _ in argv]):
                            _, arg_text, complete = argv[i]
                            record(_strip_path_prefix(arg_text), complete, command_name)
            else:
                for i in _written_args(command_name, [w.strip("\"'") for w in args]):
                    judge(_strip_path_prefix(args[i]), command_name)
        scan_inline(words, temp_assigns)
        if functions and command_name in functions and command_name not in call_stack:
            call_floor = dict(floor_vars)
            call_rich = {
                k: v for k, v in rich_vars.items()
                if not (isinstance(k, str) and k.isdigit())
                and not (isinstance(k, tuple) and len(k) == 2 and k[0] == "truncated" and isinstance(k[1], str) and k[1].isdigit())
            }
            for idx, raw_arg in enumerate(words[1:10], 1):
                arg_cap = []
                vals = _expand_all(raw_arg, rich_vars, assigned, _cap=arg_cap)
                call_rich[str(idx)] = vals[0] if len(vals) == 1 else vals
                if arg_cap:
                    call_rich[("truncated", str(idx))] = True
            next_stack = call_stack | {command_name}
            call_loops = []
            for body_no, body_text in functions[command_name]:
                _scan_code(body_text, body_no, name, call_floor, call_rich, assigned, findings, depth + 1,
                           functions, next_stack, loop_stack=call_loops, mask=mask)


def _scan_lines(lines, name, mask=False):
    if mask:
        lines = [(number, _mask_cmdsubst(line)) for number, line in lines]
    floor_vars, rich_vars, assigned, findings, loop_stack = {}, {}, set(), [], []
    functions = _extract_functions(lines)
    for _, line in lines:
        for m in ASSIGN.finditer(line):
            assigned.add(m.group(1))
    for number, line in lines:
        # command by command, in the order the shell runs them: an assignment counts from its own command on, so
        # DEST=/etc/x; echo > "$DEST"; DEST=/tmp/out writes /etc/x (#723 review: all of a line's assignments were applied
        # before any of its commands)
        _scan_code(line, number, name, floor_vars, rich_vars, assigned, findings, functions=functions, loop_stack=loop_stack, mask=mask)
    return findings


# ------------------------------------------------------------------------------------------------ units, tmpfiles

UNIT_WRITE_KEYS = ("ReadWritePaths", "BindPaths")
EXEC_KEYS = re.compile(r"^(Exec(?:Start|StartPre|StartPost|Stop|StopPost|Reload|Condition))=(.*)$")


def scan_unit(text, name):
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        key, _, value = line.partition("=")
        if key in UNIT_WRITE_KEYS:
            for word in value.split():
                path = word.lstrip("-+")
                for part in (path.split(":")[:2] if key == "BindPaths" else [path]):
                    entry = per_host(part, True)
                    if entry:
                        findings.append(Finding(name, number, part, entry, key + "="))
        elif key == "ConfigurationDirectory":
            for word in value.split():
                path = "/etc/" + word.split(":")[0]
                entry = per_host(path, True)
                if entry:
                    findings.append(Finding(name, number, path, entry, key + "="))
        m = EXEC_KEYS.match(line)
        if m:
            command = m.group(2).lstrip("-+!@:|")
            for f in scan_shell(command, name):
                findings.append(f._replace(line=number, how=m.group(1) + "=: " + f.how))
            inner = re.search(r"\bsh -c (['\"])(.*)\1", command)
            if inner:
                for f in scan_shell(inner.group(2), name):
                    findings.append(f._replace(line=number, how=m.group(1) + "= sh -c: " + f.how))
    return findings


def scan_tmpfiles(text, name):
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split()
        if not fields or fields[0].startswith("#") or len(fields) < 2:
            continue
        kind, path = fields[0], fields[1]
        entry = per_host(path, True)
        if not entry:
            continue
        target = fields[6] if len(fields) > 6 else None
        if Path(name).name == LINKS and kind.rstrip("!") in ("L", "L+") and target == hostpaths.persistent(path):
            continue
        findings.append(Finding(name, number, path, entry, "tmpfiles %s%s" % (kind, " -> %s" % target if target else "")))
    return findings


# ------------------------------------------------------------------------------------------------ the tree


def deploy_files(root=ROOT):
    """{relative path: kind} of every file scanned."""
    out = {}
    for path in sorted((root / "deploy").rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        rel = str(path.relative_to(root))
        if path.suffix == ".py":
            out[rel] = "python"
        elif path.suffix == ".sh" or (path.parent.name in ("initrd", "generators") and path.suffix == "" and path.read_bytes()[:2] == b"#!"):
            out[rel] = "shell"
        elif path.name.endswith(".tmpfiles.conf"):
            out[rel] = "tmpfiles"
        elif any(d in path.parents for d in [root / u.relative_to(ROOT) for u in UNIT_DIRS]) and (
                path.suffix in (".service", ".timer", ".path", ".socket", ".mount", ".target")
                or (path.suffix == ".conf" and path.parent.name.endswith((".service.d", ".timer.d", ".path.d", ".socket.d")))):
            out[rel] = "unit"
    return out


def scan(root=ROOT, overrides=None):
    """Every finding in deploy/ (overrides: {relative path: text}, a mutant's)."""
    overrides = overrides or {}
    files = deploy_files(root)
    for rel in overrides:
        files.setdefault(rel, "python" if rel.endswith(".py") else "shell" if rel.endswith(".sh") else
                         "tmpfiles" if rel.endswith(".tmpfiles.conf") else "unit")
    read = lambda rel: overrides[rel] if rel in overrides else (root / rel).read_text(errors="replace")    # noqa: E731
    texts = {rel: read(rel) for rel, kind in files.items() if kind == "python"}
    focus = None
    if overrides:
        # a mutant's scan: the files it changed, and every module that imports a changed module (its constants), in
        # full; the rest are the tree as it is, which the clean scan covers
        changed = {Path(rel).stem for rel in overrides if rel.endswith(".py")}
        focus = set(overrides) | {rel for rel in texts if changed & set(_aliases(_parse_file(rel, texts[rel])).values())}
    findings = scan_python_tree(texts, focus)
    for rel, kind in sorted(files.items()):
        if focus is not None and rel not in focus:
            continue
        if kind == "shell":
            findings += scan_shell(read(rel), rel)
        elif kind == "unit":
            findings += scan_unit(read(rel), rel)
        elif kind == "tmpfiles":
            findings += scan_tmpfiles(read(rel), rel)
    return sorted(set(findings))


def describe(f):
    if f.entry == SYSTEMD_ETC:
        return "%s:%d writes %s (%s): /etc/systemd/system is empty when PID 1 loads units on a verity host and gone at the " \
               "next boot; enable or configure it in the image, under /usr (deploy/baremetal/image/units-enabled.txt " \
               "[per-host], gated on a per-host file)" % (f.file, f.line, f.path, f.how)
    if f.entry == "(nesting limit)":
        return "%s:%d could not be scanned (%s: %s): shell nesting exceeded the scanner's limit; simplify the line so it can be scanned" \
               % (f.file, f.line, f.path, f.how)
    if f.entry == "(unparsed)":
        return "%s:%d could not be scanned (%s: %s): shell syntax could not be parsed; fix or simplify the construct so it can be scanned" \
               % (f.file, f.line, f.path, f.how)
    return "%s:%d writes %s (%s) by its /etc name: %s is this host's own (hostpaths.PER_HOST) and lives on /var; " \
           "write %s (hostpaths.persistent)" % (f.file, f.line, f.path, f.how, f.entry, hostpaths.VAR_ETC + f.entry[len("/etc"):])


if __name__ == "__main__":
    found = scan()
    for f in found:
        print(describe(f))
    sys.exit(1 if found else 0)
