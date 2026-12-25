"""The files only the product writes, and the guard that keeps a test from writing one (regalia-kms-2kmi).

The one-node test passed for weeks while no single-node host could get a lease: its fixture wrote the daemon's etcd state
and session key itself, so nothing noticed that nothing on a host would. This module names those files once, for the three
checks that keep a fixture from standing in for the product again:

  A  tests/test_one_node_product_files.py reads the source of everything e2e/one-node.py reaches, on every pull request;
  B  Guard, here: a Python audit hook in the running test, which refuses the write and keeps a record of it, so that a
     swallowed exception still fails the run (one-node.py's last check wants the record empty);
  C  the proof of origin, in e2e/one-node.py: what the files say is held to the live daemon, to etcd and to the enrolment
     journal. C is the guarantee. A and B see what this process does; a child process that is handed only a directory
     passes under both, and is caught by C.

WHO MAY WRITE THEM. STATE_FILES: the KMS daemon, so no Python code at all. ENROLMENT_FILES: enrolment's one function
(enrol.enrol_etcd), while it runs. The guard finds that function on the call stack, so there is no switch a test could
leave open, and it never lets a STATE_FILES write through, whoever is on the stack.

DELETING one is allowed: a simulated reboot empties /run, as a real one does. Names are matched, not whole paths: a fixture
keeps such files under its own directories and binds them into place."""
import os
import re
import sys

STATE_FILES = ("applied.json", "session-key.json")
ENROLMENT_FILES = ("etcd.conf.yml", "peer.crt", "peers.pem", "regalia-etcd-peer.key")
PRODUCT_FILES = STATE_FILES + ENROLMENT_FILES
# a listed name as a whole path component or word: neither ".applied.json.123" (the daemon's temporary) nor "x-peer.crt"
NAMED = re.compile(r"(?<![\w.-])(%s)(?![\w.-])" % "|".join(re.escape(name) for name in PRODUCT_FILES))

WRITING_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# CPython's own event names: "open" is raised by open() and os.open(), "os.rename" by os.rename() and os.replace()
DESTINATIONS = {"os.rename": 1, "os.link": 1, "os.symlink": 1, "os.truncate": 0}      # event -> which argument is written
COMMANDS = {"subprocess.Popen": 1, "os.system": 0, "os.exec": 1, "os.posix_spawn": 1}  # event -> which argument is the command
JUDGED = frozenset(("open",)) | frozenset(DESTINATIONS) | frozenset(COMMANDS)
# commands that only read or remove what they name
HARMLESS = ("cat", "rm", "stat")


class ProductFileWritten(RuntimeError):
    """A test tried to write a file only the product writes."""


def _text(value):
    """`value` as text, or None when it is not a path or a word (a file descriptor, None)."""
    if isinstance(value, (str, bytes, os.PathLike)):
        return os.fsdecode(value)
    return None


def _file(path):
    """The listed name `path` ends in, or None."""
    text = _text(path)
    name = os.path.basename(text) if text else None
    return name if name in PRODUCT_FILES else None


def _named_by(command):
    """The listed names a command (an argument list, or one shell line) gives, except where it only reads or removes them."""
    if isinstance(command, (str, bytes, os.PathLike)):
        return NAMED.findall(_text(command))              # a shell line: refused whatever it does, it can redirect
    words = [_text(word) or "" for word in command or ()]
    if words and os.path.basename(words[0]) in HARMLESS:
        return []
    return [name for word in words for name in NAMED.findall(word)]


def written(event, args):
    """The listed names the audited operation would write."""
    if event == "open":
        path, mode, flags = (tuple(args) + (None, None, None))[:3]
        writes = (isinstance(mode, str) and set(mode) & set("wax+")) or (isinstance(flags, int) and flags > 0 and flags & WRITING_FLAGS)
        name = _file(path) if writes else None
        return [name] if name else []
    if event in DESTINATIONS:
        name = _file(args[DESTINATIONS[event]])
        return [name] if name else []
    if event in COMMANDS:
        return _named_by(args[COMMANDS[event]])
    return []


class Guard:
    """Layer B. `enrolment`: the product function (enrol.enrol_etcd) whose writes of ENROLMENT_FILES are let through while it
    is on the call stack. `refused` is the record: one line for each write refused."""

    def __init__(self, enrolment=None):
        self.enrolment = getattr(enrolment, "__code__", None)
        self.refused = []

    def install(self):
        """For the rest of this process: an audit hook cannot be removed."""
        sys.addaudithook(self._hook)
        return self

    def live(self, directory):
        """Whether the hook is on in this process: a planted write of applied.json in `directory` is refused. Its record is
        taken back, so that `refused` holds only what the test itself tried."""
        before = len(self.refused)
        try:
            with open(os.path.join(directory, "applied.json"), "w"):
                pass
        except ProductFileWritten:
            planted = self.refused[before:]
            del self.refused[before:]
            return planted == ["applied.json by open"]
        os.unlink(os.path.join(directory, "applied.json"))
        return False

    def _hook(self, event, args):
        if event in JUDGED:
            self.judge(event, args)

    def _enrolling(self):
        frame = sys._getframe(1)
        while frame is not None and self.enrolment is not None:
            if frame.f_code is self.enrolment:
                return True
            frame = frame.f_back
        return False

    def judge(self, event, args):
        for name in written(event, args):
            # its own files, and only by a file operation of its own: it runs no command that names them
            if name in ENROLMENT_FILES and event not in COMMANDS and self._enrolling():
                continue
            owner = "the KMS daemon" if name in STATE_FILES else "enrolment (enrol.enrol_etcd)"
            self.refused.append("%s by %s" % (name, event))
            raise ProductFileWritten("a test tried to write %s (%s): only %s writes it, so that the test shows what a host "
                                     "does (regalia-kms-2kmi)" % (name, event, owner))
