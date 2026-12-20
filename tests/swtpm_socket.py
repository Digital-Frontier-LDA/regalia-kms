"""swtpm for tests (regalia-kms-0jav): a short UnixIO socket path, and a simulator the test owns from start to exit.

Unix domain socket paths (sun_path) are bounded at ~108 bytes; a long TMPDIR or working directory
pushes sockets placed under a test's own temp dir past that limit and swtpm fails to start.
Only the socket lives under /tmp/sw*; --tpmstate stays in the test's own directory.

start_swtpm runs swtpm in the foreground, as a child of this process: the cleanup signals that child and nothing
else, and the child's exit status is the proof that it ended. Until there is one, remove_dir refuses to remove
the directories it uses. Cleanups run in reverse, so register them as: remove_dir, swtpm_socket, start_swtpm."""
import contextlib
import os
import shutil
import subprocess
import tempfile
import time
import types

MAX_CTRL_BYTES = 100
START_SECONDS = 30
STOP_SECONDS = 10
_not_ended = []                                               # every Swtpm whose exit has not been seen


class Swtpm:
    """A swtpm this process started, on `sock`, with its state in `state`."""

    def __init__(self, state, sock, *extra):
        self.dirs, self.pid_file = (state, os.path.dirname(sock)), sock + ".pid"
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.pid_file)                          # an earlier start's, on the same socket
        self.stderr = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=" + state, "--server", "type=unixio,path=" + sock,
                                      "--ctrl", "type=unixio,path=" + sock + ".ctrl", "--flags", "not-need-init,startup-clear",
                                      "--pid", "file=" + self.pid_file, *extra], stdout=subprocess.DEVNULL, stderr=self.stderr)
        _not_ended.append(self)

    def wait_until_ready(self):
        """swtpm writes its pid file once it listens on both sockets."""
        deadline = time.monotonic() + START_SECONDS
        while True:
            with contextlib.suppress(FileNotFoundError, ValueError):
                with open(self.pid_file) as f:
                    if int(f.read()) == self.proc.pid:
                        return
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.stderr.seek(0)
                raise RuntimeError("swtpm did not start (exit status %s): %s" % (
                    self.proc.returncode, self.stderr.read().decode(errors="replace")))
            time.sleep(0.02)

    def stop(self):
        """SIGTERM, and return once it has ended. Raises if it had to be killed, or if its exit was not seen."""
        if self not in _not_ended:
            return
        killed = False
        self.proc.terminate()                                 # Popen signals only a child it has not reaped
        try:
            self.proc.wait(STOP_SECONDS)
        except subprocess.TimeoutExpired:
            killed = True
            self.proc.kill()
            try:
                self.proc.wait(STOP_SECONDS)
            except subprocess.TimeoutExpired:
                raise RuntimeError("swtpm (pid %d) is still running after SIGKILL; kept %s" % (
                    self.proc.pid, " and ".join(self.dirs))) from None
        _not_ended.remove(self)
        self.stderr.close()
        if killed:
            raise RuntimeError("swtpm (pid %d) did not end within %s s of SIGTERM; killed" % (self.proc.pid, STOP_SECONDS))


def _holds(d, path):
    """Whether `path` is `d` or below it."""
    d = os.path.realpath(d)
    return os.path.commonpath((d, os.path.realpath(path))) == d


def remove_dir(d):
    """Remove `d`, unless a swtpm whose exit was not seen has its state or socket in it: then keep it and raise."""
    for s in _not_ended:
        if any(_holds(d, used) for used in s.dirs):
            raise RuntimeError("kept %s: swtpm (pid %d) may still use it" % (d, s.proc.pid))
    shutil.rmtree(d)


def swtpm_socket(test, name="s"):
    """Return a short UnixIO socket path in a fresh /tmp/sw* dir and register its removal on `test`."""
    d = tempfile.mkdtemp(prefix="sw", dir="/tmp")
    sock = os.path.join(d, name)
    if len((sock + ".ctrl").encode("utf-8")) >= MAX_CTRL_BYTES:
        shutil.rmtree(d, ignore_errors=True)
        raise AssertionError("swtpm socket path %r (+ .ctrl) is not under %d bytes" % (sock, MAX_CTRL_BYTES))
    test.addCleanup(remove_dir, d)
    return sock


def _require_guarded(test, state):
    """Refuse a state directory that `test`'s cleanups would remove without asking remove_dir. They may come from a
    base class that knows nothing of swtpm: then give swtpm a directory of its own."""
    removals = {f for f, args, _ in test._cleanups if f in (shutil.rmtree, remove_dir) and _holds(args[0], state)}
    if removals != {remove_dir}:
        raise AssertionError("the swtpm state %s must be removed by remove_dir, and by nothing else: register it first" % state)


def start_swtpm(test, state, sock, *extra):
    """Start a swtpm and return it once it listens. `test`'s cleanup stops it, also if this raises."""
    if hasattr(test, "_cleanups"):                            # a TestCase; running_swtpm registers its own
        _require_guarded(test, state)
    swtpm = Swtpm(state, sock, *extra)
    test.addCleanup(swtpm.stop)
    swtpm.wait_until_ready()
    return swtpm


@contextlib.contextmanager
def running_swtpm():
    """For a script: a running swtpm as (its state directory, its socket path), stopped and removed on exit."""
    with contextlib.ExitStack() as stack:
        owner = types.SimpleNamespace(addCleanup=stack.callback)
        state = tempfile.mkdtemp()
        owner.addCleanup(remove_dir, state)
        sock = swtpm_socket(owner)
        start_swtpm(owner, state, sock)
        yield state, sock
