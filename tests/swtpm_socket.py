"""Short UnixIO socket paths for swtpm in tests (regalia-kms-0jav), and a cleanup that leaves no swtpm behind.

Unix domain socket paths (sun_path) are bounded at ~108 bytes; a long TMPDIR or working directory
pushes sockets placed under a test's own temp dir past that limit and swtpm fails to start.
Only the socket lives under /tmp/sw*; --tpmstate stays in the test's own directory.

The cleanup stops the swtpm on the socket and waits for its exit before it removes anything. It finds it by
the socket in its arguments, so a setUp that failed before it read the pid file is covered too. Ask for the
socket after registering the state directory's removal: cleanups run in reverse, so the state outlives swtpm."""
import contextlib
import os
import shutil
import signal
import tempfile
import time

MAX_CTRL_BYTES = 100
STOP_SECONDS = 10


def _make(name="s"):
    d = tempfile.mkdtemp(prefix="sw", dir="/tmp")
    sock = os.path.join(d, name)
    if len((sock + ".ctrl").encode("utf-8")) >= MAX_CTRL_BYTES:
        shutil.rmtree(d, ignore_errors=True)
        raise AssertionError("swtpm socket path %r (+ .ctrl) is not under %d bytes" % (sock, MAX_CTRL_BYTES))
    return d, sock


def _running(sock):
    """The processes with `sock` as a socket argument (type=unixio,path=...). One that has ended but is not reaped
    yet has no arguments, so it does not count. Read from /proc: without one (not Linux) nothing is found."""
    want, pids = os.fsencode("path=" + sock), []
    for entry in os.listdir("/proc") if os.path.isdir("/proc") else ():
        if entry.isdigit():
            with contextlib.suppress(OSError):                # it ended meanwhile
                with open("/proc/%s/cmdline" % entry, "rb") as f:
                    if any(want in arg.split(b",") for arg in f.read().split(b"\0")):
                        pids.append(int(entry))
    return pids


def _signal_and_wait(sock, signum):
    """Send `signum` to what runs on `sock` and wait for its exit: what still runs after STOP_SECONDS."""
    deadline = time.monotonic() + STOP_SECONDS
    for pid in _running(sock):
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signum)
    while (left := _running(sock)) and time.monotonic() < deadline:
        time.sleep(0.02)
    return left


def _stop_and_remove(d, sock):
    """Stop the swtpm on `sock`, then remove its directory. Raises if it had to be killed or the directory stays."""
    stuck = _signal_and_wait(sock, signal.SIGTERM)
    left = _signal_and_wait(sock, signal.SIGKILL) if stuck else []
    try:
        shutil.rmtree(d)
    finally:
        if stuck:
            raise RuntimeError("swtpm on %s did not end within %s s of SIGTERM (pid %s); %s" % (
                sock, STOP_SECONDS, stuck, "still running after SIGKILL: %s" % left if left else "killed"))


def swtpm_socket(test, name="s"):
    """Return a short UnixIO socket path in a fresh /tmp/sw* dir; `test`'s cleanup stops its swtpm and removes it."""
    d, sock = _make(name)
    test.addCleanup(_stop_and_remove, d, sock)
    return sock


@contextlib.contextmanager
def swtpm_socket_ctx(name="s"):
    """Context manager yielding a short UnixIO socket path in a fresh /tmp/sw* dir; on exit its swtpm is stopped
    and the dir removed. Open the state directory outside it."""
    d, sock = _make(name)
    try:
        yield sock
    finally:
        _stop_and_remove(d, sock)
