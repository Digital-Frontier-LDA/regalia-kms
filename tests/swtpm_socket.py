"""Short UnixIO socket paths for swtpm in tests (regalia-kms-0jav).

Unix domain socket paths (sun_path) are bounded at ~108 bytes; a long TMPDIR or working directory
pushes sockets placed under a test's own temp dir past that limit and swtpm fails to start.
Only the socket lives under /tmp/sw*; --tpmstate stays in the test's own directory."""
import contextlib
import os
import shutil
import tempfile

MAX_CTRL_BYTES = 100


def _make(name="s"):
    d = tempfile.mkdtemp(prefix="sw", dir="/tmp")
    sock = os.path.join(d, name)
    if len((sock + ".ctrl").encode("utf-8")) >= MAX_CTRL_BYTES:
        shutil.rmtree(d, ignore_errors=True)
        raise AssertionError("swtpm socket path %r (+ .ctrl) is not under %d bytes" % (sock, MAX_CTRL_BYTES))
    return d, sock


def swtpm_socket(test, name="s"):
    """Return a short UnixIO socket path in a fresh /tmp/sw* dir and register its removal on `test`."""
    d, sock = _make(name)
    test.addCleanup(shutil.rmtree, d, True)
    return sock


@contextlib.contextmanager
def swtpm_socket_ctx(name="s"):
    """Context manager yielding a short UnixIO socket path in a fresh /tmp/sw* dir, removed on exit."""
    d, sock = _make(name)
    try:
        yield sock
    finally:
        shutil.rmtree(d, ignore_errors=True)
