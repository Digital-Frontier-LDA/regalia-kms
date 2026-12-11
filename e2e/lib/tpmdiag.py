"""What a software-TPM run keeps, so a TPM failure is diagnosed from ONE run (regalia-zga, regalia-a0y).

Both of 2026-10-24's TPM failures needed evidence the runs did not keep: swtpm logged at its default level (nothing
per command), the QEMU boot test gave swtpm no log at all, and the tool versions were only in apt's install output.
regalia-a0y's cause took an experiment branch with --log level=20 to find. Every harness that starts a swtpm now:
  - logs it at LOG_LEVEL (each command and response, with the control channel's CMD_CANCEL_TPM_CMD and friends);
  - says which swtpm, libtpms, tpm2-tools, tpm2-abrmd, GLib, QEMU and kernel it ran on (versions()).
tpm2-tss is left as it is: it already logs its warnings and errors to stderr (TSS2_LOG's default, all+warning), which
the harnesses keep in their failures, and every refusal ends with the TPM's own last line (#450): a TPM_RC_SESSION_MEMORY
(0x903) is read from there. Redirecting it to a file would hide it.
The CI jobs upload these on failure (.github/actions/tpm-diagnostics). Test TPMs only: no production key passes here.
"""
import json
import os
import shutil
import subprocess

LOG_LEVEL = 20
KEEP_DIR = "/tmp/regalia-tpm-diagnostics"   # outlives a harness that removes its work directory; the CI action reads /tmp
# regalia-q84 (review F2 on #800): written beside the kept logs when a fixture tpm2-abrmd died, even on a run that passed;
# the jobs' "A recorded tpm2-abrmd death" step finds it (at most two levels under KEEP_DIR) and runs the diagnostics step
DEATHS = "abrmd-deaths.json"


def log_arg(path):
    """swtpm's --log value: `path` at LOG_LEVEL."""
    return "file=%s,level=%d" % (path, LOG_LEVEL)


def _mkdirs(path):
    """Create the missing levels of `path` 0o700, shallowest first (tolerating a level that appeared in between)."""
    missing = []
    current = path
    while True:
        try:
            os.stat(current)
            break
        except FileNotFoundError:
            missing.append(current)
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
    for level in reversed(missing):
        try:
            os.mkdir(level, 0o700)
        except FileExistsError:
            pass


def _evidence_dir(path):
    """regalia-kms-257p: hold the evidence directory `path` by fd, so a write under it can never be redirected. It is
    created 0o700 (tolerating that it is already there), opened without following a pre-planted symlink, and fstat
    proves it is owned by us and not group- or other-writable, refusing (raising) otherwise. The caller closes the fd."""
    _mkdirs(os.path.dirname(path))
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        raise RuntimeError("refusing the evidence directory %s: %s" % (path, error)) from error
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        os.close(fd)
        raise RuntimeError("refusing the evidence directory %s: owned by uid %d, mode %#o" % (path, info.st_uid, info.st_mode & 0o7777))
    return fd


def _fresh_file(directory, dir_fd, base):
    """regalia-kms-257p: create `base` — then base.1, base.2, ... — in the held directory: O_EXCL never overwrites a
    taken name, O_NOFOLLOW never follows a pre-planted symlink (refusing, raising). Returns (fd, name); the fd is the
    caller's to close."""
    for attempt in range(100):
        name = base if attempt == 0 else "%s.%d" % (base, attempt)
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            continue
        except OSError as error:
            raise RuntimeError("refusing the evidence file %s/%s: %s" % (directory, name, error)) from error
        return fd, name
    raise RuntimeError("no fresh name for %s under %s" % (base, directory))


def keep(files, label, root=KEEP_DIR, environ=None):
    """Copy {relative name: path} under root/label, so a harness that removes its work directory (the three-node
    scripts do, in their `finally`) still leaves its TPM logs for the CI action. Only in CI (RUNNER_ENVIRONMENT, which
    the jobs' sudo preserves) or with REGALIA_KEEP_TPM_LOGS=1: a laptop run leaves nothing behind. Returns what it kept.
    regalia-kms-257p: the evidence directory is held by fd and proven ours by fstat, and every file is created
    O_EXCL | O_NOFOLLOW inside it — a pre-planted symlink in the shared /tmp is refused, a taken name a fresh suffix."""
    environ = os.environ if environ is None else environ
    if not (environ.get("RUNNER_ENVIRONMENT") or environ.get("REGALIA_KEEP_TPM_LOGS") == "1"):
        return []
    kept = []
    for name, path in sorted(files.items()):
        if os.path.isfile(path):
            directory, base = os.path.split(os.path.join(root, label, name))
            with open(path, "rb") as source:
                data = source.read()
            fd = _evidence_dir(directory)
            try:
                file_fd, created = _fresh_file(directory, fd, base)
            finally:
                os.close(fd)
            with os.fdopen(file_fd, "wb") as kept_file:
                kept_file.write(data)
            kept.append(os.path.join(directory, created))
    return kept


def keep_deaths(evidence, label, root=KEEP_DIR, environ=None):
    """regalia-q84: the fixture's tpm2-abrmd deaths (Cluster.abrmd_evidence) as root/label/DEATHS, under keep()'s rule (CI
    or REGALIA_KEEP_TPM_LOGS=1 only), so a job keeps the TPM logs of a run whose death recovered. Returns its path or
    None; regalia-kms-257p's held-directory, O_EXCL | O_NOFOLLOW creation applies here too."""
    environ = os.environ if environ is None else environ
    if not evidence or not (environ.get("RUNNER_ENVIRONMENT") or environ.get("REGALIA_KEEP_TPM_LOGS") == "1"):
        return None
    directory = os.path.join(root, label)
    data = json.dumps(evidence, indent=1, sort_keys=True).encode()
    fd = _evidence_dir(directory)
    try:
        file_fd, created = _fresh_file(directory, fd, DEATHS)
    finally:
        os.close(fd)
    with os.fdopen(file_fd, "wb") as kept_file:
        kept_file.write(data)
    return os.path.join(directory, created)


def _first_line(argv):
    if not shutil.which(argv[0]):
        return "absent"
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        return "<%s>" % error
    text = (done.stdout or done.stderr).strip().splitlines()
    return text[0].strip()[:160] if text else "<no output, %d>" % done.returncode


def _package(name):
    if not shutil.which("dpkg-query"):
        return "?"
    try:
        done = subprocess.run(["dpkg-query", "-W", "-f=${Version}", name], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return "?"
    return done.stdout.strip() or "absent"


def _any_package(*names):
    """The first of `names` that is installed (Ubuntu's t64 renames), else what the last one says; none named, "absent"."""
    version = "absent"
    for name in names:
        version = _package(name)
        if version not in ("absent", "?"):
            return version
    return version


def versions():
    """One line naming what the software TPM ran on: the evidence regalia-a0y had to dig out of apt's output."""
    parts = ["swtpm %s" % _first_line(["swtpm", "--version"]),
             "libtpms %s" % (_package("libtpms0") if _package("libtpms0") not in ("absent", "?") else _package("libtpms-dev")),
             "tpm2-tools %s" % _first_line(["tpm2_startup", "--version"]),
             # regalia-q84: the three-node jobs reach their TPMs through tpm2-abrmd, which once aborted on a GLib assertion
             "tpm2-abrmd %s" % _package("tpm2-abrmd"),
             "glib %s" % _any_package("libglib2.0-0t64", "libglib2.0-0"),
             "qemu %s" % _first_line(["qemu-system-x86_64", "--version"]),
             "kernel %s" % os.uname().release]
    return "TPM stack: " + " | ".join(parts)
