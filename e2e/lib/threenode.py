"""Three KMS nodes on one machine, for the recovery rehearsals (#70: automatic recovery; #71: total outage).

Each node is what a host is, less the boot (tier N of #70's design): its own network namespace, its own
software TPM (EK, AK, the membership anchor and the heartbeat counter in it), its own configuration and
state directories, and its own processes: the node's real programs (deploy/baremetal/node.py's services),
each a transient systemd unit (systemd-run) in the node's namespace, with the IDENTITY of its installed unit
(User, Group, SupplementaryGroups, capabilities, NoNewPrivileges, UMask) and its restarts (Restart=,
RestartSec=...), both read from the unit file itself, so the two cannot drift, and no view of the other nodes'
directories (InaccessiblePaths). The rest of the installed units' sandbox is e2e/node-units-systemd.py's test,
for one node.

    cluster = Cluster(work)          # namespaces, TPMs, identities, the chain, the configurations
    cluster.build()
    cluster.start("a")               # sync, then wg-apply (as a host's path unit would run it)
    cluster.stop("a")                # a power cycle: its processes stop, its /run is emptied, its TPM restarts
                                     # (Startup(CLEAR): resetCount up, PCRs reset), its time unauthenticated
    cluster.stop("a", power=None)    # a service crash: the processes only
    cluster.close()                  # everything this made, removed

Stand-ins, each named where it is made, and each replaceable when the real piece runs here:
  * authenticated time: authtime.Service with a reading that says chrony is synchronised with two NTS
    sources. It writes the real status file the services read; `cluster.time[n] = False` makes it say
    not authenticated (#70 blackout 3b);
  * heartbeats: none from here (#199, membership v4): the nodes sign their own (beat.py) with their TPM
    signing keys, each node's PCR 11 extended as a booted image's and signed by a fixture system-phase PCR key
    (its tpm2-pcr-signature.json and the key bound at /run/systemd in its units), and the owner's two keys
    (ADR-0002 D30) on a SoftHSM token, signed through Pkcs11Signer as the YubiKeys are; owner_beat() is the hand
    recovery;
  * a new epoch (advance): a root- or owner-signed envelope given to one seed node while its services are down;
    the running nodes pull it from there with their real sync (revoke_by_nodes and revoke_by_owner are revoke.py's
    own paths);
  * the pre-root client's two systemd roles: the local half, unsealed by this fixture from the node's TPM,
    passed as a plain credential (on a host LoadCredentialEncrypted= unseals it under the TPM's policy), and
    the key socket (socket activation, systemd-cryptsetup's side played by this fixture);
  * regalia-wg-apply.path: the same trigger (PathChanged= on the published chain), a transient path unit.
  * regalia-esp-advance (#66 B3): the node's real command, as root with the installed unit's identity, at start and
    from a transient path unit on the published chain; its ESP is a directory of the node's own (esp/, not a FAT
    partition, and nothing boots from it) and its anchor lock is in the node's run directory. sync (and deliver,
    through the node's Store) never moves the TPM anchor: this does, so advance() checks that each running node's
    anchor follows the epoch.

Underlay: a bridge in a switch namespace, node i at 192.0.2.(10*i)/24. Each node's site configuration names
the others' underlay addresses, its boot mesh (wg-unlock) and its service mesh (wg-svc), as on a host.
Root only; it changes the machine (namespaces, interfaces, transient units), so its callers run only on a
throwaway machine (a GitHub-hosted runner)."""
import collections
import configparser
import contextlib
import grp
import hashlib
import json
import os
import pathlib
import re
import resource
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
# regalia-admission's StateDirectoryMode, read from the shipped unit: the fixture's directory is what a host's is, so
# whether its trail's shipper can pass it is the unit's to decide (#340, #345)
def _state_directory_mode(unit):
    for line in (ROOT / "deploy" / "baremetal" / "units" / unit).read_text().splitlines():
        if line.startswith("StateDirectoryMode="):
            return int(line.split("=", 1)[1], 8)
    raise RuntimeError("%s declares no StateDirectoryMode" % unit)


ADMISSION_DIR_MODE = _state_directory_mode("regalia-admission.service")
# the nodes' TPMs are swtpm sockets here, which node.validate accepts only under its test-only switch (regalia-afi, b9 on
# #596): every unit the fixture starts carries it, and so does a Cluster's own process (set when one is made, never on
# import: the unit tests import this module). It stays with tpm2-abrmd too: node.validate's switch is what
# accepts tabrmd (the kernel's resource manager, swtpm --vtpm-proxy, is out of reach on GitHub's runners: #597)
SIMULATOR_ENV = "Environment=REGALIA_TCTI_ALLOW_SIMULATOR=1"

# regalia-afi (#592): the nodes reach their TPMs through one tpm2-abrmd per node, as a host's services reach /dev/tpmrm0.
# The raw swtpm socket, every client straight to it, was the default until #592's second half: it has three session
# slots, which the services' concurrent clients exhausted (0x903, on both runner images: #605's probe, and #514's
# flush-and-retry hid it). REGALIA_E2E_TPM, the switch between the two, is gone, and a run that still sets it is refused
# (refuse_retired_switch). Each node's tpm2-abrmd is on a dbus-daemon of the node's own, listening under its directory, as
# its services' SESSION bus, under a name of the node's own (abrmd_tcti): so their system bus stays the host's (admission's
# `systemctl show`, as its own user, needs it), and InaccessiblePaths= on the other nodes' directories hides their buses
# with the rest. The units have their own node's raw socket hidden too (unit_tpm_properties), and this process's own TPM
# calls take the same route (Cluster.tpm_of). The one raw client left is the pre-root unlock client (cmd/regalia-unlock
# speaks to a socket or a device, never tabrmd), run only while none of the node's units does (Cluster._initrd_only).
RETIRED_SWITCH = "REGALIA_E2E_TPM"
# what close() keeps of each node for a failing CI job: .github/actions/tpm-diagnostics finds them by these names, and
# tests/test_tpm_diagnostics_action.py holds the two together (a name the action does not find is not uploaded)
KEPT_LOGS = ("tpm.log", "abrmd.log", "dbus.log")
ABRMD_NAME = "com.intel.tss2.Tabrmd"
# regalia-q84: the FIXTURE's tpm2-abrmd (3.0.0 with GLib 2.88 on ubuntu-26.04) has aborted twice mid-scenario on a GLib
# assertion (g_hash_table_remove_node: nnodes > 0), and the node then had no TPM until its next power cycle. A supervisor
# thread (Cluster._abrmd_watch) keeps the evidence of each death (its signal, its log, the swtpm log's length then),
# says it, and restarts the daemon at most ABRMD_RESTARTS times per node per scenario (one Cluster), each restart counted
# only once a probe through it answers within ABRMD_READY_S. A death past the bound is not restarted and fails the run
# (Cluster.abrmd_report, from close). A node's recovery counts only after a fresh admission, and once its own sync, which
# exits when its TPM does not answer, serves its peers again, within sync_recovery_s() (recovery_pending, regalia-kms-b4l):
# until then lease() and fresh() refuse to answer for it, and unlock() waits for the syncs it needs. Never a raw-socket
# retry: the daemon is replaced, and the services' own clients reconnect to it as they would on a host. Fixture only:
# production units reach /dev/tpmrm0 and refuse tabrmd.
ABRMD_RESTARTS = 2
ABRMD_READY_S = 15                                # a restarted daemon answers TPM2_GetRandom within this (plus one probe's 5 s), or the run fails
ABRMD_WATCH_S = 0.5                               # how often the supervisor looks at each node's daemon
ABRMD_AWAIT_S = ABRMD_READY_S + 10                # how long a call (tpm_of) waits for the supervisor's replacement
# regalia-kms-2xa2: a broker that dies by a signal leaves its STACK in the job's log (Cluster._abrmd_stack), so the next abort
# says where it was. Evidence only: a death is restarted, counted and judged as before, and one with no stack says why. The
# kernel's core pattern is the whole system's, so it is read and never set. Where it is a plain file name, a core lands in the
# broker's own directory, is read by gdb and deleted. Elsewhere (the ubuntu-26.04 runner's image installs systemd-coredump,
# which takes cores through a pipe and stores them outside this fixture's directory) the broker runs under gdb, which prints
# the stack and writes no core. The route taken is said in the log with the pattern read. No core, and no value from the
# broker's memory, is ever logged or kept: the frames are printed without their arguments.
CATCH_DIR = "abrmd-catch"                         # each started broker's own directory, under its node's: CATCH_DIR-<number>
GDB_SCRIPT_NAME, STACK_FILE, CRASHED_FILE = "catch.gdb", "stack.txt", "crashed"
ABRMD_GDB_S = 30                                  # gdb around a broker at its fatal signal: the stack written and gdb ended within this
ABRMD_CORE_S = 10                                 # gdb reading a core: less than ABRMD_AWAIT_S leaves for the restart after it
CORE_SHELL = ["sh", "-c", 'ulimit -S -c unlimited; exec "$@"', "sh"]      # the limit is the broker's alone, and the shell becomes it
CORE_SIGNALS = (signal.SIGABRT, signal.SIGSEGV, signal.SIGBUS, signal.SIGILL, signal.SIGFPE, signal.SIGTRAP, signal.SIGSYS, signal.SIGQUIT)
GDB = ["gdb", "-q", "-nx", "-batch", "-iex", "set debuginfod enabled off"]                # no init file, no symbols fetched
# gdb's own output goes to STACK_FILE, the broker's stays in abrmd.log. After `run` returns, the broker has exited, was ended by
# a signal gdb passes on (SIGTERM: a stop; SIGKILL), or is stopped at its fatal one: gdb's exit status says which
# (BrokerUnderGdb). CRASHED_FILE is there from the fatal signal on. A command that may fail runs under `thread apply -c`, which
# goes on, so the last line always gives the signal. The mappings are what turns a frame without a symbol into one later.
GDB_SCRIPT = """\
set pagination off
set confirm off
set width 0
set disable-randomization off
set print thread-events off
set print inferior-events off
set print frame-arguments none
set logging file %(stack)s
set logging overwrite on
set logging redirect on
set logging enabled on
handle SIGTERM SIGHUP SIGPIPE SIGUSR1 SIGUSR2 SIGCHLD SIGALRM nostop noprint pass
run
if ! $_isvoid($_exitcode)
  quit $_exitcode
end
if ! $_isvoid($_exitsignal)
  quit 128 + $_exitsignal
end
set $broker_signal = $_siginfo.si_signo
shell : > %(crashed)s
thread apply all -c backtrace 64
thread apply 1 -c info proc mappings
kill
quit 128 + $broker_signal
""" % {"stack": STACK_FILE, "crashed": CRASHED_FILE}
# how a started broker's stack is caught: `route` "core", "gdb" or None, `why` (the reason, for None), and its own directory
Catch = collections.namedtuple("Catch", "route why dir")
PULL_INTERVAL_S = 10                              # the nodes' pull_interval: how long a sync rests between two rounds
SYNC_LOOK_S = 5                                   # how long each question of a look at a node's sync may take (_sync_unserving)
SYNC_START_S = 30                                 # sync_recovery_s: a sync's start on a busy runner, and its round's own TPM work


class RecoveryPending(RuntimeError):
    """regalia-q84 (review F1 on #800): what lease() raises, and fresh() ends on, for a node whose recovery from a tpm2-abrmd
    restart is not complete (recovery_pending). Never None or False: those would satisfy a NEGATIVE check ("holds no lease")
    without testing anything. A direct read raises it. An until() that ends on it returns it, and it has no truth value:
    `bool()`, `not`, `if` on it raise, so neither `ok(bool(until(...)))` nor `not until(...)` can pass on it, and
    `until(...) is True` is False. fresh() records each answer it gave on one, and close() fails the run for it."""

    def __bool__(self):
        raise RuntimeError("regalia-q84: an answer gated by a pending tpm2-abrmd recovery was read as true or false: %s" % self)


def catch_route(pattern, hard_limit, gdb):
    """(route, why) for the kernel's core `pattern`, the `hard_limit` on a core's size and whether `gdb` is installed: "core"
    where a whole core lands in the broker's working directory (a file name with no directory and no pipe), else "gdb". Either
    needs gdb, which reads the stack: without it, None, and no core is asked for."""
    if not gdb:
        return None, "gdb is not installed (the kernel's core pattern is %r)" % pattern
    if pattern and not pattern.startswith("|") and "/" not in pattern and hard_limit == resource.RLIM_INFINITY:
        return "core", "a core in the broker's own directory (the kernel's core pattern is %r), read by gdb and deleted" % pattern
    return "gdb", "the broker runs under gdb: a core would not land in its own directory (the kernel's core pattern is %r, the hard limit %s)" % (
        pattern, "none" if hard_limit == resource.RLIM_INFINITY else hard_limit)


def gdb_argv(argv):
    """`argv` under gdb with GDB_SCRIPT, which is in the working directory it is started in."""
    return GDB + ["-x", GDB_SCRIPT_NAME, "--args", shutil.which(argv[0]) or argv[0]] + argv[1:]


def stack_text(out):
    """The stack in gdb's output `out`, from the line that names the signal on, each mapped file's first address kept and the
    rest of the mappings dropped; None when `out` holds no such line or no frame after it."""
    found = re.search(r"^(?:(?:Program|Thread) .*received signal|Program terminated with signal) .*", out, re.M)
    if found is None or not re.search(r"^#\d+ ", out[found.start():], re.M):
        return None
    kept, files = [], set()
    for line in out[found.start():].splitlines():
        if re.match(r"\s*0x[0-9a-f]+\s+0x[0-9a-f]+\s", line):
            words = line.split()
            if words[-1].startswith("/") and words[-1] not in files:
                files.add(words[-1])
                kept.append("%s loaded at %s" % (words[-1], words[0]))
        elif not re.match(r"process \d+$|Mapped address spaces:|\s*Start Addr\s", line):
            kept.append(line)
    return "\n".join(kept).rstrip()


class BrokerUnderGdb(subprocess.Popen):
    """A tpm2-abrmd running under gdb (GDB_SCRIPT), read as the broker itself: gdb's exit status above 128 is the signal that
    ended the broker (as Popen says one: negative), any other the broker's own. From the broker's fatal signal on (`crashed`
    exists) it is dead to its clients while gdb still writes its stack: poll() then waits for gdb's end, ABRMD_GDB_S at most, so
    nobody reads it as running. terminate() reaches the broker, for its orderly end; kill() is gdb's, which takes the broker."""
    crashed = None

    @property
    def returncode(self):
        status = self.__dict__.get("_gdb_status")
        return 128 - status if status is not None and status > 128 else status

    @returncode.setter
    def returncode(self, status):
        self.__dict__["_gdb_status"] = status

    def poll(self):
        if super().poll() is None and self.crashed is not None and self.crashed.exists():
            try:
                self.wait(ABRMD_GDB_S)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(self.pid, signal.SIGKILL)         # not self.kill(): Popen's asks poll() first
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self.wait(10)
        return self.returncode

    def terminate(self):
        if self.poll() is not None:
            return
        reached = False
        for children in pathlib.Path("/proc/%d/task" % self.pid).glob("*/children"):
            with contextlib.suppress(OSError):
                for pid in children.read_text().split():
                    if pathlib.Path("/proc/%s/comm" % pid).read_text().strip() == "tpm2-abrmd":
                        os.kill(int(pid), signal.SIGTERM)
                        reached = True
        if not reached:                               # gdb has not started it yet, or it is gone
            super().terminate()


def abrmd_name(node_id):
    """Node `node_id`'s tpm2-abrmd's name on its bus: the default name, then the node. Its tcti names it, so every object
    made from the node's configuration carries its node: under ANOTHER node's bus the name has no owner and a call fails
    closed, whichever object makes it (TEAMLEAD-grafana: the gap a lock cannot see, closed by construction)."""
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", node_id) is None:
        raise RuntimeError("node %r cannot name a D-Bus name element" % node_id)
    return "%s.%s" % (ABRMD_NAME, node_id)


def abrmd_tcti(node_id):
    """The tcti of node `node_id`'s services and of this process's calls for it."""
    return "tabrmd:bus_name=%s,bus_type=session" % abrmd_name(node_id)


def refuse_retired_switch(environ=os.environ):
    """REGALIA_E2E_TPM chose the raw socket or tpm2-abrmd until #592; set at all now, a job's configuration predates that,
    and its run is refused rather than read as either route."""
    if RETIRED_SWITCH in environ:
        raise RuntimeError("%s=%r: the switch is gone (#592), the nodes always reach their TPMs through one tpm2-abrmd each; "
                           "unset it" % (RETIRED_SWITCH, environ[RETIRED_SWITCH]))


def bus_config(socket_path, name):
    """A node's own dbus-daemon: listening on `socket_path` only, with the stock system bus's default policy (a bus with
    no receive rules denies every receive, its own replies too, and then every client hangs on its first call: #605's
    run 40449316347), sends to tpm2-abrmd allowed, and its name owned by tss alone."""
    return """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=%(socket)s</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Introspectable"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Properties"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Peer"/>
    <allow send_destination="%(name)s"/>
  </policy>
  <policy user="tss"><allow own="%(name)s"/></policy>
</busconfig>
""" % {"socket": socket_path, "name": name}


def unit_tpm_properties(n):
    """What a unit of node `n` is given to reach its TPM, as systemd-run -p values: its node's bus as its session bus,
    and its node's raw TPM endpoints hidden, so no service gets around tpm2-abrmd (#605's check 14). The other nodes'
    buses are under their directories, which every unit already has hidden."""
    return ["Environment=DBUS_SESSION_BUS_ADDRESS=" + n.bus_address,
            "InaccessiblePaths=-%s" % n.tpm_sock, "InaccessiblePaths=-%s.ctrl" % n.tpm_sock]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tpmdiag                                                                                      # noqa: E402
from deploy.baremetal import attest, authtime, bootcreds, bootnet, enrol, espcreds, heartbeat, lease, measurements, membership, node, signkey, sitecfg, trails, unlock, uki, wgsvc   # noqa: E402
import tests.test_baremetal_heartbeat as hbt                                                        # noqa: E402  the test root and revocation keys

NAMES = ("a", "b", "c")
RUN_PCR_KEY = signkey.PCR_PUBLIC_KEY_PATH       # where systemd puts the system-phase key on a host: the units' bind target
RECOVERY = b"cbdefghi-jklnrtuv-vutrnlkj-ihgfedbc-ccddeeff-gghhiijj-kkllnnrr-ttuuvvcb"     # the TEST recovery key (as the unlock tests')
MARKER = b"regalia-kms root volume marker"
SWITCH = "e2e3-sw"
UNIT_PREFIX = "e2e3-"
AUDIT_TRAILS = (("sync", "state", "sync-audit.jsonl"), ("admission", "admission_log", "audit.jsonl"),   # each node's own (#340)
                ("esp-advances", "log", "esp-advances.jsonl"))                                       # the ESP advance's (#66 B3)
COLLECTOR_UNIT = UNIT_PREFIX + "audit-collector"
COLLECTOR_PORT = 18443

# regalia-kms-dx7.10 (docs/design/single-node.md 4.1, 8): the fixture by TOPOLOGY. MULTI_NODE is every three-node scenario's,
# unchanged: a v4 chain with its literal two-of-three rules. SINGLE_NODE is one node under a v5 genesis made by the real
# `manifest propose --genesis --topology single-node` path (manifest.propose_genesis, the signer rules from the topology,
# the typed acknowledgement of the shipped limits text), whose one boot-unlock peer is the OWNER's machine: a namespace of
# its own on the switch, the owner's WireGuard key pinned in the genesis (owner_wg_pub), answering with owner.py unlock's
# own serve_unlock and the owner key on the SoftHSM token.
TOPOLOGIES = (membership.MULTI_NODE, membership.SINGLE_NODE)
OWNER_INDEX = 20                                  # the owner's machine on the switch: 192.0.2.200, its boot tunnel 10.89.0.20
# the two owner cards' serials as the card record names them at genesis; both keys sit on ONE SoftHSM token here (owner_signer)
OWNER_CARDS = ("E2E3OWNERA", "E2E3OWNERB")
CARD_FINGERPRINTS = ("A" * 40, "B" * 40)          # the owner cards' OpenPGP keys, for owner.py contribute's envelope (a stand-in)


def topology_names(topology, names=None):
    """The fixture's node names for `topology`: three (a, b, c) for multi-node unless given, one (a) for single-node. A
    single-node cluster of any other size is refused, never shrunk or grown to fit."""
    if topology not in TOPOLOGIES:
        raise ValueError("topology is %s or %s, not %r" % (membership.MULTI_NODE, membership.SINGLE_NODE, topology))
    if names is None:
        return ("a",) if topology == membership.SINGLE_NODE else NAMES
    names = tuple(names)
    if topology == membership.SINGLE_NODE and len(names) != 1:
        raise ValueError("a %s cluster is one node, not %d (%s)" % (membership.SINGLE_NODE, len(names), ", ".join(names)))
    return names


def heartbeat_need(manifest):
    """How many counting nodes must run for the NODES to sign an epoch's heartbeat themselves (beat.py collects threshold -
    1 co-signatures, dx7.4): the heartbeat rule's threshold. v4's {2 of a, b, c, owner}: 2, as the fixture always waited for;
    single-node's {1 of a}: 1. The owner's share is never counted here: it is owner_beat's, by hand."""
    return manifest["heartbeat_signers"]["threshold"]


def refuse_replacement(manifest, old, new):
    """#76's replacement is a multi-node step: a running node takes the root's epoch and the new node catches up from it.
    Under the single-node profile there is no other node to seed it (docs/design/single-node.md 4.7: a replacement is a
    restore from the owner's chain, dx7.7), so the fixture refuses it by name rather than build an epoch nobody can take."""
    if membership.profile(manifest) == membership.SINGLE_NODE:
        raise RuntimeError("replacing %s by %s is refused under the %s profile (epoch %d): no running peer can take the epoch; "
                           "a single-node replacement is a restore from the owner's chain (regalia-kms-dx7.7)"
                           % (old, new, membership.SINGLE_NODE, manifest["epoch"]))


def in_netns(ns, fn):
    """`fn()` run in a thread moved into network namespace `ns` (setns(2): per thread for CLONE_NEWNET), its result returned.
    A socket made there stays in `ns` after the thread ends: how the owner's listener is bound on the owner's machine."""
    out = {}

    def run():
        try:
            fd = os.open("/run/netns/" + ns, os.O_RDONLY | os.O_CLOEXEC)
            try:
                os.setns(fd, os.CLONE_NEWNET)
            finally:
                os.close(fd)
            out["value"] = fn()
        except BaseException as failure:              # noqa: BLE001 - handed to the caller as it is
            out["error"] = failure
    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    if "error" in out:
        raise out["error"]
    return out["value"]


def owner_tcp_probe(ns, source, boot):
    """Observe a TCP connect result for the configured owner inside the node's live boot tunnel."""
    endpoint = next(peer["endpoint"] for peer in boot["peers"] if peer["node_id"] == unlock.OWNER)
    host, _, port = endpoint.rpartition(":")
    socket.inet_pton(socket.AF_INET, host)  # boot-mesh endpoint is numeric IPv4. No resolver wait.

    def connect():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(3)
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wg-boot\0")
            probe.bind((source, 0))
            try:
                probe.connect((host, int(port)))
            except OSError as failure:
                return failure.errno
            return 0

    try:
        return in_netns(ns, connect)
    except OSError:
        return None  # Namespace, interface and source setup failures are not connect results.



def root_device_for_uuid(uuid):
    """Return /dev/disk/by-uuid/<uuid> for a LUKS volume UUID.

    Raises ValueError unless uuid is canonical 8-4-4-4-12 lowercase.
    """
    if not isinstance(uuid, str):
        raise ValueError("uuid must be a str, got %r" % (uuid,))
    groups = uuid.split("-")
    if [len(g) for g in groups] != [8, 4, 4, 4, 12] or any(
            not set(g) <= set("0123456789abcdef") for g in groups):
        raise ValueError("not a canonical 8-4-4-4-12 lowercase uuid: %r" % (uuid,))
    return "/dev/disk/by-uuid/" + uuid


def sh(*argv, check=True, **kw):
    done = subprocess.run(list(argv), capture_output=True, text=True, **kw)
    if check and done.returncode != 0:
        raise RuntimeError("%s failed (%d): %s %s" % (" ".join(argv[:4]), done.returncode, done.stdout.strip()[-600:], done.stderr.strip()[-600:]))
    return done


def show_state(unit):
    """(LoadState, ActiveState, Result, InvocationID) of a unit. A oneshot that ran to success is loaded, inactive, success;
    a unit that is NOT loaded also reads inactive/success (systemd's defaults), hence LoadState (regalia-kms-48), and a run
    is told from an earlier one by its InvocationID."""
    out = sh("systemctl", "show", unit, "-p", "LoadState,ActiveState,Result,InvocationID", check=False).stdout
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return props.get("LoadState"), props.get("ActiveState"), props.get("Result"), props.get("InvocationID")


def process_began(unit):
    """When `unit`'s main process was started, on the clock of a file's mtime; None when systemd does not say (0: never).
    ExecMainStartTimestampMonotonic, in us, taken anew for each process, an automatic restart's included. CLOCK_MONOTONIC is
    this process's time.monotonic() too: no node's power cycle here restarts the machine or its systemd. An InvocationID also
    changes at each start, but says nothing of when. No answer within SYNC_LOOK_S raises TimeoutExpired."""
    said = sh("systemctl", "show", unit, "-p", "ExecMainStartTimestampMonotonic", check=False, timeout=SYNC_LOOK_S).stdout.strip()
    found = re.fullmatch(r"ExecMainStartTimestampMonotonic=([0-9]+)", said)
    if found is None or int(found.group(1)) == 0:
        return None
    return time.time() - (time.monotonic() - int(found.group(1)) / 1e6)


# The failure diagnostic (regalia-kms-mxx9): what a node's regalia-sync looked like when the run failed. It prints
# only the unit state (a closed property list) and a bounded journal tail, and every journal line is rendered as a
# fixed-vocabulary line below before it is shown (a known template re-rendered from itself, or withheld and counted).
SYNC_STATE_PROPS = ("ActiveState", "SubState", "Result", "NRestarts", "ExecMainStatus", "ExecMainCode",
                    "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic", "MainPID", "InvocationID")

# A journal line is shown only if it matches one of the fixed templates below, and it is then RE-RENDERED from that
# template's fixed format string — never copied from the raw line. The only values a template carries are digits
# (bounded) and members of the fixed enumerations below, so no substring of the raw line reaches the output unless it
# is checked to be one of those. A deny list over free text cannot be made safe (it blocked twice on the same class:
# a 22-char unpadded base64 secret and a run of space-separated hex, both of which a threshold could not tell apart
# from legitimate text), so the free-form refusal tails the old allowlist bounded and secret-gated are gone: a line
# that carries anything outside the vocabulary matches no template and is withheld, counted as '<N> lines withheld'
# with no length and no content. Over-withholding loses diagnostic detail; it never exposes a secret.
_D = r"[0-9]{1,10}"                                            # a bounded run of ASCII digits, no group of its own (\d would also take other scripts' digits)
_DC = r"([0-9]{1,10})"                                         # a bounded run of ASCII digits, captured: a number the format string prints
_SYNC_NODE_IDS = NAMES                                        # the fixture's node names (NAMES above)
_SYNC_STATES = ("RETIRED", "REVOKED_STOLEN")                  # the terminal states sync.py:176 can name in a refusal
_SYNC_ERROR_CLASSES = ("OSError", "ValueError", "TimeoutError", "ConnectionError", "ConnectionRefusedError",
                       "ConnectionResetError", "ConnectionAbortedError", "BrokenPipeError", "EOFError")
                       # sync.py:704's `type(failure).__name__` from its `except (OSError, ValueError)` transport
                       # (the socket classes a transport raises, named instead of measured by length)
_SYNC_EVENT_KINDS = ("sync-apply", "sync-heartbeat", "pull")   # the event names that reach a DENY (node.py's RoundLog)
# the unit names this fixed vocabulary renders (as the unit prefix on systemd's lines and as the unit on the job
# line): every node's sync and admission units — the teardown diagnostic renders the sync units' journals, the
# scenario-failure handler renders the admission units' too. The admission journals carry the service's own
# free-form refusal and audit lines, which match no template and are counted; only systemd's lifecycle lines for
# the unit render.
_JOURNAL_UNITS = tuple(UNIT_PREFIX + n + suffix for n in NAMES for suffix in ("-sync", "-admission"))
_SYSTEMD_EXIT_CODES = ("exited", "killed", "dumped")
_SYSTEMD_STATUS_WORDS = ("SUCCESS", "FAILURE")                # a clean exit's `status=N/WORD`
_SYSTEMD_SIGNALS = ("KILL", "TERM", "ABRT", "SEGV", "BUS", "FPE", "ILL", "QUIT", "ALRM")   # a killed/dumped `signal=WORD`
_SYSTEMD_RESULTS = ("exit-code", "signal", "core-dump", "timeout", "oom-kill", "protocol", "watchdog",
                    "start-limit-hit", "start-timeout", "resources")
_SYSTEMD_JOB_OUTCOMES = ("failed", "timed out", "was canceled")
_SITE_SHAPES = ("multi-node", "single-node", "single-site")   # sitecfg's words (sitecfg.require_profile)
_SITE_PROFILES = ("multi-node", "single-node")
# the fixed vocabulary of a unit-state value (a systemctl-show property of the sync unit): systemd's own words for
# the state of the unit, not a free value. An InvocationID (a UUID, not digits) is intentionally absent: it is
# withheld and the property shows empty (it is not key material, but it is not in the vocabulary, and the rule
# allows only digits or a fixed word).
_SYNC_ACTIVE_STATES = ("activating", "active", "deactivating", "inactive", "failed", "unknown")
_SYNC_SUB_STATES = ("dead", "starting", "running", "exited", "stopping", "activating", "deactivating", "failed",
                    "reloading", "auto-restarting")
_SYNC_UNIT_RESULTS = ("success", "exit-code", "signal", "core-dump", "timeout", "oom-kill", "protocol", "watchdog",
                      "start-limit-hit", "start-timeout")
_FIXED_STATE_VALUES = set(_SYNC_ACTIVE_STATES) | set(_SYNC_SUB_STATES) | set(_SYNC_UNIT_RESULTS)


def _cap(words):
    """A capturing group: an alternation of the fixed `words` (each escaped). A match is re-checked against the same
    vocabulary before it is rendered, so a loosened pattern cannot widen what is printed."""
    return "(" + "|".join(re.escape(w) for w in words) + ")"


def _ncap(words):
    """A non-capturing group: an alternation of the fixed `words`."""
    return "(?:" + "|".join(re.escape(w) for w in words) + ")"


# Every fixed-vocabulary value a template capture may hold: a member of one of the enumerations above, or digits
# (checked separately in _journal_value_ok). Derived from the same tuples the patterns use, so the two cannot drift.
_FIXED_JOURNAL_VALUES = (
    set(_SYNC_NODE_IDS) | set(_SYNC_STATES) | set(_SYNC_ERROR_CLASSES) | set(_SYNC_EVENT_KINDS) | set(_JOURNAL_UNITS)
    | set(_SYSTEMD_EXIT_CODES) | set(_SYSTEMD_STATUS_WORDS) | set(_SYSTEMD_SIGNALS)
    | set(_SYSTEMD_RESULTS) | set(_SYSTEMD_JOB_OUTCOMES) | set(_SITE_SHAPES) | set(_SITE_PROFILES) | {"none"})

# the optional unit prefix on systemd's per-unit lines (journalctl -o cat, scoped to the unit already): one of the
# journal units' names (_JOURNAL_UNITS: the sync and the admission units), an optional '.service', a colon and a
# space — or nothing
_UNIT_PREFIX = r"(?:" + _ncap(_JOURNAL_UNITS) + r"(?:\.service)?\:\ )?"


def _journal_value_ok(value):
    """A captured journal value is printable only if it is all digits (bounded) or a fixed-vocabulary member."""
    return re.fullmatch(r"[0-9]{1,10}", value) is not None or value in _FIXED_JOURNAL_VALUES


# One entry per line shape the sync's own journal holds: (a full-line anchored pattern, the fixed format string it is
# rendered from). Every capture is digits (_DC) or a fixed enumeration (_cap); the format string carries only fixed
# words and those captures, in the same order, so the rendered line is never the raw line. A line matching none —
# or a capture outside the vocabulary, re-checked — is withheld.
_JOURNAL_TEMPLATES = (
    # regalia-sync's own lines (node.py's RoundLog, the service's top-level REFUSED)
    (re.compile(r"^sync: applied epoch " + _DC + r" from " + _cap(_SYNC_NODE_IDS) + r" \(held (none|" + _D + r") before\)$"),
     "sync: applied epoch %s from %s (held %s before)"),
    (re.compile(r"^sync: nothing newer from " + _cap(_SYNC_NODE_IDS) + r": epoch " + _DC + r" held$"),
     "sync: nothing newer from %s: epoch %s held"),
    (re.compile(r"^sync: peer " + _cap(_SYNC_NODE_IDS) + r" did not answer \(" + _cap(_SYNC_ERROR_CLASSES) + r"\)$"),
     "sync: peer %s did not answer (%s)"),
    # a DENY whose reason is one of the fixed refusal shapes. The free-form reason is NOT templated: it is where a
    # refusal quotes configuration or key material, so it is withheld unless it is exactly one of these.
    (re.compile(r"^sync: DENY " + _cap(_SYNC_EVENT_KINDS) + r" from " + _cap(_SYNC_NODE_IDS)
                + r": " + _cap(_SYNC_NODE_IDS) + r" is " + _cap(_SYNC_STATES) + r" under epoch " + _DC + r"$"),
     "sync: DENY %s from %s: %s is %s under epoch %s"),
    (re.compile(r"^sync: DENY " + _cap(_SYNC_EVENT_KINDS) + r" from " + _cap(_SYNC_NODE_IDS)
                + r": the manifest signature does not verify$"),
     "sync: DENY %s from %s: the manifest signature does not verify"),
    (re.compile(r"^sync: DENY " + _cap(_SYNC_EVENT_KINDS) + r" from " + _cap(_SYNC_NODE_IDS)
                + r": CONFLICT: a different manifest at epoch " + _DC
                + r": two manifests were signed for one epoch; record an incident$"),
     "sync: DENY %s from %s: CONFLICT: a different manifest at epoch %s: two manifests were signed for one epoch; record an incident"),
    (re.compile(r"^sync: DENY " + _cap(_SYNC_EVENT_KINDS) + r" from " + _cap(_SYNC_NODE_IDS)
                + r": CONFLICT: the peer holds a different manifest at epoch " + _DC
                + r": two manifests were signed for one epoch; record an incident$"),
     "sync: DENY %s from %s: CONFLICT: the peer holds a different manifest at epoch %s: two manifests were signed for one epoch; record an incident"),
    (re.compile(r"^sync: DENY " + _cap(_SYNC_EVENT_KINDS) + r" from " + _cap(_SYNC_NODE_IDS)
                + r": an envelope must hold a manifest$"),
     "sync: DENY %s from %s: an envelope must hold a manifest"),
    (re.compile(r"^sync: DENY " + _cap(_SYNC_EVENT_KINDS) + r" from " + _cap(_SYNC_NODE_IDS)
                + r": the round failed \(" + _cap(_SYNC_ERROR_CLASSES) + r"\)$"),
     "sync: DENY %s from %s: the round failed (%s)"),
    # the peer answered but refused: the puller carries the peer's reason (sync.py's `_answer`, "the source refused:
    # %s"); the fixed shape is the peer's handler failing (sync.py's "this node could not answer (%s)"). A refusal that
    # names anything else (a path, an address) is withheld, as any free-form reason is.
    (re.compile(r"^sync: DENY " + _cap(_SYNC_EVENT_KINDS) + r" from " + _cap(_SYNC_NODE_IDS)
                + r": the source refused: this node could not answer \(" + _cap(_SYNC_ERROR_CLASSES) + r"\)$"),
     "sync: DENY %s from %s: the source refused: this node could not answer (%s)"),
    # the service's top-level REFUSED (node.py's main): only the fixed site-profile refusal is rendered; any other
    # reason (one that quotes a tcti path, a CIDR, a host name) is withheld
    (re.compile(r"^REFUSED: the site configuration is for a " + _cap(_SITE_SHAPES)
                + r" host and the manifest is " + _cap(_SITE_PROFILES)
                + r": the site's boot mesh is accepted only under the profile it is for$"),
     "REFUSED: the site configuration is for a %s host and the manifest is %s: the site's boot mesh is accepted only under the profile it is for"),
    # systemd's lines for the unit (journalctl -o cat; the unit prefix, when present, is one of the journal units).
    # NOT templated: the Starting/Started/Stopping/Stopped lines. Their text after the verb is the unit's
    # Description — and these transient units set none, so it is the COMMAND LINE (a path, arguments): not a
    # fixed-vocabulary value, so they are withheld. The old allowlist bounded that text with a sentence cap and
    # an absolute-path deny gate; the fixed-vocabulary rule withholds it outright instead.
    # a clean exit reports `code=exited, status=N/WORD`; a killed/dumped one reports `code=X, signal=SIG` (the form
    # the old allowlist matched against the real journal, ending at the signal name)
    (re.compile(r"^" + _UNIT_PREFIX + r"Main process exited, code=" + _cap(_SYSTEMD_EXIT_CODES)
                + r", status=" + _DC + r"/" + _cap(_SYSTEMD_STATUS_WORDS) + r"$"),
     "Main process exited, code=%s, status=%s/%s"),
    (re.compile(r"^" + _UNIT_PREFIX + r"Main process exited, code=" + _cap(_SYSTEMD_EXIT_CODES)
                + r", signal=" + _cap(_SYSTEMD_SIGNALS) + r"$"),
     "Main process exited, code=%s, signal=%s"),
    (re.compile(r"^" + _UNIT_PREFIX + r"Scheduled restart job, restart counter is at " + _DC + r"\.$"),
     "Scheduled restart job, restart counter is at %s."),
    (re.compile(r"^" + _UNIT_PREFIX + r"Failed with result '" + _cap(_SYSTEMD_RESULTS) + r"'\.$"),
     "Failed with result '%s'."),
    (re.compile(r"^" + _UNIT_PREFIX + r"Deactivated successfully\.$"),
     "Deactivated successfully."),
    # systemd's job line: `Job for <unit>.service failed.` (the follow-on "See systemctl status ... for details."
    # names a command and is a separate line: withheld)
    (re.compile(r"^Job for " + _cap(_JOURNAL_UNITS) + r"\.service " + _cap(_SYSTEMD_JOB_OUTCOMES) + r"\.$"),
     "Job for %s.service %s."),
)


def render_journal_line(line):
    """One journal line as a fixed-vocabulary line: the template it matches rendered from that template's fixed
    format string (the matched value re-checked against the fixed vocabulary before it is used), or None — withheld.
    No substring of `line` is copied into the output unless it is checked to be a fixed-vocabulary member or bounded
    digits, so a line that carries anything else (a key, a path, an address, a document version) matches no template
    and is counted, never shown."""
    for pattern, fmt in _JOURNAL_TEMPLATES:
        match = pattern.fullmatch(line)
        if match is None:
            continue
        values = match.groups()
        if not all(_journal_value_ok(value) for value in values):
            continue                        # a capture outside the vocabulary: not rendered (the re-check cannot be fooled)
        return fmt % values
    return None


def render_journal(text):
    """Every line of a journal tail rendered as a fixed-vocabulary line; a line that is withheld is counted. The
    rendered lines, then — for any non-empty tail — '<N> lines withheld' (N digits; N = 0 when every line rendered),
    so the per-node output always ends with the withheld count. An empty tail renders empty."""
    lines = text.splitlines()
    shown, withheld = [], 0
    for line in lines:
        rendered = render_journal_line(line)
        if rendered is None:
            withheld += 1
        else:
            shown.append(rendered)
    parts = list(shown)
    if lines:
        parts.append("%d lines withheld" % withheld)
    return "\n".join(parts)


# The heartbeat events of a node's sync trail (beat_events): the same rule as the journal — an event is shown only
# as a re-rendering from a fixed template, every value checked against the fixed vocabulary before it is used. An
# event whose event name or outcome is not one of the names the code writes (beat.py's and node.py's trail writes,
# owner.py's) is withheld as a whole; its "reason" — free text, carrying a peer's refusal verbatim — is never shown,
# only counted. The event names the nodes write to the sync trail: beat.py:199 and :232 and node.py:1211 trail
# beat-propose (ALLOW, DENY); owner.py:91 trails owner-beat-propose (ALLOW) and owner.py:107-109 trail owner-beat
# (DENY, ALLOW). No beat-sign answer trails: sync.py records no trail event for it.
_BEAT_EVENTS = ("beat-propose", "owner-beat", "owner-beat-propose")
_BEAT_OUTCOMES = ("ALLOW", "DENY")
# the last N events per node shown (the failure handler's print, as before)
_BEAT_LAST = 8


def _beat_count_ok(value):
    """epoch and sequence as a count: a non-negative int, bounded to the journal vocabulary's digit bound (a bool is
    an int subclass — not a count)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 9999999999


def render_beat_event(event):
    """One heartbeat event as a fixed-vocabulary line, or None — withheld as a whole. Only `event` and `outcome`,
    each a member of the fixed tuples above; `epoch` and `sequence`, each a non-negative int (not a bool) in bounds;
    and `subject`, one of the fixture's node names. No other field is read and no other text is shown: `reason`
    (a refusal carrying a peer's own words) and every unknown field are the free text the vocabulary exists to
    withhold."""
    if not isinstance(event, dict):
        return None
    name = event.get("event")
    outcome = event.get("outcome")
    if not isinstance(name, str) or name not in _BEAT_EVENTS:
        return None
    if not isinstance(outcome, str) or outcome not in _BEAT_OUTCOMES:
        return None
    parts = [name, outcome]
    for count in ("epoch", "sequence"):
        value = event.get(count)
        if _beat_count_ok(value):
            parts.append("%s=%d" % (count, value))
    subject = event.get("subject")
    if isinstance(subject, str) and subject in NAMES:
        parts.append("subject=%s" % subject)
    return " ".join(parts)


def render_beat_events(cluster):
    """Every node's heartbeat events as a fixed-vocabulary block, for the scenario-failure handler's print. Reads
    and renders PER NODE, each node under its own guard, so a trail that cannot be read shows "unavailable: <type
    name>" for that node only — the other nodes' events stand (as sync_diagnostics isolates a node's unreadable
    journal). Each shown event is one of the fixed templates above; an event whose event or outcome is not in the
    fixed tuples is withheld as a whole and counted ("<N> events withheld"), and every "reason" is counted
    ("<N> reasons withheld"), never shown — a refusal there carries a peer's free text, the same text the journal
    vocabulary withholds by design. The last _BEAT_LAST events per node, as the handler showed before."""
    blocks = []
    for name in sorted(cluster.nodes):
        try:
            events = cluster.beat_events([name], last=_BEAT_LAST).get(name) or []
        except Exception as error:               # noqa: BLE001 - one node's trail costs only that node
            blocks.append("----- %s heartbeat events\nunavailable: %s" % (name, type(error).__name__))
            continue
        if not isinstance(events, list):
            events = []
        lines, withheld, reasons = [], 0, 0
        for event in events:
            if isinstance(event, dict) and "reason" in event:
                reasons += 1
            rendered = render_beat_event(event)
            if rendered is None:
                withheld += 1
            else:
                lines.append(rendered)
        parts = list(lines)
        if events:
            parts.append("%d events withheld" % withheld)
            parts.append("%d reasons withheld" % reasons)
        blocks.append("----- %s heartbeat events\n%s" % (name, "\n".join(parts)))
    return "\n\n".join(blocks)


_STATE_NAME = re.compile(r"[A-Za-z0-9._/-]{1,160}")


def render_state_files(cluster):
    """regalia-kms-mx6f: who owns what in every node's state directory, for a run that failed: each entry's name, uid, gid,
    type and mode (lstat), never its contents, with the uid and gid the directory itself has first (a file of another uid is
    one the node's sync may be refused). A name outside the plain characters is withheld. One node's failure costs that
    node's part only, and nothing here raises: it runs before the teardown."""
    def line(path, shown):
        try:
            st = os.lstat(path)
        except OSError as error:                     # renamed away since the listing (a temporary file)
            return "%s unavailable: %s" % (shown, type(error).__name__)
        return "%s uid=%d gid=%d %s" % (shown, st.st_uid, st.st_gid, stat.filemode(st.st_mode))

    def refused(error):
        raise error
    try:
        blocks = []
        for name in sorted(cluster.nodes):
            try:
                top = str(cluster.nodes[name].state)
                lines = [line(top, ".")]
                for where, directories, files in os.walk(top, onerror=refused):
                    directories.sort()
                    for entry in sorted(directories + files):
                        path = os.path.join(where, entry)
                        shown = os.path.relpath(path, top)
                        lines.append(line(path, shown if _STATE_NAME.fullmatch(shown) else "(a name withheld)"))
            except Exception as error:               # noqa: BLE001 - one node's directory costs only that node
                lines = ["unavailable: %s" % type(error).__name__]
            blocks.append("----- %s state files (owner and mode)\n%s" % (name, "\n".join(lines)))
        return "\n".join(blocks)
    except Exception as error:                       # noqa: BLE001 - a diagnostic never stops the teardown
        return "----- state files unavailable: %s" % type(error).__name__


def _state_value_ok(value):
    """A unit-state value is shown only if it is a fixed enumeration member (a systemd state word) or bounded
    digits. A property whose value is outside it (an InvocationID's UUID, a long hash) is dropped and shown empty."""
    if not value:
        return True                         # the property absent (the unit not loaded): shown as empty
    return re.fullmatch(r"[0-9]{1,10}", value) is not None or value in _FIXED_STATE_VALUES


def _sync_unit_state(unit):
    """The fixed property list of a node's sync unit (systemctl show): what an operator reads when the service never
    heartbeats. A closed list (no environment, no command line, no arguments: nothing there could carry key
    material), unlike a free-form `systemctl show`; and every value is checked against the fixed vocabulary before it
    is kept (a value outside it — a long hash, a path — is dropped, the property shown as empty)."""
    out = sh("systemctl", "show", unit, "-p", ",".join(SYNC_STATE_PROPS), check=False, timeout=30).stdout
    state = {}
    for line in out.splitlines():
        if "=" not in line:
            continue
        prop, value = line.split("=", 1)
        if prop in SYNC_STATE_PROPS and _state_value_ok(value):
            state[prop] = value
    return state


def tpm_stop_report(pid, log, shutdown=None, proc="/proc"):
    """What a software TPM that did not stop looked like (regalia-zga): observed, never guessed, so the next failure names
    its cause. Whether `pid` is still swtpm (a reused pid would not be), its State (a "Z" exited but was not reaped),
    its parent, where it waits in the kernel, how the orderly TPM2_Shutdown went, the end of its log, and AppArmor."""
    def read(name, limit=600):
        try:
            with open("%s/%d/%s" % (proc, pid, name), "rb") as f:
                return f.read(limit).decode(errors="replace").replace("\0", " ").strip()
        except OSError as error:
            return "<%s>" % (error.strerror or error)
    status = dict(line.split(":", 1) for line in read("status", 4096).splitlines() if ":" in line)
    parts = ["pid %d" % pid, "cmdline %r" % read("cmdline", 300),
             "State %s" % status.get("State", "?").strip(), "PPid %s" % status.get("PPid", "?").strip(),
             "wchan %s" % read("wchan", 100), "stack %r" % read("stack", 1200)]
    # #592: what it was doing as it ignored SIGTERM. The signal masks (SIGTERM is bit 14), every thread's state and wait,
    # the syscall it sits in, its open fds (a client socket still held?)
    masks = {k: status.get(k, "").strip() for k in ("SigPnd", "ShdPnd", "SigBlk", "SigIgn", "SigCgt")}
    parts.append(" ".join("%s %s" % (k, v or "?") for k, v in masks.items()))

    def bit(mask):
        try:
            return bool(int(mask, 16) & (1 << (signal.SIGTERM - 1)))
        except ValueError:
            return None
    if masks["SigCgt"]:
        pending = "pending (process-wide)" if bit(masks["ShdPnd"]) else "pending (thread)" if bit(masks["SigPnd"]) else "not pending"
        # /proc/<pid>/status's SigPnd and SigBlk are the MAIN thread's (CodeRabbit on #593): each thread's own are below
        parts.append("SIGTERM %s, %s%s (main thread's masks)" % (pending, "blocked, " if bit(masks["SigBlk"]) else "",
                                                             "caught" if bit(masks["SigCgt"]) else "ignored" if bit(masks["SigIgn"]) else "not caught"))
    threads = []
    for task in sorted(pathlib.Path("%s/%d/task" % (proc, pid)).glob("*"), key=lambda t: int(t.name) if t.name.isdigit() else 0):
        try:
            state = task.joinpath("stat").read_text().rsplit(")", 1)[1].split()[0]
            entry = "%s:%s:%s" % (task.name, state, task.joinpath("wchan").read_text().strip() or "0")
            try:                                      # this thread's own SIGTERM: blocked, pending, or open to it
                own = dict(line.split(":", 1) for line in task.joinpath("status").read_text().splitlines() if ":" in line)
                entry += ":term-%s" % ("blocked" if bit(own.get("SigBlk", "").strip()) else
                                       "pending" if bit(own.get("SigPnd", "").strip()) else "open")
            except OSError:
                pass
            threads.append(entry)
        except (OSError, IndexError):
            threads.append("%s:?" % task.name)
    parts.append("threads %s" % (" ".join(threads) or "<none read>"))
    parts.append("syscall %r" % read("syscall", 200))
    fds = []
    for fd in sorted(pathlib.Path("%s/%d/fd" % (proc, pid)).glob("*"), key=lambda f: int(f.name) if f.name.isdigit() else 0):
        try:
            fds.append("%s->%s" % (fd.name, os.readlink(fd)))
        except OSError:
            fds.append("%s->?" % fd.name)
    parts.append("fds %s" % (" ".join(fds) or "<none read>"))
    if shutdown is not None:
        parts.append("tpm2_shutdown %d %r" % (shutdown.returncode, (shutdown.stdout + shutdown.stderr).strip()[-300:]))
    try:
        lines = pathlib.Path(log).read_text(errors="replace").splitlines()
        commands = [i for i, line in enumerate(lines) if "IsEnEnabled(" in line]
        if commands:
            last = re.search(r"IsEnEnabled\((0x[0-9a-fA-F]+) = '([^']+)'\)", lines[commands[-1]])
            parts.append("last command %s (%s)" % (last.group(2), last.group(1)) if last else "last command ?")
            after = any("Data client disconnected" in line for line in lines[commands[-1]:])
            parts.append("client attached %s" % ("no (it disconnected after its last command)" if after
                                                 else "yes (no disconnect after its last command)"))
        parts.append("log tail %r" % "\n".join(lines[-30:]))       # whole lines: a slice of one misled #592's first reading
    except OSError as error:
        parts.append("log <%s>" % (error.strerror or error))
    if proc == "/proc":
        try:   # bounded: a stalled journal must never keep the stop error from being raised (CodeRabbit on #563)
            parts.append("apparmor %r" % sh("journalctl", "-k", "--since", "-2min", "-g", "apparmor", "--no-pager", check=False,
                                            timeout=10).stdout[-600:])
        except subprocess.TimeoutExpired:
            parts.append("apparmor <journalctl did not answer within 10 s>")
    return " | ".join(parts)


def orderly_shutdown_ok(shutdown):
    """Whether the TPM took an orderly TPM2_Shutdown: one was asked AND it succeeded. Only then may a stop be absorbed
    (#592): a swtpm whose Shutdown failed still turns the run red, so this cannot hide a TPM-state bug."""
    return shutdown is not None and shutdown.returncode == 0


ABSORB_LIMIT = 1        # per run: one is swtpm 0.10.1's known flake; more is a pattern, and a pattern is a bug (b9 on #593)


def absorbed(seen, name, evidence, summary=None):
    """Count one absorbed stop (#592) in `seen`, say it in the job's summary (`summary`: $GITHUB_STEP_SUMMARY, when
    set) as "flake-absorbed", and fail the run once more than ABSORB_LIMIT stops needed SIGKILL."""
    seen.append((name, evidence))
    if summary:
        with open(summary, "a") as f:
            f.write("flake-absorbed: %d swtpm stop%s needed SIGKILL after an orderly Shutdown (#592): %s\n"
                    % (len(seen), "" if len(seen) == 1 else "s", ", ".join(n for n, _ in seen)))
    if len(seen) > ABSORB_LIMIT:
        raise RuntimeError("%d swtpm stops needed SIGKILL in this run: a pattern, not the known flake (#592): %s"
                           % (len(seen), " || ".join("%s: %s" % (n, e) for n, e in seen)))


def stop_tpm_process(pid, orderly_ok, report, kill=os.kill, gone=None, wait=None, say=print, owned=None):
    """End a software TPM's process, as the host's power going off does (#592). SIGTERM first. If it does not exit and its
    orderly TPM2_Shutdown SUCCEEDED (`orderly_ok`), the TPM has nothing left to lose: SIGKILL, which is what a power
    loss is, and the run goes on with the full report said as an anomaly, so every occurrence is kept in the job's log
    (swtpm 0.10.1 has ignored SIGTERM there). Without an orderly shutdown it is a failure as before, and so is one that
    SIGKILL does not end either. `report()` makes the evidence while the process still exists. `owned()` says the pid is
    still this node's swtpm: anything else is never killed. A check that raises is never read as "stopped" (until()
    returns the exception, which is truthy: only True counts). Returns the report of an anomaly, or None."""
    gone = gone or (lambda: not os.path.exists("/proc/%d" % pid))
    wait = wait or until
    kill(pid, signal.SIGTERM)
    if wait(gone, 10, 0.2) is True:
        return None
    evidence = report()
    if not orderly_ok:
        raise RuntimeError("software TPM pid %d did not stop: %s" % (pid, evidence))
    if owned is not None and not owned():
        raise RuntimeError("software TPM pid %d is not this node's swtpm any more: nothing was killed: %s" % (pid, evidence))
    try:
        kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        # it exited while the report was made (CodeRabbit on #593): a late stop after SIGTERM, not a kill
        say("TPM-STOP-LATE (#592): swtpm pid %d exited while its report was made, after SIGTERM: a late stop, not killed. %s"
            % (pid, evidence))
        return None
    if wait(gone, 10, 0.2) is not True:
        raise RuntimeError("software TPM pid %d did not stop, not even on SIGKILL: %s" % (pid, evidence))
    say("::warning title=swtpm stop (#592)::flake-absorbed: swtpm pid %d ignored SIGTERM after an orderly Shutdown; ended "
        "with SIGKILL" % pid)
    say("TPM-STOP-ANOMALY (#592): swtpm pid %d ignored SIGTERM after an orderly Shutdown that succeeded; ended with SIGKILL, "
        "as a power loss ends a TPM. %s" % (pid, evidence))
    return evidence


def blind_mount_script(paths):
    """Do not launch the root client unless every other machine is hidden."""
    mounts = "".join("mount -t tmpfs -o ro,size=4k e2e3-blind %s\n" % shlex.quote(str(path)) for path in paths)
    return 'set -e\n' + mounts + 'exec "$@"'



def drain_unlock_reply(reply):
    """Read already-queued datagrams without waiting, or fail on an unbounded stream."""
    reply.setblocking(False)
    for _ in range(64):
        try:
            datagram = reply.recv(4096, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return b""
        if datagram.startswith(b"+") and len(datagram) > 1:
            return datagram[1:]
    raise RuntimeError("too many queued unlock datagrams to prove no key was delivered")


def wait_unlock_reply(reply, client, deadline):
    while client.poll() is None and (remaining := deadline - time.monotonic()) > 0:
        reply.settimeout(min(0.2, remaining))
        try:
            datagram = reply.recv(4096)
        except socket.timeout:
            continue
        if datagram.startswith(b"+") and len(datagram) > 1:
            return datagram[1:]
    return drain_unlock_reply(reply)


UNLOCK_COMPLETION_GRACE = 30


def finish_unlock_client(client, reply, key, timeout, open_reply):
    """Drain client output without leaving a late ask-password reply waiting for the mapper."""
    deadline = time.monotonic() + timeout
    while True:
        if not key and (key := drain_unlock_reply(reply)):
            open_reply(key)
            # Give a late answer the same mapper/completion grace as an early answer.
            deadline = max(deadline, time.monotonic() + UNLOCK_COMPLETION_GRACE)
        remaining = max(0, deadline - time.monotonic())
        try:
            _, err = client.communicate(timeout=remaining if key else min(0.2, remaining))
            rc = client.returncode
            break
        except subprocess.TimeoutExpired:
            if remaining > 0:
                continue
            rc = client.poll()
            if rc is None:
                client.kill()
                rc = "timeout"
            _, err = client.communicate(timeout=5)
            break
    # A queued answer can outlive the client. Preserve its exit status and key evidence.
    if not key and (key := drain_unlock_reply(reply)):
        open_reply(key)
    return rc, (err or "")[-1500:], key


def until(what, seconds, interval=1.0):
    """`what()` until it is true or the time is up; its last value (or the exception it raised)."""
    deadline, last = time.monotonic() + seconds, None
    while time.monotonic() < deadline:
        try:
            last = what()
            if last:
                return last
        except Exception as failure:       # noqa: BLE001 - keep trying until the deadline, then say what it was
            last = failure
        time.sleep(interval)
    return last


def beat_stamp(seconds):
    """A heartbeat's time field (beat.stamp)."""
    from deploy.baremetal import beat
    return beat.stamp(int(seconds))


def _replace(path, text):
    """`path` written whole: a temporary file beside it, then renamed over it."""
    tmp = pathlib.Path(str(path) + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


# regalia-kms-mx6f: the methods of deploy.baremetal's state objects that take their own lock file (membership._exclusive:
# O_CREAT, 0600). This process is root, and a node's state directory is regalia-sync's: a lock made from here first is
# root's, and the node's sync is refused it (EACCES) every round from then on. So Through calls none of them while the lock
# does not exist. By class name; tests/test_threenode_state_files.py holds the table to deploy.baremetal's source
_ANCHOR_LOCKS = frozenset({"define", "redefine", "advance", "unusable", "remains", "record", "slots", "pinned", "verify", "anchor"})
LOCK_TAKING = {"HighWater": _ANCHOR_LOCKS, "Counter": _ANCHOR_LOCKS | {"define_at"},
               "Store": frozenset({"load", "envelopes", "restore", "reanchor", "commit"}),
               "Freshness": frozenset({"held", "accept", "accept_first", "check", "live_until", "window"})}


class LockNotMade(RuntimeError):
    """A call from this process would have made a node's lock file as root. Not a membership.Refused: the fixture's callers
    read that as the node's own refusal."""


class Through:
    """A deploy.baremetal object of node `name`'s, seen from this process (Cluster.node): every method call is
    made inside cluster.tpm_of(name), and what it returns, while it is another of deploy.baremetal's objects (its store,
    its anchor, an attester), is seen the same way. So a scenario's `cluster.node(n).store().load()` reaches n's TPM
    through n's tpm2-abrmd, without the scenario naming the route (regalia-afi: three-node-recovery's step 7 read a
    store outside it, and failed closed, as tpm_of means it to). Attributes that are not methods (cfg, tcti) are as they are.

    It never makes a node's lock file (LOCK_TAKING, regalia-kms-mx6f): while the node's own sync has not made its freshness
    lock it has taken no heartbeat, so `freshness().held()` is None; any other call that takes a missing lock is
    LockNotMade. A lock, once made, is never removed, so what is seen here still holds when the call opens it."""

    def __init__(self, cluster, name, target):
        self._cluster, self._name, self._target = cluster, name, target

    def __getattr__(self, attr):
        value = getattr(self._target, attr)
        if not callable(value):
            return value
        kind = type(self._target).__name__
        locks = attr in LOCK_TAKING.get(kind, ())

        def call(*args, **kwargs):
            with self._cluster.tpm_of(self._name):
                if locks and not os.path.lexists(self._target.lock_path):
                    if (kind, attr) == ("Freshness", "held"):
                        return None
                    raise LockNotMade("%s's %s does not exist yet: %s.%s from here would make it root's, and the node's sync could "
                                      "not take it" % (self._name, os.path.basename(self._target.lock_path), kind, attr))
                return through(self._cluster, self._name, value(*args, **kwargs))
        return call


def through(cluster, name, value):
    """`value` as Through sees it: wrapped when it is one of deploy.baremetal's objects, else as it is."""
    return Through(cluster, name, value) if (type(value).__module__ or "").startswith("deploy.baremetal.") else value


class NodeHere:
    """One node's paths, keys and identity."""

    def __init__(self, work, name, index):
        self.name, self.index = name, index
        self.dir = work / name
        self.ns = "e2e3-" + name
        self.underlay = "192.0.2.%d" % (10 * index)
        self.boot_address = "10.89.0.%d" % index
        self.tpm_sock = self.dir / "tpm.sock"
        self.raw_tcti = "swtpm:path=%s" % self.tpm_sock
        self.bus = self.dir / "dbus" / "bus"          # its own dbus-daemon's socket (bus_config)
        self.dbus = self.abrmd = None                 # ...and the two processes, while they run
        self.cfg_path = self.dir / "etc" / "node.json"
        self.state, self.admission, self.run = self.dir / "state", self.dir / "admission", self.dir / "run"
        self.admission_log = self.dir / "log-admission"      # its /var/log/regalia-admission: the admission trail's (#349)
        self.log = self.dir / "log"                   # its /var/log/regalia-esp-advance: the ESP advance's trail (#66 B3)

    @property
    def tcti(self):
        """The tcti a client of this node's TPM uses now: through its tpm2-abrmd while one runs, else the raw socket."""
        return abrmd_tcti(self.name) if self.abrmd is not None else self.raw_tcti

    @property
    def bus_address(self):
        return "unix:path=%s" % self.bus

    def in_ns(self, *argv, check=True, **kw):
        return sh("ip", "netns", "exec", self.ns, *argv, check=check, **kw)


class OwnerHere(NodeHere):
    """dx7.10: the owner's machine beside a single-node host (docs/design/single-node.md 4.5): a namespace on the switch at
    its own underlay address, its boot tunnel's address, and a directory of its own (the cards' envelope, owner.py's state).
    No TPM, no services, no node configuration: it is not a member, and no node sees its directory."""

    def __init__(self, work):
        super().__init__(work, "owner", OWNER_INDEX)
        self.owner_state = self.dir / "state"            # owner.py contribute / unlock --state-dir: its issued paths and verifier


# The image the fixture boots (v4, #199): PCR 11 extended with this after every TPM start, as a booted UKI extends it, so
# that the system-phase PCR key's signature over it lets the node's TPM signing key sign
BOOTED = b"e2e3: an approved image, booted"
# ...and, once the node leaves its initrd (start(): its services come up), extended once more, as systemd-pcrphase
# extends "leave-initrd": PCR 11 takes one value in the initrd phase (an unlock is judged by it) and another in the
# system phase (a lease, and the system-phase key's signature its policy sessions use), as a signed UKI's do
LEAVE_INITRD = b"e2e3: leave-initrd"


def extended(value, data):
    """PCR 11 `value` (hex) once `data` is extended into it (SHA-256 bank), as tpm2_pcrextend with SHA-256(data) does."""
    return hashlib.sha256(bytes.fromhex(value) + hashlib.sha256(data).digest()).hexdigest()


def unlock_pcr11(entry):
    """The PCR 11 a node on measurement set `entry` quotes for an unlock: its initrd phase's under v4, else its only one."""
    return entry["phases"]["initrd"]["11"] if "phases" in entry else entry["pcrs"]["11"]


SOFTHSM = next((c for c in ("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so") if os.path.exists(c)), None)
OWNER_PIN = "246813"                              # the SoftHSM owner token's TEST PIN



def renewals_beyond(lines, held_issued, held_by, by, *, stream):
    """Of `by`'s ALLOW lines for a node's lease (sync-lease, in stream order) in a window opened at a cut, those that are
    not the lease the node already held at the cut (regalia-rlj). A trail's "at" is whole seconds and audit_has takes
    `since` to its second, so the held lease's own ALLOW can fall in the window. At most that one line is left out, and
    only when `by` issued it. Every other line counts, a real extra renewal a second after the cut included
    (TEAMLEAD-grafana on #606: a padded window would have hidden it).

    Which line is the held lease's: the one at its issue second. Only when `by`'s `stream` (the same lines, NOT windowed:
    from the issue second on) holds none at that second, the ALLOW was written as the second turned, and the line at the
    next second is it. A line at the issue second that the window left out (issued before the cut's second) is the held
    one, outside: nothing in the window is then dropped, so a second lease issued a second later still counts (b9 on
    2837eac2: the fallback taken unconditionally hid exactly that double issue)."""
    import calendar
    out = list(lines)
    if held_by != by or not held_issued:
        return out
    issued = calendar.timegm(time.strptime(held_issued, "%Y-%m-%dT%H:%M:%SZ"))
    for i, line in enumerate(out):
        if line.get("at") == issued:
            return out[:i] + out[i + 1:]
    if any(line.get("at") == issued for line in stream):
        return out                                    # the held ALLOW is in the stream before the window: none of these
    for i, line in enumerate(out):
        if line.get("at") == issued + 1:
            return out[:i] + out[i + 1:]
    return out


def moving_line(events, epoch):
    """Of a node's sync trail lines `events` (in stream order), the sync-apply whose round moved it to `epoch`, or None.
    Cluster.moved_by_sync's rule, in one place: a sync-apply is filed under the epoch its round BEGAN from, so the move is
    the LAST sync-apply before the first pull line (sync-heartbeat or sync-apply) under `epoch`, filed under epoch - 1 and
    from the same peer; an ALLOW, or a DENY that says the round had moved the membership first. From this line's `seq` on,
    the node held `epoch`: the first line under `epoch` can be a round later."""
    first = next((i for i, e in enumerate(events) if e.get("epoch") == epoch and e.get("event") in ("sync-heartbeat", "sync-apply")), None)
    if first is None:
        return None
    rounds = [e for e in events[:first] if e.get("event") == "sync-apply"]
    if not rounds or rounds[-1].get("epoch") != epoch - 1 or rounds[-1].get("peer") != events[first].get("peer"):
        return None
    moved = rounds[-1]
    if moved.get("outcome") == "ALLOW" or "had moved from epoch %d to %d" % (epoch - 1, epoch) in (moved.get("reason") or ""):
        return moved
    return None

class Cluster:
    # dx7.10: the topology a Cluster is, unless __init__ says otherwise: multi-node, no owner's machine (what every three-node
    # scenario was before; a Cluster made without __init__, as the unit tests make one, is that too)
    topology, single, owner = membership.MULTI_NODE, False, None

    def __init__(self, work, names=None, audit=False, site_pcr=False, topology=membership.MULTI_NODE, hsm_serials=None):
        refuse_retired_switch()                       # #592: one tpm2-abrmd per node, the only route; before anything runs
        # dx7.10: the topology first, before anything is made (topology_names refuses a single-node cluster of another size)
        names = topology_names(topology, names)
        self.topology = topology
        self.single = topology == membership.SINGLE_NODE
        self.owner = OwnerHere(pathlib.Path(work)) if self.single else None    # the single-node host's one unlock peer
        self.owner_cards = {}                         # the owner cards' envelope (owner.py contribute's gpg), stood in for
        self.genesis_said = []                        # single-node: what the genesis printed (the limits text, the prompt)
        # each node's token serials in the manifest (hsm_serials), "E2E3<NODE>" unless given: a scenario that runs the KMS
        # daemon names its SoftHSM token's, as the daemon serves only from a token the manifest lists for it (#72 G1)
        self.hsm_serials = dict(hsm_serials or {})
        self.work = pathlib.Path(work)
        # regalia-zga: what a TPM failure is diagnosed from, kept in this run (e2e/lib/tpmdiag.py): which stack it ran on;
        # each node's swtpm logs at level 20 (_tpm)
        print(tpmdiag.versions(), flush=True)
        # #199: the cluster is v4. The nodes sign their own heartbeats with their TPM signing keys (beat.py), the owner's
        # party is two Ed25519 keys on a SoftHSM token (the two owner YubiKeys of ADR-0002 D30), and each node boots an
        # image whose PCR 11 a fixture system-phase key signed
        self.pcr_values = {n: set() for n in names}   # the PCR 11 values each node's signature file covers
        self.left_initrd = set()                      # v4: the nodes whose PCR 11 is in the system phase (start), until a TPM start
        # the real audit trail shippers and collector (#340): each node's own trails shipped as a host ships them,
        # so a scenario can hold every event it caused to the collector's chained stream (audit_complete)
        self.audit = audit
        # #615: PCR 12 attested as on a host (bootcreds.UNLOCK_PCRS): each node's ESP holds its site document, every TPM
        # start measures the ESP's credentials into PCR 12 as systemd-stub does (espcreds), and the nodes attest and unlock
        # on 7, 11 and 12. Off, the nodes attest 7 and 11 only (node.example.json), as every other scenario was written for
        self.site_pcr = site_pcr
        self.audit_bin = pathlib.Path(os.environ.get("REGALIA_AUDIT_BIN", "/nonexistent"))
        self.tool_trails = {}                         # {node: {trail: path}}: an operator tool's trail a scenario ships too (ship_tool_trail)
        os.environ["REGALIA_TCTI_ALLOW_SIMULATOR"] = "1"   # this process loads the nodes' (swtpm) node.json too (SIMULATOR_ENV)
        self._tpm_lock = threading.RLock()            # tpm_of: this process's TPM calls, one node's at a time
        os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)   # none but tpm_of's: a call outside it fails closed
        print("e2e3: the nodes reach their TPMs through one tpm2-abrmd each", flush=True)
        self.nodes = {n: NodeHere(self.work, n, i + 1) for i, n in enumerate(names)}
        self.time = {n: True for n in names}          # authenticated time, per node
        self.stop_threads = False
        self.threads = []
        self.absorbed_stops = []                      # #592: swtpm stops that needed SIGKILL after an orderly Shutdown
        self._state_lock = threading.Lock()           # _write_as_daemon: the state writer thread and the main thread
        self.state_revision = 1                       # D32: the etcd revision every node's stand-in watch has applied
        self.chain = []                               # the signed envelopes, epoch 1 first
        self.manifest = None
        self.keys = {}
        self.authtimes = {}
        self.authtime_writers = {}                    # node -> (its writer thread, the Event that halts it at power-off)
        self.loops = {}
        self.devices = {}
        self.services = {n: () for n in names}        # what start() last started on each node, until stop()
        self.client = os.environ.get("REGALIA_UNLOCK_BIN", "")
        self.code = self.work / "src"                 # the package as a host installs it: root's, readable by the services

    def members(self):
        """The nodes: everything with a namespace, a TPM and a clock."""
        return list(self.nodes.values())

    def member(self, name):
        return self.nodes[name]

    def attested(self, pcrs):
        """The PCRs the nodes attest and unlock on: `pcrs`, and PCR 12 too when the site document is measured (#615)."""
        return sorted(set(pcrs) | ({12} if self.site_pcr else set()))

    # ---- building ----

    def build(self):
        # the services' users and groups, from the shipped file (regalia-sync, regalia-admission, their trails' groups)
        sh("systemd-sysusers", str(ROOT / "deploy" / "baremetal" / "units" / "regalia.sysusers.conf"))
        # D32 (#432): the daemon's user, which writes /run/regalia-state/applied.json and /run/regalia-kms/session-key.json
        # on a host (deploy/systemd/regalia-kms.service), from the shipped file. Under multi-node no daemon runs here: the
        # fixture writes both as that user would
        sh("systemd-sysusers", str(ROOT / "deploy" / "systemd" / "regalia-kms.sysusers.conf"))
        if not self.single:                           # regalia-kms-2kmi: a single node's are the real ones, made by its daemon's unit
            for mount_point in (os.path.dirname(lease.APPLIED_PATH), os.path.dirname(lease.SESSION_KEY_PATH)):
                os.makedirs(mount_point, exist_ok=True)   # where each node's own directory is bound in its units
        os.chmod(self.work, 0o711)                    # 0711: the nodes' service users and audit shippers pass through to their node's directory, no listing
        # the checkout may sit where the services' users cannot go (a runner's home is 0750): they run a root-owned copy
        shutil.copytree(ROOT / "deploy", self.code / "deploy", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        sh("chown", "-R", "root:root", str(self.code))
        sh("chmod", "-R", "u=rwX,go=rX", str(self.code))
        self._pcr_key()
        self._owner_token()
        self._network()
        if self.single:                               # the owner's machine: its directory (root's, 0700: no node reads it), its WG key
            self.owner.owner_state.mkdir(parents=True)
            os.chmod(self.owner.dir, 0o700)
            private = sh("wg", "genkey").stdout.strip()
            self.owner_wg = (private, wgsvc.hex_key(sh("wg", "pubkey", input=private + "\n").stdout.strip()))
        for n in self.members():
            for d in (n.dir / "etc", n.state, n.admission, n.run, n.admission_log):
                d.mkdir(parents=True)
            os.chmod(n.dir, 0o711)                    # 0711: its service users and the tss group pass through to state/, run/, tpm/ and log/, no listing
            if self.site_pcr:                         # on the ESP before the TPM's first start: the stub measures it at every boot
                self.write_site_document(n.name, self.site_config(n))
            self._tpm(n)
            self._wg_keys(n)
        self._identities_and_chain()
        for n in self.nodes.values():
            self._configure(n)
            self._anchor_and_store(n)
        self._authtime()
        for n in self.nodes.values():                 # no heartbeat from here: the nodes sign their own (#199)
            # owned as the units' StateDirectory= would make them: the services are not root
            sh("chown", "-R", "regalia-sync:regalia-sync", str(n.state))
            os.chmod(n.state, 0o755)                  # 0755 as regalia-sync.service's StateDirectoryMode=0755 makes it: the root services read the 0644 chain it publishes
            sh("chown", "-R", "regalia-admission:regalia-admission", str(n.admission))
            os.chmod(n.admission, ADMISSION_DIR_MODE)
            self._admission_log_dir(n)
        if not self.single:                           # regalia-kms-2kmi: under single-node the real daemon writes them, or no one
            for n in self.nodes.values():
                self._state_files(n)
            writer = threading.Thread(target=self._state_writer, daemon=True)     # stopped by close() (stop_threads)
            writer.start()
            self.threads.append(writer)
        if self.audit:
            self._audit_start()

    def _network(self):
        sh("ip", "netns", "add", SWITCH)
        sh("ip", "netns", "exec", SWITCH, "ip", "link", "add", "br0", "type", "bridge")
        sh("ip", "netns", "exec", SWITCH, "ip", "link", "set", "br0", "up")
        for n in self.members():
            self._wire(n)
        if self.single:                               # dx7.10: the owner's machine on the same switch, as its laptop on the site's LAN
            self._wire(self.owner)

    def _wire(self, n):
        """The member's namespace, on the switch at its underlay address."""
        sh("ip", "netns", "add", n.ns)
        port = "sw-" + n.name
        sh("ip", "link", "add", port, "netns", SWITCH, "type", "veth", "peer", "name", "eth0", "netns", n.ns)
        sh("ip", "netns", "exec", SWITCH, "ip", "link", "set", port, "master", "br0")
        sh("ip", "netns", "exec", SWITCH, "ip", "link", "set", port, "up")
        n.in_ns("ip", "link", "set", "lo", "up")
        n.in_ns("ip", "address", "add", n.underlay + "/24", "dev", "eth0")
        n.in_ns("ip", "link", "set", "eth0", "up")

    def _tpm(self, n):
        (n.dir / "tpm").mkdir(exist_ok=True)
        for leftover in (n.tpm_sock, pathlib.Path(str(n.tpm_sock) + ".ctrl")):
            if leftover.exists():
                leftover.unlink()
        # the socket is the tss group's, 0660, as /dev/tpmrm0 is on a host: the services reach it through the group.
        # The control socket too: tpm2-tools' swtpm TCTI opens it (a host has none; only this stand-in needs it)
        tss = grp.getgrnam("tss").gr_gid
        server = "type=unixio,path=%s,mode=0660,gid=%d" % (n.tpm_sock, tss)
        ctrl = "type=unixio,path=%s.ctrl,mode=0660,gid=%d" % (n.tpm_sock, tss)
        done = sh("swtpm", "socket", "--tpm2", "--server", server, "--ctrl", ctrl,
                  "--tpmstate", "dir=%s" % (n.dir / "tpm"), "--flags", "not-need-init,startup-clear", "--daemon",
                  "--pid", "file=%s" % (n.dir / "tpm.pid"), "--log", tpmdiag.log_arg(n.dir / "tpm.log"), check=False)
        if done.returncode != 0 or not until(lambda: n.tpm_sock.exists(), 10, 0.2):
            log = (n.dir / "tpm.log").read_text()[-800:] if (n.dir / "tpm.log").exists() else ""
            denied = sh("journalctl", "-k", "--since", "-2min", "-g", "apparmor", "--no-pager", check=False).stdout[-800:]
            raise RuntimeError("%s's software TPM did not start (%d): %s %s | log: %s | apparmor: %s"
                               % (n.name, done.returncode, done.stdout.strip(), done.stderr.strip(), log, denied))
        self.left_initrd.discard(n.name)              # a TPM start: PCR 11 at its reset value, the node in its initrd again
        self._abrmd_up(n)                             # for as long as its TPM runs: a stopped node's TPM is reached too (deliver)
        self._booted(n)

    # ---- regalia-afi: one tpm2-abrmd per node (#592) ----

    @contextlib.contextmanager
    def tpm_of(self, name):
        """This process's TPM calls for node `name`, made inside: one node's at a time (a process-wide lock), and while that
        node's tpm2-abrmd runs, with its bus as this process's session bus, so `n.tcti` reaches it there. Outside, no
        session bus is set: a call this fixture made without it finds none and fails closed (#605's check 10), never
        another node's TPM. With no tpm2-abrmd (between a TPM's stop and start) `n.tcti` is the raw socket."""
        n = self.nodes[name]
        with self._tpm_lock:
            # re-entry for the SAME node is allowed (a Through call inside held_epoch, say); another node's, inside, is
            # refused: under one bus at a time it would either reach the wrong TPM or need the outer call to wait
            # (TEAMLEAD-grafana on a0dfa53d). Nothing in the fixture nests two nodes, so one that does is a mistake.
            holders = self.__dict__.setdefault("_tpm_holders", [])
            if holders and holders[-1] != name:
                raise RuntimeError("a TPM call for node %s inside one for node %s: one node's at a time" % (name, holders[-1]))
            started = None if holders else time.monotonic()   # the outermost call is the one timed
            holders.append(name)
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            if n.abrmd is not None:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = n.bus_address
            try:
                seen = n.abrmd                        # one look: the wait below is for THIS process's replacement (CodeRabbit on #800)
                dead = self.abrmd_death(name, seen)
                if dead:                              # regalia-q84: the supervisor's replacement, when it has one coming
                    dead = self._abrmd_await(name, dead, seen)
                if dead:
                    raise RuntimeError(dead)
                try:
                    yield n
                except Exception as error:            # regalia-q84: a call that failed because the daemon died says so
                    dead = self.abrmd_death(name)
                    if dead:
                        raise RuntimeError(dead) from error
                    raise
            finally:
                holders.pop()
                if not holders:                       # the outermost: no session bus again, and how long it held the lock
                    os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
                    held = time.monotonic() - started
                    longest = self.__dict__.setdefault("tpm_longest_hold", (0.0, None))
                    if held > longest[0]:
                        self.tpm_longest_hold = (held, name)

    def _abrmd_up(self, n):
        """The node's own bus (started once, kept across its TPM's restarts), then its tpm2-abrmd on it, as tss (as its
        packaged unit runs it), in front of its raw socket; waited for until it answers."""
        bus_dir = n.bus.parent
        if n.dbus is None or n.dbus.poll() is not None:
            # tpm2-abrmd and the non-root TPM clients share tss. They need only traverse to the known socket.
            bus_dir.mkdir(mode=0o700, exist_ok=True)
            shutil.chown(bus_dir, "root", "tss")
            os.chmod(bus_dir, 0o710)
            with contextlib.suppress(FileNotFoundError):
                n.bus.unlink()
            (bus_dir / "bus.conf").write_text(bus_config(n.bus, abrmd_name(n.name)))
            with open(n.dir / "dbus.log", "ab") as log:
                n.dbus = subprocess.Popen(["dbus-daemon", "--config-file=%s" % (bus_dir / "bus.conf"), "--nofork", "--nopidfile"],
                                          stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            if until(lambda: n.bus.exists(), 10, 0.2) is not True:      # until() returns an exception it ended on: truthy
                raise RuntimeError("%s's dbus-daemon made no socket: %s" % (n.name, self._tail(n.dir / "dbus.log")))
            shutil.chown(n.bus, "root", "tss")
            os.chmod(n.bus, 0o660)                    # tss's, as its raw socket: the node's tpm2-abrmd and its non-root TPM clients connect through the tss group
        with self._abrmd_guard():
            n.abrmd = self._abrmd_spawn(n)
            self._abrmd_next_generation(n.name)
        if until(lambda: self.abrmd_answers(n.name, check=False), 15, 0.5) is not True:
            raise RuntimeError("%s's tpm2-abrmd does not answer (%s) | its log: %s | its bus: %s"
                               % (n.name, "running" if n.abrmd.poll() is None else "exited %s" % n.abrmd.returncode,
                                  self._tail(n.dir / "abrmd.log"), self._tail(n.dir / "dbus.log")))
        self._abrmd_watch_start()                     # regalia-q84: supervised from its first start on

    def _abrmd_spawn(self, n, flush=False):
        """Node `n`'s tpm2-abrmd started (not waited for), as tss on its own bus, appending to its abrmd.log. `flush`
        (a supervised restart, regalia-q84): --flush-all, so the sessions and objects the dead daemon held for its clients
        are flushed from the TPM at its start, as a host's resource manager loses them with its process. Started so that its
        stack is caught when it dies by a signal (_abrmd_catch, regalia-kms-2xa2); plainly where that cannot be set up."""
        argv = ["tpm2-abrmd", "--session", "--dbus-name=" + abrmd_name(n.name), "--tcti=" + n.raw_tcti] + (["--flush-all"] if flush else [])
        env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=n.bus_address)
        catch = self._abrmd_catch(n)
        if catch.route == "core":
            start, argv = subprocess.Popen, CORE_SHELL + argv
        elif catch.route == "gdb":
            start, argv = BrokerUnderGdb, gdb_argv(argv)
            env["SHELL"] = "/bin/sh"                  # what gdb starts the broker through
        else:
            start = subprocess.Popen
        with open(n.dir / "abrmd.log", "ab") as log:
            proc = start(argv, user="tss", group="tss", extra_groups=[], env=env, cwd=catch.dir,
                         stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        if catch.route == "gdb":
            proc.crashed = catch.dir / CRASHED_FILE
        self.__dict__.setdefault("_abrmd_catches", []).append((proc, catch))
        return proc

    # ---- regalia-kms-2xa2: the stack of a tpm2-abrmd that dies, in the job's log ----

    def _abrmd_catch_route(self, n):
        """(route, why) for every broker of this Cluster (catch_route), decided and said once. gdb is first tried on a process
        that aborts (_gdb_check): where it cannot trace, a broker under it would not start, and the run would fail for it."""
        if self.__dict__.get("_abrmd_route") is None:
            try:
                pattern = pathlib.Path("/proc/sys/kernel/core_pattern").read_text().strip()
            except OSError:
                pattern = ""
            route, why = catch_route(pattern, resource.getrlimit(resource.RLIMIT_CORE)[1], shutil.which("gdb") is not None)
            unable = self._gdb_check(n) if route == "gdb" else None
            if unable is not None:
                route, why = None, unable
            self._abrmd_route = (route, why)
            print("e2e3: a tpm2-abrmd that dies by a signal %s: %s"
                  % ("leaves no stack here" if route is None else "leaves its stack in this log", why), flush=True)
        return self._abrmd_route

    def _gdb_check(self, n):
        """None when gdb, started as a broker is, gives the stack and the signal of a process that aborts; else why not."""
        directory = None
        try:
            directory = self._catch_dir(n, 0)
            proc = BrokerUnderGdb(gdb_argv(["sh", "-c", "kill -ABRT $$"]), user="tss", group="tss", extra_groups=[], cwd=directory,
                                  env=dict(os.environ, SHELL="/bin/sh"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
            try:
                status = proc.wait(ABRMD_GDB_S)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(10)
                return "gdb, tried on a process that aborts, did not end within %d s" % ABRMD_GDB_S
            if status != -signal.SIGABRT or stack_text(self._read(directory / STACK_FILE)) is None:
                return "gdb, tried on a process that aborts, gave no stack of it (status %s)" % status
            return None
        except (OSError, LookupError, subprocess.SubprocessError) as failure:
            return "gdb could not be tried: %r" % failure
        finally:
            if directory is not None:
                shutil.rmtree(directory, ignore_errors=True)

    @staticmethod
    def _read(path):
        try:
            return path.read_text(errors="replace")
        except FileNotFoundError:
            return ""

    @staticmethod
    def _catch_dir(n, number):
        """A started broker's own directory, tss's alone, with the script gdb runs it by. All or nothing."""
        directory = n.dir / ("%s-%d" % (CATCH_DIR, number))
        directory.mkdir(mode=0o700)
        try:
            (directory / GDB_SCRIPT_NAME).write_text(GDB_SCRIPT)
            os.chmod(directory / GDB_SCRIPT_NAME, 0o644)
            shutil.chown(directory, "tss", "tss")
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
        return directory

    def _abrmd_catch(self, n):
        """How the broker about to start is caught (Catch). Never a reason not to start it: what cannot be set up is its
        `why`, said if it dies."""
        try:
            route, why = self._abrmd_catch_route(n)
            return Catch(route, why, None if route is None else self._catch_dir(n, len(self.__dict__.get("_abrmd_catches", [])) + 1))
        except (OSError, LookupError) as failure:
            return Catch(None, "its own directory could not be made: %r" % failure, None)

    def _stack_of(self, proc, catch):
        """(the stack of the dead broker `proc`, None), or (None, why there is none)."""
        if catch is None:
            return None, "nothing was set up to keep one for this process"
        if proc.returncode is None or proc.returncode >= 0:
            return None, "it exited (%s): no signal ended it" % proc.returncode
        if catch.route is None:
            return None, catch.why
        if catch.route == "gdb":
            out = self._read(catch.dir / STACK_FILE)
            return stack_text(out), "gdb wrote no stack; its last words: %r" % out[-300:]
        cores = [path for path in sorted(catch.dir.iterdir()) if path.name != GDB_SCRIPT_NAME and path.is_file() and path.stat().st_size]
        if not cores:
            return None, "no core was left in its directory"
        try:
            done = sh(*GDB, "-ex", "set width 0", "-ex", "set print frame-arguments none", "-ex", "thread apply all -c backtrace 64",
                      "-ex", "info proc mappings", shutil.which("tpm2-abrmd") or "tpm2-abrmd", str(cores[0]), check=False,
                      timeout=ABRMD_CORE_S, errors="replace", user="tss", group="tss", extra_groups=[], cwd=catch.dir, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return None, "gdb did not read the core within %d s" % ABRMD_CORE_S
        return stack_text(done.stdout), "gdb found no stack in the core: %r" % (done.stdout + done.stderr)[-300:]

    def _abrmd_stack(self, n, proc, what):
        """The dead broker's stack into the job's log, and nowhere else, under a marker; or a line that says why there is none.
        Its directory, with any core, is removed whatever came of it. Evidence only: it never raises. Returns, for the death's
        evidence, where the stack is or why there is none."""
        catch = next((c for p, c in self.__dict__.get("_abrmd_catches", []) if p is proc), None)
        try:
            stack, why = self._stack_of(proc, catch)
        except Exception as failure:                  # noqa: BLE001 - said below, and the death is handled as without a stack
            stack, why = None, "reading it failed: %r" % failure
        if catch is not None and catch.dir is not None:
            shutil.rmtree(catch.dir, ignore_errors=True)
            if catch.dir.exists():
                print("e2e3: %s could not be removed: it may hold a core" % catch.dir, flush=True)
        if stack is None:
            print("e2e3: no stack of %s's tpm2-abrmd, %s: %s" % (n.name, what, why), flush=True)
            return "none: %s" % why
        lines = stack.splitlines()
        if len(lines) > 400:
            lines = lines[:400] + ["(%d more lines)" % (len(lines) - 400)]
        try:
            how = signal.Signals(-proc.returncode).name
        except ValueError:
            how = "signal %d" % -proc.returncode
        print("\n".join(["e2e3: ===== stack of %s's tpm2-abrmd, %s (killed by %s) =====" % (n.name, what, how)]
                        + ["e2e3: | " + line for line in lines]       # prefixed: no line of it can be a workflow command
                        + ["e2e3: ===== end of the stack of %s's tpm2-abrmd =====" % n.name]), flush=True)
        return "in the job's log"

    def _abrmd_probe(self, n):
        """Whether node `n`'s tpm2-abrmd answers TPM2_GetRandom within 5 s, asked with the node's bus given to the client
        alone: the supervisor thread never touches this process's environment (tpm_of's) nor takes tpm_of's lock."""
        try:
            done = sh("tpm2_getrandom", "-T", abrmd_tcti(n.name), "--hex", "8", check=False, timeout=5,
                      env=dict(os.environ, DBUS_SESSION_BUS_ADDRESS=n.bus_address))
        except (subprocess.TimeoutExpired, OSError):
            return False
        return done.returncode == 0 and re.fullmatch(r"[0-9a-f]{16}", done.stdout.strip()) is not None

    # ---- regalia-q84: the fixture's tpm2-abrmd supervised (bounded restarts, evidence kept, never masked) ----

    def _abrmd_guard(self):
        """The lock every change of a node's n.abrmd is made under (start, stop, the supervisor's restart). Taken before
        tpm_of's lock where both are held, never after it."""
        return self.__dict__.setdefault("_abrmd_lock", threading.RLock())

    def _abrmd_watch_start(self):
        """The supervisor thread, started once (stopped by close: stop_threads)."""
        with self._abrmd_guard():
            if self.__dict__.get("_abrmd_watcher") is not None:
                return
            self._abrmd_supervised = True
            self._abrmd_watcher = threading.Thread(target=self._abrmd_watch, daemon=True)
            self._abrmd_watcher.start()
            self.__dict__.setdefault("threads", []).append(self._abrmd_watcher)

    def _abrmd_watch(self):
        """Every ABRMD_WATCH_S, each node's daemon looked at (supervise_abrmd), and a recovery that waits (recovery_pending: a
        sync whose unit has ended is named now, one that does not serve within sync_recovery_s() then, whether or not the
        scenario reads that node and whatever its admission says). A supervisor that fails is itself a failure of the run,
        said at once and again at close, never swallowed."""
        while not self.stop_threads:
            for name in list(self.nodes):
                try:
                    self.supervise_abrmd(name)
                    if not any(proc is self.nodes[name].abrmd for _, proc, _ in self.__dict__.get("abrmd_given_up", [])):
                        self.recovery_pending(name)
                except Exception as failure:          # noqa: BLE001 - kept, said, and failing the run at close
                    self._abrmd_give_up(name, self.nodes[name].abrmd, "the supervisor failed on %s: %r" % (name, failure))
            time.sleep(ABRMD_WATCH_S)

    def _abrmd_deaths_of(self, name):
        return sum(1 for e in self.__dict__.get("abrmd_evidence", []) if e["node"] == name)

    def _abrmd_record(self, n, proc, dead, found_by):
        """One death, kept BEFORE anything else is done about it: said by name (as before), its evidence (signal, pid, when
        it was seen, the swtpm log's and its own log's length then, so a reader finds the TPM commands it had sent; its
        bus), a marker line in its abrmd.log, a line in the job's summary, and its stack in the job's log (_abrmd_stack).
        Returns the evidence (a dict). A process already recorded is not recorded twice."""
        recorded = self.__dict__.setdefault("_abrmd_recorded", [])
        for proc_seen, evidence in recorded:
            if proc_seen is proc:
                return evidence

        def size(path):
            try:
                return path.stat().st_size
            except OSError:
                return None
        bus = n.dbus
        evidence = {"node": n.name, "death": dead, "pid": getattr(proc, "pid", None), "returncode": getattr(proc, "returncode", None),
                    "seen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "found_by": found_by,
                    "tpm_log_bytes": size(n.dir / "tpm.log"), "abrmd_log_bytes": size(n.dir / "abrmd.log"),
                    "bus": "none" if bus is None else ("running" if bus.poll() is None else "exited %s" % bus.returncode),
                    "death_on_node": self._abrmd_deaths_of(n.name) + 1, "restart": None, "outcome": None, "stack": None}
        recorded.append((proc, evidence))
        self.__dict__.setdefault("abrmd_evidence", []).append(evidence)
        self.__dict__.setdefault("abrmd_deaths", []).append(dead)
        print("e2e3: " + dead, flush=True)
        with contextlib.suppress(OSError):
            with open(n.dir / "abrmd.log", "a") as log:
                log.write("\ne2e3-supervisor %s: pid %s gone (%s), death %d on %s; tpm.log was %s bytes\n"
                          % (evidence["seen_utc"], evidence["pid"], evidence["returncode"], evidence["death_on_node"], n.name,
                             evidence["tpm_log_bytes"]))
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with contextlib.suppress(OSError):
                with open(summary, "a") as f:
                    f.write("abrmd-death (regalia-q84): %s, death %d (bound: %d restarts per node) at %s: %s\n"
                            % (n.name, evidence["death_on_node"], ABRMD_RESTARTS, evidence["seen_utc"], dead[:300]))
        evidence["stack"] = self._abrmd_stack(n, proc, "death %d" % evidence["death_on_node"])
        return evidence

    def _abrmd_give_up(self, name, proc, why):
        """The node's daemon is not (or no longer) restarted: said as a FAILURE now, kept for close (abrmd_report, which
        raises), and tpm_of refuses the node at once from here until a power cycle starts a new daemon."""
        self.__dict__.setdefault("abrmd_given_up", []).append((name, proc, why))
        print("e2e3: FAIL %s's tpm2-abrmd: %s" % (name, why), flush=True)

    def _abrmd_next_generation(self, name):
        """Node `name`'s daemon generation: one more each time its n.abrmd changes (a start, a supervised replacement, a
        stop). Called under the guard. A gated read is tied to the generation it began in (_abrmd_ticket)."""
        generations = self.__dict__.setdefault("_abrmd_generation", {})
        generations[name] = generations.get(name, 0) + 1

    def _abrmd_ticket(self, name):
        """Before a gated read of node `name` (lease(), fresh()): (its daemon generation, whether that generation's
        recovery was already counted). recovery_pending runs first, so a fresh admission written before the read counts;
        then both are taken together under the guard."""
        counted = not self.recovery_pending(name)
        with self._abrmd_guard():
            return (self.__dict__.get("_abrmd_generation", {}).get(name, 0),
                    counted and name not in self.__dict__.get("_abrmd_pending", {}))

    def _abrmd_ticket_holds(self, name, ticket):
        """After the read: the SAME generation, already admitted before the read began. A restart during the read (tpm_of
        may wait one out), or an admission that counted only after the read began, discards it (CodeRabbit on #800: a read
        taken before that generation's admission must not be accepted). Never counts a recovery itself."""
        generation, admitted = ticket
        with self._abrmd_guard():
            return admitted and self.__dict__.get("_abrmd_generation", {}).get(name, 0) == generation \
                and name not in self.__dict__.get("_abrmd_pending", {})

    def _abrmd_reap(self, proc):
        """A rejected replacement stopped as _abrmd_down stops a daemon: SIGTERM, 10 s, SIGKILL, 10 s. One whose exit is still
        not confirmed is kept (_abrmd_unreaped) for close, never dropped (CodeRabbit on #800)."""
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(10)
        except (subprocess.TimeoutExpired, OSError):
            self.__dict__.setdefault("_abrmd_unreaped", []).append(proc)

    def supervise_abrmd(self, name):
        """One look at node `name`'s daemon (the supervisor's step; called by tests directly). Running, stopped (None) or
        already given up: nothing. Dead: its evidence kept first (_abrmd_record), then, within ABRMD_RESTARTS for the node,
        a new daemon started with --flush-all and put in place only once a probe through it answers (the old, dead one
        stays in place until then, so tpm_of keeps waiting or refusing, never reaching a daemon that is not ready). Past
        the bound, or a restart that does not answer: given up (a failure). Returns the evidence, or None."""
        n = self.nodes[name]
        with self._abrmd_guard():
            proc = n.abrmd
            if any(p is proc for _, p, _ in self.__dict__.get("abrmd_given_up", [])):
                return None
            dead = self.abrmd_death(name)
            if dead is None:
                return None
            evidence = self._abrmd_record(n, proc, dead, "supervisor")
            if evidence["outcome"] is not None:       # recorded before (a stop found it): handled then
                return evidence
            if evidence["death_on_node"] > ABRMD_RESTARTS:
                evidence["outcome"] = "death %d is past the bound of %d restarts per node per scenario: not restarted" % (evidence["death_on_node"], ABRMD_RESTARTS)
                self._abrmd_give_up(name, proc, evidence["outcome"])
                return evidence
            restart = evidence["death_on_node"]
            evidence["restart"] = restart
            replacement = self._abrmd_spawn(n, flush=True)
            if until(lambda: self._abrmd_probe(n), ABRMD_READY_S, 0.5) is not True:
                self._abrmd_reap(replacement)
                evidence["outcome"] = "restart %d of at most %d did not answer within %d s | its log: %s" % (
                    restart, ABRMD_RESTARTS, ABRMD_READY_S, self._tail(n.dir / "abrmd.log", 400))
                self._abrmd_give_up(name, proc, evidence["outcome"])
                return evidence
            since = time.time()
            runs = self._runs(name)
            if "admission" in runs or "sync" in runs:
                # the gate BEFORE the replacement is in place: whoever sees the new daemon (tpm_of's wait) sees its
                # recovery pending too (CodeRabbit on #800, fresh()'s read after tpm_of waited out this restart)
                self.__dict__.setdefault("_abrmd_pending", {})[name] = since
                counts = "its recovery counts only after a fresh admission" if "admission" in runs else \
                    "its recovery counts only once its sync serves again"
            else:                                     # neither runs there: nothing could ever count it, so nothing is gated
                counts = "no admission runs on %s, nor sync, so nothing can count its recovery: reported only" % name
            n.abrmd = replacement
            self._abrmd_next_generation(name)
            evidence["outcome"] = "restarted (restart %d of at most %d, --flush-all) and answers; %s" % (restart, ABRMD_RESTARTS, counts)
            evidence["restarted_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(since))
            print("e2e3: %s's tpm2-abrmd %s" % (name, evidence["outcome"]), flush=True)
            return evidence

    def _abrmd_await(self, name, dead, proc=None):
        """tpm_of's entry finding node `name`'s daemon dead: under supervision, and not given up, wait up to ABRMD_AWAIT_S
        for the supervisor to put a daemon that answered in its place, and return None once it has. Otherwise (no
        supervision: the unit tests' Cluster; given up; no replacement in time) the death, said as it is, for the call to
        refuse. Only the call's ENTRY waits: a call that failed inside is never made again here. `proc`: the process the
        caller saw dead; a replacement already in place by now ends the wait at once (CodeRabbit on #800)."""
        n = self.nodes[name]
        proc = n.abrmd if proc is None else proc
        given_up = [why for _, p, why in self.__dict__.get("abrmd_given_up", []) if p is proc]
        if given_up:
            return "%s | not restarted: %s" % (dead, given_up[-1])
        if not self.__dict__.get("_abrmd_supervised"):
            return dead
        deadline = time.monotonic() + ABRMD_AWAIT_S
        while time.monotonic() < deadline and n.abrmd is proc:
            if any(p is proc for _, p, _ in self.__dict__.get("abrmd_given_up", [])):
                break
            time.sleep(0.2)
        if n.abrmd is not proc and self.abrmd_death(name) is None:
            if n.abrmd is not None:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = n.bus_address
            return None
        given_up = [why for _, p, why in self.__dict__.get("abrmd_given_up", []) if p is proc]
        return "%s | %s" % (dead, ("not restarted: " + given_up[-1]) if given_up else "no supervised restart within %d s" % ABRMD_AWAIT_S)

    def _runs(self, name):
        """The services node `name` runs, those a start() still under way has begun included (CodeRabbit on #800)."""
        return tuple(self.services.get(name, ())) + tuple(self.__dict__.get("_abrmd_starting", {}).get(name, ()))

    def recovery_pending(self, name):
        """regalia-q84: whether node `name`'s recovery from a supervised tpm2-abrmd restart is still to be counted. It waits
        for its own sync, where it runs one (regalia-kms-b4l, _sync_recovering), and for a FRESH admission: its admission
        file serving, and both it and the lease it holds (lease.json) written after the restart answered. Its sync FIRST: a
        lone survivor or a single node takes no fresh lease for as long as that sync is gone, and its loss would never be
        named. A node that runs sync and no admission waits for its sync only. One whose services were stopped meanwhile, and
        not the node, waits until they run again: the admission it wrote before says nothing of the sync it will start. Then
        the recovery counts (said once) and this is False from then on."""
        pending = self.__dict__.get("_abrmd_pending", {})
        since = pending.get(name)
        if since is None:
            return False
        runs = self._runs(name)                       # once, for the whole look: a stop() or a start() may run beside it
        if self._sync_recovering(name, runs) is not None:
            return True
        n, waits = self.nodes[name], self.__dict__.setdefault("_abrmd_waits", {})
        if "admission" not in runs and "sync" not in runs:
            waits[name] = "its services are stopped, and its recovery had not counted"
            return True
        counted = "its sync serves, and it runs no admission"
        if "admission" in runs:
            try:
                written = min((n.run / "admission" / "admission.json").stat().st_mtime, (n.admission / "lease.json").stat().st_mtime)
            except OSError:
                written = 0
            if written <= since or self._lease_document(name) is None:
                waits[name] = "no fresh admission"
                return True
            counted = "a fresh admission at %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(written))
        with self._abrmd_guard():                     # only the entry judged here: a second restart since is still pending
            if pending.get(name) is None:             # counted meanwhile by the supervisor's look, or the scenario's
                return False
            if pending[name] != since:                # (CodeRabbit on #800: check-then-delete)
                return True
            del pending[name]
            waits.pop(name, None)
        print("e2e3: %s's recovery from its tpm2-abrmd restart counted: %s (restart at %s)"
              % (name, counted, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(since))), flush=True)
        return False

    @staticmethod
    def sync_recovery_s():
        """How long a sync may take to serve again after its node's tpm2-abrmd restart: its installed unit's RestartSec=, then
        one round at its slowest: the rest between two rounds (a sync that did not exit may be at its start), and both peers
        silent, each asked twice (the pull, then the heartbeat's co-signature) for sync.DEADLINE each time; then SYNC_START_S.
        85 s. Longer than any restart that works, because a false loss fails a good run; shorter than the 120 s a scenario
        waits for a node's lease, so that the loss is named before that wait ends."""
        restart = Cluster.restarts("sync")["RestartSec"]
        return int(restart.removesuffix("s")) + PULL_INTERVAL_S + 2 * 2 * node.sync.DEADLINE + SYNC_START_S

    def _sync_recovering(self, name, runs=None):
        """Why node `name`'s sync does not serve yet after its tpm2-abrmd restart; None when it does, when the node runs none,
        or when no restart is pending. A loss is recorded here (_sync_lost), whatever its admission says: at once for a unit
        that has ended, and after sync_recovery_s() for one that has not served by then, whether it crash-loops, never
        listens or finishes no round. That time runs from the restart, or from the sync's own start or the last look that
        found it serving when either is later: a lone survivor's recovery stays pending for as long as its peers are off.
        A question that gets no answer within SYNC_LOOK_S says that it does not serve yet. `runs`: the services the caller
        already read (_runs)."""
        since = self.__dict__.get("_abrmd_pending", {}).get(name)
        started = self.__dict__.get("_sync_expected", {}).get(name)       # before its sync is looked at: a stop since is not a loss
        if since is None or "sync" not in (self._runs(name) if runs is None else runs):
            return None
        served = self.__dict__.setdefault("_sync_served", {})
        try:
            unserving = self._sync_unserving(name, since)
        except subprocess.TimeoutExpired as stalled:
            unserving = "whether %s's sync serves is not known: %s gave no answer in %d s" % (name, " ".join(stalled.cmd), stalled.timeout), False
        if unserving is None:
            served[name] = (since, time.monotonic())
            return None
        why, gone = unserving
        self.__dict__.setdefault("_abrmd_waits", {})[name] = why
        if started is not None:
            waited = min(time.time() - since, time.monotonic() - started)
            if served.get(name, (None, 0))[0] == since:
                waited = min(waited, time.monotonic() - served[name][1])
            if gone or waited > self.sync_recovery_s():
                self._sync_lost(name, since, started, why if gone else "%s, for %d s" % (why, waited))
        return why

    def _sync_unserving(self, name, since):
        """None once node `name`'s sync serves its peers after a tpm2-abrmd restart at `since`; until then (why not, whether
        its unit has ended and will not start it again). It serves when its unit is active, it listens on both its tunnel
        ports, and the process that runs now has finished a round since the restart. The round, because a sync whose TPM call
        is about to fail is still active and listening: its heartbeat watch writes its file at the end of each. Its own round,
        because that file outlives the process: one that ended after a round leaves it to the next, which has done none. The
        ports are read, not connected to: a connection would be a refused caller in the node's trail. A single-node host
        listens on no tunnel. Each question has SYNC_LOOK_S, and raises TimeoutExpired past it (_sync_recovering)."""
        n = self.nodes[name]
        state = sh("systemctl", "is-active", self.unit(name, "sync"), check=False, timeout=SYNC_LOOK_S).stdout.strip()
        if state != "active":                         # "activating": its unit waits out RestartSec= and starts it again
            return "%s's sync is not running after its broker restart (its unit is %s)" % (name, state or "unknown"), state in ("inactive", "failed")
        site = json.loads((n.dir / "etc" / "site.json").read_text())
        if site["service_mesh"] is not None:
            listening = n.in_ns("ss", "-Hltn", check=False, timeout=SYNC_LOOK_S).stdout.split()
            missing = [str(port) for port in (site["boot_mesh"]["unlock_port"], site["service_mesh"]["sync_port"])
                       if not any(word.endswith(":%d" % port) for word in listening)]
            if missing:
                return "%s's sync is not listening on tcp %s after its broker restart" % (name, " and ".join(missing)), False
        try:
            finished = (n.state / "heartbeat-watch.json").stat().st_mtime
        except OSError:
            finished = 0
        if finished <= since:
            return "%s's sync has finished no round since its broker restart" % name, False
        # asked last: a process started before that round is the one that listened above and finished it, as only one runs at a
        # time. The next starts RestartSec= (5 s) after the last ended, far more than the two clocks' reads differ by
        began = process_began(self.unit(name, "sync"))
        if began is None:
            return "when %s's sync was started cannot be read, so its last round may be another process's" % name, False
        if finished <= began:
            return "%s's sync has finished no round since it was started again, after its broker restart" % name, False
        return None

    def _sync_lost(self, name, since, started, why):
        """A sync that did not come back: said once for each broker restart, and kept for close (abrmd_report). Not one the
        fixture has not started yet, or is stopping: `started` is the start() it belongs to (_sync_expected), taken before its
        unit was looked at, and stop() ends that before it stops the unit. Nor one whose refusal the scenario is there to see
        (expect_restarts)."""
        if name in self.__dict__.get("_restarts_expected", {}):
            return
        with self._abrmd_guard():
            lost = self.__dict__.setdefault("abrmd_sync_lost", {})
            if (name, since) in lost or started is None or self.__dict__.get("_sync_expected", {}).get(name) != started:
                return
            lost[(name, since)] = why
        print("e2e3: FAIL %s: its sync was lost to the restart, and answers no peer" % why, flush=True)

    def _sync_loss_kept(self, name):
        """Why node `name`'s sync was lost to a broker restart, whichever one and whatever came after it (a power cycle, another
        restart, a sync that serves again); None when none was. The run fails for it at close."""
        with self._abrmd_guard():
            return next((why for (node_id, _), why in self.__dict__.get("abrmd_sync_lost", {}).items() if node_id == name), None)

    def _await_peer_syncs(self, name, peers, what):
        """regalia-kms-b4l: `what` on node `name` asks `peers`, and no other node: one it never asks can neither delay nor refuse
        it. A peer whose broker died and is not replaced yet, or whose sync is still coming back, is waited for, up to
        ABRMD_AWAIT_S and sync_recovery_s(). One whose broker was given up, that does not serve by then, or whose sync was
        ever lost (_sync_loss_kept) refuses `what` with that reason, instead of leaving it to fail for want of a peer the
        scenario believes is up. A peer's admission is not waited for: a lone survivor's lease waits for the very nodes it
        unlocks."""
        for peer in peers:
            deadline = time.monotonic() + ABRMD_AWAIT_S + self.sync_recovery_s()
            while True:
                # the broker first: its replacement is in place only once the recovery is pending (supervise_abrmd), so a death
                # not seen here is one that _sync_recovering sees
                dead = self.abrmd_death(peer) if "sync" in self._runs(peer) else None
                why = dead or self._sync_recovering(peer)
                lost = self._sync_loss_kept(peer)
                if why is None and lost is None:
                    break
                given_up = dead and any(proc is self.nodes[peer].abrmd for _, proc, _ in self.__dict__.get("abrmd_given_up", []))
                if lost or given_up or time.monotonic() >= deadline:
                    raise RecoveryPending("%s for %s: %s" % (what, name, lost or why))
                time.sleep(ABRMD_WATCH_S)

    @contextlib.contextmanager
    def sync_down(self, name):
        """The scenario stops node `name`'s sync itself, and starts it again (one-node's step 4): meanwhile its absence is not
        a loss."""
        self._judge_restarts(name, ("sync",))         # before its unit is gone, as stop() does
        with self._abrmd_guard():
            self.__dict__.get("_sync_expected", {}).pop(name, None)
        try:
            yield
        finally:
            with self._abrmd_guard():
                self.__dict__.setdefault("_sync_expected", {})[name] = time.monotonic()

    # ---- regalia-kms-b4l: what systemd restarted without a word ----

    def expect_restarts(self, name, why):
        """The scenario is about to make node `name`'s services refuse and be restarted by their units, for the reason `why`:
        until its next stop() that is neither an unexpected restart (_judge_restarts) nor a sync lost to a broker restart."""
        self.__dict__.setdefault("_restarts_expected", {})[name] = why

    def _judge_restarts(self, name, services=("sync", "admission")):
        """How often systemd restarted node `name`'s sync and admission, read before they are stopped (the units are --collect:
        nothing remembers it afterwards), and said. As on a host, their units start them again whatever ended them, so the
        run no longer fails for want of them: a restart is a FAILURE (kept for abrmd_report) unless the node's tpm2-abrmd
        died since its start, or the scenario said it expects one (expect_restarts). So is a count that cannot be read."""
        runs, counts = self._runs(name), {}
        for service in services:
            if service in runs:
                said = sh("systemctl", "show", self.unit(name, service), "-p", "NRestarts", check=False).stdout.strip()
                found = re.fullmatch(r"NRestarts=([0-9]+)", said)
                counts[service] = int(found.group(1)) if found else None
        if not counts:
            return
        expected = self.__dict__.get("_restarts_expected", {}).get(name)
        died = self._abrmd_deaths_of(name) > self.__dict__.get("_deaths_at_start", {}).get(name, 0) or self.abrmd_death(name) is not None
        why = "expected: %s" % expected if expected else "its tpm2-abrmd died" if died else "its tpm2-abrmd did not die"
        print("e2e3: %s stops; restarted by systemd since their start: %s (%s)"
              % (name, ", ".join("%s %s" % (service, "unknown" if count is None else count) for service, count in counts.items()), why), flush=True)
        if expected or died:
            return
        for service, count in counts.items():
            if count != 0:
                what = "%s's %s %s" % (name, service, "restarts could not be read" if count is None else
                                       "was restarted %d time(s) by systemd, and %s's tpm2-abrmd did not die: it ended by itself" % (count, name))
                self.__dict__.setdefault("unexpected_restarts", []).append(what)
                print("e2e3: FAIL " + what, flush=True)

    def abrmd_report(self, say=print):
        """At close: every fixture tpm2-abrmd death of the scenario said again, with its evidence. Raises, so the run fails
        whatever its checks said, when any daemon was given up (past the bound, a restart that did not answer, a supervisor
        that failed), a node running admission or sync never had its recovery counted (no fresh admission since its restart,
        or a sync that does not serve, nor a power cycle: lease() and fresh() answered nothing for it meanwhile), a node's
        sync was lost to a restart, even when a later power cycle brought it back, or a service was restarted with no
        daemon's death to explain it (_judge_restarts)."""
        evidence = self.__dict__.get("abrmd_evidence", [])
        given_up = self.__dict__.get("abrmd_given_up", [])
        gated = self.__dict__.get("abrmd_gated_answers", [])
        restarted = self.__dict__.get("unexpected_restarts", [])
        if not evidence and not given_up and not gated and not restarted:
            say("e2e3: no fixture tpm2-abrmd died in this scenario")
            return
        per_node = {name: self._abrmd_deaths_of(name) for name in self.nodes}
        say("e2e3: fixture tpm2-abrmd deaths in this scenario (regalia-q84; bound: %d restarts per node): %s"
            % (ABRMD_RESTARTS, ", ".join("%s %d" % kv for kv in per_node.items())))
        for e in evidence:
            say("e2e3:   %s" % json.dumps({k: v for k, v in e.items() if k != "death"}, sort_keys=True))
        if self.__dict__.get("abrmd_gated_reads"):
            say("e2e3: reads refused while a recovery was pending (RecoveryPending): %s" % json.dumps(self.abrmd_gated_reads, sort_keys=True))
        waits = self.__dict__.get("_abrmd_waits", {})
        never = {name: waits.get(name, "no fresh admission") for name in sorted(self.__dict__.get("_abrmd_pending", {}))}
        for name, why in never.items():               # its recovery did not complete after the restart
            say("e2e3: FAIL %s's recovery from its tpm2-abrmd restart was never counted: %s" % (name, why))
        failures = ["%s: %s" % (name, why) for name, _, why in given_up] + ["%s: recovery never counted (%s)" % kv for kv in never.items()] \
            + ["%s: %s" % (name, why) for (name, _), why in self.__dict__.get("abrmd_sync_lost", {}).items()] \
            + ["%s: %s answered while its recovery was pending (gated)" % (name, what) for name, what in gated] + restarted
        if failures:
            raise RuntimeError("fixture tpm2-abrmd supervision failed (regalia-q84): %s" % " || ".join(failures))

    def _abrmd_power_off(self, n):
        """power_cycle's stop of the node's daemon, and the end of any recovery it had pending (a new boot, a new daemon),
        both under the guard (review F3 on #800): a supervisor restart in flight finishes before, never between them, so
        its pending entry cannot outlive the power cycle and fail the run as a recovery never counted. A sync already lost
        (stop() looked once more) stays a failure, and is said here."""
        with self._abrmd_guard():
            self._abrmd_down(n)
            since = self.__dict__.get("_abrmd_pending", {}).pop(n.name, None)
            if since is not None:
                lost = self.__dict__.get("abrmd_sync_lost", {}).get((n.name, since))
                print("e2e3: %s powered off before a fresh admission counted its recovery from a tpm2-abrmd restart%s"
                      % (n.name, "" if lost is None else ": its sync was lost, which still fails the run (%s)" % lost), flush=True)

    def _abrmd_down(self, n, bus=False):
        """The node's tpm2-abrmd stopped (before its TPM is), and with `bus` its dbus-daemon too (close). A daemon that had
        already died is said and kept in abrmd_deaths first (regalia-q84; the list is for the tests and a later reader): every path that clears n.abrmd comes here, a
        power cycle included, so none can erase a death before it is reported."""
        with self._abrmd_guard():                     # not while the supervisor restarts it
            dead = self.abrmd_death(n.name)
            if dead:
                proc = n.abrmd
                evidence = self._abrmd_record(n, proc, dead, "stop")
                if evidence["outcome"] is None:       # regalia-q84: a death found at a stop counts toward the bound too
                    evidence["outcome"] = "found at a stop: cleared, a power cycle starts a new daemon"
                    if evidence["death_on_node"] > ABRMD_RESTARTS:
                        self._abrmd_give_up(n.name, proc, "death %d is past the bound of %d per node per scenario (found at a stop)"
                                            % (evidence["death_on_node"], ABRMD_RESTARTS))
            if n.abrmd is not None:
                self._abrmd_next_generation(n.name)
            for attr in ("abrmd", "dbus") if bus else ("abrmd",):
                proc = getattr(n, attr)
                setattr(n, attr, None)                # n.tcti is the raw socket from here
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    # regalia-kms-2xa2: one that crashed as it was stopped is not a death (nothing was to use it any more), but
                    # its stack is evidence all the same
                    if attr == "abrmd" and -(getattr(proc, "returncode", None) or 0) in CORE_SIGNALS:
                        self._abrmd_stack(n, proc, "as it was stopped")

    def abrmd_death(self, name, proc=None):
        """How node `name`'s tpm2-abrmd died, or None while it runs (or none was started). regalia-q84: b's tpm2-abrmd once
        aborted on a GLib assertion mid-scenario, and the run said only GDBus ServiceUnknown ':1.0' from the next client;
        the death, its signal and its log tail are said by name instead. `proc`: the process a caller already looked at
        (tpm_of), instead of reading n.abrmd again."""
        n = self.nodes[name]
        proc = n.abrmd if proc is None else proc
        if not isinstance(proc, subprocess.Popen) or proc.poll() is None:
            return None                               # running; or a unit test's object() stand-in, which never dies
        rc = proc.returncode
        if rc >= 0:
            how = "exit %d" % rc
        else:
            try:
                how = "killed by %s" % signal.Signals(-rc).name
            except ValueError:                        # a valid signal with no name (SIGRTMIN+n): its number
                how = "killed by signal %d" % -rc
        return "%s's tpm2-abrmd died while its TPM ran (%s) | its log: %s" % (name, how, self._tail(n.dir / "abrmd.log"))

    def abrmd_answers(self, name, check=True):
        """Whether node `name`'s tpm2-abrmd answers a TPM command (TPM2_GetRandom), within 5 s. With `check`, an answer
        that does not come is a failure, said with its log: after the raw unlock client ran beside it (unlock, enrol),
        a TPM it cannot serve shows there, not three tests later (TEAMLEAD-grafana)."""
        n = self.nodes[name]
        if n.abrmd is None:
            return True                               # its TPM is stopped, and its tpm2-abrmd with it: none to ask
        with self.tpm_of(name):
            try:
                done = sh("tpm2_getrandom", "-T", abrmd_tcti(name), "--hex", "8", check=False, timeout=5)
                ok, said = done.returncode == 0 and re.fullmatch(r"[0-9a-f]{16}", done.stdout.strip()) is not None, done.stderr.strip()[-400:]
            except subprocess.TimeoutExpired:
                ok, said = False, "no answer in 5 s"
        if check and not ok:
            raise RuntimeError("%s's tpm2-abrmd does not answer after the raw unlock client: %s | its log: %s"
                               % (name, said, self._tail(n.dir / "abrmd.log")))
        return ok

    def _initrd_only(self, name, what):
        """The raw unlock client (`what`) beside node `name`'s tpm2-abrmd: only while none of the node's units runs, as in
        an initrd, so no service's abrmd session is ever concurrent with it. A unit that still runs is a failure."""
        if self.services.get(name):
            raise RuntimeError("%s on %s while its services run (%s): the raw TPM client runs only with none of its units"
                               % (what, name, ", ".join(self.services[name])))
        active = sh("systemctl", "list-units", "--plain", "--no-legend", "--state=active,activating,deactivating",
                    "%s%s-*" % (UNIT_PREFIX, name), check=False).stdout.split()
        units = [u for u in active if u.startswith(UNIT_PREFIX + name + "-")]
        if units:
            raise RuntimeError("%s on %s while its units run (%s): the raw TPM client runs only with none of them"
                               % (what, name, ", ".join(units)))

    @staticmethod
    def _tail(path, limit=800):
        """The last `limit` characters of a log, read from its end (regalia-89s): a long-running daemon's log is never
        read whole to say a failure. 4 bytes a character at most (UTF-8), so the slice is the whole-file read's."""
        try:
            with open(path, "rb") as f:
                size = os.fstat(f.fileno()).st_size
                start = max(0, size - 4 * limit)
                f.seek(start)
                return f.read(size - start).decode(errors="replace")[-limit:]   # not what a running daemon appends since
        except OSError:
            return "(none)"

    # ---- v4 (#199): the booted image's signed PCR 11, and the owner's two keys ----

    def _pcr_key(self):
        """The fixture's system-phase PCR key (RSA-2048, as uki.py's): what the nodes' signing keys are bound to. Beside
        it, what a signed image's measurement set names with it (uki.py's signed record, attest.SIGNING_KEYS): an
        initrd-phase PCR key of its own and a Secure Boot certificate, both made here. Nothing in the fixture signs
        with either, but the set names them as the root approves a signed UKI's (#242: the system key is the one a
        node's anchor and counters are written by)."""
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID

        def public(key):
            return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.pcr_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)    # RSA-2048: the size signkey.py and the Go reader require of the system-phase PCR key
        self.pcr_pem = public(self.pcr_private)
        # this process reads the nodes' anchors as root on a booted host does (#242 B3: under v4 every index is written by
        # policy, so a read needs the running image's system-phase key, node.image_policy): the cluster's one such key,
        # where root's /run/systemd would have it. _as_booted swaps a node's own in, and puts this one back
        (self.work / "tpm2-pcr-public-key.pem").write_bytes(self.pcr_pem)
        signkey.PCR_PUBLIC_KEY_PATH = str(self.work / "tpm2-pcr-public-key.pem")
        self.pcr_sigs = {}                            # PCR 11 value -> its signature entry
        initrd_pem = public(rsa.generate_private_key(public_exponent=65537, key_size=2048))    # RSA-2048: the initrd-phase key is a fingerprint only, the same reader requires the size
        sb = ec.generate_private_key(ec.SECP256R1())    # P-256: the one-day sample Secure Boot certificate the image's measurement set names
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "e2e3 Secure Boot")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(sb.public_key()).serial_number(1) \
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(sb, hashes.SHA256())
        self.image_signing = {"initrd": signkey.pcr_key_fingerprint(initrd_pem), "system": signkey.pcr_key_fingerprint(self.pcr_pem),
                              "secure_boot_cert": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()}

    def _pcr11(self, n):
        out = n.dir / "pcr11.bin"
        with self.tpm_of(n.name):
            sh("tpm2_pcrread", "-T", n.tcti, "sha256:11", "-o", str(out))
        return out.read_bytes().hex()

    def _booted(self, n):
        """The node's TPM, as a host's once systemd-stub has measured an approved image into PCR 11: the value extended
        (the INITRD phase's), and the value it takes when the node leaves its initrd (start) signed by the system-phase
        key in the node's tpm2-pcr-signature.json (properties() binds it, and the key's PEM, where systemd puts them:
        /run/systemd)."""
        with self.tpm_of(n.name):
            sh("tpm2_pcrextend", "-T", n.tcti, "11:sha256=" + hashlib.sha256(BOOTED).hexdigest())
        if self.site_pcr:
            self._measure_site(n)
        self._sign_pcr11(n.name, extended(self._pcr11(n), LEAVE_INITRD))

    def _leave_initrd(self, name):
        """v4: the node's PCR 11 into its system phase, ONCE per boot (systemd-pcrphase's leave-initrd): a service
        restarted without a TPM start finds it there already."""
        if name in self.nodes and name not in self.left_initrd:
            with self.tpm_of(name) as n:
                sh("tpm2_pcrextend", "-T", n.tcti, "11:sha256=" + hashlib.sha256(LEAVE_INITRD).hexdigest())
            self.left_initrd.add(name)

    @contextlib.contextmanager
    def _as_booted(self, name):
        """This process as node `name`'s booted system for signkey: its system-phase PCR key and PCR signatures where its
        units have them bound (/run/systemd), for a node's own step run here (node.define_policy reads the key).
        NOT THREAD-SAFE: it swaps signkey's module paths for this whole process, so never use it while another thread
        (the unlock threads of recovery steps 4 and 5) may touch signkey (3e's read)."""
        d = self.nodes[name].dir / "pcr"
        saved = signkey.PCR_PUBLIC_KEY_PATH, signkey.PCR_SIGNATURE_PATHS
        signkey.PCR_PUBLIC_KEY_PATH, signkey.PCR_SIGNATURE_PATHS = str(d / "tpm2-pcr-public-key.pem"), (str(d / "tpm2-pcr-signature.json"),)
        try:
            yield
        finally:
            signkey.PCR_PUBLIC_KEY_PATH, signkey.PCR_SIGNATURE_PATHS = saved

    def _sign_pcr11(self, name, value):
        """`value` added to the PCR 11 values the node's signature file covers (an image it may boot), the file rewritten."""
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        if value not in self.pcr_sigs:
            pol = uki.policy_digest(value)
            sig = self.pcr_private.sign(bytes.fromhex(pol), padding.PKCS1v15(), hashes.SHA256())
            self.pcr_sigs[value] = {"pcrs": [11], "pkfp": signkey.pcr_key_fingerprint(self.pcr_pem), "pol": pol, "sig": base64.b64encode(sig).decode()}
        self.pcr_values.setdefault(name, set()).add(value)
        d = self.nodes[name].dir / "pcr"
        d.mkdir(mode=0o755, exist_ok=True)    # as /run/systemd, where a host leaves these: the units read them under it as their own users
        # written IN PLACE, never renamed over: a running unit's BindReadOnlyPaths= holds the inode it was started with,
        # so a replaced file would stay unseen by it (an image approved while the node runs, #75's rolling update)
        for f, text in ((d / "tpm2-pcr-signature.json", json.dumps({"sha256": [self.pcr_sigs[v] for v in sorted(self.pcr_values[name])]})),
                        (d / "tpm2-pcr-public-key.pem", self.pcr_pem.decode())):
            with open(f, "r+" if f.exists() else "w") as out:
                out.seek(0)
                out.write(text)
                out.truncate()
                out.flush()
                os.fsync(out.fileno())
            os.chmod(f, 0o644)               # world-readable as under /run/systemd: regalia-esp-advance.service's comment holds these modes (tightening stops the advance)

    def _owner_token(self):
        """The owner's party (ADR-0002 D30: the owner YubiKey and its backup): two Ed25519 keys on a SoftHSM token, signed
        through the real p11sign.Pkcs11Signer(alg="ed25519"), CKM_EDDSA, as the YubiKeys' OpenPGP applet is through OpenSC."""
        if SOFTHSM is None:
            raise RuntimeError("v4 needs SoftHSM (softhsm2), pkcs11-tool (opensc) and PyKCS11 (python3-pykcs11) for the owner's keys")
        d = self.work / "owner-hsm"
        (d / "tokens").mkdir(parents=True)
        conf = d / "softhsm2.conf"
        conf.write_text("directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n" % d)
        os.environ["SOFTHSM2_CONF"] = str(conf)       # this process's: the fixture signs as the owner
        sh("softhsm2-util", "--init-token", "--free", "--label", "owner", "--so-pin", "12345678", "--pin", OWNER_PIN)
        for key_id, label in (("01", "owner"), ("02", "owner-backup")):
            sh("pkcs11-tool", "--module", SOFTHSM, "--token-label", "owner", "--login", "--pin", "env:P", "--keypairgen",
               "--key-type", "EC:edwards25519", "--id", key_id, "--label", label, env=dict(os.environ, P=OWNER_PIN))
        listing = sh("pkcs11-tool", "--module", SOFTHSM, "--list-slots").stdout
        self.owner_serial = next(line.split(":", 1)[1].strip() for line in listing.splitlines() if "serial num" in line)
        self.owner_keys = [{"alg": "ed25519", "key": self.owner_signer(i).public()} for i in range(2)]

    def owner_signer(self, which=0):
        """The owner's key `which` (0: the owner's, 1: the backup), as owner.py opens a YubiKey: by serial, Ed25519. Both
        sit on ONE SoftHSM token here (key ids 01 and 02), where the real pair is two YubiKeys with two serials and the
        same slot, chosen by --serial: a fixture's simplification, accepted on #369 (24, after 3e's read)."""
        from deploy.baremetal import p11sign
        return p11sign.Pkcs11Signer(SOFTHSM, self.owner_serial, "%02x" % (which + 1), None, pin=lambda: OWNER_PIN, alg="ed25519")

    def power_cycle(self, name, orderly=True):
        """The node's TPM through a power loss: (orderly) TPM2_Shutdown(CLEAR) first, then the process stopped and
        started again on the same state, which sends TPM2_Startup(CLEAR): resetCount one higher, the PCRs back to
        their reset values, every transient object and session gone, as on a host. Without `orderly`, a cut: no
        Shutdown, which a TPM counts against its dictionary-attack limit (#57)."""
        n = self.member(name)
        self._abrmd_power_off(n)                      # before its TPM: the Shutdown below is then the last command it sees
        with self.tpm_of(name):
            shutdown = sh("tpm2_shutdown", "-c", "-T", n.tcti, check=False) if orderly else None
        pid = int((n.dir / "tpm.pid").read_text())
        state = "dir=%s" % (n.dir / "tpm")

        def owned():                                  # still this node's swtpm: its cmdline names this node's TPM state
            try:
                cmdline = pathlib.Path("/proc/%d/cmdline" % pid).read_bytes().replace(b"\0", b" ").decode(errors="replace")
            except OSError:
                return False
            return cmdline.startswith("swtpm ") and state in cmdline
        try:
            # #592 (regalia-zga's evidence): after an orderly Shutdown that succeeded, a swtpm that ignores SIGTERM is ended
            # as a power loss would end it, counted, and said in full; anything else that does not stop still fails
            evidence = stop_tpm_process(pid, orderly_shutdown_ok(shutdown), lambda: tpm_stop_report(pid, n.dir / "tpm.log", shutdown),
                                        owned=owned)
            if evidence is not None:
                absorbed(self.absorbed_stops, name, evidence, summary=os.environ.get("GITHUB_STEP_SUMMARY"))
        except RuntimeError as failure:
            raise RuntimeError("%s's %s" % (name, failure)) from None
        self._tpm(n)

    # ---- images (#75, Phase 15's tier N) ----
    # CURRENT is the node as the fixture boots it: its PCRs at TPM2_Startup, recorded at build (_reference). Another
    # image is modelled by what a UKI changes, PCR 11: boot(name, image) extends it with SHA-256(image) after a power
    # cycle, before the node asks for its disk; image_set says what that boot measures, for a document to accept.
    # The local half is sealed to PCR 7 alone (enrol), so it opens on every image, as on a host (PIN-CUSTODY.md).

    def boot(self, name, image=None):
        """`name` boots `image` (None: CURRENT, nothing to extend). Call after power_cycle (or stop) and before unlock."""
        if image is not None:
            with self.tpm_of(self.member(name).name) as n:
                sh("tpm2_pcrextend", "-T", n.tcti, "11:sha256=" + hashlib.sha256(image.encode()).hexdigest())

    def image_set(self, name, image=None):
        """The measurement set `name` is accepted in when it boots `image` (None: its CURRENT set, as built)."""
        base = self.reference[name]
        if image is None:
            return dict(base)
        # an image the root approves: the system-phase key signs its system phase's PCR 11
        initrd = extended(base["phases"]["initrd"]["11"], image.encode())
        system = extended(initrd, LEAVE_INITRD)
        self._sign_pcr11(name, system)
        return dict(base, label=image, phases={"initrd": {"11": initrd}, "system": {"11": system}})
        return dict(base, label=image, pcrs=dict(base["pcrs"], **{"11": value}))

    def accept(self, seed, sets, name):
        """A new document, {node: [image, ...]} (None: CURRENT), and the epoch that commits to it. The seed takes both;
        every other running node pulls the epoch from it and, with it, the document it commits to, before it commits
        (#332). No service is stopped for it: a node holds documents side by side by digest and judges each epoch by
        its own, so there is no moment at which one is judged by the other's. Returns what advance returns."""
        document = {"schema": measurements.SCHEMA, "name": name,
                    "nodes": {node: {"accepted": [self.image_set(node, image) for image in images]} for node, images in sets.items()}}
        return self.advance(seed, document=document)

    def reset_count(self, name):
        """The TPM's resetCount (TPM2_ReadClock): one higher after each power cycle."""
        with self.tpm_of(self.member(name).name) as n:
            out = sh("tpm2_readclock", "-T", n.tcti).stdout
        return int(next(line.split(":", 1)[1] for line in out.splitlines() if "reset_count" in line))

    def _wg_keys(self, n):
        keys = {}
        for use in ("service", "boot"):
            private = sh("wg", "genkey").stdout.strip()
            keys[use] = (private, wgsvc.hex_key(sh("wg", "pubkey", input=private + "\n").stdout.strip()))
        self.keys[n.name] = keys
        path = n.dir / "etc" / "wg-service.key"
        path.write_text(keys["service"][0] + "\n")
        os.chmod(path, 0o600)
        (n.dir / "etc" / "wg-boot.key").write_text(keys["boot"][0] + "\n")      # the initrd's, for #70's tier N unlock client
        os.chmod(n.dir / "etc" / "wg-boot.key", 0o600)

    def _identity(self, n):
        """An EK and a persistent AK, as attest.node_init makes them: (EK name, AK name, AK public area hex)."""
        out = n.dir / "ids"
        out.mkdir()
        with self.tpm_of(n.name):
            before = os.environ.get("TPM2TOOLS_TCTI")
            os.environ["TPM2TOOLS_TCTI"] = n.tcti
            try:
                attest.node_init(str(out))
                sh("tpm2_flushcontext", "-t", check=False)
            finally:
                os.environ.pop("TPM2TOOLS_TCTI") if before is None else os.environ.__setitem__("TPM2TOOLS_TCTI", before)
            ek, ak = (out / "ek.pub").read_bytes(), (out / "ak.pub").read_bytes()
            ek_name = attest.name_of(attest.public_area(ek, "the EK public area")).hex()
            # #199: the signing key, made in the node's TPM and certified by its AK, accepted as `enrol entry` accepts it
            blob = signkey.create(self.pcr_pem, tcti=n.tcti)
            info, sig = signkey.certify(tcti=n.tcti)
        self.signing[n.name] = signkey.verify_certification(blob, info, sig, ak, ek_name, self.pcr_pem)
        return ek_name, attest.ak_identity(ak)[0].hex(), ak.hex()

    def _reference(self, n, pcrs):
        """The node's accepted measurement set, read from its TPM, as pcr_survey.py records it on a host."""
        with self.tpm_of(n.name):
            sh("tpm2_pcrread", "-T", n.tcti, "sha256:" + ",".join(str(i) for i in pcrs), "-o", str(n.dir / "pcrs.bin"))
            sh("tpm2_quote", "-T", n.tcti, "-c", attest.AK_HANDLE, "-g", "sha256", "-l", "sha256:%d" % pcrs[0], "-q", "00" * 32,
               "-m", str(n.dir / "ref.quote"), "-s", str(n.dir / "ref.sig"), "-f", "plain")
            sh("tpm2_flushcontext", "-T", n.tcti, "-t", check=False)
        raw = (n.dir / "pcrs.bin").read_bytes()
        entry = {"label": "e2e-image", "tpm_firmware_version": attest.parse_quote((n.dir / "ref.quote").read_bytes())["firmware_version"],
                 "pcrs": {str(i): raw[32 * k:32 * (k + 1)].hex() for k, i in enumerate(pcrs)}}
        # a signed UKI's set (#199, #242): PCR 11 per phase, read here in the initrd phase (before start), and the keys
        # it is signed with, the system-phase one naming the node's write policy
        initrd = entry["pcrs"].pop("11")
        entry.update(phases={"initrd": {"11": initrd}, "system": {"11": extended(initrd, LEAVE_INITRD)}}, signing=dict(self.image_signing),
                     usr_roothash="6e" * 32)       # the /usr its UKI names (#61): a stand-in, no node reads it
        return entry

    def _identities_and_chain(self):
        example = json.loads((ROOT / "deploy" / "baremetal" / "node.example.json").read_text())
        self.signing = {}
        self.ids = {n.name: self._identity(n) for n in self.nodes.values()}
        self.reference = {n.name: self._reference(n, self.attested(example["pcrs"])) for n in self.nodes.values()}
        self.document = {"schema": measurements.SCHEMA, "name": "e2e3",
                         "nodes": {n.name: {"accepted": [dict(self.reference[n.name])]} for n in self.nodes.values()}}
        # #199: the first real manifest is v4 (no ceremony has run): the nodes and the owner sign, by quorum
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        names = [n.name for n in self.nodes.values()]
        if self.single:
            self.manifest = self._single_node_genesis()
            self.chain = [self.signed(self.manifest)]
            return
        self.manifest = {"schema": membership.SCHEMA_V4, "epoch": 1, "prev_digest": "", "policy_version": measurements.version(self.document),
                         "issued_at": "2026-10-01T00:00:00Z", "heartbeat_max_lifetime_s": 21600, "owner_heartbeat_lifetime_s": 3600,
                         "owner_keys": self.owner_keys,
                         "heartbeat_signers": {"threshold": 2, "parties": names + [membership.OWNER]},
                         "activation_signers": {"threshold": 2, "parties": names},
                         "revocation_signers": [{"threshold": 2, "parties": names}, {"threshold": 1, "parties": [membership.OWNER]}],
                         # #361/#405: K_A (a fresh public P-256 point: nothing is defined under it until #361 C; the anchor
                         # policy key's schema requires P-256) and the card record's pin (no card ceremony runs here)
                         "anchor_policy_key": {"alg": "ecdsa-p256", "key": ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(    # P-256: the anchor policy key's schema requires it
                             serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()},
                         "card_record": {"sequence": 1, "digest": "ca" * 32},
                         "nodes": [{"node_id": n.name, "state": "ACTIVE", "ek_name": self.ids[n.name][0], "ak_name": self.ids[n.name][1],
                                    "wg_boot_pub": self.keys[n.name]["boot"][1], "wg_service_pub": self.keys[n.name]["service"][1],
                                    "hsm_serials": self._hsm_serials(n.name)} for n in self.nodes.values()]}
        for entry in self.manifest["nodes"]:
            ssh = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            entry.update(ssh_host_pub=ssh.hex(), signing_key=self.signing[entry["node_id"]])
        self.chain = [self.signed(self.manifest)]

    def _hsm_serials(self, name):
        return list(self.hsm_serials.get(name, ["E2E3%s" % name.upper()]))

    def _single_node_genesis(self):
        """dx7.10: epoch 1 of a single-node cluster as `manifest propose --genesis --topology single-node` makes it
        (manifest.propose_genesis, regalia-kms-dx7.2): the node's `enrol entry` fields, the two owner keys by their cards'
        serials, the owner's WireGuard key (dx7.6), K_A and the card record; the signer rules from the topology
        (genesis_signers: the node alone heartbeats and activates, the owner alone revokes). Then, as the tool does before
        it writes anything, the shipped limits text printed verbatim and the acknowledgement typed (acknowledge_single_node,
        the console played by self.acknowledge). Everything printed is kept in genesis_said."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from deploy.baremetal import manifest as manifest_tool

        def raw(key):
            return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        entries = [{"node_id": n.name, "ek_name": self.ids[n.name][0], "ak_name": self.ids[n.name][1], "wg_service_pub": self.keys[n.name]["service"][1],
                    "wg_boot_pub": self.keys[n.name]["boot"][1], "signing_key": self.signing[n.name], "hsm_serials": self._hsm_serials(n.name),
                    "ssh_host_pub": raw(Ed25519PrivateKey.generate())} for n in self.nodes.values()]
        owners = {serial: entry["key"] for serial, entry in zip(OWNER_CARDS, self.owner_keys)}
        anchor = {"alg": "ecdsa-p256", "key": ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(    # P-256: the anchor policy key's schema requires it
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()}
        candidate = manifest_tool.propose_genesis(entries, self.document, owners, raw(Ed25519PrivateKey.generate()), hbt.pub(hbt.ROOT),
                                                  "2026-10-01T00:00:00Z", anchor_policy=anchor, card_record={"sequence": 1, "digest": "ca" * 32},
                                                  topology=membership.SINGLE_NODE, owner_wg_pub=self.owner_wg[1])
        manifest_tool.acknowledge_single_node(self.acknowledge, self.genesis_said.append)
        return candidate

    def acknowledge(self, prompt):
        """The operator at the genesis console (keyfd.tty_line's place): reads the prompt, and types the phrase it names
        (what follows "type, to accept these limits: " on its first line)."""
        self.genesis_said.append(prompt)
        return prompt.split("\n", 1)[0].split(": ", 1)[1]

    @staticmethod
    def signed(manifest, key=None):
        """The root's envelope (the test root key, or `key`)."""
        key = key or hbt.ROOT
        return {"manifest": manifest, "signature": {"signer": "root", "key": hbt.pub(key), "sig": key.sign(membership.DOMAIN + membership.canonical(manifest)).hex()}}

    # ---- D32 (#432): what the daemon writes on a host, written here ----

    STATE_CLUSTER = "e2e3e2e3e2e3e2e3"

    def _multi_node_only(self):
        """regalia-kms-2kmi: these four stand in for the daemon under multi-node only. Under single-node they hid that no
        host's daemon wrote either file, so there they refuse, whoever calls them (tests/test_one_node_product_files.py)."""
        if self.single:
            raise RuntimeError("the fixture writes no operational-state file and no session key under the single-node topology: "
                               "only the KMS daemon does (regalia-kms-2kmi)")

    def _write_as_daemon(self, path, doc):
        """`doc` at `path` as the daemon writes it: a temporary file renamed over, the daemon's user's, mode 0644."""
        self._multi_node_only()
        import pwd
        user = pwd.getpwnam(lease.DAEMON_USER)
        # serialized, each write its own temporary file: _state_writer's thread and the main thread (build, replace)
        # both write applied.json, and one's replace must never pull the other's file away (CodeRabbit on #489)
        with self._state_lock:
            tmp = path.with_name(".%s.%d.tmp" % (path.name, threading.get_ident()))
            tmp.write_text(json.dumps(doc))
            os.chown(tmp, user.pw_uid, user.pw_gid)
            os.chmod(tmp, 0o644)               # 0644 as the KMS daemon writes it: the regalia-sync and regalia-admission units read it as their own users
            os.replace(tmp, path)

    def _state_files(self, n):
        """The node's stand-ins for /run/regalia-state and /run/regalia-kms (bound in its units: properties, as_root),
        the daemon's user's: its session key (one per node, as one daemon start) and its applied etcd revision."""
        self._multi_node_only()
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
        self._multi_node_only()
        self._write_as_daemon(n.dir / "run-state" / os.path.basename(lease.APPLIED_PATH),
                              {"cluster_id": self.STATE_CLUSTER, "state_epoch": 0, "revision": self.state_revision, "boot_id": lease.this_boot(),
                               "boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)})

    def _state_writer(self):
        """The daemon's etcd watch stand-in: every node's applied.json rewritten every 3 s, so it is never older than a
        renewal interval (lease.read_applied refuses past 10 s). A node whose stand-ins are not made yet is skipped."""
        self._multi_node_only()
        while not self.stop_threads:
            for n in list(self.nodes.values()):
                if (n.dir / "run-state").is_dir():
                    try:
                        self._write_applied(n)
                    except OSError:
                        pass
            time.sleep(3)

    def site_config(self, n):
        """The node's site configuration (sitecfg) as built: its rootfs site.json, and the source of its measured site
        document (#615)."""
        others = [o for o in self.nodes.values() if o is not n]
        site = {"schema": "regalia.baremetal-site/v1", "site": "e2e3-" + n.name, "host_ipv4": n.underlay, "kms_port": 8443, "ssh_port": 22,
                "client_cidrs": ["198.51.100.0/24"], "monitoring_cidrs": ["203.0.113.128/32"], "admin_cidrs": ["203.0.113.0/28"],
                # the NTS servers are names: a resolver over udp and tcp port 53, or site-check refuses (regalia-kms-r1s.14)
                "outbound": [{"name": "audit", "cidr": "203.0.113.192/32", "proto": "tcp", "port": 6514},
                             {"name": "dns", "cidr": "203.0.113.194/32", "proto": "udp", "port": 53},
                             {"name": "dns-tcp", "cidr": "203.0.113.194/32", "proto": "tcp", "port": 53}],
                "time": {"nts": [{"name": "nts-a.lab", "cidrs": ["203.0.113.193/32"]}, {"name": "nts-b.lab", "cidrs": ["203.0.113.195/32"]}]},
                "boot_mesh": {"node_id": n.name, "interface": "wg-unlock", "listen_port": 51820, "address": n.boot_address, "unlock_port": 7443,
                              "nic_mac": "52:54:00:12:34:%02x" % (0x50 + n.index), "prefix": 24, "gateway": None,
                              "peers": [{"node_id": o.name, "underlay": o.underlay, "address": o.boot_address} for o in others]},
                "service_mesh": {"interface": "wg-svc", "listen_port": 51821, "sync_port": 7444}}
        if self.single:
            # dx7.6's single-node shape (sitecfg): the boot mesh lists no node peer, its one peer is the owner's machine at its
            # underlay and tunnel addresses (its key is the manifest's owner_wg_pub), and there is no service mesh
            site["boot_mesh"].update(peers=[], owner={"underlay": self.owner.underlay, "address": self.owner.boot_address})
            site["service_mesh"] = None
        return site

    def _configure(self, n):
        example = json.loads((ROOT / "deploy" / "baremetal" / "node.example.json").read_text())
        site = self.site_config(n)
        _replace(n.dir / "etc" / "site.json", json.dumps(site))            # whole, never torn: running services read them
        # no measurements.json: the document is in the node's store by digest, and later ones come by sync (#332)
        cfg = dict(example, pcrs=self.attested(example["pcrs"]), node_id=n.name, site=str(n.dir / "etc" / "site.json"), root_key=hbt.pub(hbt.ROOT), tcti=abrmd_tcti(n.name),
                   state_dir=str(n.state), admission_dir=str(n.admission), run_dir=str(n.run), admission_log_dir=str(n.admission_log),
                   wg_service_key=str(n.dir / "etc" / "wg-service.key"), measurements=str(n.dir / "etc" / "measurements.json"),
                   time_servers=["nts1.e2e3.invalid", "nts2.e2e3.invalid"], pull_interval=PULL_INTERVAL_S,
                   beat_interval_s=heartbeat.MIN_INTERVAL_S)    # #199: the shortest the product allows (600 s)
        _replace(n.cfg_path, json.dumps(cfg))

    def node(self, name):
        """The node as its services see it (deploy/baremetal/node.Node), from its configuration, seen Through tpm_of: its
        TPM is reached through its tpm2-abrmd, whoever calls it."""
        return Through(self, name, node.Node(node.load(str(self.nodes[name].cfg_path))))

    def _anchor_and_store(self, n):
        with self.tpm_of(n.name):
            self.node(n.name).documents().put(self.document)   # as enrol commit does, before the first commit (#332)
        self._enrolled(n.name, self.chain)            # the chain is v4: the anchor written by policy only (#242 B3)

    def _enrolled(self, name, chain):
        """v4 (#242 B3): the node's trust anchors as `enrol commit`'s step lays them down, enrol.anchor_and_store: the
        anchor and the signing counter defined under the node's policy (the system key its measurements name), the
        chain committed by policy sessions; then its heartbeat counter, by the same policy. Run as its booted system
        (_as_booted), in the system phase: enrolment runs on the booted image, and a policy write needs PCR 11 at the
        system value (_leave_initrd, which start() then does not repeat)."""
        here = self.node(name)
        self._leave_initrd(name)
        with self._as_booted(name), self.tpm_of(name):
            enrol.anchor_and_store(str(self.nodes[name].cfg_path), chain)
            node.heartbeat_counter(here.cfg).define()

    # ---- the stand-ins ----

    def _authtime(self):
        """Authenticated time, per node: authtime's own Service and status file, with a reading that says chrony
        is synchronised to two NTS sources, or (cluster.time[n] False) that no source answers."""
        for n in self.members():
            self._authtime_for(n)

    def _authtime_for(self, n):
        def reading(name=n.name):
            now = time.time()
            answering = self.time[name]
            return {"leap": "Normal" if answering else "Not synchronised", "reference_time": now, "system_offset": 0.0,
                    "sources": [{"name": s, "state": state, "reaching": answering, "mode": "NTS", "keyed": True}
                                for s, state in (("nts1.e2e3.invalid", "*"), ("nts2.e2e3.invalid", "+"))]}
        service = authtime.Service(str(n.run / "authtime.json"), ["nts1.e2e3.invalid", "nts2.e2e3.invalid"], reading=reading)
        self.authtimes[n.name] = service
        service.step()
        self._authtime_writer(n.name)

    def _authtime_writer(self, name):
        """The node's authtime writer, every 5 s, as its unit would run on a host: only while the node is powered.
        stop(power=...) halts it before emptying the node's /run (a powered-off node runs nothing, and a writer still
        renaming its temp file there raced the emptying: three-node-outage on 8eb35a6); start() runs it again."""
        service, off = self.authtimes[name], threading.Event()

        def loop():
            while not self.stop_threads and not off.is_set():
                service.step()
                off.wait(5)
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.threads.append(thread)
        self.authtime_writers[name] = (thread, off)

    def _authtime_halt(self, name):
        """The node's authtime writer stopped, and waited for: nothing writes its /run after this returns."""
        thread, off = self.authtime_writers.get(name, (None, None))
        if thread is None:
            return
        off.set()
        thread.join(30)
        if thread.is_alive():
            raise RuntimeError("%s's authtime writer did not stop: its /run is not emptied under it" % name)

    def _authtime_resume(self, name):
        thread, _ = self.authtime_writers.get(name, (None, None))
        if name in self.authtimes and (thread is None or not thread.is_alive()):
            self._authtime_writer(name)

    # ---- running ----

    def unit(self, name, service):
        return "%s%s-%s" % (UNIT_PREFIX, name, service)

    IDENTITY = ("User", "Group", "SupplementaryGroups", "CapabilityBoundingSet", "AmbientCapabilities", "NoNewPrivileges", "UMask")
    RESTART = ("Restart", "RestartSec", "RestartPreventExitStatus", "StartLimitIntervalSec")

    @staticmethod
    def identity(service):
        """The installed unit's identity settings, read from deploy/baremetal/units/regalia-<service>.service."""
        return Cluster._installed(service, Cluster.IDENTITY)

    @staticmethod
    def restarts(service):
        """The installed unit's restart settings, read from the same file. regalia-kms-b4l: regalia-sync exits when its TPM
        does not answer (fail closed) and its unit starts it again; without them here, a tpm2-abrmd that died and was
        replaced left the node answering no peer until its next power cycle."""
        return Cluster._installed(service, Cluster.RESTART)

    @staticmethod
    def _installed(service, keys):
        parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
        parser.optionxform = str
        parser.read(ROOT / "deploy" / "baremetal" / "units" / ("regalia-%s.service" % service))
        return {key: parser[section][key] for section in ("Unit", "Service") for key in keys if key in parser[section]}

    def properties(self, name, service):
        """systemd-run -p for one service of one member: its namespace, the installed unit's identity, and no view
        of the other members' directories."""
        n = self.member(name)
        props = ["NetworkNamespacePath=/run/netns/" + n.ns, "WorkingDirectory=" + str(self.code), "Environment=PYTHONDONTWRITEBYTECODE=1",
                 SIMULATOR_ENV]
        props += ["%s=%s" % (key, value) for key, value in self.identity(service).items()]
        props += ["InaccessiblePaths=" + str(o.dir) for o in self.members() if o is not n]
        props += unit_tpm_properties(n)
        # where a booted host's systemd-stub puts the image's PCR signatures and its system-phase key: the node's own
        pcr = n.dir / "pcr"
        props += ["BindReadOnlyPaths=%s:%s" % (pcr / "tpm2-pcr-signature.json", "/run/systemd/tpm2-pcr-signature.json"),
                  "BindReadOnlyPaths=%s:%s" % (pcr / "tpm2-pcr-public-key.pem", RUN_PCR_KEY)]
        props += self._state_binds(n)
        return props

    def _state_binds(self, n):
        """D32: the daemon's etcd state and session key as a unit of the node sees them: under multi-node the node's own
        directories (the fixture writes them: _state_files) bound where a host has them. Under single-node nothing is bound:
        the one node's daemon runs as regalia-kms.service, and systemd makes the real ones for it (regalia-kms-2kmi)."""
        if self.single:
            return []
        return ["BindReadOnlyPaths=%s:%s" % (n.dir / "run-state", os.path.dirname(lease.APPLIED_PATH)),
                "BindReadOnlyPaths=%s:%s" % (n.dir / "run-kms", os.path.dirname(lease.SESSION_KEY_PATH))]

    def start(self, name, services=("sync", "wg-apply")):
        """The node's services, each a transient unit in its namespace, as a host runs them: sync first (it
        publishes the chain the others verify), wg-apply once the chain is published."""
        n = self.nodes[name]
        admission_run = n.run / "admission"                # as regalia.tmpfiles.conf makes it at every boot
        if not admission_run.exists():
            admission_run.mkdir()
            shutil.chown(admission_run, "regalia-admission", "regalia-admission")
            os.chmod(admission_run, 0o755)    # 0755 as regalia.tmpfiles.conf makes /run/regalia/admission: the regalia-kms daemon (a third account) reads the admission file
        self._leave_initrd(name)                      # v4: its services run in the system phase
        if not self.time[name]:                       # booted again: its time is checked again (chrony, on a host)
            self.time[name] = True
            self.authtimes[name].step()
        self._authtime_resume(name)                   # its writer runs again once it is booted (halted at power-off)
        with self._abrmd_guard():                     # regalia-q84 (CodeRabbit on #800): a restart from here on is gated as if
            self.__dict__.setdefault("_abrmd_starting", {})[name] = tuple(services)   # these ran (self.services is set below)
            self.__dict__.setdefault("_deaths_at_start", {}).setdefault(name, self._abrmd_deaths_of(name))   # until stop() (_judge_restarts)
        if "sync" in services:                        # its path unit FIRST, as paths.target precedes the services on a host:
            self._esp_watch(n)                        # sync publishes at once, and a change before the watch is missed
        for service in services:
            if service == "wg-apply" and not until(lambda: (n.state / node.PUBLISHED).exists(), 30, 0.5):
                raise RuntimeError("%s's sync published no chain" % name)
            if service == "admission":                # regalia-boot-session.service, Before= it: a session when the unlock client left none
                self._run(n, "boot-session", oneshot=True)
            self._run(n, service, oneshot=(service == "wg-apply"))
            if service == "wg-apply":                 # and again at every new chain, as regalia-wg-apply.path runs it
                self._run(n, "wg-apply", unit=self.unit(name, "wg-watch"),
                          extra=["--path-property=PathChanged=%s" % (n.state / node.PUBLISHED), "-p", "Type=oneshot"])
        if "sync" in services:                        # and regalia-esp-advance's run at start, as its unit's WantedBy= gives
            self._esp_advance(n)
        with self._abrmd_guard():
            self.services[name] = tuple(dict.fromkeys(self.services[name] + tuple(services)))   # stop() clears it
            self.__dict__.get("_abrmd_starting", {}).pop(name, None)
            if "sync" in services:                    # from here until stop(), its sync runs, or something is wrong (_sync_lost)
                self.__dict__.setdefault("_sync_expected", {})[name] = time.monotonic()
        if self.audit and name in self.nodes:         # the node's trail shippers run with it, as regalia-audit-ship@ does
            self._ship_start(name)
        if "sync" in services:
            self._caught_up(name)

    def _caught_up(self, name):
        """v4: a node started behind the cluster's epoch takes the epochs it missed by its OWN sync from a running peer, as
        a host does when it comes back (#332's path, each epoch with its document); nothing commits into a stopped node's
        store from here (#242 B3: its anchor is written by its booted system's policy only). Waited for when the node may
        authorize and a peer that may is running; a node the epoch revoked or quarantined is left as it is (its peers
        refuse it, and the scenario says what it finds). A store that does not load (a rolled-back disk) is the
        scenario's own: its sync recovers it, or not."""
        try:
            held = self.held_epoch(name)
        except membership.Refused:
            return
        if held >= self.manifest["epoch"] or not membership.may(self.manifest, name, "authorize"):
            return
        if not any(other != name and self.running(other) and membership.may(self.manifest, other, "authorize") for other in self.nodes):
            return
        def epoch():
            try:
                return self.held_epoch(name)
            except membership.Refused:                # a read during its own restore: asked again (3e's read)
                return None
        if not until(lambda: epoch() == self.manifest["epoch"], 180, 2):
            raise RuntimeError("%s, started at epoch %d, did not take epoch %d by its sync" % (name, held, self.manifest["epoch"]))
        # #66 B3 (regalia-kms-48's read): and its regalia-esp-advance wrote what it caught up on to its ESP, then anchored it
        target = self.manifest["epoch"]
        if not until(lambda: self.anchored(name) == target and self.esp_epoch(name) == target, 60, 1):
            raise RuntimeError("%s caught up on epoch %d, but its TPM anchor is at %s and its ESP at %s: regalia-esp-advance did not "
                               "follow | %s" % (name, target, self.anchored(name), self.esp_epoch(name), self.journal(name, "esp-watch")[-800:]))

    def esp(self, name):
        """The node's ESP stand-in (a directory: what regalia-esp-advance writes; nothing boots from it here)."""
        return self.nodes[name].dir / "esp"

    # ---- the measured site document (#615, tier N) ----
    # With site_pcr, each node's ESP holds loader/credentials/regalia.site.cred, the site document bootcreds renders from its
    # site configuration, and every TPM start extends PCR 12 with what systemd-stub extends it with: the SHA-256 of the cpio
    # archive of the ESP's credentials (espcreds). Nothing boots from the ESP here: the initrd's network is still set up from
    # the rootfs site.json (unlock), so a move here changes what the document says, not the addresses the fixture wires.

    def site_document_path(self, name):
        return self.esp(name) / node.SITE_ON_ESP

    def write_site_document(self, name, site):
        """`site` rendered as the node's measured site document, written to its ESP as anyone with root or the ESP in hand
        could write it (no check: the peers judge the PCR 12 it gives). Returns the bytes."""
        document = bootcreds.site_document(site, node.ESP_RENDER_DEVICE)
        path = self.site_document_path(name)
        for d in (self.esp(name), path.parent.parent, path.parent):
            d.mkdir(mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)                    # root's alone: its only readers and writers are root's (the esp-advance and site-check units run as root; nothing boots from it here)
        tmp = pathlib.Path(str(path) + ".tmp")        # whole: a temporary file beside it, then renamed over it
        tmp.write_bytes(document)
        os.chmod(tmp, 0o600)                    # root's alone, as its directory: the site-check unit reads it as root
        os.replace(tmp, path)
        return document

    def site_pcr12(self, name, document=None):
        """PCR 12 as the stub leaves it for the node's ESP credentials, with its site document replaced by `document`."""
        files = uki.credential_files(str(self.esp(name)))
        if document is not None:
            files = dict(files, **{os.path.basename(node.SITE_ON_ESP): document})
        return espcreds.pcr12(files)

    def _measure_site(self, n):
        """systemd-stub's PCR 12 at a TPM start: one extend with the SHA-256 of the archive of the ESP's credentials, read
        back and held to espcreds.pcr12, so a set built from the TPM is the set the stub would give."""
        files = uki.credential_files(str(self.esp(n.name))) if (self.esp(n.name) / espcreds.DIRECTORY).is_dir() else {}
        packed = espcreds.archive(files)
        out = n.dir / "pcr12.bin"
        with self.tpm_of(n.name):
            if packed is not None:
                sh("tpm2_pcrextend", "-T", n.tcti, "12:sha256=" + hashlib.sha256(packed).hexdigest())
            sh("tpm2_pcrread", "-T", n.tcti, "sha256:12", "-o", str(out))
        if out.read_bytes().hex() != espcreds.pcr12(files):
            raise RuntimeError("%s's PCR 12 is %s after its start, not the stub's %s for its ESP" % (n.name, out.read_bytes().hex(), espcreds.pcr12(files)))

    def site_set(self, name, document, label):
        """The node's CURRENT set (as built) with only PCR 12 replaced by what its ESP measures once `document` is its site
        document: the set the root approves for a move (siteadvance.target's prediction)."""
        base = self.reference[name]
        return dict(base, label=label, pcrs=dict(base["pcrs"], **{"12": self.site_pcr12(name, document)}))

    def site_advance(self, name, site):
        """`regalia-node site-advance --site` as the operator runs it, as root under regalia-esp-advance's identity (the same
        ESP writer, its lock and trail), in the node's namespace. `site` is written to the node's etc/ first. Returns the
        CompletedProcess: a refusal is a result here, not an error."""
        n = self.nodes[name]
        path = n.dir / "etc" / "site-next.json"
        _replace(path, json.dumps(site))
        os.chmod(path, 0o600)                  # root's alone: the esp-advance unit reads it as root
        unit = self.unit(name, "site-advance-%d" % time.monotonic_ns())
        argv = ["systemd-run", "--unit", unit, "--collect", "--wait", "-p", "Type=oneshot", "--pipe"]
        for prop in self.properties(name, "esp-advance"):
            argv += ["-p", prop]
        return sh(*(argv + ["/usr/bin/python3", "-Es", "-m", "deploy.baremetal.node", "--config", str(n.cfg_path), "site-advance"]
                    + list(self._esp_args(n)) + ["--site", str(path)]), check=False)

    def site_check(self, name):
        """regalia-site-check as its installed unit runs it, against the node's ESP. Returns the CompletedProcess."""
        n = self.nodes[name]
        unit = self.unit(name, "site-check-%d" % time.monotonic_ns())
        argv = ["systemd-run", "--unit", unit, "--collect", "--wait", "-p", "Type=oneshot", "--pipe"]
        for prop in self.properties(name, "site-check"):
            argv += ["-p", prop]
        return sh(*(argv + ["/usr/bin/python3", "-Es", "-m", "deploy.baremetal.node", "--config", str(n.cfg_path), "site-check",
                            "--esp", str(self.esp(name))]), check=False)

    def _esp_args(self, n):
        esp = self.esp(n.name)
        if not esp.exists():
            esp.mkdir(mode=0o700)
            os.chmod(esp, 0o700)                     # root's alone: as in write_site_document (its only unit readers are root's: esp-advance, site-check)
        if not n.log.exists():                        # as regalia.tmpfiles.conf makes /var/log/regalia-esp-advance on a host: the esp-advances shipper's group reads the trail
            n.log.mkdir(mode=0o750)
            shutil.chown(n.log, "root", "regalia-audit-esp-advances")
            os.chmod(n.log, 0o750)
        return ("--esp", str(esp), "--esp-lock", str(n.run / "esp-advance.lock"), "--esp-trail", str(n.log / "esp-advances.jsonl"))

    def _esp_watch(self, n):
        """#66 B3: regalia-esp-advance.path's stand-in, at every new published chain: the chain to the node's ESP, then
        the TPM anchor. A run that fails is in its journal; anchored() says where the anchor is."""
        # retried on failure as the installed unit is (_run): a transient TPM error on the shared software TPM must not
        # leave the anchor behind until the next chain, as it would not on a host. 2 s here, where the unit waits 15 s, so
        # the fixture's 60 s wait for the anchor holds several retries
        self._run(n, "esp-advance", unit=self.unit(n.name, "esp-watch"), args=self._esp_args(n), restart={"RestartSec": "2s"},
                  extra=["--path-property=PathChanged=%s" % (n.state / node.PUBLISHED), "-p", "Type=oneshot"])

    def _esp_advance(self, n):
        """regalia-esp-advance's run at start (its unit is WantedBy=multi-user.target), once sync has published: the path
        unit's own service, started and waited for, so that two runs never overlap (one unit, as on a host)."""
        if not until(lambda: (n.state / node.PUBLISHED).exists(), 30, 0.5):
            raise RuntimeError("%s's sync published no chain" % n.name)
        unit = self.unit(n.name, "esp-watch") + ".service"
        # a failed start is restarted by the unit itself (Restart=on-failure): what is waited for is a run that succeeded,
        # within the bound, not the first attempt (main's three-node-recovery once read "cannot read 8 bytes from NV index"
        # on the shared software TPM, and the fixture gave up where the host's unit would have tried again)
        before = show_state(unit)[3]
        started = sh("systemctl", "start", unit, check=False).returncode == 0

        def succeeded():
            load, active, result, invocation = show_state(unit)
            return load == "loaded" and active == "inactive" and result == "success" and invocation not in ("", before)
        if not started and until(succeeded, 60, 1) is not True:
            raise RuntimeError("%s's regalia-esp-advance failed at start and on its retries: %s"
                               % (n.name, self.journal(n.name, "esp-watch")[-1500:]))

    def anchored(self, name):
        """The node's TPM anchor epoch (read as root)."""
        with self.tpm_of(name):
            return self.node(name).anchor().value()

    def held_epoch(self, name):
        """The epoch of the chain the node's store holds (its load checks it against the TPM anchor)."""
        with self.tpm_of(name):
            return self.node(name).store().load()["epoch"]

    def esp_epoch(self, name):
        """The epoch of the chain on the node's ESP stand-in, or None."""
        path = self.esp(name) / "EFI" / "regalia" / "membership.json"
        return membership.load(path.read_bytes(), membership.MAX_CHAIN_BYTES)[-1]["manifest"]["epoch"] if path.exists() else None

    def _run(self, n, service, oneshot=False, unit=None, extra=(), args=(), restart=()):
        """One of the node's services as a transient unit. `oneshot`: run once and waited for. Any other stays, or is
        triggered later (`unit` and `extra`: a path unit's), and restarts as its installed unit does; `restart` names the
        settings the fixture gives another value on purpose."""
        argv = ["systemd-run", "--unit", unit or self.unit(n.name, service), "--collect"] + list(extra)
        for prop in self.properties(n.name, service):
            argv += ["-p", prop]
        if oneshot:
            argv += ["--wait", "-p", "Type=oneshot"]
        else:
            for setting in dict(self.restarts(service), **dict(restart)).items():
                argv += ["-p", "%s=%s" % setting]
        done = sh(*(argv + ["/usr/bin/python3", "-Es", "-m", "deploy.baremetal.node", "--config", str(n.cfg_path), service] + list(args)), check=False)
        if done.returncode != 0:                      # what the unit itself said: a oneshot's own output is in its journal
            said = sh("journalctl", "-u", unit or self.unit(n.name, service), "-n", "30", "--no-pager", "-o", "cat", check=False).stdout
            raise RuntimeError("%s's %s failed (%d): %s | %s" % (n.name, service, done.returncode, done.stderr.strip()[-300:], said[-1500:]))

    # ---- a node replaced (#76, Phase 16) ----

    def add_node(self, name):
        """A new host for a node that failed for good: its own namespace on the switch, a fresh TPM (a new EK and
        AK), new WireGuard keys, its directories and clock. Not yet in any manifest."""
        n = NodeHere(self.work, name, max(m.index for m in self.members()) + 1)
        self.nodes[name], self.time[name], self.services[name] = n, True, ()
        for d in (n.dir / "etc", n.state, n.admission, n.run, n.admission_log):
            d.mkdir(parents=True)
        os.chmod(n.dir, 0o711)                    # 0711: as at build: its service users and the tss group reach its directories through it, and read only in them
        self._wire(n)
        self._tpm(n)
        self._wg_keys(n)
        self.ids[name] = self._identity(n)
        self._authtime_for(n)
        return n

    def replacement(self, old, new, reuse=None, same_policy=False):
        """The manifest replacing `old` by `new` (one root-signed step, replacement.py), and the measurements
        document it binds: `new` enrolled ACTIVE with its own identities (or, for a refusal test, `reuse` of them
        taken from another node), `old` kept as RETIRED. Returns (candidate, document). Refused under the single-node
        profile (refuse_replacement): no running peer can take the epoch."""
        refuse_replacement(self.manifest, old, new)
        example = json.loads((ROOT / "deploy" / "baremetal" / "node.example.json").read_text())
        n = self.nodes[new]
        document = self.document if same_policy else \
            dict(self.document, nodes=dict(self.document["nodes"], **{new: {"accepted": [self._reference(n, self.attested(example["pcrs"]))]}}))
        entry = {"node_id": new, "state": "ACTIVE", "ek_name": self.ids[new][0], "ak_name": self.ids[new][1],
                 "wg_boot_pub": self.keys[new]["boot"][1], "wg_service_pub": self.keys[new]["service"][1], "hsm_serials": self._hsm_serials(new)}
        current = self.manifest
        # #199: its SSH host key and its signing key; it takes the old one's place in every signer rule
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        ssh = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        entry.update(ssh_host_pub=ssh.hex(), signing_key=self.signing[new])
        if reuse:
            source = next(m for m in self.manifest["nodes"] if m["node_id"] == reuse[0])
            entry.update({k: source[k] for k in reuse[1]})
        nodes = [dict(m, state="RETIRED") if m["node_id"] == old else m for m in current["nodes"]] + [entry]
        candidate = dict(current, epoch=current["epoch"] + 1, prev_digest=membership.digest(current), nodes=nodes,
                         policy_version=measurements.version(document), issued_at="2026-10-%02dT00:00:00Z" % (1 + current["epoch"]))
        # the new node takes the old one's place in every signer rule, and nothing else changes (replacement.py)
        for k in ("heartbeat_signers", "activation_signers", "revocation_signers"):
            candidate[k] = membership.rename_party(current[k], old, new)
        return candidate, document

    def replace(self, old, new):
        """#76: `old` replaced by `new`, as an operator does it with the root. The candidate is checked as the root's
        operator checks it (measurements.check_replacement) and signed by the root; it is given to a running node (the
        seed) as advance() gives an epoch, and pulled by the other running node; neither `old` (the hardware that left keeps
        the chain it had) nor `new` (not yet set up) is touched by that. Every node's site configuration changes first (the
        operator's site change: a node that takes the epoch must know where the new node is), and the new node gets its anchor, the chain, the epoch's document and its two counters at 0: its first heartbeat comes
        from the nodes by sync (#199). #279's `enrol --replace` instead defines the counter AT a heartbeat the node
        verifies (Freshness.accept_first). Returns the envelope."""
        candidate, document = self.replacement(old, new)
        measurements.check_replacement(self.manifest, candidate, self.document, document, old, new)
        # the operator's site change first (every node's site configuration names c2), as on hosts: a node that takes the
        # epoch and runs wg-apply for it must already know where c2 is
        seed = next((name for name in self.nodes if name not in (old, new) and self.running(name)), None)
        if seed is None:                              # before any site file is rewritten (CodeRabbit)
            raise RuntimeError("replacing %s by %s needs a running node to take the epoch" % (old, new))
        for n in self.nodes.values():
            if n.name != old:
                self._configure(n)
        self.advance(seed, candidate=candidate, document=document)
        envelope = self.chain[-1]
        n = self.nodes[new]
        with self.tpm_of(new):
            self.node(new).documents().put(document)
        self._enrolled(new, self.chain)                 # as at build: the whole chain, by its policy (#242 B3)
        # enrolment ran on the booted system (PCR 11 in its system phase, _leave_initrd); the host reboots before its
        # initrd asks for the disk, so its quote shows the initrd phase the peers admit
        self.power_cycle(new)
        if not self.single:                             # never single-node here (refuse_replacement); said where the writer is called
            self._state_files(n)                        # D32: its daemon's stand-in files, as every node's
        sh("chown", "-R", "regalia-sync:regalia-sync", str(n.state))
        os.chmod(n.state, 0o755)                        # 0755 as regalia-sync.service's StateDirectoryMode=0755 makes it: the root services read the 0644 chain it publishes
        sh("chown", "-R", "regalia-admission:regalia-admission", str(n.admission))
        os.chmod(n.admission, ADMISSION_DIR_MODE)            # as the shipped unit makes it (#345)
        self._admission_log_dir(n)
        return envelope

    # ---- #199: restrictive changes without the root (revoke.py), as the operators make them ----

    REVOKE_PROPOSE = ("import json, sys\nfrom deploy.baremetal import beat, node, revoke\nd = json.load(sys.stdin)\n"
                      "n = node.Node(node.load(d['cfg']))\nm = n.store().load()\n"
                      "nxt = revoke.candidate(m, d['target'], d['state'], beat._now(n.clock()))\ns = node.node_beat_signer(n)\n"
                      "sig = dict(revoke.node_signature(n.node_id, s._sign, nxt), key=s.key)\n"
                      "print(json.dumps({'manifest': nxt, 'signatures': [sig], 'reason': revoke.reason_ok(d['reason'])}))\n")
    REVOKE_COSIGN = ("import json, sys\nfrom deploy.baremetal import membership, node, revoke\nd = json.load(sys.stdin)\n"
                     "n = node.Node(node.load(d['cfg']))\nm = n.store().load()\ns = node.node_beat_signer(n)\n"
                     "half = revoke.cosign(m, d['half'], n.node_id, s.key, s._sign, lambda text: d['typed'])\n"
                     "full = {'manifest': half['manifest'], 'signatures': half['signatures']}\n"
                     "membership.require(revoke.met(m, full)[0], 'the signatures meet no revocation rule')\n"
                     "revoke.commit(n, full, node.Trail(n.path('sync-audit.jsonl'), 'sync'))\nprint(json.dumps(full))\n")
    REVOKE_IMPORT = ("import json, sys\nfrom deploy.baremetal import membership, node, revoke\nd = json.load(sys.stdin)\n"
                     "n = node.Node(node.load(d['cfg']))\nm = n.store().load()\n"
                     "membership.require(revoke.met(m, d['full'])[0], 'the signatures meet no revocation rule')\n"
                     "revoke.commit(n, d['full'], node.Trail(n.path('sync-audit.jsonl'), 'sync'), shutdown=d.get('shutdown'))\nprint('{}')\n")

    @staticmethod
    def typed(manifest):
        """What the operator types to confirm a manifest signature: its epoch and the first eight hex digits of the SHA-256
        of what is signed (revoke.shown)."""
        return "%d %s" % (manifest["epoch"], hashlib.sha256(membership.DOMAIN + membership.canonical(manifest)).hexdigest()[:8])

    def revoke_by_nodes(self, proposer, cosigner, target, state, reason, owner_recovery=False, pull=None, beat=True):
        """`target` made `state` by two nodes, each at its own console (revoke.py propose, then cosign): the proposer's TPM
        signs the next manifest as its sync unit; the cosigner checks it against its own manifest, confirms (the operator's
        typing, played here), signs and commits it as its sync unit; the running nodes pull it from there. Returns the
        envelope, once the counting nodes running hold a heartbeat for its epoch (_beaten)."""
        half = json.loads(self._as_sync(proposer, self.REVOKE_PROPOSE, {"cfg": str(self.nodes[proposer].cfg_path), "target": target,
                                                                        "state": state, "reason": reason}).strip().splitlines()[-1])
        full = json.loads(self._as_sync(cosigner, self.REVOKE_COSIGN, {"cfg": str(self.nodes[cosigner].cfg_path), "half": half,
                                                                       "typed": self.typed(half["manifest"])}).strip().splitlines()[-1])
        return self._spread(cosigner, full, owner_recovery, pull, beat)

    def revoke_by_owner(self, importer, target, state, reason, owner_recovery=False, pull=None, beat=True, shutdown=None):
        """`target` made `state` by the owner alone, off the nodes (revoke.py export, owner.py sign-manifest against the chain
        this machine holds, revoke.py import on `importer`, as its sync unit). Returns the envelope, as revoke_by_nodes.
        `shutdown`: what the owner typed at import for a revocation of a single-node cluster's only node (revoke.shutdown_of:
        committed only with revoke.shutdown_phrase typed, dx7.4); None types nothing, as every multi-node revocation."""
        from deploy.baremetal import owner, revoke
        nxt = revoke.candidate(self.manifest, target, state, int(time.time()))
        proposal = {"manifest": nxt, "signatures": [], "reason": reason}
        signed = owner.sign_manifest(self.manifest, proposal, lambda: self.owner_signer(0), lambda text: self.typed(nxt), say=lambda text: None)
        full = {"manifest": nxt, "signatures": signed["signatures"]}
        handed = {"cfg": str(self.nodes[importer].cfg_path), "full": full}
        if shutdown is not None:
            handed["shutdown"] = shutdown
        self._as_sync(importer, self.REVOKE_IMPORT, handed)
        return self._spread(importer, full, owner_recovery, pull, beat)

    def _spread(self, committer, full, owner_recovery, pull=None, beat=True):
        """A restrictive envelope committed on `committer`: the fixture's view follows; the nodes in `pull` (default: every
        other running node that may authorize) take it by sync; with `beat`, the counting nodes running then hold its
        heartbeat (_beaten). A scenario that cuts a node off names who should take it, and waits for nothing more."""
        manifest = full["manifest"]
        self.chain.append(full)
        self.manifest = manifest
        if pull is None:
            pull = [n for n in self.nodes if n != committer and self.running(n) and membership.may(manifest, n, "authorize")]
        for name in pull:
            if not until(lambda name=name: self.held_epoch(name) == manifest["epoch"], 120, 2):
                raise RuntimeError("%s did not take epoch %d from %s" % (name, manifest["epoch"], committer))
        if beat:
            self._beaten(manifest, owner_recovery)
        return full

    def running(self, name):
        return sh("systemctl", "is-active", self.unit(name, "sync"), check=False).stdout.strip() == "active"

    def _as_sync(self, name, code, data):
        """Python `code` run as the node's sync unit runs (its identity, its namespace, blind to the others), `data`
        (JSON) on its standard input: for a write into the state a running sync holds, with no root-owned window."""
        argv = ["systemd-run", "--unit", self.unit(name, "as-sync"), "--collect", "--wait", "--pipe", "--quiet"]
        for prop in self.properties(name, "sync"):
            argv += ["-p", prop]
        return sh(*(argv + ["/usr/bin/python3", "-Es", "-c", code]), input=json.dumps(data)).stdout

    ASK = ("import json, sys\nfrom deploy.baremetal import membership, node, sync\nd = json.load(sys.stdin)\n"
           "n = node.Node(node.load(d['cfg']))\nsend = n.sources(n.manifest())[d['peer']]\nout = []\n"
           "for _ in range(d['times']):\n"
           "    out.append(json.loads(send(membership.canonical(dict({'v': sync.VERSION, 'op': d['op']}, **d['fields'])))))\n"
           "print(json.dumps(out))\n")

    def ask(self, name, peer, op, times=1, **fields):
        """`times` raw sync requests `op` from the node to `peer`, over its own service tunnel, as its sync unit
        sends them (its identity, its namespace, its tunnel address): the peer's answers, in order."""
        return json.loads(self._as_sync(name, self.ASK, {"cfg": str(self.nodes[name].cfg_path), "peer": peer, "op": op,
                                                         "times": times, "fields": fields}))

    def stop(self, name, power="cycle"):
        """The node's services stopped. power="cycle" (an orderly power-off and on) or "cut" (power lost): its /run
        emptied (tmpfs on a host), its tunnels gone, its TPM through the power loss (power_cycle) and its time no
        longer authenticated until it starts again. power=None: the services only, as a crash."""
        n = self.member(name)
        self._sync_recovering(name)                   # a sync already lost to a broker restart is named before it is stopped
        with self._abrmd_guard():
            self.__dict__.get("_sync_expected", {}).pop(name, None)       # before any unit: the supervisor's look runs beside this
        self._judge_restarts(name)                    # while its units are there to be asked
        for unit in [self.unit(name, s) for s in ("admission", "sync", "wg-apply")] + \
                [self.unit(name, w) + t for w in ("wg-watch", "esp-watch") for t in (".path", ".service")] + \
                [self.unit(name, "ship-" + trail) for trail in self._node_trails(name)]:
            sh("systemctl", "stop", unit, check=False)
            sh("systemctl", "reset-failed", unit, check=False)
        with self._abrmd_guard():
            self.services[name] = ()
            for until_now in ("_abrmd_starting", "_deaths_at_start", "_restarts_expected"):   # a start() that raised leaves its mark: cleared here
                self.__dict__.get(until_now, {}).pop(name, None)
        if os.path.exists("/dev/mapper/e2e3-" + name):
            sh("cryptsetup", "close", "e2e3-" + name, check=False)
        if power:
            self.time[name] = False
            self._authtime_halt(name)                 # nothing of this node writes its /run while it is off
            # its authtime writer is halted above; an entry that vanishes anyway (a belt) is gone, not an error
            for entry in n.run.iterdir():
                with contextlib.suppress(FileNotFoundError):
                    shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
            for interface in ("wg-svc", "wg-unlock", "wg-boot"):
                n.in_ns("ip", "link", "del", interface, check=False)
            self.power_cycle(name, orderly=(power == "cycle"))

    # ---- the disks, the peer paths, the unlock (#70 PR 2) ----

    def disk(self, name):
        """The node's root volume: LUKS2 on a loop device, the recovery key in keyslot 0 (and its systemd-recovery
        token), a filesystem holding the marker."""
        n = self.nodes[name]
        image = n.dir / "disk.img"
        with open(image, "wb") as f:
            f.truncate(32 * 1024 * 1024)
        loop = sh("losetup", "--find", "--show", str(image)).stdout.strip()
        self.loops[name] = loop
        sh("cryptsetup", "luksFormat", "--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512", "--sector-size", "512", "--offset", "32768",
           "--batch-mode", *unlock.PBKDF, "--key-file", "-", loop, input=RECOVERY.decode())
        uuid = sh("cryptsetup", "luksUUID", loop).stdout.strip().lower()
        device = root_device_for_uuid(uuid)
        sh("udevadm", "settle", "--timeout=10", check=False)
        deadline = time.monotonic() + 10
        while os.path.realpath(device) != os.path.realpath(loop):
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "%s: %s never resolved to %s; not falling back to the loop path" % (name, device, loop))
            time.sleep(0.2)
        self.devices[name] = device
        sh("cryptsetup", "token", "import", "--json-file", "-", loop, input='{"type":"systemd-recovery","keyslots":["0"]}')
        mapped = "e2e3-" + name
        sh("cryptsetup", "open", "--key-file", "-", loop, mapped, input=RECOVERY.decode())
        mnt = n.dir / "mnt"
        mnt.mkdir(exist_ok=True)
        sh("mkfs.ext4", "-q", "/dev/mapper/" + mapped)
        sh("mount", "/dev/mapper/" + mapped, str(mnt))
        (mnt / "marker").write_bytes(MARKER)
        sh("umount", str(mnt))
        sh("cryptsetup", "close", mapped)
        return loop

    def enrol(self, name, peers=None):
        """One peer path from each of `peers` (by default every other node the manifest lets authorize), as unlock's
        tests and #190 do it: the local half sealed to the node's own TPM under PCR 7 (the one its paths already
        share, when it has some); each peer mints a contribution in its real contributions file and wraps it to the
        node's one-time key; a keyslot and token per peer. And the node's AK enrolled in each peer's verifier (the
        credential challenge, activated by the node's TPM). Run while neither the node's nor the peers' services
        run (the fixture writes the peers' stores). Under the single-node profile there is no peer path: the one path is
        the owner's (enrol_owner), and `peers` is refused."""
        if self.single:
            if peers:
                raise RuntimeError("a %s host has no peer path (%s): its one path is the owner's" % (membership.SINGLE_NODE, ", ".join(peers)))
            return self.enrol_owner(name)
        n, loop = self.nodes[name], self.loops[name]
        self._initrd_only(name, "enrol")
        held = [t for _, t in unlock.path_tokens(unlock.luks_meta(loop))]
        with self.tpm_of(name):
            if held:                                      # the client unseals one local half for every path
                sealed = held[0]["local"]
                local = unlock.unseal_local(sealed, tpm2_device=n.tcti)
            else:
                local = os.urandom(32)
                sealed = unlock.seal_local(local, pcrs="7", tpm2_device=n.tcti)
        ek, ak = (n.dir / "ids" / "ek.pub").read_bytes(), (n.dir / "ids" / "ak.pub").read_bytes()
        if peers is None:
            peers = [p for p in self.nodes if p != name and membership.may(self.manifest, p, "authorize")]
        for peer in peers:
            with self.tpm_of(peer):
                here = self.node(peer)
                enrolment = unlock.Enrolment(name)
                wrapped = unlock.contribute(unlock.Contributions(here.path("contributions.json")), self.manifest, peer, name, enrolment.public, enrolment.fingerprint)
                epoch, secret = enrolment.open(wrapped, peer)
                unlock.enrol_path(loop, name, peer, epoch, local, sealed, secret, RECOVERY)
                attester = here.attester_for(self.manifest)
                credential, activated = n.dir / ("cred-" + peer), n.dir / ("secret-" + peer)
                credential.write_bytes(attester.challenge(name, ek, ak))
            with self.tpm_of(name):
                before = os.environ.get("TPM2TOOLS_TCTI")
                os.environ["TPM2TOOLS_TCTI"] = n.tcti
                try:
                    attest.node_activate(str(credential), str(activated))
                    sh("tpm2_flushcontext", "-t", check=False)
                finally:
                    os.environ.pop("TPM2TOOLS_TCTI") if before is None else os.environ.__setitem__("TPM2TOOLS_TCTI", before)
            with self.tpm_of(peer):
                attester.enroll(name, activated.read_bytes())
            for leftover in (credential, activated):
                leftover.unlink()
            sh("chown", "-R", "regalia-sync:regalia-sync", str(self.nodes[peer].state))
        del local, secret
        self.abrmd_answers(name)

    def recover(self, name):
        """#71's manual recovery: the node's volume opened by hand with its recovery key (the systemd-recovery
        keyslot, S1's one exception), its filesystem read back, closed again for the boot to open. Returns
        {rc, slot, peer, marker}: `peer` None for the recovery keyslot."""
        loop, mapped, mnt = self.loops[name], "e2e3-" + name, self.nodes[name].dir / "mnt"
        result = {"rc": None, "slot": None, "peer": "?", "marker": False}
        mounted = False
        try:
            opened = subprocess.run(["cryptsetup", "open", "--key-file", "-", "-v", loop, mapped], input=RECOVERY, capture_output=True)
            result["rc"] = opened.returncode
            found = re.search(rb"Key slot (\d+) unlocked", opened.stdout)
            if opened.returncode == 0 and found:
                result["slot"] = int(found.group(1))
                result["peer"] = self.keyslot_peer(name, result["slot"])
                sh("mount", "-o", "ro", "/dev/mapper/" + mapped, str(mnt))
                mounted = True
                result["marker"] = (mnt / "marker").read_bytes() == MARKER
        finally:
            if mounted:
                sh("umount", str(mnt), check=False)
            if os.path.exists("/dev/mapper/" + mapped):
                sh("cryptsetup", "close", mapped, check=False)
        return result

    def keyslot_peer(self, name, slot):
        """The peer whose path token names `slot` on the node's volume (None for the recovery keyslot)."""
        for _, token in unlock.path_tokens(unlock.luks_meta(self.loops[name])):
            if str(slot) in token["keyslots"]:
                return token["peer"]
        return None

    # ---- dx7.10: the owner as a single-node host's unlock peer (regalia-kms-dx7.5) ----

    def enrol_owner(self, name):
        """The single-node host's one LUKS path, from the owner (enrolpeer.request_owner_path, as `enrol paths` runs it at the
        node's console): the local half sealed to the node's TPM under PCR 7; the request carried to the owner's machine,
        where owner.py contribute (owner.contribute_path) mints the contribution, writes the cards' envelope first (gpg,
        stood in: its plaintext kept in owner_cards, as the cards would decrypt it) and wraps it to the node's one-time key;
        the keyslot made beside the recovery one. No AK step at the node, and the contribution is written nowhere on it.
        Returns request_owner_path's result."""
        from deploy.baremetal import enrolpeer, owner
        n, loop = self.nodes[name], self.loops[name]
        self._initrd_only(name, "enrol")
        with self.tpm_of(name):
            local = os.urandom(32)
            sealed = unlock.seal_local(local, pcrs="7", tpm2_device=n.tcti)
        ak = (n.dir / "ids" / "ak.pub").read_bytes()

        def gpg(argv, input=None, **kw):
            out = argv[argv.index("--output") + 1]
            self.owner_cards[out] = input
            with open(out, "w") as f:
                f.write("-----BEGIN PGP MESSAGE-----\n(a stand-in: the e2e fixture has no card)\n")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        def exchange(request, fingerprint):
            made = len(self.owner_cards)
            envelope, wrapped = self.owner.dir / ("owner-env-%d.asc" % made), self.owner.dir / ("owner-wrapped-%d.json" % made)
            owner.contribute_path(self.manifest, self.document, json.loads(json.dumps(request)), fingerprint, str(self.owner.owner_state),
                                  list(CARD_FINGERPRINTS), str(envelope), str(wrapped), run=gpg, say=lambda *a: None)
            self.owner_envelope = str(envelope)
            return json.loads(wrapped.read_text())
        try:
            return enrolpeer.request_owner_path(self.manifest, name, exchange, ak, local, sealed, loop, RECOVERY)
        finally:
            del local
            self.abrmd_answers(name)

    @contextlib.contextmanager
    def owner_tunnel(self, name):
        """Keep the owner's boot tunnel up independently of its unlock responder."""
        o = self.owner
        site = sitecfg.load(str(self.nodes[name].dir / "etc" / "site.json"))
        o.in_ns("ip", "link", "add", "wg-boot", "type", "wireguard")
        try:
            o.in_ns("wg", "setconf", "wg-boot", "/dev/stdin",
                    input=bootnet.with_key(bootnet.owner_wg_conf(site, self.manifest), self.owner_wg[0]))
            o.in_ns("ip", "address", "add", "%s/%d" % (o.boot_address, site["boot_mesh"]["prefix"]), "dev", "wg-boot")
            o.in_ns("ip", "link", "set", "wg-boot", "up")
            yield
        finally:
            o.in_ns("ip", "link", "del", "wg-boot", check=False)

    def owner_boot_traffic(self, name):
        """Read the handshake timestamp and byte counters for the manifest-pinned node peer."""
        peer = wgsvc.wg_key(membership.validate(self.manifest)[name]["wg_boot_pub"])

        def counters(field, width):
            rows = [line.split() for line in self.owner.in_ns("wg", "show", "wg-boot", field).stdout.splitlines()]
            matches = [row[1:] for row in rows if row and row[0] == peer]
            if len(matches) != 1 or len(matches[0]) != width or not all(v.isascii() and v.isdecimal() for v in matches[0]):
                return None
            return tuple(map(int, matches[0]))

        handshake = counters("latest-handshakes", 1)
        transfer = counters("transfer", 2)
        return handshake + transfer if handshake is not None and transfer is not None else None

    @contextlib.contextmanager
    def owner_answering(self, name, which=0, serve_for=600):
        """Run the responder on the already configured owner boot tunnel."""
        from deploy.baremetal import owner
        o = self.owner
        site = sitecfg.load(str(self.nodes[name].dir / "etc" / "site.json"))
        tip, said, stopping = self.manifest, [], threading.Event()
        listener = server = None
        try:
            listener = in_netns(o.ns, lambda: socket.create_server((o.boot_address, site["boot_mesh"]["unlock_port"])))

            def answer():
                try:
                    owner.serve_unlock(tip, self.document, str(o.owner_state), self.owner_cards[self.owner_envelope], self.owner_signer(which),
                                       listener, say=said.append, serve_for=serve_for, stop=stopping.is_set)
                except (membership.Refused, attest.Refused, OSError) as refused:
                    said.append("REFUSED: %s" % refused)
            server = threading.Thread(target=answer, daemon=True)
            server.start()
            yield said
        finally:
            stopping.set()
            if server is not None:
                server.join(15)                       # serve_unlock looks at stop() at least once a second
            if listener is not None:
                listener.close()

    def unlock(self, name, timeout=180, rounds=5, *, probe_owner_off=False):
        """What the node's initrd does, less the boot: its WG-BOOT tunnel up in its namespace (bootnet's
        configuration, from the chain it holds), then the pre-root client (cmd/regalia-unlock, the real binary)
        with this fixture in systemd's two roles: the local half unsealed from the node's TPM and given as a
        credential (LoadCredentialEncrypted=), and systemd-cryptsetup asking for the volume's passphrase through
        the ask-password protocol (#70: the client is a password agent), in an ask directory of the node's own.
        The volume is opened with the answer (cryptsetup open -v), and the client, seeing it open, stands down.
        `rounds` is the client's -attempts. Returns {rc, peer, marker, stderr}: `peer` the one whose keyslot
        opened it, `marker` whether the filesystem reads back; rc "timeout" when it was still asking. rc 0 with
        no peer is NOT an unlock: an earlier session of this boot was on record, and the client asked nobody.
        `probe_owner_off` samples the client's tunnel traffic before the independent TCP probe on the same boot."""
        n, loop, mapped = self.nodes[name], self.loops[name], "e2e3-" + name
        self._initrd_only(name, "unlock")
        with self.tpm_of(name):
            manifest = self.node(name).store().load()      # the chain the node holds: its initrd's credentials say the same
        site = sitecfg.load(str(n.dir / "etc" / "site.json"))
        boot = unlock.boot_config(manifest, name, self.devices[name], self.attested([7, 11]), bootnet.unlock_endpoints(site, manifest))
        # the peers its client will ask, by the manifest it HOLDS, not the cluster's newest (a single-node host's owner is no node)
        self._await_peer_syncs(name, [pin["node_id"] for pin in boot["peers"] if pin["node_id"] in self.nodes], "unlock()")
        n.in_ns("ip", "link", "add", "wg-boot", "type", "wireguard")
        n.in_ns("wg", "setconf", "wg-boot", "/dev/stdin", input=bootnet.with_key(bootnet.boot_wg_conf(site, manifest), self.keys[name]["boot"][0]))
        n.in_ns("wg", "set", "wg-boot", "listen-port", str(site["boot_mesh"]["listen_port"]))
        n.in_ns("ip", "address", "add", "%s/%d" % (n.boot_address, site["boot_mesh"]["prefix"]), "dev", "wg-boot")
        n.in_ns("ip", "link", "set", "wg-boot", "up")
        config = n.dir / "unlock.json"
        config.write_text(json.dumps(boot))
        creds = n.dir / "creds"
        shutil.rmtree(creds, True)
        creds.mkdir(mode=0o700)
        tokens = [t for _, t in unlock.path_tokens(unlock.luks_meta(loop))]
        with self.tpm_of(name):
            local = unlock.unseal_local(tokens[0]["local"], tpm2_device=n.tcti)
        with open(os.open(str(creds / unlock.LOCAL_NAME), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "wb") as f:
            f.write(local)
        del local
        # systemd-cryptsetup's request, as it writes one: ask.1 naming its reply socket and the volume's Id
        # in /tmp, and short: a UNIX socket path holds 108 bytes (not under the node's directory, whose paths are
        # longer); askpass.Find takes only a socket root owns inside this directory, and the fixture runs as root
        asks = pathlib.Path(tempfile.mkdtemp(prefix="ask-"))
        request = unlock.root_request(self.devices[name])
        reply = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        reply.bind(str(asks / "sck.1"))
        (asks / "ask.1").write_text("[Ask]\nPID=%d\nSocket=%s\nAcceptCached=0\nEcho=0\nNotAfter=0\nSilent=0\nId=%s\n"
                                     % (os.getpid(), asks / "sck.1", request))
        volume = "/dev/mapper/" + mapped                                # there once opened: then the client stands down
        # In its own mount namespace, the other nodes' directories covered (as InaccessiblePaths= does for the units)
        hidden = [o for o in self.nodes.values() if o is not n] + ([self.owner] if self.single else [])     # and the owner's machine
        script = blind_mount_script(o.dir for o in hidden)
        result = {"rc": None, "peer": None, "marker": False, "stderr": "", "key_delivered": False}
        mnt, mounted = n.dir / "mnt", False
        client = None
        try:
            env = dict(os.environ, CREDENTIALS_DIRECTORY=str(creds))
            argv = ["unshare", "--mount", "--propagation", "private", "bash", "-c", script, "bash",
                    "ip", "netns", "exec", n.ns, self.client, "-config", str(config), "-tpm", "unix:" + str(n.tpm_sock),
                    "-session-dir", str(n.run), "-ask-dir", str(asks), "-request", request, "-volume", volume, "-attempts", str(rounds)]
            client = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)
            deadline = time.monotonic() + timeout
            key = wait_unlock_reply(reply, client, deadline)

            def open_reply(key):
                nonlocal mounted
                opened = subprocess.run(["cryptsetup", "open", "--key-file", "-", "-v", loop, mapped], input=key, capture_output=True)
                found = re.search(rb"Key slot (\d+) unlocked", opened.stdout)
                (asks / "ask.1").unlink()                       # answered: systemd-cryptsetup removes its request
                if opened.returncode == 0 and found:
                    result["peer"] = self.keyslot_peer(name, int(found.group(1)))
                    sh("mount", "-o", "ro", volume, str(mnt))
                    mounted = True
                    result["marker"] = (mnt / "marker").read_bytes() == MARKER

            if key:
                open_reply(key)
            result["rc"], result["stderr"], final_key = finish_unlock_client(
                client, reply, key, UNLOCK_COMPLETION_GRACE if key else max(5.0, deadline - time.monotonic()), open_reply)
            result["key_delivered"] = bool(final_key)
            if probe_owner_off:
                result["owner_client_traffic"] = self.owner_boot_traffic(name)
                result["owner_tcp_errno"] = owner_tcp_probe(n.ns, n.boot_address, boot)
        finally:
            if client is not None and client.poll() is None:
                client.kill()
                client.wait()
            if mounted:
                sh("umount", str(mnt), check=False)
            if os.path.exists(volume):
                sh("cryptsetup", "close", mapped, check=False)
            reply.close()
            shutil.rmtree(asks, True)
            shutil.rmtree(creds, True)
            n.in_ns("ip", "link", "del", "wg-boot", check=False)
        self.abrmd_answers(name)                      # the raw client ran beside it: tpm2-abrmd still serves the TPM
        return result

    def lease(self, name):
        """The node's admission file, if it holds a lease that has not run out: {epoch, ...}; else None. regalia-q84: while
        its recovery from a tpm2-abrmd restart is not complete (recovery_pending), neither: RecoveryPending is
        raised, so no check, positive or negative, takes the gate for the node's real answer."""
        ticket = self._abrmd_ticket(name)
        if not ticket[1]:
            raise self._abrmd_gated(name, "lease()")
        document = self._lease_document(name)
        if not self._abrmd_ticket_holds(name, ticket):   # the read tied to its daemon generation (CodeRabbit on #800)
            raise self._abrmd_gated(name, "lease()")
        return document

    def _abrmd_gated(self, name, what):
        """A read of node `name` refused by the recovery gate: counted (for the report) and returned as RecoveryPending."""
        self.__dict__.setdefault("abrmd_gated_reads", {}).setdefault(name, 0)
        self.abrmd_gated_reads[name] += 1
        return RecoveryPending("%s for %s: its recovery from a tpm2-abrmd restart is not complete: %s"
                               % (what, name, self.__dict__.get("_abrmd_waits", {}).get(name, "no fresh admission")))

    def _lease_document(self, name):
        from deploy.baremetal import admission
        path = self.nodes[name].run / "admission" / "admission.json"
        try:
            document = json.loads(path.read_text())
        except (OSError, ValueError):
            return None
        return document if document.get("serve_until_boottime_ms", 0) > admission.boottime_ms() else None

    def lease_issuer(self, name):
        """The peer that issued the lease the node's admission holds (its lease.json), or None."""
        try:
            return json.loads((self.nodes[name].admission / "lease.json").read_text())["envelope"]["lease"]["issuer"]
        except (OSError, ValueError, KeyError, TypeError):
            return None

    # ---- a partition (#69, 9.4) ----

    def partition(self, name, from_):
        """`name` cut off from the members `from_` on the service mesh (wg-svc's underlay port, both ways): an nftables
        table in `name`'s namespace ONLY, never on the host. heal() removes it. Deliberately not a full cut: the boot
        mesh (wg-unlock, 51820) stays up, because the window #69 measures is a node that cannot learn the new epoch
        yet can still be asked for a key (regalia-kms-3e)."""
        hosts = ", ".join(self.member(m).underlay for m in from_)
        rules = ("table inet e2e3cut {\n"
                 " chain out { type filter hook output priority 0; policy accept; ip daddr { %s } udp dport 51821 drop; }\n"
                 " chain in { type filter hook input priority 0; policy accept; ip saddr { %s } udp sport 51821 drop; }\n}\n") % (hosts, hosts)
        self.member(name).in_ns("nft", "-f", "-", input=rules)

    def heal(self, name):
        self.member(name).in_ns("nft", "delete", "table", "inet", "e2e3cut", check=False)

    def heartbeat_left(self, name):
        """Seconds until the heartbeat the node holds expires (its freshness state, read as root), or None: also while
        its sync has not made the state's lock yet (Through)."""
        import calendar
        with self.tpm_of(name):
            held = self.node(name).freshness().held()
        if not held:
            return None
        return calendar.timegm(time.strptime(held["heartbeat"]["expires_at"], "%Y-%m-%dT%H:%M:%SZ")) - time.time()

    def wg_peers(self, name, interface):
        """The public keys `interface` in the node's namespace has as peers."""
        return set(self.member(name).in_ns("wg", "show", interface, "peers", check=False).stdout.split())

    def owner_signature(self, manifest, which=0):
        """The owner's signature over a manifest (a restrictive change, which the owner alone may sign under v4)."""
        signer = self.owner_signer(which)
        return {"party": membership.OWNER, "key": signer.public(),
                "sig": signer.sign(membership.DOMAIN + membership.canonical(manifest)).hex()}

    OWNER_PROPOSE = ("import json, sys\nfrom deploy.baremetal import node, owner\nd = json.load(sys.stdin)\n"
                     "n = node.Node(node.load(d['cfg']))\nt = node.Trail(n.path('sync-audit.jsonl'), 'sync')\n"
                     "print(json.dumps(owner.propose(n, node.node_beat_signer(n), t)))\n")
    OWNER_ACCEPT = ("import json, sys\nfrom deploy.baremetal import node, owner\nd = json.load(sys.stdin)\n"
                    "n = node.Node(node.load(d['cfg']))\nt = node.Trail(n.path('sync-audit.jsonl'), 'sync')\n"
                    "print(json.dumps({'left': int(owner.accept(n, d['envelope'], t))}))\n")

    def owner_beat(self, name, which=0):
        """#199's hand recovery (owner.py beat): `name` proposes and signs as its sync unit, the owner's key `which` co-signs
        after the operator's confirmation (played here: the epoch and the digest's first eight hex digits, as typed), and
        the node takes it as its sync unit. Returns the envelope."""
        from deploy.baremetal import owner
        cfg = str(self.nodes[name].cfg_path)
        proposal = json.loads(self._as_sync(name, self.OWNER_PROPOSE, {"cfg": cfg}).strip().splitlines()[-1])
        body = proposal["heartbeat"]
        typed = "%d %s" % (body["epoch"], owner.shown(body)[1][:8])
        envelope = owner.owner_sign(proposal, self.manifest, lambda: self.owner_signer(which), lambda text: typed, say=lambda text: None)
        self._as_sync(name, self.OWNER_ACCEPT, {"cfg": cfg, "envelope": envelope})
        return envelope

    def _beaten(self, manifest, owner_recovery=False, timeout=300):
        """#199: with as many counting nodes running as the heartbeat rule's threshold (heartbeat_need: two of three under v4,
        the one node under single-node), each holds the heartbeat their own proposers sign for the new epoch (beat.Proposer
        goes at once when it holds none for it). With fewer, nobody can co-sign it: the node stays without a
        heartbeat for the epoch, as a host does until a human acts, and nothing is done here unless the scenario asked
        for the hand recovery (`owner_recovery`: owner_beat for that node). Never implicit (regalia-kms-3e's read)."""
        from deploy.baremetal import beat
        counting = [n for n in beat.counting_nodes(manifest) if self.running(n)]
        if counting and len(counting) >= heartbeat_need(manifest):     # dx7.10: the rule's threshold (2 under v4, 1 single-node)
            missing = [n for n, held in self.fresh(counting, manifest["epoch"], timeout).items() if not held]
            if missing:
                raise RuntimeError("%s signed no heartbeat for epoch %d; their last beat events: %s" % (", ".join(missing), manifest["epoch"],
                                   json.dumps(self.beat_events(counting))[:3000]))
        elif owner_recovery:
            for name in counting:
                self.owner_beat(name)

    def fresh(self, names=None, epoch=None, timeout=300):
        """#199: wait until each node in `names` (default: every running node) holds a heartbeat for `epoch` (default: the
        current manifest's) that the NODES signed: no owner among its signers (an owner's hand-recovery heartbeat is
        owner_beat's, and says so). Returns {node: whether it does}."""
        from deploy.baremetal import heartbeat
        epoch = self.manifest["epoch"] if epoch is None else epoch
        manifest = self.manifest if self.manifest["epoch"] == epoch else next(
            (entry["manifest"] for entry in reversed(self.chain) if entry["manifest"]["epoch"] == epoch), None)
        names = [n for n in self.nodes if self.running(n)] if names is None else list(names)

        def verified(name):
            if manifest is None or manifest["schema"] not in membership.QUORUM_SCHEMAS:
                return False
            ticket = self._abrmd_ticket(name)         # regalia-q84: not after a tpm2-abrmd restart, before a fresh admission
            if not ticket[1]:
                raise self._abrmd_gated(name, "fresh()")
            with self.tpm_of(name):
                held = self.node(name).freshness().held()
            if not self._abrmd_ticket_holds(name, ticket):   # the read tied to the daemon generation it began in: a restart
                raise self._abrmd_gated(name, "fresh()")     # waited out in tpm_of, or an admission counted only since, discards it (CodeRabbit on #800, Major)
            if held is None:
                return False
            heartbeat.verify(held, manifest)
            # verify checked every signature and the manifest's threshold on this same envelope.
            return all(sig["party"] != membership.OWNER for sig in held["signatures"])

        out = {}
        for name in names:
            got = until(lambda name=name: verified(name), timeout, 2)
            if isinstance(got, RecoveryPending):      # regalia-q84 (F1): False here is the gate's, not the node's: it fails the run
                self.__dict__.setdefault("abrmd_gated_answers", []).append((name, "fresh()"))
                print("e2e3: FAIL fresh() answered for %s while its recovery from a tpm2-abrmd restart was pending: %s" % (name, got), flush=True)
            out[name] = got is True
        return out

    def beat_events(self, names, last=4):
        """{node: its last `last` heartbeat-signing events (beat-propose, the beat-sign answers it gave), from its sync trail}:
        why a node holds no heartbeat, when it holds none."""
        keep = ("event", "outcome", "epoch", "sequence", "subject", "reason")
        return {n: [{k: e.get(k) for k in keep if k in e} for e in self.trail(n)
                    if str(e.get("event", "")).startswith(("beat", "sync-beat", "owner-beat"))][-last:] for n in names}

    def heartbeat_signers(self, name):
        """The parties that signed the heartbeat the node holds (its freshness state, read as root): [] for none."""
        with self.tpm_of(name):
            held = self.node(name).freshness().held()
        return [s.get("party") for s in (held or {}).get("signatures", [])]

    def holds_heartbeat(self, name, epoch):
        """Whether the node holds a heartbeat for `epoch` (its freshness state, read as root)."""
        with self.tpm_of(name):
            held = self.node(name).freshness().held()
        return bool(held) and held["heartbeat"]["epoch"] == epoch

    def advance(self, seed, signer="root", document=None, owner_recovery=False, candidate=None, **states):
        """A new epoch with nodes' states changed ({node: state}), signed by the root or (signer "owner", a restrictive
        change) by the owner alone. A root-signed epoch reaches `seed`, a running node, as an operator gives it one:
        `deploy.baremetal.deliver` run as root (the real command: it commits as regalia-sync through the node's Store and
        republishes, the services running). An owner-signed one is committed into the seed's store with its services
        stopped (a crash: the same boot), and they start again. Nodes whose services are stopped are NOT written to:
        they take the epochs they missed by their own sync when they start (start(), _caught_up). The other running
        nodes are left to pull it from the seed with their real sync (their trails say from whom); the counting nodes
        then sign the epoch's heartbeat themselves (_beaten). Returns (the new manifest, when the seed
        started again). With `document`, the epoch commits to that measurement document (its policy_version). It goes
        into the seed's store with the epoch (deliver's --documents, or put beside the commit), as an operator's
        `measurements install` does on one host; every other node fetches it by sync with the epoch,
        and no node is ever judged by another epoch's document (#332)."""
        current = self.manifest
        nodes = [dict(n, state=states.get(n["node_id"], n["state"])) for n in current["nodes"]]
        manifest = candidate or dict(current, epoch=current["epoch"] + 1, prev_digest=membership.digest(current), nodes=nodes,
                                     issued_at="2026-10-%02dT00:00:00Z" % (1 + current["epoch"]))
        if document is not None and candidate is None:
            manifest["policy_version"] = measurements.version(document)
        if signer == "owner":
            # #199: no revocation key under v4: a restrictive change is the owner's alone (or two nodes', revoke.py)
            envelope = {"manifest": manifest, "signatures": [self.owner_signature(manifest)]}
        elif signer == "root":
            envelope = self.signed(manifest)
        else:
            raise ValueError("signer must be root or owner, not %r" % signer)
        others = [name for name in self.nodes if name != seed and self.running(name)]
        running = [name for name in others if membership.may(manifest, name, "authorize")]   # they pull it from the seed
        services = self.services[seed]
        delivered = signer == "root" and self.running(seed)
        if not delivered:
            self.stop(seed, power=None)
        if document is not None:
            self.document = document
        if not delivered:                             # the seed only: every other node's store is its own sync's
            if document is not None:                  # by digest, beside the documents it holds: nothing is replaced (#332)
                with self.tpm_of(seed):
                    self.node(seed).documents().put(document)
            with self._as_booted(seed):               # its booted system's key: it stopped in the same boot, in its system phase
                with self.tpm_of(seed):
                    self.node(seed).store().commit(envelope)
            sh("chown", "-R", "regalia-sync:regalia-sync", str(self.nodes[seed].state))
        self.chain.append(envelope)
        self.manifest = manifest
        since = time.time()
        if delivered:
            self.deliver(seed, [envelope], [document] if document is not None else [])
        else:
            self.start(seed, services)
        for name in running:
            if not until(lambda: self.held_epoch(name) == manifest["epoch"], 120, 2):
                try:
                    why = self._why_not_taken(name, seed, since)
                except Exception as failure:              # noqa: BLE001 - the diagnostic never hides the failure it explains
                    why = "diagnostic unavailable: %s: %s" % (type(failure).__name__, failure)
                raise RuntimeError("%s did not take epoch %d from %s | %s" % (name, manifest["epoch"], seed, why))
        # #66 B3: neither deliver nor sync moves the anchor; each running node's regalia-esp-advance writes the epoch to its
        # ESP and then anchors it. Checked at every advance, so tier N keeps the anchor's progression (regalia-kms-24)
        for name in [seed] + running:
            if not until(lambda: self.anchored(name) == manifest["epoch"] and self.esp_epoch(name) == manifest["epoch"], 60, 1):
                raise RuntimeError("%s's TPM anchor is at %s and its ESP at %s, not epoch %d: regalia-esp-advance did not follow | %s"
                                   % (name, self.anchored(name), self.esp_epoch(name), manifest["epoch"],
                                      self.journal(name, "esp-watch")[-800:]))
        self._beaten(manifest, owner_recovery)
        return manifest, since

    def deliver(self, name, envelopes, documents):
        """`sudo python3 -Es -m deploy.baremetal.deliver --config … --chain … --documents …` for the running node `name`, as
        an operator gives a node the root's epochs (#199: what `authority accept` did): root reads the files, the node's
        regalia-sync commits them through its Store and republishes. Run here in a transient unit of root's, named
        e2e3-<node>-deliver-<epoch>, that sees /run/systemd as the node's services see it. Returns the command's output."""
        d = self.work / "deliver"
        d.mkdir(mode=0o700, exist_ok=True)
        chain = d / ("chain-%d.json" % envelopes[-1]["manifest"]["epoch"])
        chain.write_text(json.dumps(envelopes))
        args = ["/usr/bin/python3", "-Es", "-m", "deploy.baremetal.deliver", "--config", str(self.nodes[name].cfg_path), "--chain", str(chain)]
        if documents:
            args.append("--documents")
            for i, document in enumerate(documents):
                path = d / ("document-%d-%d.json" % (envelopes[-1]["manifest"]["epoch"], i))
                path.write_text(json.dumps(document))
                args.append(str(path))
        done = self.as_root(name, "deliver-%d" % envelopes[-1]["manifest"]["epoch"], args)
        if done.returncode != 0:
            raise RuntimeError("deliver to %s failed (%d): %s" % (name, done.returncode, (done.stderr or done.stdout).strip()[-600:]))
        return done.stdout

    def as_root(self, name, label, args, input=None, in_ns=False):
        """`args` run as root on node `name`'s host, the way an operator or a root unit runs it there: a transient unit of
        root's, named e2e3-<node>-<label>, with the node's /run/systemd as its services see it (the system-phase PCR key
        and its signatures, bound as properties() binds them: what the node's policy sessions read, and what a read of its
        anchor needs once it is written by policy, #242 B3), the other nodes' directories hidden, and with `in_ns` in the
        node's network namespace. `input` goes to its standard input. Returns the completed process (not checked)."""
        n = self.member(name)
        pcr = n.dir / "pcr"
        props = ["WorkingDirectory=" + str(self.code), "Environment=PYTHONDONTWRITEBYTECODE=1", SIMULATOR_ENV,
                 "BindReadOnlyPaths=%s:%s" % (pcr / "tpm2-pcr-signature.json", "/run/systemd/tpm2-pcr-signature.json"),
                 "BindReadOnlyPaths=%s:%s" % (pcr / "tpm2-pcr-public-key.pem", RUN_PCR_KEY)]
        props += self._state_binds(n)
        props += ["NetworkNamespacePath=/run/netns/" + n.ns] if in_ns else []
        props += ["InaccessiblePaths=" + str(o.dir) for o in self.members() if o is not n]
        props += unit_tpm_properties(n)
        return sh("systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit", self.unit(name, label),
                  *[a for p in props for a in ("-p", p)], *args, check=False,
                  **({"input": input} if input is not None else {"stdin": subprocess.DEVNULL}))

    def journal(self, name, service, lines=40, timeout=None, *, check=False):
        """A bounded tail of a node's unit journal. `timeout` and `check` are for the two failure diagnostics
        (sync_diagnostics and the theft scenario's failure handler): a journalctl that hangs or exits non-zero there
        must end as that node's diagnostics unavailable, never hold the teardown or read as an empty journal. With
        `check` the RuntimeError sh raises quotes the command's stdout and stderr, so such a caller shows its type
        only. Every other caller takes what stdout holds, whatever the exit code."""
        kw = {"timeout": timeout} if timeout is not None else {}
        return sh("journalctl", "-u", self.unit(name, service), "-n", str(lines), "--no-pager", "-o", "cat",
                  check=check, **kw).stdout

    def sync_diagnostics(self, lines=40):
        """regalia-kms-mxx9: what each node's regalia-sync looked like at the run's end, for a run that failed: its
        unit state (a fixed property list, via systemctl show) and a bounded tail of THAT unit's journal, every line
        rendered as a fixed-vocabulary line (render_journal). Nothing here can hold key material — the unit list is
        closed (no environment, command line or arguments) and every journal line is either mapped to a known template
        and re-rendered from it, or withheld and counted. Each node's part is read on its own (one node's subprocess
        failing — a hang that ends as a timeout, or a journalctl that exits non-zero — ends as that node's
        'diagnostics unavailable' and leaves the other nodes' output, so the node that is up is still read). Returns {node: {"state":
        {property: value} or None, "journal": <rendered tail> or the unavailable note}}."""
        def unavailable(error):                      # the type only: an exception's text can hold journal bytes
            return "diagnostics unavailable: %s" % type(error).__name__
        info = {}
        for name in self.nodes:                      # one node's failure keeps the others' output, whatever the failure
            state = None
            try:                                     # the diagnostics never change the verdict: a read that cannot
                state = _sync_unit_state(self.unit(name, "sync"))
            except Exception:                        # noqa: BLE001 - be made leaves that node's state None, and the
                pass                                 # journal still reads (a hang, a missing unit, a failed decode)
            try:
                journal = render_journal(self.journal(name, "sync", lines, timeout=30, check=True))
            except Exception as error:               # noqa: BLE001 - one node's failure never costs the others'
                journal = unavailable(error)
            info[name] = {"state": state, "journal": journal}
        return info

    def _why_not_taken(self, name, seed, since):
        """What a node that did not take an epoch says about it (regalia-kms-24: main's recovery failed with "c did not take
        epoch 2 from b" and nothing else, c's journal holding only systemd's lines): the epoch the seed publishes, whether
        each one's sync runs, and the puller's sync trail since the epoch was given (its pulls, applies and refusals)."""
        def published(n):
            try:
                return membership.load((self.nodes[n].state / node.PUBLISHED).read_bytes(), membership.MAX_CHAIN_BYTES)[-1]["manifest"]["epoch"]
            except (OSError, ValueError, KeyError, IndexError) as error:
                return "unreadable (%s)" % error
        lines = [{k: e.get(k) for k in ("at", "event", "outcome", "peer", "subject", "epoch", "reason") if e.get(k) not in (None, "")}
                 for e in self.trail(name) if e.get("at", 0) >= int(since)]   # whole seconds, as audit_has takes them
        return "%s publishes epoch %s, its sync %s; %s's sync %s, its trail since: %s" % (
            seed, published(seed), "runs" if self.running(seed) else "does NOT run", name,
            "runs" if self.running(name) else "does NOT run", lines[-12:])

    def trail(self, name):
        """The node's sync trail, parsed."""
        path = self.nodes[name].state / "sync-audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]

    # ---- audit completeness (#340) ----

    def _audit_start(self):
        """A one-run CA, the real collector on the host's loopback (mutual TLS), and the shippers' client identity,
        readable by regalia-audit-ship only (its user, from the shipped sysusers file)."""
        sh("systemd-sysusers", str(ROOT / "deploy" / "baremetal" / "units" / "regalia-audit-ship.sysusers.conf"))
        for binary in ("regalia-audit-ship", "regalia-audit-collector"):
            if not os.access(self.audit_bin / binary, os.X_OK):
                raise RuntimeError("audit=True needs REGALIA_AUDIT_BIN naming a directory with %s" % binary)
        d = self.audit_dir = self.work / "audit"
        d.mkdir(mode=0o711)                        # 0711: the regalia-audit-ship user reaches its binary and head files through it, and reads only in them
        os.chmod(d, 0o711)                         # whatever the umask: a mkdir's mode takes the process's, and a 0027 one would make it 0710
        # the binaries as a host installs them: root's, 0755, where the shipper's user can reach them. Built under a
        # runner's home (0750), regalia-audit-ship could not even execute its own binary (#355's CI: status 203/EXEC)
        bin_dir = d / "bin"
        bin_dir.mkdir(mode=0o755)
        os.chmod(bin_dir, 0o755)                   # whatever the umask: the shipper executes its binary from here by the other's bits
        for binary in ("regalia-audit-ship", "regalia-audit-collector"):
            shutil.copy(self.audit_bin / binary, bin_dir / binary)
            os.chmod(bin_dir / binary, 0o755)
        self.audit_bin = bin_dir

        def issue(name, extensions):
            # P-256: the fixture's one-day sample collector and shipper certificates, as the CA below
            sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(d / (name + ".key")),
               "-out", str(d / (name + ".csr")), "-subj", "/CN=" + name)
            (d / (name + ".ext")).write_text(extensions)
            sh("openssl", "x509", "-req", "-in", str(d / (name + ".csr")), "-CA", str(d / "ca.pem"), "-CAkey", str(d / "ca.key"),
               "-CAcreateserial", "-days", "1", "-out", str(d / (name + ".pem")), "-extfile", str(d / (name + ".ext")))
        # P-256: the fixture's one-day sample audit CA
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(d / "ca.key"),
           "-out", str(d / "ca.pem"), "-subj", "/CN=e2e3-audit-ca", "-days", "1",
           "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        issue("collector", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        issue("shipper", "extendedKeyUsage=clientAuth\n")
        ship = d / "ship"                             # as AUDIT-COLLECTOR.md lays out /etc/regalia/audit-ship: 0755 root's, so the non-root prune units reach it
        ship.mkdir(mode=0o755)
        os.chmod(ship, 0o755)                      # whatever the umask: the non-root prune units pass it by the other's x to read the certificate
        shutil.chown(ship, "root", "root")
        for source, target, mode in (("shipper.pem", "client.crt", 0o644), ("shipper.key", "client.key", 0o640), ("ca.pem", "collector-ca.pem", 0o644)):
            shutil.copy(d / source, ship / target)
            shutil.chown(ship / target, "root", "regalia-audit-ship")
            os.chmod(ship / target, mode)
        heads = d / "heads"                           # as its StateDirectory: the shipper's own
        heads.mkdir(mode=0o700)
        shutil.chown(heads, "regalia-audit-ship", "regalia-audit-ship")
        # the receipt key, as the collector holds it on a host (PKCS#8 Ed25519, 0600): receipts are signed, as on a real
        # collector, and audit_complete checks each stream's head receipt against it (regalia-kms-48 on #355)
        sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", str(d / "receipt.key"))
        os.chmod(d / "receipt.key", 0o600)
        sh("openssl", "pkey", "-in", str(d / "receipt.key"), "-pubout", "-out", str(d / "receipt.pub"))
        self.collector_state = d / "collector"
        sh("systemd-run", "--unit", COLLECTOR_UNIT, "--collect", str(self.audit_bin / "regalia-audit-collector"), "-state", str(self.collector_state),
           "-listen", "127.0.0.1:%d" % COLLECTOR_PORT, "-tls-cert", str(d / "collector.pem"), "-tls-key", str(d / "collector.key"),
           "-client-ca", str(d / "ca.pem"), "-receipt-key", str(d / "receipt.key"))
        if not until(lambda: sh("systemctl", "is-active", COLLECTOR_UNIT, check=False).stdout.strip() == "active", 20, 0.5):
            raise RuntimeError("the audit collector did not start")

    @staticmethod
    def _admission_log_dir(n):
        """The admission trail's directory as regalia.tmpfiles.conf makes /var/log/regalia-admission on a host (#349):
        regalia-admission's, read through regalia-audit-admission, 0750."""
        sh("chown", "regalia-admission:regalia-audit-admission", str(n.admission_log))
        os.chmod(n.admission_log, 0o750)

    def _trail_path(self, name, trail):
        if trail in self.tool_trails.get(name, {}):
            return self.tool_trails[name][trail]
        n = self.nodes[name]
        return {"sync": n.state / "sync-audit.jsonl", "admission": n.admission_log / "audit.jsonl",
                "esp-advances": n.log / "esp-advances.jsonl"}[trail]

    def _node_trails(self, name):
        """The trails shipped for the node: its own (AUDIT_TRAILS), then any operator tool's a scenario added."""
        return [t for t, _, _ in AUDIT_TRAILS] + sorted(self.tool_trails.get(name, {}))

    def ship_tool_trail(self, name, trail):
        """The path where the scenario runs operator tool `trail` (trails.TRAILS, read by the tools' group regalia-audit:
        reanchor, survivor, ...) for node `name`, now shipped and judged with the node's own trails: its own stream
        e2e3-<node>.<trail>, its shipper in that group only, as regalia-audit-ship@<trail> on a host. In the node's log
        directory of its own, <node>/tools: the node's /var/log/regalia. #340: an operator's decision on a node reaches the
        collector too. On a host the tool writes under trails.TOOL_DIR, and trails.append itself gives that directory
        root:regalia-audit 2750 and every trail the group on each append (_tool_dir, _readable_by_its_shipper;
        tests/test_baremetal_trails.py, e2e/audit-ship-systemd.py). Here the directory is outside TOOL_DIR, so the fixture
        gives it that group (_trail_groups), and each trail too. Not the node's log directory: that is the ESP advance's,
        which a shipper in regalia-audit cannot enter (#588's first CI run: "open .../b/log: permission denied")."""
        if trail not in trails.TRAILS or trails.TRAILS[trail][3] != trails.TOOL_GROUP:
            raise ValueError("ship_tool_trail(%r): not an operator tool's trail in trails.TRAILS" % trail)
        tools = self.nodes[name].dir / "tools"
        tools.mkdir(mode=0o700, exist_ok=True)                  # root's and private until _trail_groups opens it to the group
        path = tools / ("%s.jsonl" % trail)
        self.tool_trails.setdefault(name, {})[trail] = path
        return path

    @staticmethod
    def _trail_group(trail):
        return trails.TOOL_GROUP if trails.TRAILS.get(trail, (None,) * 4)[3] == trails.TOOL_GROUP else "regalia-audit-" + trail

    def _trail_groups(self, name):
        """Each of the node's trails (and its rotated archives) back in its reader group, 0640, as its writer keeps it on a
        host (trails.py, #286). This fixture's `chown -R <service>:<service>` of a node's directories, made where a unit's
        StateDirectory= would make the owner, also resets the GROUP, which no host does: the shipper, in the trail's
        reader group only, could then read nothing (the first CI run of #355 shipped no line at all)."""
        for trail in self._node_trails(name):
            path = self._trail_path(name, trail)
            if trail in self.tool_trails.get(name, {}):         # its directory as TOOL_DIR is on a host: root:regalia-audit 2750
                shutil.chown(path.parent, group=trails.TOOL_GROUP)
                os.chmod(path.parent, 0o2750)
            for f in [path] + sorted(path.parent.glob(path.name + ".*")):
                if f.is_file() and not f.is_symlink():
                    shutil.chown(f, group=self._trail_group(trail))
                    os.chmod(f, 0o640)

    def _ship_start(self, name):
        """regalia-audit-ship for each of the node's own trails, with regalia-audit-ship@<trail>'s identity: its own user, the
        trail's reader group and nothing else (the shipped drop-ins, #286), no capability, a read-only system but for its
        head files; one stream per node, e2e3-<node>.<trail>. It restarts as that unit does: not after exit 3, a trail that
        no longer holds what was committed. (Not its whole sandbox, nor its metrics file: e2e/audit-ship-systemd.py runs
        the shipped unit itself.)"""
        d = self.audit_dir
        restart = [word for setting in self.restarts("audit-ship@").items() for word in ("-p", "%s=%s" % setting)]
        self._trail_groups(name)
        for trail in self._node_trails(name):
            unit = self.unit(name, "ship-" + trail)
            if sh("systemctl", "is-active", unit, check=False).stdout.strip() == "active":
                continue
            sh("systemctl", "stop", unit, check=False)     # one that failed and waits out its RestartSec= is started now
            sh("systemctl", "reset-failed", unit, check=False)
            sh("systemd-run", "--unit", unit, "--collect", "-p", "User=regalia-audit-ship", "-p", "SupplementaryGroups=" + self._trail_group(trail),
               *restart, "-p", "CapabilityBoundingSet=", "-p", "NoNewPrivileges=yes", "-p", "ProtectSystem=strict",
               "-p", "ReadWritePaths=%s" % (d / "heads"),
               str(self.audit_bin / "regalia-audit-ship"), "-trail", trail, "-path", str(self._trail_path(name, trail)),
               "-collector", "https://127.0.0.1:%d" % COLLECTOR_PORT, "-site", "e2e3-" + name,
               "-tls-cert", str(d / "ship" / "client.crt"), "-tls-key", str(d / "ship" / "client.key"),
               "-server-ca", str(d / "ship" / "collector-ca.pem"), "-head", str(d / "heads" / ("%s-%s.head.json" % (name, trail))),
               "-interval", "1s")

    def audit_stream(self, name, trail):
        """The collector's committed events for the node's trail (its stream e2e3-<node>.<trail>), in order."""
        found = list((self.collector_state / "streams").glob("*/site-e2e3-%s.%s.jsonl" % (name, trail)))
        if len(found) != 1:
            return []
        return [json.loads(line) for line in found[0].read_text().splitlines() if line.strip()]

    def _trail_lines(self, name, trail):
        """The node's trail as it is now, line for line: audit_complete's read, a method so the receipt's fresh read
        re-reads it the same way."""
        path = self._trail_path(name, trail)
        return path.read_bytes().splitlines(keepends=True) if path.exists() else []

    def _head_text(self, name, trail):
        """The shipper's head file for the node's trail, as cmd/regalia-audit-ship's writeHead writes it: a method so
        the receipt's read of it is one read the scenario may record (the order the fix stands on: the head file is
        read BEFORE the collector's stream is re-read)."""
        return (self.audit_dir / "heads" / ("%s-%s.head.json" % (name, trail))).read_text()

    def _event_problem(self, i, line, event, previous):
        """What is wrong with the collector's event i against the trail's line: its position (i+1), its chain to
        `previous` (GENESIS for the first), the line it names by its SHA-256, and a DENY held as anything else. None
        when it is the line. One copy for every read of a stream: the check's first read and the receipt's fresh one."""
        detail = event.get("detail") or {}
        # the type as well: Python's == folds true into 1 and 1.0 into 1, so an event holding its sequence as true
        # (or 1.0) would == the integer the position names, although it is another JSON value
        if type(event.get("sequence")) is not int or event.get("sequence") != i + 1:
            return "event %d carries sequence %r" % (i, event.get("sequence"))
        if event.get("previous_hash") != previous:
            return "event %d does not chain to %s" % (i, "the one before" if i else "genesis")
        if detail.get("line_sha256") != hashlib.sha256(line).hexdigest():
            return "line %d: the collector holds another line" % i
        if json.loads(line).get("outcome") == "DENY" and event.get("decision") != "deny":
            return "line %d is a DENY the collector holds as %r" % (i, event.get("decision"))
        return None

    GENESIS = "sha256:" + "0" * 64            # internal/audit: the previous hash of a stream's first event

    def receipt(self, name, trail, sequence):
        """The collector's signed receipt for position `sequence` of the node's stream, asked as its shipper asks: over
        mutual TLS with the shipper's certificate, for its own stream (X-Regalia-Site)."""
        import ssl
        import urllib.parse
        import urllib.request
        if type(sequence) is not int or sequence < 0:
            raise ValueError("a receipt's sequence is a non-negative int, not %r" % (sequence,))
        url = "https://127.0.0.1:%d/v1/receipt?sequence=%d" % (COLLECTOR_PORT, sequence)
        parts = urllib.parse.urlsplit(url)        # only the local collector, over https: never another scheme, host or path
        if (parts.scheme, parts.hostname, parts.port, parts.path) != ("https", "127.0.0.1", COLLECTOR_PORT, "/v1/receipt"):
            raise ValueError("refusing to fetch a receipt from %r: not the local collector" % url)
        d = self.audit_dir
        context = ssl.create_default_context(cafile=str(d / "ca.pem"))
        context.load_cert_chain(str(d / "shipper.pem"), str(d / "shipper.key"))
        request = urllib.request.Request(url, headers={"X-Regalia-Site": "e2e3-%s.%s" % (name, trail)})
        with urllib.request.urlopen(request, context=context, timeout=10) as answer:
            return json.loads(answer.read())

    def _line_chain(self, lines):
        """The running digest the collector signs into its receipts: over the trail's lines, each by its SHA-256
        (newline included), the first from all zeros (internal/audit's LineChain over LineChainStart)."""
        chain = "0" * 64
        for line in lines:
            chain = hashlib.sha256(bytes.fromhex(chain) + hashlib.sha256(line).digest()).hexdigest()
        return chain

    def _receipt_check(self, name, trail, got, position, line, event, chain, signature_problem):
        """What is wrong with the collector's receipt `got` at `position`, or None: its signature (Ed25519 over
        internal/audit.ReceiptPreimage, under the receipt key), and what it names: the position, the collector's event
        there, the trail's line by its SHA-256, and the running line chain up to there. `signature_problem` is the
        message when the signature fails, so each use keeps its own words."""
        import ssl
        from cryptography.hazmat.primitives import serialization
        from cryptography.exceptions import InvalidSignature
        identity = hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.audit_dir / "shipper.pem").read_text())).hexdigest()
        preimage = "\n".join(["regalia.collector.receipt/v1", identity, "e2e3-%s.%s" % (name, trail), str(got.get("sequence")),
                              got.get("event_hash", ""), got.get("line_sha256", ""), got.get("line_chain", "")]).encode()
        key = serialization.load_pem_public_key((self.audit_dir / "receipt.pub").read_bytes())
        try:
            key.verify(bytes.fromhex(got.get("signature", "")), preimage)
        except (InvalidSignature, ValueError):
            return signature_problem
        want = (position, event.get("hash"), hashlib.sha256(line).hexdigest(), chain)
        if (got.get("sequence"), got.get("event_hash"), got.get("line_sha256"), got.get("line_chain")) != want:
            return "the receipt at %d names %r, not %r" % (position, got, want)
        return None

    def _receipt_problem(self, name, trail, lines, stream):
        """What is wrong at position len(lines) of the node's stream (the SNAPSHOT's end, audit_complete) as its receipt
        states it, or None: the signature (Ed25519 over internal/audit.ReceiptPreimage, with the receipt key) and what it
        names, the collector's event there, the snapshot's last line and the running line chain over the snapshot,
        recomputed here; and the shipper's head file, naming at least that many lines committed (it goes on shipping).
        A head ahead of the stream we were given is either a real gap, or the shipper's own commit landing between our
        two reads (regalia-kms-7co: the shipper ships on its own clock, and its head file follows its commit): it is
        judged against a FRESH re-read of the collector's stream, taken AFTER the head file — the only reading the head
        may lawfully outgrow, because the shipper writes its head only after the collector has committed the line
        (cmd/regalia-audit-ship's writeHead counts the last event the collector accepted). The lines the fresh read
        holds new are judged like the others, and the head's position must carry the collector's signature, as the
        snapshot's end does. The fresh read is the first read's continuation: one that no longer begins with it is a
        collector that rewrote its committed stream between the reads, not one that grew it."""
        n = len(lines)
        try:
            got = self.receipt(name, trail, n)
        except OSError as failure:
            return "no receipt for the head (%s)" % failure
        problem = self._receipt_check(name, trail, got, n, lines[-1], stream[n - 1], self._line_chain(lines),
                                      "the head receipt's signature does not verify under the receipt key")
        if problem:
            return problem
        try:
            head = json.loads(self._head_text(name, trail))
        except (OSError, ValueError) as failure:
            return "the shipper's head file cannot be read (%s)" % failure
        # type, not isinstance: isinstance(True, int) is True in Python, so a head file holding "committed": true
        # would pass the type check and be judged as the integer 1
        if type(head.get("committed")) is not int or head["committed"] < n:
            # the head below the snapshot: the shipper claims fewer commits than the collector has signed for; a fresh
            # re-read would only grow the stream and cannot save it, so it fails as read.
            return "the shipper's head file says %r committed: below the snapshot's %d" % (head.get("committed"), n)
        if head["committed"] > len(stream):
            # the head ahead of the stream we were given: re-read the stream AFTER the head file, and the head must sit
            # between the snapshot and THAT read. Only here is a re-read needed: with the head at or below the first
            # read, it already is, and any later, larger read of the same append-only stream only widens the room.
            first, stream = stream, self.audit_stream(name, trail)   # the fresh read, taken AFTER the head file
            # the fresh read is the first read's continuation (one collector, one append-only stream): a fresh read that
            # no longer begins with it is a collector that rewrote its committed stream between the reads, not one that
            # grew it — and every new event below is judged against the earlier ones, so the prefix must stand as held.
            # by canonical JSON, not ==: Python's == folds true into 1 and 1.0 into 1, so a prefix holding an integer
            # field as true (or 1.0) would == the one it rewrote, although it is another line of the stream
            if [json.dumps(event, sort_keys=True, separators=(",", ":")) for event in stream[:len(first)]] != \
               [json.dumps(event, sort_keys=True, separators=(",", ":")) for event in first]:
                return "the collector's fresh read no longer begins with the %d events it held: it was rewritten" % len(first)
            before = len(first)                       # the first read's length: the new events are at and after it
            if head["committed"] > len(stream):
                return "the shipper's head file says %r committed: not between the snapshot's %d and the collector's fresh read of %d" % (
                    head.get("committed"), n, len(stream))
            # the lines the fresh stream holds past the first read are judged like the others: position, chain to the one
            # before, the line it names by its SHA-256, each DENY a deny. Never skipped. Against the TRAIL AS IT IS NOW,
            # as problems() judges with its own re-read: the snapshot may lawfully sit behind the collector.
            trail_now = self._trail_lines(name, trail)
            if len(stream) > len(trail_now):
                return "the collector holds %d events, the trail only %d lines" % (len(stream), len(trail_now))
            for i in range(before, len(stream)):
                problem = self._event_problem(i, trail_now[i], stream[i], stream[i - 1].get("hash") if i else self.GENESIS)
                if problem:
                    return problem
            # the head claims a commit past the first read (it is past it: head > len(first) = before): the collector
            # must have signed for it, as it signed for the snapshot's end — a head the collector would not sign for is a
            # gap, not a race.
            try:
                got = self.receipt(name, trail, head["committed"])
            except OSError as failure:
                return "no receipt for the head (%s)" % failure
            return self._receipt_check(name, trail, got, head["committed"], trail_now[head["committed"] - 1],
                                       stream[head["committed"] - 1], self._line_chain(trail_now[:head["committed"]]),
                                       "the head receipt at %d does not verify under the receipt key" % head["committed"])
        return None

    def audit_complete(self, timeout=180, trails=None):
        """{(node, trail): what is wrong} for every node trail (sync, admission, esp-advances) the collector does not hold, line for
        line, UP TO A SNAPSHOT of the trail taken when this is called. The trails go on growing while it waits (the
        services run): judged against the trail as re-read at each look, a line written after the shipper's last pass
        failed it (regalia-kms#409, d9: 400 trail lines, 399 in the collector). So the snapshot, taken first, is the
        point of judgement, and the collector must hold AT LEAST it:
          - a trail must have been written (an empty one is not complete);
          - the trail as it is now still begins with the snapshot (append-only);
          - every event the collector holds (the snapshot's and any after it) is the trail's line at its position: event i
            at sequence i+1, the first chained to genesis and each to the one before, naming its line by its SHA-256
            (newline included), each DENY still a deny;
          - at the snapshot's end, the signed receipt and the shipper's head file say so.
        Empty when complete. Waits up to `timeout` for the shippers' passes. A node stopped by the scenario ships what its
        trail holds once it runs again: its shippers are started here. `trails` (names in AUDIT_TRAILS) judges only those,
        for a scenario that runs no service writing the others (three-node-netns runs no admission): every trail it names
        must still have been written."""
        known = [t for t, _, _ in AUDIT_TRAILS]
        trails = None if trails is None else tuple(trails)       # read once: an iterator would be spent by the check below
        if trails is not None and (not trails or set(trails) - set(known)):
            raise ValueError("audit_complete(trails=%r): each must be one of %s" % (trails, ", ".join(known)))
        judged = [t for t in known if trails is None or t in trails]
        # each node's operator-tool trails (ship_tool_trail) are judged with its own, always: a scenario that ships one did so
        # to hold it, and one it names but never ran leaves "the trail was never written"
        per_node = {name: judged + sorted(self.tool_trails.get(name, {})) for name in self.nodes}
        for name in self.nodes:
            self._ship_start(name)

        snapshot = {(name, trail): self._trail_lines(name, trail) for name in self.nodes for trail in per_node[name]}

        def problems(receipts=False):
            wrong = {}
            for name in self.nodes:
                for trail in per_node[name]:
                    lines = snapshot[(name, trail)]
                    if not lines:
                        wrong[(name, trail)] = "the trail was never written"
                        continue
                    stream = self.audit_stream(name, trail)
                    now = self._trail_lines(name, trail)
                    if now[:len(lines)] != lines:
                        wrong[(name, trail)] = "the trail no longer begins with the %d lines it held: it was rewritten" % len(lines)
                        continue
                    if len(stream) < len(lines):
                        said = self.journal(name, "ship-" + trail, 3).strip().replace("\n", " | ")
                        wrong[(name, trail)] = "%d trail lines, %d in the collector (its shipper: %s)" % (len(lines), len(stream), said[-300:])
                        continue
                    if len(stream) > len(now):
                        wrong[(name, trail)] = "the collector holds %d events, the trail only %d lines" % (len(stream), len(now))
                        continue
                    problem = None
                    for i, (line, event) in enumerate(zip(now, stream)):
                        problem = self._event_problem(i, line, event, stream[i - 1].get("hash") if i else self.GENESIS)
                        if problem:
                            break
                    if problem:
                        wrong[(name, trail)] = problem
                    else:
                        if receipts:
                            problem = self._receipt_problem(name, trail, lines, stream)
                            if problem:
                                wrong[(name, trail)] = problem
            return wrong
        until(lambda: not problems(), timeout, 2)
        until(lambda: not problems(receipts=True), 30, 2)      # the shipper's head file follows its next pass
        return problems(receipts=True)

    def moved_by_sync(self, name, since, epoch):
        """The peer whose sync round moved `name` to `epoch`, from its collector stream since `since`; None if none did
        (regalia-kms-1e and 3e on #370 and #393; one copy for every scenario).

        A sync-apply event is filed under the manifest held when its round BEGAN (sync.Client.pull), and a pull goes round
        after round on ONE source until it has nothing more: the round that moved the node is the LAST sync-apply before
        the node's first pull event under `epoch` (that round's sync-heartbeat, or the next round's sync-apply), filed
        under the epoch before and from the same peer. Not merely the last ALLOW: every pull that received nothing is an
        ALLOW under the old epoch too, and must not stand in for the move. A round refused after it had moved the
        membership counts only when it says so ("had moved from epoch N-1 to N"), and the answer says it was refused."""
        moved = moving_line(self.audit_has(name, "sync", since=since), epoch)
        if moved is None:
            return None
        if moved.get("outcome") == "ALLOW":
            return moved.get("peer")
        return "%s (refused after it moved)" % moved.get("peer")

    def moved_line(self, name, since, epoch):
        """The sync-apply line itself whose round moved `name` to `epoch` (moving_line, from its collector stream since
        `since`), or None: its `seq` is the exact point from which the node held `epoch` (b9 on #577)."""
        return moving_line(self.audit_has(name, "sync", since=since), epoch)

    def audit_has(self, name, trail, since=0, **fields):
        """The node's trail lines that its COLLECTOR stream holds (line i taken from the trail only where it hashes to
        what event i names: what the collector committed is that line, nothing read from free text), whose fields include
        `fields` (a value that is a callable is a predicate), at or after `since` (their "at").

        A TRAIL'S "at" IS WHOLE SECONDS (node.Trail: int(now())), and `since` is usually a time.time(): a line written in
        the same second as `since` was taken has an "at" BELOW it. So `since` is taken to its second: never a line
        missed for that (rolling-threenode's step 9 failed so, now and then: regalia-kms-24, after #370)."""
        path = self._trail_path(name, trail)
        lines = path.read_bytes().splitlines(keepends=True) if path.exists() else []
        out = []
        for line, event in zip(lines, self.audit_stream(name, trail)):
            if (event.get("detail") or {}).get("line_sha256") != hashlib.sha256(line).hexdigest():
                break                                  # from here on the collector holds another line: nothing is taken
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if not isinstance(value, dict) or value.get("at", 0) < int(since):
                continue
            if all(v(value.get(k)) if callable(v) else value.get(k) == v for k, v in fields.items()):
                out.append(value)
        return out

    def close(self):
        self.stop_threads = True
        watcher = self.__dict__.get("_abrmd_watcher")
        if watcher is not None:                       # regalia-q84: no restart while the nodes are stopped below
            watcher.join(ABRMD_READY_S + 15)
        for name in list(self.__dict__.get("_abrmd_pending", {})):
            self.recovery_pending(name)               # a last look, while its admission files are as its services left them
        held, by = getattr(self, "tpm_longest_hold", (0.0, None))
        # MEASURED: how long this process ever held tpm_of's lock at once (its TPM calls are serialised by it, the services'
        # are not): a long one would serialise what a scenario means to run at once (TEAMLEAD-grafana)
        print("e2e3: this process's longest TPM call held tpm_of %.2f s (node %s)" % (held, by), flush=True)
        for n in self.members():
            self.stop(n.name, power=None)
        if self.audit:
            sh("systemctl", "stop", COLLECTOR_UNIT, check=False)
            sh("systemctl", "reset-failed", COLLECTOR_UNIT, check=False)
        for n in self.members():
            self._abrmd_down(n, bus=True)             # before its TPM, as power_cycle stops it
            try:
                pid = int((n.dir / "tpm.pid").read_text())
                os.kill(pid, 15)
                until(lambda: not os.path.exists("/proc/%d" % pid), 10, 0.2)      # gone before its state is removed
            except (OSError, ValueError):
                pass
            sh("ip", "netns", "del", n.ns, check=False)
        for proc in self.__dict__.get("_abrmd_unreaped", []):   # a rejected replacement whose exit was never confirmed
            with contextlib.suppress(OSError):
                proc.kill()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                print("e2e3: a rejected tpm2-abrmd replacement (pid %s) outlived SIGKILL at close" % getattr(proc, "pid", None), flush=True)
        for _, catch in self.__dict__.get("_abrmd_catches", []):          # regalia-kms-2xa2: no broker's directory outlives it
            if catch.dir is not None:
                shutil.rmtree(catch.dir, ignore_errors=True)
        # regalia-zga: the scripts remove the work directory after this; in CI each node's swtpm log is kept first
        try:
            tpmdiag.keep({"%s/%s" % (n.name, log): str(n.dir / log) for n in self.members() for log in KEPT_LOGS},
                         self.work.name)
        except (OSError, RuntimeError) as error:      # regalia-kms-257p: a refusal or a failed keep is said on stderr and
            print("evidence not kept: %s" % error, file=sys.stderr, flush=True)   # never stops the teardown or hides the report
        if self.__dict__.get("abrmd_evidence"):       # regalia-q84 (F2): a recorded death keeps those logs on a green run too,
            try:                                     # on its own (regalia-kms-257p): a failed log keep must not skip the
                tpmdiag.keep_deaths(self.abrmd_evidence, self.work.name)           # marker, which is written where the log read may not reach
            except (OSError, RuntimeError) as error:
                print("evidence not kept: %s" % error, file=sys.stderr, flush=True)
        if self.single:
            self.owner.in_ns("ip", "link", "del", "wg-boot", check=False)
            sh("ip", "netns", "del", self.owner.ns, check=False)
        sh("ip", "netns", "del", SWITCH, check=False)
        for loop in self.loops.values():
            sh("losetup", "-d", loop, check=False)
        self.abrmd_report()                           # regalia-q84: last, once everything is cleaned up; raises when given up
