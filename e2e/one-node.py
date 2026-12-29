#!/usr/bin/env python3
"""regalia-kms-dx7.10 (docs/design/single-node.md 8): ONE KMS node as a supported topology, end to end, on the fixture of the
three-node scenarios (e2e/lib/threenode.py) under Cluster(topology="single-node"): node a in its own namespace with its own
software TPM, its real services, a real LUKS2 volume, and the owner's machine beside it on the switch as its one unlock peer;
and the REAL regalia-kms daemon (SoftHSM token) judging a's admission against a's published chain.

    REGALIA_UNLOCK_BIN=<built cmd/regalia-unlock> REGALIA_AUDIT_BIN=<dir with regalia-audit-ship, regalia-audit-collector> \
    REGALIA_KMS_BIN=<built cmd/regalia-kms, -tags piv> REGALIA_ETCD_BIN=<etcd 3.6> REGALIA_ETCDCTL_BIN=<etcdctl 3.6> \
        sudo --preserve-env=RUNNER_ENVIRONMENT,REGALIA_UNLOCK_BIN,REGALIA_AUDIT_BIN,REGALIA_KMS_BIN,REGALIA_ETCD_BIN,REGALIA_ETCDCTL_BIN \
        python3 -Es e2e/one-node.py

IT CHANGES THE MACHINE (namespaces, interfaces, loop devices, dm-crypt mappings, transient units), so it runs only on a
GitHub-hosted runner, or on a throwaway host whose /etc/machine-id is in REGALIA_THREE_NODE_HOST_OK.

  1  genesis (dx7.2): epoch 1 of schema v5, topology single-node, made by manifest.propose_genesis with the signer rules from
     the topology (a alone heartbeats and activates, the owner alone revokes) and the owner's WireGuard key pinned (dx7.6);
     the shipped limits text printed verbatim and the acknowledgement phrase typed; another phrase refused; a holds the chain
  2  owner-assisted unlock (dx7.5) on swtpm + LUKS2: one owner path beside the recovery keyslot, its contribution written
     nowhere on the node; with no owner answering the disk stays locked although the TPM releases its half; the owner's
     machine answering over the boot tunnel (owner.serve_unlock, its key on SoftHSM): the real pre-root client opens the volume
     through the owner's keyslot, and the owner says it SENT a signed response
  3  self-lease serving (dx7.3), from what the product alone writes (regalia-kms-2kmi): before enrolment's etcd step etcd is
     skipped and a's admission refuses, naming applied.json; the real daemon with no etcd changes nothing; enrolment's own step
     (enrol.enrol_etcd) writes the four files, etcd.conf.yml last, and the shipped regalia-etcd.service starts on them; a daemon
     outside etcd's client group still gets no lease. Then the daemon as shipped: a's admission holds a lease a issued itself, in
     mode single; the daemon is ready, signs (the signature verifies under the token's key), returns the same signature on an
     identical retry (200) with one release record and no second sign or journal spend, refuses the same nonce with different
     bytes (409) with the same counters unchanged, and still refuses it after a restart (the spend is state, on disk, not memory).
     THE PROOF OF ORIGIN, each its own check:
     what applied.json and session-key.json say is held to the live daemon and to etcd, and the peer files to the journal
  4  a refused survivor authorization (dx7.3): the owner's tool refuses to make one for the single-node chain, by name; one
     made by hand is refused by survivor.verify_authorization; admission refuses recovery when the lease runs out, then
     returns to mode single and signs when renewal resumes
  5  a planned-outage update (dx7.8, docs/design/single-node.md 4.6): epoch 2 approves NEXT beside CURRENT (the root's,
     delivered to a); `update apply` WITHOUT --planned-outage is refused by name on the update trail and nothing is armed
     or rebooted; with it, may_reboot answers {authorizers [], seconds None, planned_outage True} and apply records its
     ALLOW, arms BootNext and asks for the reboot (the firmware stood in: no EFI variables on a runner, as the UKI is
     stood in by PCR 11); a reboots onto NEXT, the owner's machine unlocks it, and it serves again (a self-lease, the
     daemon signs); `rollout retire-ready --state owner=` refuses on the owner's unlock alone (an initrd is not a boot),
     then owner.py attest-booted --nonce, the node's `update quote-for-owner` over it and attest-booted --evidence record
     the boot, and retire-ready says YES on the owner's state
  6  the owner-chain re-anchor (dx7.7, docs/design/single-node.md 4.7): a's services stopped, its store rolled back below
     its TPM anchor (ROLLBACK); owner.py sign-recovery makes the owner's v2 recover statement over the owner's chain, the
     audit collector witnessing a's sync stream (its export and signed receipt); `recover apply --owner-chain
     --owner-statement` restores it, typed at a's console; a's heartbeat counter undefined in its TPM, the owner's v2
     recount statement (the collector's beat-propose sequence) and `recount --owner-statement` define it again at a
     floor at or above that sequence; a serves again (a self-lease, the daemon signs)
  7  owner revocation (dx7.4): the owner's revocation of a (owner.py sign-manifest, revoke.py import on a) is refused at
     import without the typed shutdown phrase, and committed with it (the phrase in a's sync trail); within ONE lease
     (lease.MAX_LIFETIME) the daemon refuses to sign and a's admission stops serving, its own lease refused naming the state
  8  #340: every line of a's sync, admission and ESP-advance trail, and of its update and recount trails, is in the audit
     collector, and the shutdown's commit is in a's sync stream; and no step tried to write a file only the product writes

WHAT STILL STANDS IN FOR A HOST (regalia-kms-2kmi: the list, so that a green run is not read as more than it is):
  * `enrol commit` is not run: the fixture lays down its trust anchors, and this test calls its etcd step, the same function.
    That commit calls it, last, is tests/test_baremetal_single_node_enrol.py's;
  * the peer key is sealed to the machine's key alone (--with-key=host): PID 1 cannot use a node's software TPM. The TPM recipe is
    tests/test_baremetal_enrol_etcd.py's, on a stand-in for systemd-creds; no test here opens a TPM-sealed key at a boot;
  * regalia-etcd.service is the shipped file, whole, with one drop-in: etcd's path, the node's files bound where a host has
    them, its namespace, and its condition on the node's own file. The binary is upstream's, not the image's build;
  * regalia-kms.service is a transient unit of that name with the shipped unit's user, groups, umask, runtime directories and
    memory lock; not the rest of its sandbox, its drop-ins' firewall and AppArmor, or its sealed PIN;
  * the daemon's configuration is this test's, and so is its audit collector, on certificates made for the run; the three
    operational-state settings are the shipped example's;
  * no step restarts etcd under a serving daemon: step 5, the only one that restarts etcd, stops the daemon first. Two Go tests
    cover such a restart: TestAQuietRealEtcdIsConfirmed (internal/opstate/etcd_test.go: a real etcd, killed and started again)
    and TestAWatchThatStopsAnsweringIsListedAgain (internal/opstate/quiet_test.go: a watch that goes unanswered);
  * the token is SoftHSM, the TPM swtpm, authenticated time the fixture's, and a reboot stops the units and empties the node's
    /run (and etcd's), the machine staying up.
"""
import base64
import configparser
import contextlib
import datetime
import errno
import hashlib
import http.client
import io
import json
import os
import pathlib
import pty
import pwd
import re
import select
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "lib"))
import threenode                                     # noqa: E402
from threenode import sh, until                      # noqa: E402
import product_files                                  # noqa: E402
from deploy.baremetal import admission, lease, measurements, membership, node, owner, ownerunlock, recover, revoke, rollout   # noqa: E402
from deploy.baremetal import enrol, etcdconf, signkey, survivor, unlock   # noqa: E402
from deploy.baremetal import manifest as manifest_tool   # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]

passed, failed = 0, 0
# a fixture that writes one of the product's files is refused where it stands; main() turns it on (regalia-kms-2kmi)
GUARD = product_files.Guard(getattr(enrol, "enrol_etcd", None))
SERVICES = ("sync", "wg-apply", "admission")
OBJECT, SITE, DEVICE, PRINCIPAL = "e2e1-signing-key", "e2e1-site", "softhsm-e2e1", "spiffe://regalia/workload/e2e1"
PORT, SINK = 18463, 18464                           # the daemon, and its own audit collector (the nodes' is COLLECTOR_PORT)
SOFTHSM = threenode.SOFTHSM
ADMISSION_USER = "regalia-admission"
NEXT = "image-2"                                    # the image the planned-outage update moves a onto (step 5)
ROOT_KEY = threenode.hbt.pub(threenode.hbt.ROOT)    # the pinned membership root, as the owner's tools take it (64 hex)
KMS_UNIT, ETCD_UNIT = "regalia-kms.service", "regalia-etcd.service"     # their real names: admission asks systemd about the first
UNITS = ROOT / "deploy" / "baremetal" / "units"
SHIPPED_KMS = ROOT / "deploy" / "systemd" / "regalia-kms.service"
SHIPPED_EXAMPLE = ROOT / "config" / "daemon.example.json"
# what the daemon's transient unit takes from the shipped unit and its shipped drop-ins, and nothing typed here
KMS_IDENTITY = ("User", "Group", "SupplementaryGroups", "UMask", "RuntimeDirectory", "RuntimeDirectoryMode", "NoNewPrivileges", "LimitMEMLOCK")
OPERATIONAL_STATE = ("operational_state_endpoint", "operational_state_dir", "session_key_dir")
CONFIRMED_EVERY = 5                                 # seconds: how often the daemon confirms a quiet etcd (main.go, stateProgressEvery)


def ok(condition, text, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print("  \033[32mPASS\033[0m %s" % text)
    else:
        failed += 1
        print("  \033[31mFAIL\033[0m %s%s" % (text, (": %s" % (detail,)) if detail != "" else ""))
    sys.stdout.flush()


def header(text):
    print("\n\033[1m### %s\033[0m" % text, flush=True)


def refusal(fn, *args, **kw):
    """The text of the Refused `fn` raises, or None when it raises none."""
    try:
        fn(*args, **kw)
    except membership.Refused as refused:
        return str(refused)
    return None


def admission_trail(cluster, name):
    path = cluster.nodes[name].admission_log / "audit.jsonl"
    try:
        return [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]
    except OSError:
        return []


def shipped(unit, keys):
    """{setting: value} of the [Service] settings `keys` in the shipped file `unit` and its shipped drop-ins, read as systemd
    reads them: the unit, then the drop-ins by file name. A list setting (SupplementaryGroups) adds up; any other is replaced."""
    found = {}
    for path in [unit] + sorted((UNITS / (unit.name + ".d")).glob("*.conf")):
        parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
        parser.optionxform = str
        parser.read(path)
        for key in keys:
            if parser.has_option("Service", key):
                value = parser.get("Service", key)
                found[key] = "%s %s" % (found[key], value) if key == "SupplementaryGroups" and key in found else value
    return found


def unit_shows(unit, *names):
    """{property: value} of a unit, from systemd."""
    said = sh("systemctl", "show", unit, *["--property=" + name for name in names], check=False).stdout
    return dict(line.split("=", 1) for line in said.splitlines() if "=" in line)


def main_pid(unit):
    """The unit's main process, or 0."""
    return int(unit_shows(unit, "MainPID").get("MainPID") or 0)


def state_file(path):
    """A state file's contents as JSON, or None while there is none (or it is being replaced)."""
    try:
        return json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError):
        return None


class Etcd:
    """regalia-etcd.service for node a: the SHIPPED unit under its own name, on the files enrolment wrote, with the one drop-in
    the module text names. It changes the machine as the node's units do; close() takes away everything it made."""

    DATA, RUN = pathlib.Path(etcdconf.DATA_DIR), pathlib.Path(etcdconf.WORKING_DIR)
    UNIT = pathlib.Path("/run/systemd/system") / ETCD_UNIT
    MOUNT_POINT = pathlib.Path("/etc/regalia")

    def __init__(self, work):
        self.d, self.root = work / "etcd", work / "a" / "root"        # root: node a's disk, as enrolment's `prefix`
        self.config = pathlib.Path(str(self.root) + enrol.stored(etcdconf.CONFIG_PATH))
        self.made_mount_point = False
        self.installed = False

    def enrol(self, cluster):
        """Enrolment's own etcd step on node a, booted, its TPM signing the binding: enrol.enrol_etcd, as `enrol commit` ends
        with it. One argument is not a host's: the seal (module text). Returns what the journal says of the step."""
        n = cluster.nodes["a"]
        directory = n.dir / "enrol"
        directory.mkdir(mode=0o700)
        journal = enrol.Journal(str(directory), "a")
        with cluster._as_booted("a"), cluster.tpm_of("a") as t:
            system_pub = pathlib.Path(signkey.PCR_PUBLIC_KEY_PATH).read_bytes()
            enrol.enrol_etcd(journal, cluster.manifest, membership.digest(cluster.chain[0]["manifest"]), t.tcti, system_pub,
                             seal=self.seal, prefix=str(self.root))
        return journal.get("etcd")

    @staticmethod
    def seal(name, plaintext, system_pub, run):
        """The peer key sealed to this machine's key alone (module text)."""
        done = run(["systemd-creds", "encrypt", "--with-key=host", "--name=" + name, "-", "-"], input=plaintext, capture_output=True)
        if done.returncode != 0:
            raise RuntimeError("systemd-creds encrypt --with-key=host failed (%d): %s" % (done.returncode, done.stderr[-300:]))
        return done.stdout

    def install(self):
        """The unit file whole, and the drop-in."""
        self.d.mkdir()
        os.chmod(self.d, 0o755)
        binary = self.d / "etcd"
        shutil.copyfile(os.environ["REGALIA_ETCD_BIN"], binary)      # regalia-etcd may not pass through a runner's home (0750)
        os.chmod(binary, 0o755)
        if not self.MOUNT_POINT.exists():
            self.MOUNT_POINT.mkdir()
            self.made_mount_point = True
        self.installed = True
        dropin = self.UNIT.parent / (ETCD_UNIT + ".d")
        dropin.mkdir(parents=True)
        self.UNIT.write_text((UNITS / ETCD_UNIT).read_text())
        etc, credential = self.config.parent, str(self.root) + enrol.stored(enrol.ETCD_PEER_CREDENTIAL)
        (dropin / "90-one-node.conf").write_text(
            "[Unit]\nConditionPathExists=\nConditionPathExists=%s\n"
            "[Service]\nExecStart=\nExecStart=%s --config-file %s\nNetworkNamespacePath=/run/netns/e2e3-a\n"
            "BindReadOnlyPaths=%s %s:%s\nLoadCredentialEncrypted=\nLoadCredentialEncrypted=%s:%s\n"
            % (self.config, binary, etcdconf.CONFIG_PATH, self.d, etc, self.MOUNT_POINT, enrol.ETCD_PEER_NAME, credential))
        sh("systemctl", "daemon-reload")

    def start(self, seconds=60):
        """Started as at a boot: the socket's directory from the image's own tmpfiles line, then the unit. True once it is
        active (Type=notify: etcd said it is ready)."""
        line = [x for x in (UNITS / "regalia.tmpfiles.conf").read_text().splitlines() if x.startswith("d %s " % self.RUN)]
        (self.d / "etcd.tmpfiles.conf").write_text("\n".join(line) + "\n")
        sh("systemd-tmpfiles", "--create", str(self.d / "etcd.tmpfiles.conf"))
        sh("systemctl", "start", "--no-block", ETCD_UNIT)
        return until(lambda: unit_shows(ETCD_UNIT, "ActiveState").get("ActiveState") == "active", seconds, 1) is True

    def stop(self):
        """Stopped as by a shutdown: /run is empty at the next boot, the data directory is not."""
        sh("systemctl", "stop", ETCD_UNIT, check=False)
        sh("systemctl", "reset-failed", ETCD_UNIT, check=False)
        shutil.rmtree(self.RUN, ignore_errors=True)

    def ctl(self, *args):
        return sh(os.environ["REGALIA_ETCDCTL_BIN"], "--endpoints", etcdconf.client_endpoint(), "--dial-timeout=3s", "--command-timeout=5s",
                  *args).stdout

    def says(self):
        """etcd's own answer: (its cluster's ID as the daemon writes it, 16 hex; its revision)."""
        header = json.loads(self.ctl("endpoint", "status", "-w", "json"))[0]["Status"]["header"]
        return "%016x" % header["cluster_id"], header["revision"]

    def log(self, lines=30):
        return sh("journalctl", "-u", ETCD_UNIT, "-n", str(lines), "--no-pager", "-o", "cat", check=False).stdout[-2500:]

    def close(self):
        if not self.installed:
            return
        self.stop()
        self.UNIT.unlink(missing_ok=True)
        shutil.rmtree(self.UNIT.parent / (ETCD_UNIT + ".d"), ignore_errors=True)
        sh("systemctl", "daemon-reload", check=False)
        shutil.rmtree(self.DATA, ignore_errors=True)       # main() refuses to run where there was one before
        if self.made_mount_point:
            with contextlib.suppress(OSError):
                self.MOUNT_POINT.rmdir()


class Daemon:
    """The real regalia-kms (REGALIA_KMS_BIN) for node a: a SoftHSM token with one P-256 key, a one-run PKI, and a
    configuration that requires runtime admission from a's admission file, judged against a's published chain under the
    pinned root (membership_chain_path), with its boot session from a's run directory, and that watches a's etcd by the shipped
    example's settings. It runs under systemd as regalia-kms.service, as the user, with the groups and the runtime directories
    the shipped unit and drop-ins give it (regalia-kms-2kmi: run as root it needed no group, and hid that the unit had none), in
    the host's network namespace on 127.0.0.1 (the node's namespace has nothing it needs: every file it reads is a's)."""

    def __init__(self, work):
        self.d = work / "kms"
        self.etc, self.state = self.d / "etc", self.d / "state"
        for d in (self.d, self.etc, self.state, self.state / "tokens"):
            d.mkdir(mode=0o700)
        self.env = dict(os.environ, SOFTHSM2_CONF=str(self.etc / "softhsm2.conf"))
        self.processes = []

    def token(self):
        """The daemon's token; returns its serial (the manifest names it for a)."""
        (self.etc / "softhsm2.conf").write_text("directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n"
                                                % (self.state / "tokens"))
        self.pin = os.urandom(8).hex()
        sh("softhsm2-util", "--init-token", "--free", "--label", "regalia-e2e1", "--so-pin", os.urandom(8).hex(), "--pin", self.pin, env=self.env)
        tool = ["pkcs11-tool", "--module", SOFTHSM, "--token-label", "regalia-e2e1"]
        sh(*(tool + ["--login", "--pin", "env:P", "--keypairgen", "--key-type", "EC:prime256v1", "--usage-sign", "--label", "regalia-e2e1", "--id", "01"]),
           env=dict(self.env, P=self.pin))
        sh(*(tool + ["--read-object", "--type", "pubkey", "--id", "01", "--output-file", str(self.d / "pub.der")]), env=self.env)
        sh("openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(self.d / "pub.der"), "-out", str(self.d / "pub.pem"))
        self.serial = next(line.split(":", 1)[1].strip() for line in sh(*(tool + ["--list-slots"]), env=self.env).stdout.splitlines()
                           if "serial num" in line)
        return self.serial

    def configure(self, cluster, name):
        n = cluster.nodes[name]
        etc = self.etc
        sh("openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", str(etc / "ca.key"))
        sh("openssl", "req", "-new", "-x509", "-key", str(etc / "ca.key"), "-subj", "/CN=regalia e2e1 CA", "-days", "2", "-out", str(etc / "ca.pem"),
           "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        for who, ext in (("server", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature"),
                         ("collector", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature"),
                         ("client", "subjectAltName=URI:%s\nextendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature" % PRINCIPAL)):
            sh("openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", str(etc / (who + ".key")))
            sh("openssl", "req", "-new", "-key", str(etc / (who + ".key")), "-subj", "/CN=regalia e2e1 " + who, "-out", str(etc / (who + ".csr")))
            (etc / (who + ".ext")).write_text(ext + "\n")
            sh("openssl", "x509", "-req", "-in", str(etc / (who + ".csr")), "-CA", str(etc / "ca.pem"), "-CAkey", str(etc / "ca.key"), "-set_serial",
               str(int.from_bytes(os.urandom(8), "big")), "-days", "2", "-extfile", str(etc / (who + ".ext")), "-out", str(etc / (who + ".pem")))
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp, tomorrow = now.strftime("%Y-%m-%dT%H:%M:%SZ"), (now + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        keypin = "sha256:" + hashlib.sha256((self.d / "pub.der").read_bytes()).hexdigest()
        (etc / "card.pin").write_text(self.pin)
        (etc / "root-key.json").write_bytes(membership.canonical(threenode.hbt.pub(threenode.hbt.ROOT)))   # the image's pinned root
        documents = {
            "secure-channel.json": {"schema_version": 1, "devices": [{"device_serial": self.serial, "verified_by": "e2e", "verified_at": stamp,
                                                                       "expires_at": tomorrow, "firmware": "softhsm", "secure_messaging_established": True}]},
            "manifest.json": {"schema_version": 1, "manifest_id": "one-node-e2e", "generated_at": stamp, "objects": [{
                "id": OBJECT, "name": "E2E one-node P-256 signing key", "kind": "asymmetric-key", "classification": "restricted",
                "environment": "staging", "owner": "security", "purpose": "e2e-signing", "custody": "direct-hardware",
                "algorithm": "p256", "operations": ["sign"], "policy_id": "e2e1-sign",
                "bindings": [{"site": SITE, "backend": "nitrokey-pkcs11", "device_id": DEVICE, "device_serial": self.serial, "object_id": "01",
                              "public_key_sha256": keypin, "public_fingerprint": keypin, "state": "active"}],
                "recovery": {"mode": "shamir-4-of-6", "authority_id": "e2e", "minimum_replicas": 2, "status": "tested"},
                "rotation": {"maximum_age_days": 90, "last_rotated": None}, "migration": {"status": "migrated", "source": "e2e"},
                "verification": {"status": "verified", "last_verified": stamp[:10], "evidence": "e2e"}}]},
            "policy.json": {"schema_version": 1, "policies": [{"id": "e2e1-sign", "object_id": OBJECT, "purpose": "e2e-signing", "environment": "staging",
                                                               "operation": "sign", "algorithm": "p256", "content_types": ["application/vnd.regalia.digest"],
                                                               "max_payload_bytes": 32, "max_future_seconds": 300, "required_approvals": 0,
                                                               "approvers": ["spiffe://regalia/approver/e2e"]}]},
            "rbac.json": {"schema_version": 1, "principals": [{"uri": PRINCIPAL, "grants": [
                {"objects": [OBJECT], "operations": ["sign"], "environments": ["staging"]}]}]},
            "config.json": {
                "listen_address": "127.0.0.1:%d" % PORT, "site": SITE,
                "registry_path": str(etc / "manifest.json"), "rbac_policy_path": str(etc / "rbac.json"),
                "policy_path": str(etc / "policy.json"), "policy_state_path": str(self.state / "policy-state.jsonl"),
                "tls_certificate_path": str(etc / "server.pem"), "tls_private_key_path": str(etc / "server.key"), "tls_client_ca_path": str(etc / "ca.pem"),
                "pkcs11_module_path": SOFTHSM, "secure_channel_evidence_path": str(etc / "secure-channel.json"),
                "pin_paths": {DEVICE: str(etc / "card.pin")},
                "audit_journal_path": str(self.state / "audit.jsonl"), "audit_sink_url": "https://127.0.0.1:%d" % SINK,
                # what this scenario is about: a's admission, written by a's regalia-admission, judged against a's chain
                "runtime_admission": "required", "runtime_admission_path": str(n.run / "admission" / "admission.json"),
                "runtime_admission_owner": ADMISSION_USER, "node_id": name, "boot_session_path": str(n.run / "boot-session"),
                "membership_chain_path": str(n.state / node.PUBLISHED), "membership_chain_owner": "regalia-sync",
                "membership_root_key_path": str(etc / "root-key.json"),
                # the operational state as the shipped example has it: a setting missing there is missing here
                **{key: value for key, value in json.loads(SHIPPED_EXAMPLE.read_text()).items() if key in OPERATIONAL_STATE}},
        }
        for file, document in documents.items():
            (etc / file).write_text(json.dumps(document, indent=1) + "\n")
        for path in etc.iterdir():
            path.chmod(0o600)
        self.user = shipped(SHIPPED_KMS, ("User",))["User"]
        sh("chown", "-R", "%s:" % self.user, str(self.d))              # its configuration, its token and its state are the daemon's
        self.bin = self.d / "regalia-kms"                              # that user may not pass through a runner's home (0750)
        shutil.copyfile(os.environ["REGALIA_KMS_BIN"], self.bin)
        os.chmod(self.bin, 0o755)
        context = ssl.create_default_context(cafile=str(etc / "ca.pem"))
        context.load_cert_chain(str(etc / "client.pem"), str(etc / "client.key"))
        self.context = context

    def start(self, grouped=True):
        """The daemon's unit, started. grouped=False leaves out the shipped SupplementaryGroups: the host as it was before
        regalia-kms-2kmi, whose daemon may not reach etcd's socket."""
        if not self.processes:
            collector = pathlib.Path(os.environ["REGALIA_AUDIT_BIN"]) / "regalia-audit-collector"
            (self.d / "collector").mkdir(mode=0o700, exist_ok=True)
            self.processes.append(subprocess.Popen([str(collector), "-state", str(self.d / "collector"), "-listen", "127.0.0.1:%d" % SINK,
                                                    "-tls-cert", str(self.etc / "collector.pem"), "-tls-key", str(self.etc / "collector.key"),
                                                    "-client-ca", str(self.etc / "ca.pem")],
                                                   stdout=open(self.d / "collector.log", "a"), stderr=subprocess.STDOUT))
            time.sleep(2)
        settings = shipped(SHIPPED_KMS, KMS_IDENTITY)
        if not grouped:
            settings.pop("SupplementaryGroups", None)
        settings.update({"Environment": "SOFTHSM2_CONF=" + self.env["SOFTHSM2_CONF"], "TimeoutStopSec": "20",
                         "StandardOutput": "append:%s" % (self.d / "daemon.log"), "StandardError": "append:%s" % (self.d / "daemon.log")})
        sh("systemd-run", "--quiet", "--unit", KMS_UNIT, *sum((["-p", "%s=%s" % item] for item in settings.items()), []),
           str(self.bin), "-config", str(self.etc / "config.json"))

    def stop_daemon(self):
        sh("systemctl", "stop", KMS_UNIT, check=False)
        sh("systemctl", "reset-failed", KMS_UNIT, check=False)         # a failed transient unit stays loaded, and its name taken

    def exited(self):
        """None while the daemon's unit runs, else how systemd says it ended."""
        shown = unit_shows(KMS_UNIT, "ActiveState", "Result", "ExecMainStatus")
        return None if shown.get("ActiveState") in ("active", "activating") else shown

    def close(self):
        self.stop_daemon()
        for process in self.processes:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def call(self, method, path, body=None, nonce=None, *, request_id=None, timeout=60):
        connection = http.client.HTTPSConnection("127.0.0.1", PORT, context=self.context, timeout=timeout)
        headers = {"X-Request-ID": request_id or str(uuid.uuid4())}
        if body is not None:
            headers.update({"Content-Type": "application/json", "Idempotency-Key": nonce})
        try:
            connection.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
            response = connection.getresponse()
            payload = response.read()
        finally:
            connection.close()
        try:
            return response.status, json.loads(payload) if payload else {}
        except ValueError:
            return response.status, {"raw": payload.decode(errors="replace")}

    def ready(self):
        try:
            return self.call("GET", "/v1/health/ready")[0]
        except OSError:
            return None

    def wait_ready(self, want, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.exited() is not None:
                return "the daemon exited (%s)" % self.exited()
            if self.ready() == want:
                return want
            time.sleep(0.5)
        return self.ready()

    def sign(self, message, nonce=None, *, expires=None, **request_options):
        nonce = nonce or "e2e1-nonce-" + os.urandom(12).hex()
        expires = expires or (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=240)).strftime("%Y-%m-%dT%H:%M:%SZ")
        status, answer = self.call("POST", "/v1/operations/sign", {
            "object_id": OBJECT, "context": {"environment": "staging", "purpose": "e2e-signing", "expires_at": expires, "nonce": nonce},
            "content_type": "application/vnd.regalia.digest", "payload_base64": base64.b64encode(hashlib.sha256(message).digest()).decode()}, nonce, **request_options)
        return status, answer, nonce

    @staticmethod
    def signature_bytes(answer):
        try:
            return base64.b64decode(answer["result_base64"], validate=True)
        except (KeyError, TypeError, ValueError):
            return None

    def verifies(self, message, answer):
        try:
            raw = base64.b64decode(answer["result_base64"], validate=True)
        except (KeyError, TypeError, ValueError):
            return False

        def integer(value):
            value = value.lstrip(b"\x00") or b"\x00"
            value = (b"\x00" + value) if value[0] & 0x80 else value
            return b"\x02" + bytes([len(value)]) + value
        body = integer(raw[:32]) + integer(raw[32:])
        (self.d / "sig.der").write_bytes(b"\x30" + bytes([len(body)]) + body)
        (self.d / "message").write_bytes(message)
        return len(raw) == 64 and subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(self.d / "pub.pem"), "-signature",
                                                  str(self.d / "sig.der"), str(self.d / "message")], capture_output=True).returncode == 0

    def denied_not_admitted(self, request_id):
        try:
            with (self.state / "audit.jsonl").open("rb") as journal:
                for line in journal:
                    if not line.endswith(b"\n"):
                        continue
                    event = json.loads(line)
                    if (isinstance(event, dict) and event.get("request_id") == request_id
                            and event.get("operation") == "sign" and event.get("decision") == "deny"
                            and event.get("outcome") == "not-admitted"):
                        return True
        except (OSError, ValueError):
            pass
        return False

    def _jsonl(self, path):
        with path.open("rb") as source:
            return [json.loads(line) for line in source if line.strip()]

    def sign_journal_counts(self, nonce):
        """Counts from the daemon's audit and policy-state journals for sign operations and `nonce`."""
        audit_events = self._jsonl(self.state / "audit.jsonl")
        policy_events = self._jsonl(self.state / "policy-state.jsonl")
        return {
            "authorized": sum(1 for e in audit_events if isinstance(e, dict) and e.get("operation") == "sign"
                              and e.get("decision") == "allow" and e.get("outcome") == "authorized"),
            "success": sum(1 for e in audit_events if isinstance(e, dict) and e.get("operation") == "sign"
                           and e.get("decision") == "allow" and e.get("outcome") == "success"),
            "release": sum(1 for e in audit_events if isinstance(e, dict) and e.get("operation") == "sign"
                           and e.get("decision") == "allow" and e.get("outcome") == "release"),
            "spends": sum(1 for e in policy_events if isinstance(e, dict) and isinstance(e.get("reservation"), dict)),
            "nonce_spends": sum(1 for e in policy_events if isinstance(e, dict) and isinstance(e.get("reservation"), dict)
                                and e["reservation"].get("nonce") == nonce),
        }

    def audit_events_for(self, request_id):
        """All audit.jsonl events recorded for `request_id`."""
        return [e for e in self._jsonl(self.state / "audit.jsonl")
                if isinstance(e, dict) and e.get("request_id") == request_id]

    def log(self, limit=1500):
        try:
            return (self.d / "daemon.log").read_text()[-limit:]
        except OSError:
            return ""


def no_applied_state(cluster, kms, seconds=60):
    """The state no lease comes from, seen whole: the daemon runs and has published its session key; three of its confirmation
    intervals later there is still no applied.json; and a's admission, not serving, says that is why. Returns (whether, what
    was seen)."""
    key = until(lambda: state_file(lease.SESSION_KEY_PATH), 30, 0.5)
    time.sleep(3 * CONFIRMED_EVERY)
    seen = {"exited": kms.exited(), "session_key": isinstance(key, dict), "applied": os.path.exists(lease.APPLIED_PATH),
            "refused": refused_without_state(cluster, seconds), "ready": kms.ready()}
    return (seen["exited"] is None and seen["session_key"] and not seen["applied"] and seen["refused"] is True
            and seen["ready"] != 200), seen


def refused_without_state(cluster, seconds):
    """True once a's admission file, not serving, names the missing applied.json; else its last reason."""
    path = cluster.nodes["a"].run / "admission" / "admission.json"
    last = {}

    def refused():
        document = state_file(path) or {}
        last["reason"] = document.get("reason")
        return document.get("serve_until_boottime_ms") == 0 and "%s does not exist" % lease.APPLIED_PATH in (last["reason"] or "")
    return True if until(refused, seconds, 1) is True else last.get("reason")


def enrolment_files(etcd):
    """{path as a host names it: its stat} of the four files enrolment's etcd step writes, those that are there."""
    found = {}
    for path in (enrol.ETCD_PEER_CREDENTIAL, etcdconf.CERT_DIR + "/peer.crt", etcdconf.CERT_DIR + "/peers.pem", etcdconf.CONFIG_PATH):
        with contextlib.suppress(OSError):
            found[path] = os.lstat(str(etcd.root) + enrol.stored(path))
    return found


def before_the_state(cluster, kms, etcd):
    """Step 3's first half (regalia-kms-2kmi): what a does while a part of the chain from enrolment to etcd to the daemon is
    missing, each part then put there by the product. Seven checks. The daemon is left stopped, etcd running."""
    kms.configure(cluster, "a")
    etcd.install()
    started = etcd.start(seconds=5)
    shown = unit_shows(ETCD_UNIT, "ActiveState", "ConditionResult", "Result")
    ok(not started and shown == {"ActiveState": "inactive", "ConditionResult": "no", "Result": "success"},
       "before enrolment's etcd step the shipped regalia-etcd.service is skipped, not failed: a has no etcd.conf.yml", shown)
    said = refused_without_state(cluster, 90)
    ok(said is True and not os.path.exists(lease.APPLIED_PATH) and not os.path.exists(lease.SESSION_KEY_PATH) and not cluster.lease("a"),
       "a's services alone get no lease: neither state file exists, and its admission says so (%s does not exist)" % lease.APPLIED_PATH, said)
    kms.start()
    alone, seen = no_applied_state(cluster, kms)
    ok(alone, "the real daemon with no etcd publishes its session key and no applied.json: still no lease, and not ready", (seen, kms.log()))
    kms.stop_daemon()

    step = etcd.enrol(cluster)
    files = enrolment_files(etcd)
    modes = {path: (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, stat.S_ISREG(st.st_mode)) for path, st in files.items()}
    public = (0o644, 0, 0, True)
    want = {enrol.ETCD_PEER_CREDENTIAL: (0o600, 0, 0, True), etcdconf.CERT_DIR + "/peer.crt": public,
            etcdconf.CERT_DIR + "/peers.pem": public, etcdconf.CONFIG_PATH: public}
    last = max(files, key=lambda path: (files[path].st_ctime_ns, path == etcdconf.CONFIG_PATH)) if files else None
    ok(modes == want and last == etcdconf.CONFIG_PATH,
       "enrolment's etcd step (enrol.enrol_etcd) writes the sealed peer key (0600), its certificate and the trusted bundle, and "
       "etcd.conf.yml last", {"files": modes, "last": last})
    digests = {path: hashlib.sha256(pathlib.Path(str(etcd.root) + enrol.stored(path)).read_bytes()).hexdigest() for path in files}
    refused = refusal(etcdconf.check, etcd.config.read_text() if etcd.config.exists() else "{}", membership.SINGLE_NODE)
    ok(step.get("state") == "done" and step.get("files") == digests and set(digests) == set(want) and refused is None,
       "the enrolment journal holds the digest of each of the four, and the configuration passes etcdconf.check as single-node",
       {"journal": step.get("files"), "files": digests, "check": refused})

    started = etcd.start()
    alone = etcd.ctl("member", "list", "-w", "simple").splitlines() if started else []
    ok(started and len(alone) == 1 and ", started, a, %s, " % etcdconf.LOOPBACK_PEER_URL in alone[0],
       "regalia-etcd.service, the shipped unit, starts on those files: a cluster of one, a, on the loopback peer URL",
       {"members": alone, "log": etcd.log()})
    kms.start(grouped=False)
    outside, seen = no_applied_state(cluster, kms)
    ok(outside, "with etcd running, a daemon outside its client group (the shipped SupplementaryGroups left out) still publishes no "
       "applied.json, and a gets no lease", (seen, kms.log()))
    kms.stop_daemon()


def proof_of_origin(cluster, kms, etcd):
    """Step 3's layer C (regalia-kms-2kmi): what the state files, the lease and etcd's files say is held to the live processes
    and to the journal, so a fixture that wrote them would be seen whatever it did. Six checks."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    pid = main_pid(KMS_UNIT)
    daemon = pwd.getpwnam(shipped(SHIPPED_KMS, ("User",))["User"])
    owned = {}
    for path in (lease.APPLIED_PATH, lease.SESSION_KEY_PATH):
        for at in (path, os.path.dirname(path)):
            st = os.lstat(at)
            owned[at] = (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
    ok(pid > 0 and all(got == (daemon.pw_uid, daemon.pw_gid, 0o644 if at.endswith(".json") else 0o755) for at, got in owned.items())
       and os.stat("/proc/%d" % pid).st_uid == daemon.pw_uid,
       "applied.json and session-key.json are %s's, 0644, in the runtime directories its unit made; the daemon runs as that user"
       % daemon.pw_name, {"pid": pid, "owned": owned})
    key = state_file(lease.SESSION_KEY_PATH) or {}
    began = admission.process_started_ms(pid)
    ok(key.get("daemon_started") == began and key.get("boot_id") == lease.this_boot(),
       "session-key.json names this boot and the moment the live daemon (pid %d) started, as /proc has it" % pid, {"file": key, "proc": began})
    cluster_id, before = etcd.says()
    applied = state_file(lease.APPLIED_PATH) or {}
    ok(applied.get("cluster_id") == cluster_id and applied.get("state_epoch") == 0,
       "applied.json names the cluster etcd says it is (%s), not a made-up one" % cluster_id, applied)
    etcd.ctl("put", "/e2e/one-node", "a write only etcd saw")
    _, after = etcd.says()
    followed = until(lambda: (state_file(lease.APPLIED_PATH) or {}).get("revision", 0) >= after, 4 * CONFIRMED_EVERY, 0.5)
    ok(after > before and applied.get("revision", after) < after and followed is True,
       "a write to etcd moves its revision (%d to %d), and applied.json follows it there: it is the daemon's watch" % (before, after),
       {"before": applied, "after": state_file(lease.APPLIED_PATH)})
    held = ((state_file(cluster.nodes["a"].admission / "lease.json") or {}).get("envelope") or {}).get("lease", {})
    ok(held.get("session_key") == key.get("session_key") is not None and held.get("cluster_id") == cluster_id,
       "the lease a holds names that daemon's session key and that etcd cluster",
       {k: held.get(k) for k in ("issuer", "session_key", "cluster_id", "state_revision")})
    etcd_pid = main_pid(ETCD_UNIT)
    read = pathlib.Path("/proc/%d/root%s" % (etcd_pid, etcdconf.CONFIG_PATH)).read_bytes()
    opened = serialization.load_pem_private_key(pathlib.Path("/proc/%d/root%s/%s" % (etcd_pid, etcdconf.CREDENTIALS, enrol.ETCD_PEER_NAME)).read_bytes(), None)
    certificate = x509.load_pem_x509_certificate(pathlib.Path("/proc/%d/root%s/peer.crt" % (etcd_pid, etcdconf.CERT_DIR)).read_bytes())
    journal = json.loads((cluster.nodes["a"].dir / "enrol" / "journal.json").read_text())["steps"]["etcd"]["files"]
    ok(journal.get(etcdconf.CONFIG_PATH) == hashlib.sha256(read).hexdigest()
       and opened.public_key().public_numbers() == certificate.public_key().public_numbers(),
       "the running etcd (pid %d) sees the configuration the journal records, and the key systemd opened for it is the enrolled "
       "certificate's" % etcd_pid)


def owner_connection_refused(result, before):
    """The real client made its owner attempt, received no key, and exhausted one round."""
    lines = result["stderr"].splitlines()
    expected = "regalia-unlock: attempt 1: %s (path epoch 1): hello: the transport failed (no connection);" % unlock.OWNER
    after = result.get("owner_client_traffic")
    exchanged = (before is not None and after is not None and after[0] > 0 and after[0] >= before[0]
                 and after[1] > before[1] and after[2] > before[2])
    return (exchanged and result.get("owner_tcp_errno") == errno.ECONNREFUSED
            and result["rc"] == 1 and result["peer"] is None and not result["marker"] and result["key_delivered"] is False
            and any(line.startswith(expected) for line in lines)
            and bool(lines) and lines[-1] == "regalia-unlock: no peer helped in 1 attempts")


def read_trusted_admission(path, owner_uid):
    """Mirror readTrustedStat and ancestorsTrusted in the daemon's admission reader."""
    path = pathlib.Path(os.path.abspath(path))
    trusted = {0, owner_uid}
    directory = path.parent
    entry = directory.lstat()
    membership.require(stat.S_ISDIR(entry.st_mode) and entry.st_uid in trusted and not entry.st_mode & 0o022,
                       "admission directory must be writable only by its owner or root")
    child_uid = entry.st_uid
    for ancestor in directory.parents:
        entry = ancestor.lstat()
        membership.require(stat.S_ISDIR(entry.st_mode) and entry.st_uid in trusted,
                           "admission ancestor is not a directory of its owner or root")
        membership.require(not entry.st_mode & 0o022 or
                           (entry.st_mode & stat.S_ISVTX and child_uid in trusted),
                           "admission ancestor lets someone else replace what is below it")
        child_uid = entry.st_uid

    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        entry = os.fstat(descriptor)
        membership.require(stat.S_ISREG(entry.st_mode), "admission is not a regular file")
        membership.require(entry.st_uid in trusted and not entry.st_mode & 0o022,
                           "admission file must be writable only by its owner or root")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            contents = source.read(4097)
        membership.require(len(contents) <= 4096, "admission file is oversized")
        return contents
    finally:
        os.close(descriptor)


def non_serving_admission(path, manifest, previous):
    """Read an explicit zero admission from the expected boot, session and manifest."""
    owner_uid = pwd.getpwnam(ADMISSION_USER).pw_uid
    doc = membership.load(read_trusted_admission(path, owner_uid), 4096)
    expected = dict(schema=admission.SCHEMA, node_id="a", session_id=previous["session_id"], boot_id=previous["boot_id"],
                    epoch=manifest["epoch"], manifest_digest=membership.digest(manifest),
                    hsm_serials=" ".join(membership.validate(manifest)["a"]["hsm_serials"]),
                    lease_issued_at=admission.NEVER, requested_boottime_ms=0, **admission.NO_STATE,
                    serve_until_boottime_ms=0, mode="lease")
    reason = doc.get("reason") if isinstance(doc, dict) else None
    if (not isinstance(reason, str) or not reason.strip() or len(reason) > admission.ADMISSION_REASON_LIMIT
            or any(not " " <= char <= "~" for char in reason)
            or set(doc) != set(admission.FIELDS)
            or any(type(doc[k]) is not type(value) or doc[k] != value for k, value in expected.items())):
        return None
    return doc


def observe_shutdown(kms, read_admission, started, lifetime):
    """Observe zero admission first, then a sign refusal, under one deadline."""
    deadline = started + lifetime
    candidates = {}
    stopped = denied = None

    def audited_denial():
        for request_id, observed in candidates.items():
            if kms.denied_not_admitted(request_id) is True:
                return observed
        return None

    while (remaining := deadline - time.monotonic()) > 0:
        if stopped is None:
            try:
                document = read_admission()
                observed = time.monotonic()
                if isinstance(document, dict) and observed <= deadline:
                    stopped = observed - started
            except (OSError, ValueError, membership.Refused):
                pass
        if stopped is not None and denied is None and (remaining := deadline - time.monotonic()) > 0:
            request_id = str(uuid.uuid4())
            try:
                status, response, _ = kms.sign(b"after the shutdown", request_id=request_id, timeout=min(remaining, 2))
                observed = time.monotonic()
                if 200 <= status < 300:
                    return None, stopped    # a later success invalidates any pending refusal evidence
                if status == 503 and isinstance(response, dict) and response.get("request_id") == request_id and observed <= deadline:
                    candidates[request_id] = observed - started
            except (OSError, http.client.HTTPException):
                pass
            denied = audited_denial()
        if stopped is not None and denied is not None:
            break
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    if denied is None and candidates:
        evidence = until(lambda: (observed,) if (observed := audited_denial()) is not None else None, 60, 1)
        if isinstance(evidence, tuple):
            denied = evidence[0]
    return denied, stopped


def synthetic_survivor(tip, signer, now):
    """Schema-valid negative fixture. The synthetic fence is not a claim about any real node."""
    auth = {"schema": survivor.AUTH_SCHEMA, "node_id": "a", "quarantine_epoch": tip["epoch"],
            "quarantine_digest": membership.digest(tip), "not_before": survivor._stamp(now),
            "expires_at": survivor._stamp(now + 3600), "fenced": "synthetic fence for the single-node refusal test",
            "scope": "full", "fence": {"method": "attested", "nodes": {
                "synthetic-node": {"power_state": "unreachable", "read_at": survivor._stamp(now)}}}}
    message = survivor.authorization_message(auth)      # validates the schema before signing
    sig = {"party": membership.OWNER, "key": signer.public(), "sig": signer.sign(message).hex()}
    membership.require(membership.counting_parties(tip, message, [sig], "survivor authorization") == {membership.OWNER},
                       "the synthetic authorization must verify under the owner's key")
    return {"authorization": auth, "signature": sig}


def survivor_runtime_refusal(cluster, previous):
    """Stop only the fixture lease issuer. Admission stays up and must write its recovery refusal."""
    path = cluster.nodes["a"].run / "admission" / "admission.json"
    reason = "recovery is refused under the %s profile" % membership.SINGLE_NODE

    def refused():
        doc = non_serving_admission(path, cluster.manifest, previous)
        return doc is not None and reason in doc["reason"]

    sh("systemctl", "stop", cluster.unit("a", "sync"))
    try:
        return until(refused, lease.MAX_LIFETIME + 30, 1) is True
    finally:
        cluster._run(cluster.nodes["a"], "sync")


def module(name, *args):
    """argv for `python3 -Es -m deploy.baremetal.<name> args...`, as an operator runs a tool on a node."""
    return ["/usr/bin/python3", "-Es", "-m", "deploy.baremetal." + name] + [str(a) for a in args]


def on_node(cluster, name, label, argv, input=None):
    """`argv` run as root on node `name`'s host, in its namespace (cluster.as_root): an operator's command at its console
    that types nothing. Returns the completed process (not checked)."""
    return cluster.as_root(name, "%s-%d" % (label, time.monotonic_ns()), argv, input=input, in_ns=True)


def at_console(cluster, name, argv, answer=None, timeout=180):
    """`argv` run as root at `name`'s console, as e2e/three-node-reanchor.py runs reanchor: a transient unit in its namespace
    with what a booted host's systemd-stub gives (the node's PCR signatures and system-phase key, where its services read
    them), on a terminal (systemd-run --pty, itself driven through a pty here). `answer`: what the operator types at the
    "Type exactly:" prompt (True: the phrase as printed; a string: that string; None: nothing). Returns (exit status, what
    the terminal showed)."""
    identity = set(cluster.identity("sync"))
    props = [p for p in cluster.properties(name, "sync") if p.split("=", 1)[0] not in identity]   # root's, not regalia-sync's
    unit = "%s%s-console-%d" % (threenode.UNIT_PREFIX, name, int(time.monotonic() * 1000))
    command = ["systemd-run", "--unit", unit, "--collect", "--quiet", "--pty", "--wait"] + sum((["-p", p] for p in props), []) + argv
    pid, fd = pty.fork()
    if pid == 0:                                                       # the child: systemd-run on the pty's terminal
        os.execvp(command[0], command)
    shown, typed, deadline = b"", False, time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 2)
        if not ready:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:                                                # the terminal closed: the command ended
            break
        if not data:
            break
        shown += data
        if answer is not None and not typed and b"Type exactly: " in shown and b"\n> " in shown.replace(b"\r", b""):
            phrase = shown.replace(b"\r", b"").split(b"Type exactly: ", 1)[1].split(b"\n", 1)[0]
            os.write(fd, (phrase if answer is True else answer.encode()) + b"\n")
            typed = True
    else:
        os.kill(pid, 9)                                                # the client only: the unit is stopped below, so that
        sh("systemctl", "stop", unit, check=False)                     # no next step races it in the node's namespace
        sh("systemctl", "reset-failed", unit, check=False)
    _, status = os.waitpid(pid, 0)
    os.close(fd)
    return os.waitstatus_to_exitcode(status), shown.decode(errors="replace").replace("\r", "")


def cli(main, argv):
    """A tool's own main(argv) run here, on the owner's machine (off the nodes): (exit status, what it printed)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            status = main(argv)
        except SystemExit as exited:                                   # argparse's usage error
            status = exited.code
    return status, out.getvalue()


def tool_trail(path):
    """An operator tool's trail (trails.py), parsed: [] while it has no line."""
    try:
        return [json.loads(line) for line in pathlib.Path(path).read_text().splitlines() if line.startswith("{")]
    except OSError:
        return []


def owner_files(cluster):
    """The chain and the measurement document the owner's machine holds now (as owner.py's --chain and --measurements
    read them), written under the owner's directory. Returns their paths."""
    d = cluster.owner.dir / "files"
    d.mkdir(mode=0o700, exist_ok=True)
    epoch = cluster.manifest["epoch"]
    chain, document = d / ("chain-%d.json" % epoch), d / ("measurements-%d.json" % epoch)
    chain.write_text(json.dumps(cluster.chain))
    document.write_text(json.dumps(cluster.document))
    return chain, document


# the planned-outage update as `update apply --planned-outage` runs it on the node, as root in its namespace (as
# e2e/rolling-threenode.py asks may_reboot): update.apply itself on update.Host (the manifest from its published chain
# against its TPM anchor, the set it runs from its TPM), its trail written, each answer may_reboot gave it recorded.
# Only the firmware is stood in, as the UKI is (PCR 11, Cluster.boot): a runner has no EFI variables, so BootCurrent and
# BootOrder are given, the BootNext write and its image's measurement (bootnext) are recorded, and the reboot
# update.apply asks for is recorded for the fixture to do
DECLARED = (
    "import json, sys, time\n"
    "from deploy.baremetal import bootnext, node, rollout, trails, update\n"
    "d = json.load(sys.stdin)\n"
    "h = update.Host(node.load(d['cfg']))\n"
    "h.daemon_config = d['daemon_config']\n"
    "m = h.manifest()\n"
    "doc = h.document(m)\n"
    "running = update.running_set(doc, h.node_id, h.pcrs)['label']\n"
    "armed, rebooted, said, verdicts = [], [], [], []\n"
    "judge = rollout.may_reboot\n"
    "rollout.may_reboot = lambda *a, **k: verdicts.append(judge(*a, **k)) or verdicts[-1]\n"
    "h.boot = lambda: {'current': '0001', 'next': None, 'order': ['0001', '0002'], 'entries': {}}\n"
    "bootnext.image = lambda esp, entry, boot, **where: bytes.fromhex(d['image'])\n"
    "bootnext.measures = lambda data, accepted: None\n"
    "bootnext.trial = lambda entry, esp, accepted, run, **where: armed.append(entry) or {'measured': accepted['label']}\n"
    "bootnext.clear_next = lambda run: None\n"
    "h.reboot = lambda: rebooted.append(True)\n"
    "record = lambda event: trails.append(d['trail'], dict(event, time=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())))\n"
    "update.apply(h, '0002', d['esp'], lambda prompt: prompt.split(\"'\")[1], record, planned_outage=True, say=said.append)\n"
    "print(json.dumps({'running': running, 'verdicts': verdicts, 'armed': armed, 'rebooted': rebooted, 'said': said}))\n")


def witness(cluster, name):
    """What owner.py sign-recovery --witness takes for `name`'s sync stream: the collector's export of its committed events,
    the collector's signed receipt for the export's last one (asked as the shipper asks), the pinned receipt key (raw
    Ed25519, hex), the shipper's identity (the SHA-256 of its client certificate) and the stream."""
    from cryptography.hazmat.primitives import serialization
    export = cluster.audit_stream(name, "sync")
    if not export:
        raise RuntimeError("the collector holds nothing of %s's sync stream" % name)
    receipt = cluster.receipt(name, "sync", len(export))
    key = serialization.load_pem_public_key((cluster.audit_dir / "receipt.pub").read_bytes()).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    identity = hashlib.sha256(ssl.PEM_cert_to_DER_cert((cluster.audit_dir / "shipper.pem").read_text())).hexdigest()
    return export, receipt, [key], identity, "e2e3-%s.sync" % name


def recovery_session(cluster, name):
    """`recover session` on the node, as root: (the session it printed, ISSUED, the node's authenticated time)."""
    done = on_node(cluster, name, "recover-session", module("recover", "session", "--config", cluster.nodes[name].cfg_path))
    found = re.search(r"SESSION (\S+) ISSUED (\d+)", done.stdout)
    if done.returncode != 0 or not found:
        raise RuntimeError("recover session on %s failed (%d): %s %s" % (name, done.returncode, done.stdout[-400:], done.stderr[-400:]))
    return found.group(1), int(found.group(2))


def owner_statement(cluster, purpose, name, session, issued, out):
    """owner.py sign-recovery as the owner runs it off the nodes (sign_recovery: the CLI's line is typed at /dev/tty only):
    over the owner's chain, judged by this machine's signing record (each epoch the root signed, verified), the audit
    collector witnessing `name`'s sync stream, the line typed as printed, the owner's key on its token. Written to `out`."""
    record = [{"verified": True, "epoch": e["manifest"]["epoch"], "digest": membership.digest(e["manifest"])} for e in cluster.chain]

    def typed(text):
        return text.rsplit("Type exactly: ", 1)[1].split("\n", 1)[0]
    signed = owner.sign_recovery(cluster.chain, ROOT_KEY, record, purpose, name, session, lambda: cluster.owner_signer(0), typed,
                                 int(time.time()), witnesses=[witness(cluster, name)], say=lambda text: None, issued=issued)
    out.write_text(json.dumps(signed))
    return signed


def serving_under(cluster, name, epoch):
    """`name`'s admission document while it serves in mode single on a lease it issued itself under `epoch` (lease.json's
    own epoch, not the manifest's the admission was checked under), else None."""
    serving = cluster.lease(name)
    try:
        held = json.loads((cluster.nodes[name].admission / "lease.json").read_text())["envelope"]["lease"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if isinstance(serving, dict) and serving.get("mode") == "single" and held.get("issuer") == name and held.get("epoch") == epoch:
        return serving
    return None


def serving_again(cluster, kms, name, message):
    """`name` serves again: its admission holds a lease it issued itself, in mode single; the daemon is READY on it, and
    signs `message` (the signature verifies). Returns (whether, what was seen)."""
    serving = until(lambda: cluster.lease(name), 180, 3)
    ready = kms.wait_ready(200, 120)
    status, answer, _ = kms.sign(message)
    seen = {"admission": serving, "issuer": cluster.lease_issuer(name), "ready": ready, "sign": status}
    return (isinstance(serving, dict) and serving.get("mode") == "single" and seen["issuer"] == name and ready == 200
            and status == 200 and kms.verifies(message, answer)), seen


def planned_outage_update(cluster, kms, etcd):
    """Step 5 (dx7.8, docs/design/single-node.md 4.6): see the module text. Ten checks."""
    cfg = cluster.nodes["a"].cfg_path
    current = cluster.image_set("a")["label"]
    m2, _ = cluster.accept("a", {"a": [None, NEXT]}, "v2")         # the root's epoch 2, delivered to a running a (deliver.py)
    sets = [s["label"] for s in measurements.bind(m2, cluster.document)["a"]["accepted"]]
    ok(m2["epoch"] == 2 and sets == [current, NEXT] and cluster.held_epoch("a") == 2 and cluster.anchored("a") == 2,
       "epoch 2 (the root's, delivered to a) approves %s beside %s; a holds it, and its ESP advance anchored it" % (NEXT, current),
       {"epoch": m2["epoch"], "sets": sets, "anchor": cluster.anchored("a")})

    trail = cluster.ship_tool_trail("a", "update")                 # a's /var/log/regalia/update.jsonl, shipped as on a host
    # "a STILL serves" needs a serving before the refusal. An epoch's commit stops a's renewals until a holds its own
    # heartbeat for that epoch (lease._issue: freshness.live_until; heartbeat.verify takes only the manifest's epoch). In
    # the d7202fce run (45587190804) accept() took 30.6 s, more than one lease (lease.MAX_LIFETIME), and this was checked
    # 0.5 s after it returned, inside admission's retry back-off (RETRY_MAX): the run said 40/41 with the reset count
    # unchanged (the reboot below went 2 to 3). So a serves again, on a lease under epoch 2, first; then the refusal
    since = time.time()
    serving_before = until(lambda: serving_under(cluster, "a", 2), 180, 3)
    before = cluster.reset_count("a")
    named = "a single-node host's reboot is a planned outage: give --planned-outage"
    refused = on_node(cluster, "a", "update-apply", module("update", "apply", "--config", cfg, "--entry", "0002",
                                                           "--esp", cluster.esp("a"), "--audit-log", trail))
    denied = [e for e in tool_trail(trail) if e.get("event") == "update-apply"]
    after = cluster.reset_count("a")
    serving_after = cluster.lease("a")
    # each condition by name, so a FAIL says which one was false (the GA's review of d7202fce: 40/41, and the line could
    # not tell the reset count from the lease)
    conditions = {
        "exit status 1": refused.returncode == 1,
        "the refusal named": named in refused.stderr,
        "one update-apply event, a DENY": [e.get("outcome") for e in denied] == ["DENY"],
        "the DENY's reason names it": bool(denied) and named in denied[0].get("reason", ""),
        "the DENY says planned_outage false": bool(denied) and denied[0].get("planned_outage") is False,
        "the DENY says topology single-node": bool(denied) and denied[0].get("topology") == membership.SINGLE_NODE,
        "a served before, on a lease under epoch 2": isinstance(serving_before, dict),
        "the TPM reset count is unchanged (%s, then %s)" % (before, after): after == before,
        "a still serves after": isinstance(serving_after, dict) and serving_after.get("mode") == "single",
    }
    ok(all(conditions.values()),
       "update apply WITHOUT --planned-outage is refused by name (\"%s\"), a DENY on a's update trail; nothing is armed or "
       "rebooted (a, serving on its own lease under epoch 2, keeps TPM reset count %s and still serves)" % (named, before),
       {"false": [k for k, v in conditions.items() if not v], "conditions": conditions, "status": refused.returncode,
        "said": refused.stderr[-400:], "trail": denied, "serving_before": serving_before, "serving_after": serving_after,
        "admission": [{k: e.get(k) for k in ("at", "event", "outcome", "peer", "epoch", "reason")}
                      for e in admission_trail(cluster, "a") if e.get("at", 0) >= int(since) - 60][-8:]})

    # Keep the fixture's PCRs, but check a UKI command line and the running service's actual policy.
    from tests.test_baremetal_bootnext import image as uki_image
    target = measurements.target(cluster.document, "a")
    image = uki_image(b"quiet usrhash=" + target["usr_roothash"].encode("ascii"))
    done = cluster.as_root("a", "update-planned-%d" % time.monotonic_ns(), ["/usr/bin/python3", "-Es", "-c", DECLARED],
                           input=json.dumps({"cfg": str(cfg), "trail": str(trail), "esp": str(cluster.esp("a")),
                                             "daemon_config": str(kms.etc / "config.json"), "image": image.hex()}), in_ns=True)
    if done.returncode != 0:
        raise RuntimeError("update apply --planned-outage on a failed (%d): %s" % (done.returncode, (done.stderr or done.stdout)[-800:]))
    applied = json.loads(done.stdout.strip().splitlines()[-1])
    answer = {"target": NEXT, "authorizers": [], "planned_outage": True, "seconds": None}
    ok(applied["running"] == current and applied["verdicts"] == [answer, answer],
       "may_reboot, as update apply asks it on a (its chain against its TPM anchor, the set it runs from its TPM; before the "
       "phrase and again after it), with the outage declared: authorizers [], seconds None, planned_outage True (no lease "
       "asked, no turn kept)", applied)
    allowed = [e for e in tool_trail(trail) if e.get("event") == "update-apply" and e.get("outcome") == "ALLOW"]
    ok(len(allowed) == 1 and allowed[0].get("planned_outage") is True and allowed[0].get("authorizers") == []
       and allowed[0].get("topology") == membership.SINGLE_NODE and (allowed[0].get("from"), allowed[0].get("to")) == (current, NEXT)
       and applied["armed"] == ["0002"] and applied["rebooted"] == [True],
       "update apply --planned-outage: its ALLOW on a's update trail (planned_outage true, no authorizer, %s to %s), BootNext "
       "armed for the next image, and the reboot asked for" % (current, NEXT), {"trail": allowed, "armed": applied["armed"]})

    identity, revision = etcd.says()
    kms.stop_daemon()                                  # the host goes down, and the daemon and etcd with it
    etcd.stop()
    cluster.stop("a")                                  # the reboot apply asked for: a power cycle, /run emptied
    cluster.boot("a", NEXT)                            # the BootNext image: PCR 11 measures NEXT
    rebooted = cluster.reset_count("a")
    with cluster.owner_tunnel("a"):
        with cluster.owner_answering("a") as owner_said:
            opened = cluster.unlock("a", timeout=150, rounds=3)
            sent = until(lambda: any(line.startswith("SENT: signed response") for line in owner_said), 15, 0.5)
    ok(rebooted == before + 1 and opened["rc"] == 0 and opened["peer"] == unlock.OWNER and opened["marker"] and sent is True,
       "a rebooted (TPM reset count %d to %s) onto %s, and the owner's machine, answering over the boot tunnel under epoch 2, "
       "unlocked it through the owner's keyslot (owner.py unlock SENT its signed response)" % (before, rebooted, NEXT),
       {"unlock": opened, "owner": owner_said[-6:]})
    cluster.start("a", SERVICES)
    up = etcd.start()                                  # etcd and the daemon, started by the host's boot
    came_back = etcd.says() if up else (None, 0)
    ok(came_back[0] == identity and came_back[1] >= revision,
       "etcd comes back on its own data after the reboot: the same cluster (%s), at revision %d or above" % (identity, revision),
       {"after": came_back, "log": etcd.log()})
    kms.start()
    again, seen = serving_again(cluster, kms, "a", b"one node, on the next image")
    ok(again, "a serves again on %s: its own lease in mode single, the daemon READY and its signature verifying" % NEXT,
       dict(seen, journal=cluster.journal("a", "admission")[-600:], daemon=kms.log()))

    chain, document = owner_files(cluster)
    state = cluster.owner.owner_state / "attest.json"   # the owner's verifier, the one owner.py unlock judged the boot with
    retire = ["--json", "retire-ready", "--membership", str(chain), "--root-key", ROOT_KEY, "--measurements", str(document),
              "--state", "%s=%s" % (membership.OWNER, state)]
    status, said = cli(rollout.main, retire)
    early = json.loads(said) if said.strip() else {}
    ok(status == 1 and "NOT YET" in early.get("refused", "") and "in the initrd of %r" % NEXT in early.get("refused", ""),
       "rollout retire-ready --state owner=... refuses on the owner's unlock alone: it saw a in its initrd, which is not a boot",
       early or said)

    booted = ["attest-booted", "--chain", str(chain), "--root-key", ROOT_KEY, "--measurements", str(document),
              "--state", str(cluster.owner.owner_state), "--node", "a"]
    status, said = cli(owner.main, booted + ["--nonce"])
    nonce = said.split("\n", 1)[0].strip()
    if status != 0 or re.fullmatch(r"[0-9a-f]{64}", nonce) is None:
        raise RuntimeError("owner.py attest-booted --nonce failed (%s): %s" % (status, said[-400:]))
    quoted = on_node(cluster, "a", "quote-for-owner", module("update", "quote-for-owner", "--config", cfg, "--nonce", nonce,
                                                             "--audit-log", trail))
    session = re.search(r"--session (\S+)", quoted.stdout)
    if quoted.returncode != 0 or session is None:
        raise RuntimeError("update quote-for-owner on a failed (%d): %s %s" % (quoted.returncode, quoted.stdout[-400:], quoted.stderr[-600:]))
    evidence = json.loads(quoted.stdout.split("\n", 1)[0])
    carried = cluster.owner.dir / "files" / "booted-evidence.json"
    carried.write_text(json.dumps(evidence))
    status, said = cli(owner.main, booted + ["--session", session.group(1), "--evidence", str(carried)])
    with open(state) as f:
        recorded = json.load(f)["nodes"]["a"]["measurement"]
    ok(status == 0 and evidence.get("phase") == "system" and evidence.get("nonce") == nonce
       and ("BOOTED: a on %s (epoch 2, phase system)" % NEXT) in said
       and {k: recorded.get(k) for k in ("label", "epoch", "phase")} == {"label": NEXT, "epoch": 2, "phase": "system"},
       "owner.py attest-booted --nonce, a's update quote-for-owner over it (its system-phase quote; its own lease for this "
       "boot the proof it came up), attest-booted --evidence: a booted on %s, recorded in the owner's state" % NEXT,
       {"said": said[-400:], "evidence_phase": evidence.get("phase"), "recorded": recorded})
    status, said = cli(rollout.main, retire)
    ready = json.loads(said) if said.strip() else {}
    ok(status == 0 and ready.get("ready") is True and ready.get("seen_on_target_by") == {"a": [membership.OWNER]} and ready.get("epoch") == 2,
       "rollout retire-ready --state owner=... says YES: a was last seen on %s by the owner, the only witness" % NEXT, ready or said)


def owner_chain_reanchor(cluster, kms):
    """Step 6 (dx7.7, docs/design/single-node.md 4.7): see the module text. Six checks."""
    cfg = cluster.nodes["a"].cfg_path
    tip = cluster.manifest
    d = cluster.owner.dir / "files"
    # the collector holds a's sync lines at the tip's epoch before the outage: its witness is what the owner reads
    seen = until(lambda: recover.witness_epoch(*witness(cluster, "a")) == tip["epoch"], 120, 3)
    if seen is not True:
        raise RuntimeError("the collector's witness of a's sync stream did not reach epoch %d" % tip["epoch"])
    cluster.stop("a", power=None)                      # a crash: the services down, the same boot
    store = pathlib.Path(cluster.node("a").path("membership.json"))
    held = store.stat()
    store.write_bytes(membership.canonical(cluster.chain[:1]))      # an older disk: one epoch below a's TPM anchor
    os.chown(store, held.st_uid, held.st_gid)
    os.chmod(store, stat.S_IMODE(held.st_mode))
    said = refusal(lambda: cluster.node("a").store().load())
    ok(said is not None and "ROLLBACK" in said, "a's store rolled back to epoch 1 below its TPM anchor at %d (its services "
       "stopped): its membership no longer loads (%s)" % (tip["epoch"], (said or "it loads")[:120]), said)

    session, issued = recovery_session(cluster, "a")
    signed = owner_statement(cluster, "recover", "a", session, issued, d / "recover-statement.json")
    st = signed["statement"]
    ok((st["purpose"], st["node_id"], st["epoch"], st["tip_digest"], st["session"], st.get("collector_epoch")) ==
       ("recover", "a", tip["epoch"], membership.digest(tip), session, tip["epoch"]),
       "owner.py sign-recovery: the owner's v2 recover statement over its chain at epoch %d for a's session, the audit "
       "collector witnessing epoch %d in a's sync stream (its export under its signed receipt)" % (tip["epoch"], tip["epoch"]), st)
    since = int(time.time())
    status, shown = at_console(cluster, "a", module("recover", "apply", "--config", cfg, "--owner-chain", owner_files(cluster)[0],
                                                    "--owner-statement", d / "recover-statement.json"), answer=True)
    restored = [(e.get("outcome"), e.get("sources"), e.get("minimum")) for e in cluster.trail("a")
                if e.get("event") == "recover" and e.get("at", 0) >= since]
    loads = refusal(lambda: cluster.node("a").store().load())
    ok(status == 0 and ("RECOVERED: this node is at epoch %d" % tip["epoch"]) in shown and restored == [("ALLOW", ["owner-chain"], 1)]
       and loads is None and cluster.held_epoch("a") == tip["epoch"],
       "recover apply --owner-chain --owner-statement, its phrase typed at a's console: a's store is the owner's chain again, "
       "at epoch %d (a's sync trail: recover ALLOW from owner-chain, minimum 1)" % tip["epoch"],
       {"status": status, "shown": shown[-600:], "trail": restored, "load": loads})

    index = "0x%x" % int(str(cluster.node("a").cfg["nv_heartbeat"]), 0)
    with cluster.tpm_of("a") as n:                     # its route, tpm2-abrmd: never the raw socket by hand
        gone = sh("tpm2_nvundefine", "-T", n.tcti, "-C", "o", index, check=False)
    trail = cluster.ship_tool_trail("a", "recount")    # a's /var/log/regalia/recount.jsonl, shipped as on a host
    session, issued = recovery_session(cluster, "a")
    signed = owner_statement(cluster, "recount", "a", session, issued, d / "recount-statement.json")
    st = signed["statement"]
    witnessed = st.get("collector_sequence")
    ok(gone.returncode == 0 and st["purpose"] == "recount" and st["session"] == session
       and st.get("collector_epoch") == tip["epoch"] and type(witnessed) is int and witnessed >= 1,
       "a's heartbeat counter %s undefined in its TPM; the owner's v2 recount statement names the collector's highest "
       "beat-propose sequence in a's sync stream (%s)" % (index, witnessed), {"undefine": gone.stderr[-300:], "statement": st})
    status, shown = at_console(cluster, "a", module("recount", "--config", cfg, "--owner-statement", d / "recount-statement.json",
                                                    "--audit-log", trail), answer=True)
    reads = re.search(r"the counter \S+ now reads (\d+)", shown)
    counted = [e for e in tool_trail(trail) if e.get("event") in ("recount", "recount-requested")]
    ok(status == 0 and "The sequence counter is unusable" in shown and reads is not None and int(reads.group(1)) >= witnessed
       and [e["event"] for e in counted] == ["recount-requested", "recount"] and counted[-1].get("outcome") == "ALLOW"
       and counted[-1].get("owner_sequence") == witnessed,
       "recount --owner-statement, its phrase typed at a's console: the unusable counter defined again at %s, at or above the witnessed sequence %s "
       "(a's recount trail: the request, then ALLOW with the owner's sequence)" % (reads.group(1) if reads else "?", witnessed),
       {"status": status, "shown": shown[-600:], "trail": counted})

    cluster.start("a", SERVICES)
    again, seen = serving_again(cluster, kms, "a", b"one node, from the owner's chain")
    ok(again, "a serves again after the owner-chain recovery: its own lease in mode single, the daemon READY and its "
       "signature verifying", dict(seen, journal=cluster.journal("a", "sync")[-600:], daemon=kms.log()))


def scenario(cluster, kms, etcd):
    header("1  genesis: schema v5, topology single-node, the limits acknowledged")
    ok(GUARD.live(cluster.work), "this process refuses to write a file only the product writes (a planted applied.json), so the "
       "last check of step 8 means something")
    cluster.build()
    m1 = cluster.manifest
    ok(m1["schema"] == membership.SCHEMA_V5 and m1["topology"] == {"profile": membership.SINGLE_NODE, "nodes": 1,
                                                                    "single_node_limits_sha256": manifest_tool.SINGLE_NODE_LIMITS_SHA256}
       and m1["epoch"] == 1, "epoch 1 is schema v5 with topology single-node, 1 node, and the shipped limits text's SHA-256",
       {k: m1.get(k) for k in ("schema", "epoch", "topology")})
    ok({k: m1[k] for k in ("heartbeat_signers", "activation_signers", "revocation_signers")} ==
       {"heartbeat_signers": {"threshold": 1, "parties": ["a"]}, "activation_signers": {"threshold": 1, "parties": ["a"]},
        "revocation_signers": [{"threshold": 1, "parties": [membership.OWNER]}]} and m1["owner_wg_pub"] == cluster.owner_wg[1],
       "the signer rules are the topology's (a alone heartbeats and activates, the owner alone revokes) and the owner's "
       "WireGuard key is pinned", {k: m1.get(k) for k in ("heartbeat_signers", "activation_signers", "revocation_signers")})
    limits = manifest_tool.single_node_limits()
    phrase = manifest_tool.ACKNOWLEDGEMENT % manifest_tool.SINGLE_NODE_LIMITS_SHA256[:8]
    said = cluster.genesis_said
    ok(said[:1] == [limits[:-1] if limits.endswith("\n") else limits] and any(phrase in line for line in said[1:]),
       "the genesis printed the shipped limits text verbatim first, then asked for \"%s\"" % phrase, [line[:120] for line in said])
    wrong = refusal(manifest_tool.acknowledge_single_node, lambda prompt: "single node: I accept the limits 00000000", lambda text: None)
    ok(wrong is not None and "the acknowledgement typed is not" in wrong, "another phrase is refused, and nothing is written", wrong)
    with cluster.tpm_of("a"):
        held = cluster.node("a").store().load()
    ok(held["epoch"] == 1 and membership.profile(held) == membership.SINGLE_NODE and membership.digest(held) == membership.digest(m1),
       "a holds that genesis, verified from the pinned root, and reads its profile as single-node",
       {"epoch": held.get("epoch"), "profile": membership.profile(held)})

    header("2  owner-assisted unlock on swtpm + LUKS2")
    loop = cluster.disk("a")
    got = cluster.enrol("a")
    meta = unlock.luks_meta(loop)
    peers = sorted(t["peer"] for _, t in unlock.path_tokens(meta))
    ok(got == {"path_epoch": 1, "keyslot": 1} and sorted(meta["keyslots"]) == ["0", "1"] and peers == [unlock.OWNER],
       "enrolment made one owner path (keyslot 1) beside the recovery keyslot (0), and no peer path", {"got": got, "peers": peers})
    secret = ownerunlock.read_plaintext(cluster.owner_cards[cluster.owner_envelope])[2]
    forms, found = (secret, secret.hex().encode(), base64.b64encode(secret)), []
    keep, tail = max(len(f) for f in forms) - 1, b""
    with open(loop, "rb") as f:                       # in bounded chunks: a 32 MiB volume
        for chunk in iter(lambda: f.read(1 << 20), b""):
            window = tail + chunk
            found += [i for i, form in enumerate(forms) if form in window]
            tail = window[-keep:]
    ok(not found, "the owner's contribution is written nowhere on the node's volume (raw, hex or base64)", found)
    with cluster.owner_tunnel("a"):
        before = cluster.owner_boot_traffic("a")
        alone = cluster.unlock("a", timeout=90, rounds=1, probe_owner_off=True)
        ok(owner_connection_refused(alone, before),
           "the pinned owner tunnel exchanges traffic and its inner TCP endpoint refuses the connection, with no key delivered",
           {"unlock": alone, "owner_tunnel_before": before})
        cluster.stop("a")                             # fresh TPM session for the positive attempt
        with cluster.owner_answering("a") as owner_said:
            opened = cluster.unlock("a", timeout=90, rounds=1)
            ok(opened["rc"] == 0 and opened["peer"] == unlock.OWNER and opened["marker"],
               "with the owner's machine answering over the boot tunnel, the real pre-root client opens the volume through the "
               "owner's keyslot and its filesystem reads back", opened)
            sent = until(lambda: any(line.startswith("SENT: signed response") for line in owner_said), 15, 0.5)
    ok(sent is True, "the owner's machine says it SENT a signed response to a (owner.py unlock)", owner_said[-6:])

    header("3  self-lease serving: mode single, a signature, a stateful spend")
    cluster.start("a", SERVICES)
    before_the_state(cluster, kms, etcd)
    kms.start()                                       # as shipped, with etcd up: nothing else is given to a
    serving = until(lambda: cluster.lease("a"), 180, 3)
    ok(isinstance(serving, dict) and serving.get("mode") == "single" and cluster.lease_issuer("a") == "a",
       "a's admission holds a lease a issued itself, in mode single", {"admission": serving, "issuer": cluster.lease_issuer("a"),
                                                                        "journal": cluster.journal("a", "admission")[-600:], "daemon": kms.log()})
    own = [e for e in admission_trail(cluster, "a") if e.get("event") == "admission-renew" and e.get("outcome") == "ALLOW"]
    ok(bool(own) and all(e.get("peer") == "a" for e in own), "every lease a renewed is its own (admission-renew ALLOW, peer a)", own[-3:])
    ready = kms.wait_ready(200, 90)
    ok(ready == 200, "the KMS daemon is READY on a's admission, judged against a's single-node chain", "%s | %s" % (ready, kms.log()))
    proof_of_origin(cluster, kms, etcd)
    message = b"one node signs"
    other_message = b"one node signs another message"
    nonce = "e2e1-nonce-" + os.urandom(12).hex()
    req1, req2, req3, req4 = (str(uuid.uuid4()) for _ in range(4))
    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=240)).strftime("%Y-%m-%dT%H:%M:%SZ")
    counts0 = kms.sign_journal_counts(nonce)
    status, answer, _ = kms.sign(message, nonce, expires=expires, request_id=req1)
    sig1 = kms.signature_bytes(answer)
    counts1 = kms.sign_journal_counts(nonce)
    req1_events = kms.audit_events_for(req1)
    req1_auth = [e for e in req1_events if e.get("operation") == "sign" and e.get("decision") == "allow" and e.get("outcome") == "authorized"]
    req1_ok = [e for e in req1_events if e.get("operation") == "sign" and e.get("decision") == "allow" and e.get("outcome") == "success"]
    ok(status == 200 and kms.verifies(message, answer)
       and counts1 == {"authorized": counts0["authorized"] + 1, "success": counts0["success"] + 1,
                       "release": counts0["release"], "spends": counts0["spends"] + 1, "nonce_spends": 1}
       and len(req1_auth) == 1 and len(req1_ok) == 1,
       "a sign request is served, verifies under the token's key, and records one authorized, one success and one spend",
       {"status": status, "answer": answer, "counts0": counts0, "counts1": counts1, "req1_events": req1_events})
    again, answer2, _ = kms.sign(message, nonce, expires=expires, request_id=req2)
    sig2 = kms.signature_bytes(answer2)
    counts2 = kms.sign_journal_counts(nonce)
    req2_events = kms.audit_events_for(req2)
    req2_release = [e for e in req2_events if e.get("operation") == "sign" and e.get("decision") == "allow" and e.get("outcome") == "release"
                    and isinstance(e.get("detail"), dict) and e["detail"].get("original_request_id") == req1
                    and bool(req1_auth) and e["detail"].get("authorized_sequence") == req1_auth[0].get("sequence")]
    ok(again == 200 and sig1 is not None and len(sig1) == 64 and sig2 == sig1 and kms.verifies(message, answer2)
       and counts2 == {"authorized": counts1["authorized"], "success": counts1["success"],
                       "release": counts1["release"] + 1, "spends": counts1["spends"], "nonce_spends": 1}
       and len(req2_release) == 1,
       "an identical retry returns 200 with the same signature bytes, verified, and records one release with no second sign or spend",
       {"status": again, "answer": answer2, "counts1": counts1, "counts2": counts2, "req2_events": req2_events})
    changed, answer_changed, _ = kms.sign(other_message, nonce, expires=expires, request_id=req3)
    counts3 = kms.sign_journal_counts(nonce)
    req3_events = kms.audit_events_for(req3)
    req3_replay = [e for e in req3_events if e.get("operation") == "sign" and e.get("decision") == "deny"
                   and e.get("outcome") == "policy-REPLAY:replay"]
    ok(changed == 409 and counts3 == counts2 and len(req3_replay) == 1,
       "the same nonce with a different message is refused (409) with no new sign or spend and one replay denial",
       {"status": changed, "answer": answer_changed, "counts2": counts2, "counts3": counts3, "req3_events": req3_events})
    first_key = state_file(lease.SESSION_KEY_PATH) or {}
    kms.stop_daemon()
    left = [path for path in (lease.APPLIED_PATH, lease.SESSION_KEY_PATH) if os.path.exists(path)]
    ok(not left, "a stopped daemon leaves neither state file: nothing else writes them", left)
    kms.start()
    back = kms.wait_ready(200, 180)                   # it serves only on a lease that names its new session key
    second_key = state_file(lease.SESSION_KEY_PATH) or {}
    ok(second_key.get("session_key") not in (None, first_key.get("session_key"))
       and second_key.get("daemon_started") == admission.process_started_ms(main_pid(KMS_UNIT)),
       "the restarted daemon published a new session key, of its own start", {"first": first_key, "second": second_key})
    restarted, answer3, _ = kms.sign(other_message, nonce, request_id=req4)
    counts4 = kms.sign_journal_counts(nonce)
    req4_events = kms.audit_events_for(req4)
    req4_replay = [e for e in req4_events if e.get("operation") == "sign" and e.get("decision") == "deny"
                   and e.get("outcome") == "policy-REPLAY:replay"]
    ok(back == 200 and restarted == 409 and counts4 == counts2 and len(req4_replay) == 1,
       "after a daemon restart the spent nonce with a different message is still refused (409) with counters unchanged: the spend is state",
       {"back": back, "status": restarted, "answer": answer3, "counts2": counts2, "counts4": counts4,
        "req4_events": req4_events, "log": kms.log()})

    header("4  a refused survivor authorization")
    tip = cluster.manifest
    asked = []
    made = refusal(survivor.make_authorization, tip, "a", "nothing to fence: one node", int(time.time()),
                   lambda text: asked.append(text) or "", lambda: cluster.owner_signer(0))
    ok(made is not None and "a survivor authorization is refused under the %s profile" % membership.SINGLE_NODE in made and not asked,
       "the owner's tool refuses to make a survivor authorization for the single-node chain, by name, before asking anything",
       {"refusal": made, "asked": asked})
    forged = synthetic_survivor(tip, cluster.owner_signer(0), int(time.time()))
    installed = cluster.nodes["a"].run / survivor.AUTH_FILE
    installed.write_text(json.dumps(forged))
    os.chmod(installed, 0o644)
    taken = refusal(survivor.verify_authorization, forged, tip, "a")
    ok(taken is not None and "a survivor authorization is refused under the %s profile" % membership.SINGLE_NODE in taken,
       "an owner-signed authorization made by hand is refused by survivor.verify_authorization, by name", taken)
    try:
        previous = cluster.lease("a")
        if not previous or previous.get("mode") != "single":
            raise RuntimeError("a must hold a live self-lease before withholding renewal")
        with cluster.sync_down("a"):                    # stopped by the scenario itself: not a sync lost to a broker restart
            refused_at_runtime = survivor_runtime_refusal(cluster, previous)
        seen = set()

        def renewed_since():
            doc = cluster.lease("a")
            if doc:
                seen.add(doc.get("mode"))
            return doc if doc and doc.get("lease_issued_at") != previous["lease_issued_at"] else None

        renewed = until(renewed_since, lease.MAX_LIFETIME + 60, 1)
        status, answer, _ = kms.sign(b"still one node")
        ok(refused_at_runtime and isinstance(renewed, dict) and seen == {"single"} and status == 200
           and kms.verifies(b"still one node", answer),
           "with renewal unavailable admission explicitly refuses recovery, then renews in mode single and signs",
           {"recovery_refused": refused_at_runtime, "modes": sorted(map(str, seen)), "sign": status})
    finally:
        installed.unlink()

    header("5  a planned-outage update: the owner unlocks the next image, and its tool judges the boot")
    planned_outage_update(cluster, kms, etcd)

    header("6  the owner-chain re-anchor: recover and recount from the owner's chain, the collector its witness")
    owner_chain_reanchor(cluster, kms)

    header("7  owner revocation: the typed shutdown, and a stops within one lease")
    reason = "e2e: the owner revokes the only node"
    try:
        cluster.revoke_by_owner("a", "a", "REVOKED_STOLEN", reason)
        unphrased = None
    except RuntimeError as error:                     # the fixture's sh(): the unit's exit and its output
        unphrased = str(error)
    denied = [e for e in cluster.trail("a") if e.get("event") == "revoke-commit" and e.get("outcome") == "DENY"]
    ok(unphrased is not None and cluster.held_epoch("a") == 2 and any("shutdown phrase" in e.get("reason", "") for e in denied),
       "without the typed shutdown phrase the import is refused, and a stays at epoch 2", {"denied": denied[-1:], "said": (unphrased or "")[-300:]})
    phrase = revoke.shutdown_phrase("a")
    previous = cluster.lease("a")
    if not previous:
        raise RuntimeError("a has no serving admission before revocation")
    admission_path = cluster.nodes["a"].run / "admission" / "admission.json"
    committed_at = time.time()                  # whole-second collector filters only
    started = time.monotonic()                 # conservatively before the commit operation
    cluster.revoke_by_owner("a", "a", "REVOKED_STOLEN", reason, shutdown=phrase)
    commits = [e for e in cluster.trail("a") if e.get("event") == "revoke-commit" and e.get("outcome") == "ALLOW"]
    ok(cluster.held_epoch("a") == 3 and commits and commits[-1].get("shutdown") == phrase and commits[-1].get("signers") == [membership.OWNER],
       "with \"%s\" typed, the owner's revocation is committed on a (epoch 3), the phrase in a's sync trail" % phrase, commits[-1:])
    took, stop_took = observe_shutdown(
        kms, lambda: non_serving_admission(admission_path, cluster.manifest, previous), started, lease.MAX_LIFETIME)
    ok(took is not None, "after a publishes zero admission, the daemon refuses signing with correlated audit within one lease", kms.log())
    ok(stop_took is not None, "a publishes an epoch-3 non-serving admission within one lease",
       cluster.journal("a", "admission")[-600:])
    if took is not None and stop_took is not None:
        print("  MEASURED: the owner's revocation of the only node -> the daemon refuses after %.0f s, admission stops after %.0f s "
              "(MAX_LIFETIME %d s)" % (took, stop_took, lease.MAX_LIFETIME), flush=True)
    # sync's local lease-nonce rejects a revoked node before building its verifier. Require a's own refusal under the
    # committed epoch, not an aggregate denial or a different peer's failure.
    first_refusal = "the source refused: a may not serve under epoch 3: no lease"
    named = until(lambda: cluster.audit_has("a", "admission", since=committed_at, event="admission-renew",
                                            outcome="DENY", peer="a", epoch=3, reason=first_refusal), 60, 2)
    ok(isinstance(named, list) and bool(named),
       "the collector holds a's own lease refusal under epoch 3 (admission-renew DENY, peer a: %s)" % first_refusal,
       named if isinstance(named, list) else str(named))

    header("8  #340: a's trails in the audit collector")
    wrong = cluster.audit_complete()
    ok(wrong == {}, "every line of a's sync, admission and ESP-advance trail, and of its update and recount trails, is in the "
       "collector, chained from genesis",
       {"%s.%s" % k: v for k, v in wrong.items()})
    shutdown = cluster.audit_has("a", "sync", since=committed_at, event="revoke-commit", epoch=3, outcome="ALLOW", shutdown=phrase)
    ok(bool(shutdown), "the shutdown's commit, with its typed phrase, is in a's sync stream", shutdown[-1:] if shutdown else None)
    ok(GUARD.refused == [], "no step of this test tried to write a file only the product writes (regalia-kms-2kmi)", GUARD.refused)


def main():
    try:
        machine = pathlib.Path("/etc/machine-id").read_text().strip()
    except OSError:
        machine = None
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" and (not machine or os.environ.get("REGALIA_THREE_NODE_HOST_OK") != machine):
        print("one-node: refused: this changes the machine (namespaces, interfaces, loop devices, transient units). It runs on a "
              "GitHub-hosted runner; on another throwaway host set REGALIA_THREE_NODE_HOST_OK to its /etc/machine-id.")
        return 2
    present = [p for p in ("/run/netns/" + threenode.SWITCH, "/run/netns/e2e3-a", "/run/netns/e2e3-owner") if os.path.exists(p)]
    present += sh("systemctl", "list-units", "--all", "--plain", "--no-legend", threenode.UNIT_PREFIX + "*", check=False).stdout.split()[:1]
    if present:
        print("one-node: refused: %s exists: another run's leftovers are here" % ", ".join(present))
        return 2
    # regalia-kms-2kmi: the daemon and etcd run under their real names and paths here, so neither may be there already
    present = [u for u in (KMS_UNIT, ETCD_UNIT) if unit_shows(u, "LoadState").get("LoadState") != "not-found"]
    present += [str(p) for p in (Etcd.UNIT, Etcd.UNIT.parent / (ETCD_UNIT + ".d"), Etcd.DATA, Etcd.RUN, pathlib.Path(etcdconf.CONFIG_PATH)) + tuple(
        pathlib.Path(p).parent for p in (lease.APPLIED_PATH, lease.SESSION_KEY_PATH)) if os.path.lexists(p)]
    if present:
        print("one-node: refused: %s is here: this host has a KMS or an etcd of its own, or another run's leftovers" % ", ".join(present))
        return 2
    needed = ("REGALIA_UNLOCK_BIN", "REGALIA_KMS_BIN", "REGALIA_ETCD_BIN", "REGALIA_ETCDCTL_BIN")
    if os.geteuid() != 0 or not all(os.access(os.environ.get(v, "/nonexistent"), os.X_OK) for v in needed) or SOFTHSM is None:
        print("one-node: run as root, with REGALIA_UNLOCK_BIN and REGALIA_KMS_BIN naming built cmd/regalia-unlock and cmd/regalia-kms "
              "(-tags piv), REGALIA_ETCD_BIN and REGALIA_ETCDCTL_BIN etcd's own, REGALIA_AUDIT_BIN the audit binaries, and SoftHSM installed")
        return 2
    GUARD.install()
    work = pathlib.Path(tempfile.mkdtemp(prefix="one-node-", dir="/tmp"))   # where swtpm's AppArmor profile lets it write
    os.chmod(work, 0o711)
    kms, etcd = Daemon(work), Etcd(work)
    cluster = None
    try:
        cluster = threenode.Cluster(work, audit=True, topology=membership.SINGLE_NODE, hsm_serials={"a": [kms.token()]})
        scenario(cluster, kms, etcd)
    except Exception:                     # noqa: BLE001 - a step that could not run is a failure, said once
        import traceback
        ok(False, "the scenario ran to its end", traceback.format_exc()[-2000:])
        if cluster is not None:
            for service in ("sync", "admission"):
                print("----- a %s\n%s" % (service, cluster.journal("a", service)))
        print("----- the daemon\n%s" % kms.log(4000))
        print("----- etcd\n%s" % etcd.log())
    finally:
        kms.close()
        etcd.close()
        if cluster is not None:
            if failed:
                print(threenode.render_state_files(cluster))  # before the close: whose each state file is (regalia-kms-mx6f)
            cluster.close()
        sh("rm", "-rf", "--", str(work), check=False)
        print("\none-node: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
